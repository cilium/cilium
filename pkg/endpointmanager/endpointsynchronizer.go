// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package endpointmanager

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"math/rand/v2"

	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/job"
	"github.com/cilium/statedb"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	meta_v1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8stypes "k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/workqueue"

	"github.com/cilium/cilium/pkg/backoff"
	"github.com/cilium/cilium/pkg/controller"
	"github.com/cilium/cilium/pkg/endpoint"
	"github.com/cilium/cilium/pkg/k8s"
	cilium_v2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	"github.com/cilium/cilium/pkg/k8s/client"
	"github.com/cilium/cilium/pkg/k8s/resource"
	k8sTypes "github.com/cilium/cilium/pkg/k8s/types"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/node"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/time"
)

const (
	// subsysEndpointSync is the value for logfields.LogSubsys
	subsysEndpointSync      = "endpointsynchronizer"
	informerSyncGracePeriod = 10 * time.Second
	minDeleteBackoff        = 1 * time.Second
	maxDeleteBackoff        = 100 * time.Second
	// Period to force
	baseResyncInterval = 30 * time.Minute
)

var ciliumEndpointToK8sSyncControllerGroup = controller.NewGroup("sync-to-k8s-ciliumendpoint")

type endpointSynchronizerParams struct {
	cell.In

	JG              job.Group
	Clientset       client.Clientset
	CiliumEndpoint  resource.Resource[*k8sTypes.CiliumEndpoint]
	LocalNodeStore  *node.LocalNodeStore
	EndpointManager EndpointManager

	// Just for determining backoff interval
	DB    *statedb.DB
	Nodes statedb.Table[*node.Node]
}

func newEndpointSynchronizer(p endpointSynchronizerParams) *endpointSynchronizer {
	if !p.Clientset.IsEnabled() || option.Config.DisableCiliumEndpointCRD {
		return nil
	}

	numNodes := 10
	if p.Nodes != nil {
		numNodes = p.Nodes.NumObjects(p.DB.ReadTxn())
	}

	epSync := &endpointSynchronizer{
		clientset:      p.Clientset,
		cepResource:    p.CiliumEndpoint,
		localNodeStore: p.LocalNodeStore,
		epmgr:          p.EndpointManager,

		initialized: make(chan struct{}),
		deleteQueue: workqueue.NewTypedRateLimitingQueueWithConfig(
			workqueue.NewTypedItemExponentialFailureRateLimiter[*endpoint.Endpoint](minDeleteBackoff, maxDeleteBackoff),
			workqueue.TypedRateLimitingQueueConfig[*endpoint.Endpoint]{
				Name: "ciliumendpoint_deferred_delete",
			}),
		resyncInterval: backoff.ClusterSizeDependantInterval(baseResyncInterval, numNodes),
		nextSyncDue:    make(map[*endpoint.Endpoint]time.Time),
	}

	if p.JG != nil {
		p.JG.Add(
			job.OneShot("process-cep-sync-queue", epSync.run))
	}

	if p.EndpointManager != nil {
		p.EndpointManager.Subscribe(epSync)
	}

	return epSync
}

type epm interface {
	LookupCEPName(name string) (ep *endpoint.Endpoint)
}

// endpointSynchronizer currently is an empty type, which wraps around syncing
// of CiliumEndpoint resources.
type endpointSynchronizer struct {
	clientset      client.Clientset
	cepResource    resource.Resource[*k8sTypes.CiliumEndpoint]
	cepStore       resource.Store[*k8sTypes.CiliumEndpoint]
	localNodeStore *node.LocalNodeStore
	epmgr          epm

	initialized chan struct{}

	// Queue of endpoints that have been deleted
	deleteQueue workqueue.TypedRateLimitingInterface[*endpoint.Endpoint]

	nodeName       string
	resyncInterval time.Duration

	nextSyncDue map[*endpoint.Endpoint]time.Time
}

// run initializes some shared resources and
// starts the defererred-deletion runner.
func (epSync *endpointSynchronizer) run(ctx context.Context, _ cell.Health) error {
	ln, err := epSync.localNodeStore.Get(ctx)
	if err != nil {
		return err
	}
	epSync.nodeName = ln.Name

	epSync.cepStore, err = epSync.cepResource.Store(ctx)
	if err != nil {
		return err
	}

	close(epSync.initialized)

	return epSync.processDeleteQueue(ctx)
}

// implementation of endpointmanager.Subscriber

// When an endpoint is created, start the synchronization controller
// on the Endpoint's controller-manager
func (epSync *endpointSynchronizer) EndpointCreated(e *endpoint.Endpoint) {
	e.UpdateController(endpoint.EndpointSyncControllerName(e.ID),
		controller.ControllerParams{
			Group:       ciliumEndpointToK8sSyncControllerGroup,
			RunInterval: informerSyncGracePeriod,
			Health:      e.GetReporter("sync-to-k8s-ciliumendpoint"),
			DoFunc: func(ctx context.Context) error {
				return epSync.runK8sCiliumEndpointSync(ctx, e)
			},
		})
}

func (epSync *endpointSynchronizer) EndpointDeleted(e *endpoint.Endpoint, _ endpoint.DeleteConfig) {
	epSync.deleteQueue.Add(e)
}

func (epSync *endpointSynchronizer) EndpointRestored(e *endpoint.Endpoint) {
	epSync.EndpointCreated(e)
}

// runK8sCiliumEndpointSync is run by the Endpoint's controller manager. It ensures that all alive
// endpoints have a valid CiliumEndpoint CR in the k8s apiserver.
func (epSync *endpointSynchronizer) runK8sCiliumEndpointSync(ctx context.Context, e *endpoint.Endpoint) error {
	select {
	case <-epSync.initialized:
	case <-ctx.Done():
		return ctx.Err()
	}

	var (
		cepName   = e.GetK8sCEPName()
		scopedLog = e.Logger(subsysEndpointSync).With(logfields.CEPName, cepName)
		ns        = e.GetK8sNamespace()
		owner     = e.GetCEPOwner()
	)

	if cepName == "" {
		scopedLog.Debug("Skipping CiliumEndpoint update because it has no k8s cep name")
		return nil
	}

	// If the EP is going away, nothing to do.
	// Deletions are processed asynchronously.
	if !e.IsAlive() {
		return nil
	}

	if epSync.epmgr.LookupCEPName(ns+"/"+cepName) != e {
		// This could happen if we somehow handled a pod delete after creation,
		// but it really shouldn't happen.
		scopedLog.Debug("BUG: two endpoints have the same CiliumEndpoint name")
		return nil
	}

	if owner.IsNil() {
		scopedLog.Debug("Skipping CiliumEndpoint update because it has no owner")
		return nil
	}

	// Determine the existing CEP
	// (This is from the local store, so it may have some delay)
	existingSlimCEP, _, err := epSync.cepStore.GetByKey(resource.Key{Namespace: ns, Name: cepName})
	if err != nil {
		// should not be reachable
		return fmt.Errorf("BUG: CEP local lookup failed: %w", err)
	}

	// See if the desired CEP matches the existing SlimCEP.
	//
	// This is made more difficult by the fact that SlimCEP throws away some of the
	// fields we set.
	newCEP := makeCEP(e)
	if newCEP == nil {
		// not actually reachable, we retrieved the LocalNode previously.
		scopedLog.Info("BUG: could not make CiliumEndpoint")
		return nil
	}

	// Skip update if existing CEP is identical.
	// Unfortunately, existingSlimCEP isn't a full copy, so we don't know
	// if it might have diverged. So, force a sync on restart
	// and approximately every 20 minutes.
	if canSkipWrite(scopedLog, e, newCEP, existingSlimCEP) {
		nextForceSync, ok := epSync.nextSyncDue[e]
		if ok && nextForceSync.After(time.Now()) {
			scopedLog.Debug("Skipping CEP update (unchanged)")
			return nil
		}
	}

	newCEP, err = epSync.ensureCEP(ctx, newCEP, existingSlimCEP == nil)
	if err != nil {
		scopedLog.Warn("failed to ensure CiliumEndpoint", logfields.Error, err)
		return err
	} else {
		scopedLog.Debug("Created / Updated CiliumEndpoint")
		if e.SetCiliumEndpointUID(newCEP.UID) {
			e.SyncEndpointHeaderFile()
		}
		// jitter next resync +- 1 minute
		jitter := time.Duration(rand.Int64N(int64(2*time.Minute))) - (1 * time.Minute)
		epSync.nextSyncDue[e] = time.Now().Add(epSync.resyncInterval + jitter)
	}
	return nil
}

func makeOwnerReference(cepOwner endpoint.CEPOwnerInterface) meta_v1.OwnerReference {
	return meta_v1.OwnerReference{
		APIVersion: cepOwner.GetAPIVersion(),
		Kind:       cepOwner.GetKind(),
		Name:       cepOwner.GetName(),
		UID:        cepOwner.GetUID(),
	}
}

func makeCEP(e *endpoint.Endpoint) *cilium_v2.CiliumEndpoint {
	status := e.GetCiliumEndpointStatus()
	if status == nil {
		// not reachable, can only fail if LocalNodeStore is not working
		return nil
	}
	cepOwner := e.GetCEPOwner()
	cep := &cilium_v2.CiliumEndpoint{
		ObjectMeta: meta_v1.ObjectMeta{
			Namespace:       e.GetK8sNamespace(),
			Name:            e.GetK8sCEPName(),
			OwnerReferences: []meta_v1.OwnerReference{makeOwnerReference(cepOwner)},
			// Mirror the labels of parent pod in CiliumEndpoint object to enable
			// label based selection for CiliumEndpoints.
			Labels: cepOwner.GetLabels(),
		},
		Status: *status,
	}

	return cep
}

func canSkipWrite(scopedLog *slog.Logger, e *endpoint.Endpoint, newCEP *cilium_v2.CiliumEndpoint, existingSlimCEP *k8sTypes.CiliumEndpoint) bool {
	if existingSlimCEP == nil {
		if e.GetCiliumEndpointUID() != "" {
			scopedLog.Warn("CEP was deleted externally or there is a significant delay on the CEP informer, will recreate")
		}
		return false
	}

	// Is there a UID mismatch? Continue with synchronization
	if existingSlimCEP.UID != e.GetCiliumEndpointUID() {
		return false
	}

	// if existing slim CEP matches expected, we can skip.
	newSlimCEP, _ := k8s.TransformToCiliumEndpoint(newCEP)
	return newSlimCEP.DeepEqual(existingSlimCEP)
}

// ensureCEP will create or update the desired CiliumEndpoint. It handles
// cases where the desired CEP does or does not exist unexpectedly.
func (epSync *endpointSynchronizer) ensureCEP(ctx context.Context, newCEP *cilium_v2.CiliumEndpoint, tryCreate bool) (*cilium_v2.CiliumEndpoint, error) {
	if tryCreate {
		res, err := epSync.createCEP(ctx, newCEP)
		if err == nil {
			return res, nil
		} else if k8serrors.IsAlreadyExists(err) {
			return epSync.updateCEP(ctx, newCEP)
		} else {
			return nil, fmt.Errorf("failed to create CiliumEndpoint: %w", err)
		}
	} else {
		res, err := epSync.updateCEP(ctx, newCEP)
		if err == nil {
			return res, nil
		} else if k8serrors.IsNotFound(err) {
			return epSync.createCEP(ctx, newCEP)
		} else {
			return nil, fmt.Errorf("failed to update CiliumEndpoint: %w", err)
		}
	}
}

// updateCEP updates the Status and Labels fields of a given CiliumEndpoint.
//
// This is done as a JSON patch with the condition that the owning resource matches
// our understanding of the owner. This is to prevent us from editing the CEP
// of a pod we don't own.
// Note that we **do not** check the ResourceVersion, as that's not relevant. The
// Status field is entirely owned by the agent.
//
// It is not possible for there to be a CEP with an owner reference pointing to a non-existent Pod.
// The APIServer will delete it instantly. So, if the owner reference test fails, it means there
// is a CEP already in the apiserver with this exact name owned by an extant pod (most likely a StatefulSet).
func (epSync *endpointSynchronizer) updateCEP(ctx context.Context, newCEP *cilium_v2.CiliumEndpoint) (*cilium_v2.CiliumEndpoint, error) {
	patch := []k8s.JSONPatch{
		// Condition this update on us having the same owner as the existing CEP.
		// NOTE: we do not include a UID or resourceVersion condition here -- it is possible we did not
		// persist the correct UID due to an agent crash.
		{
			OP:    "test",
			Path:  "/metadata/ownerReferences",
			Value: newCEP.OwnerReferences,
		},
		{
			OP:    "replace",
			Path:  "/status",
			Value: newCEP.Status,
		},
	}
	patchBytes, err := json.Marshal(patch)
	if err != nil {
		// unreachable
		return nil, err
	}

	return epSync.clientset.CiliumV2().CiliumEndpoints(newCEP.Namespace).Patch(
		ctx,
		newCEP.Name,
		k8stypes.JSONPatchType,
		patchBytes,
		meta_v1.PatchOptions{},
	)
}

func (epSync *endpointSynchronizer) createCEP(ctx context.Context, newCEP *cilium_v2.CiliumEndpoint) (*cilium_v2.CiliumEndpoint, error) {
	return epSync.clientset.CiliumV2().CiliumEndpoints(newCEP.Namespace).
		Create(ctx, newCEP, meta_v1.CreateOptions{})
}

// processDeleteQueue handles all deferred CEP delete requests.
func (epSync *endpointSynchronizer) processDeleteQueue(ctx context.Context) error {
	go func() {
		<-ctx.Done()
		epSync.deleteQueue.ShutDown()
	}()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		e, quit := epSync.deleteQueue.Get()
		if quit {
			return ctx.Err()
		}
		defer epSync.deleteQueue.Done(e)

		delete(epSync.nextSyncDue, e)
		err := epSync.deleteCEP(ctx, e)
		if err != nil {
			epSync.deleteQueue.AddRateLimited(e)
			continue
		}

		epSync.deleteQueue.Forget(e)
	}
}

// deleteCEP deletes the CEP for the given endpoint.
// It is careful not to delete CEPs that it does not own.
// A CEP is safe to delete by this agent if:
// - the nodename matches our nodename (or is empty due to upgrade)
// - the CEP's owner reference is a pod with the UID we expect
// - the CEP's UID is what we expect it to be.
//
// Deleting CEPs via the agent is best-effort; it's OK if this fails. CEPs may also be
// deleted automatically by the k8s apiserver's garbage collector (via the OwnerReference
// mechanism). There is also a garbage collection routine in the operator for any CEPs
// that fall through the cracks.
func (epSync *endpointSynchronizer) deleteCEP(ctx context.Context, e *endpoint.Endpoint) error {
	var (
		cepName   = e.GetK8sCEPName()
		scopedLog = e.Logger(subsysEndpointSync).With(logfields.CEPName, cepName)
		ns        = e.GetK8sNamespace()
		owner     = e.GetCEPOwner()
	)

	api := epSync.clientset.CiliumV2().CiliumEndpoints(ns)
	scopedLog.Info("Deleting CiliumEndpoint")

	// first attempt: delete with a UID precondition
	//
	// This doesn't cover all possible cases -- we could have the wrong
	// uid cached, but it should work most of the time and saves a needless api round trip.
	//
	// What really indicates ownership is the owner references.
	uid := e.GetCiliumEndpointUID()
	if uid != "" {
		err := api.Delete(
			ctx,
			cepName,
			*meta_v1.NewPreconditionDeleteOptions(string(uid)),
		)
		if err == nil || k8serrors.IsNotFound(err) {
			return nil
		}
		// Delete did not fail due to a precondition, return error (and retry)
		if !k8serrors.IsConflict(err) {
			scopedLog.Warn("Failed to delete CiliumEndpoint (will retry)", logfields.Error, err)
			return err
		}

		// We failed a precondition, which means the CEP's UID doesn't match our understanding.
		// Now we need to re-fetch and be careful
		scopedLog.Warn("CEP deletion failed due to precondition. Will re-fetch and retry", logfields.Error, err)
	}

	// now, either we have no UID or the precondition failed.
	// Fetch the CEP directly from the API, then check that we still own the CEP.
	existingCEP, err := api.Get(ctx, cepName, meta_v1.GetOptions{ResourceVersion: "0"})
	if k8serrors.IsNotFound(err) {
		return nil
	} else if err != nil {
		return err
	}

	// If this CEP has a different owner, we should not touch it.
	//
	// We are allowed, however, to touch CEPs without an owner. This can happen if someone
	// does `kubectl delete pod --cascade=orphan``, which removes OwnerReferences from
	// any downstream resources directly in the apisever.
	// Since we validate the node name below, this means it's still it's this agent's CEP
	wantOwnerRef := makeOwnerReference(owner)
	if len(existingCEP.OwnerReferences) == 1 && existingCEP.OwnerReferences[0] != wantOwnerRef {
		scopedLog.Info("Skipping CEP deletion as it has a different owner")
		return nil
	} else if len(existingCEP.OwnerReferences) == 0 {
		scopedLog.Warn("Deleting CEP with no owner references. Mostly likely the Pod was deleted with --cascade=orphan, which is not recommended")
	}

	// skip deletion if CEP has a different node. It means
	// another agent has "taken over" this CEP
	// (We must accept empty nodes for upgrade purposes)
	if existingCEP.Status.NodeName != "" && existingCEP.Status.NodeName != epSync.nodeName {
		scopedLog.Info("Skipping CEP deletion as it has a different node")
		return nil
	}

	// Delete the CEP, with a ResourceVersion precondition to protect against the CEP being changed.
	err = api.Delete(ctx, cepName, *meta_v1.NewRVDeletionPrecondition(existingCEP.ResourceVersion))
	if err != nil && !k8serrors.IsNotFound(err) {
		scopedLog.Warn("Failed to delete CiliumEndpoint (will retry)", logfields.Error, err)
		return err
	}
	return nil
}
