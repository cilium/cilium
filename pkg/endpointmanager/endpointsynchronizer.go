// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package endpointmanager

import (
	"context"
	"encoding/json"
	"errors"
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
	"github.com/cilium/cilium/pkg/k8s/tables"
	"github.com/cilium/cilium/pkg/lock"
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
	LocalNodeStore  *node.LocalNodeStore
	EndpointManager EndpointManager

	DB        *statedb.DB
	Endpoints statedb.Table[tables.CoreCiliumEndpoint]
	// Just for determining backoff interval
	Nodes statedb.Table[*node.Node]
}

func newEndpointSynchronizer(p endpointSynchronizerParams) *endpointSynchronizer {
	if !p.Clientset.IsEnabled() || option.Config.DisableCiliumEndpointCRD {
		return nil
	}

	epSync := &endpointSynchronizer{
		clientset:      p.Clientset,
		localNodeStore: p.LocalNodeStore,
		epmgr:          p.EndpointManager,
		db:             p.DB,
		endpoints:      p.Endpoints,
		nodes:          p.Nodes,

		initialized: make(chan struct{}),
		deleteQueue: workqueue.NewTypedRateLimitingQueueWithConfig(
			workqueue.NewTypedItemExponentialFailureRateLimiter[*endpoint.Endpoint](minDeleteBackoff, maxDeleteBackoff),
			workqueue.TypedRateLimitingQueueConfig[*endpoint.Endpoint]{
				Name: "ciliumendpoint_deferred_delete",
			}),
		resyncInterval: backoff.ClusterSizeDependantInterval(baseResyncInterval, 10), // This may be updated in run, once the real number of nodes is known

		lastWritten: make(map[*endpoint.Endpoint]*cilium_v2.CiliumEndpoint),
		nextSyncDue: make(map[*endpoint.Endpoint]time.Time),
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
	localNodeStore *node.LocalNodeStore
	epmgr          epm
	db             *statedb.DB
	endpoints      statedb.Table[tables.CoreCiliumEndpoint]
	nodes          statedb.Table[*node.Node] // just for backoff interval.

	initialized chan struct{}

	// Queue of endpoints that have been deleted
	deleteQueue workqueue.TypedRateLimitingInterface[*endpoint.Endpoint]

	nodeName       string
	resyncInterval time.Duration

	statusMU    lock.Mutex
	lastWritten map[*endpoint.Endpoint]*cilium_v2.CiliumEndpoint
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

	// Ensure tables are populated.
	if epSync.nodes != nil {
		_, initWatch := epSync.nodes.Initialized(epSync.db.ReadTxn())
		select {
		case <-initWatch:
		case <-ctx.Done():
			return ctx.Err()
		}

		numNodes := epSync.nodes.NumObjects(epSync.db.ReadTxn())
		epSync.resyncInterval = backoff.ClusterSizeDependantInterval(baseResyncInterval, numNodes)
	}

	if epSync.endpoints != nil {
		_, initWatch := epSync.endpoints.Initialized(epSync.db.ReadTxn())
		select {
		case <-initWatch:
		case <-ctx.Done():
			return ctx.Err()
		}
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
	// Enqueue with a delay of 10 seconds -- most of the time, the apiserver
	// GC will do the job for us.
	epSync.deleteQueue.AddAfter(e, informerSyncGracePeriod)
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
		scopedLog = e.Logger(subsysEndpointSync)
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

	// Look to see if there are two Endpoints for the same Pod.
	// This can happen if a CNI ADD has a partial success. The endpoint is eventually
	// deleted, but there are briefly two endpoints for the same Pod + UID.
	// See GH-49573
	if epSync.epmgr.LookupCEPName(ns+"/"+cepName) != e {
		scopedLog.Debug("BUG: two endpoints have the same CiliumEndpoint name")
		return nil
	}

	if owner.IsNil() {
		scopedLog.Debug("Skipping CiliumEndpoint update because it has no owner")
		return nil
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
	if newCEP.Status.Identity == nil {
		scopedLog.Debug("Skipping CiliumEndpoint update because security identity is not yet available")
		return nil
	}

	// Skip update if existing CEP is identical.
	// Unfortunately, existingSlimCEP isn't a full copy, so we don't know
	// if it might have diverged. So, force a sync on restart
	// and approximately every 20 minutes.
	cepExists, skip := epSync.canSkipWrite(scopedLog, e, newCEP)
	if skip {
		return nil
	}

	newCEP, err := epSync.ensureCEP(ctx, newCEP, !cepExists)
	if err != nil {
		if errors.Is(err, context.Canceled) { // no need to log on graceful shutdown
			return nil
		}
		scopedLog.Warn("failed to ensure CiliumEndpoint", logfields.Error, err)
		return err
	} else {
		scopedLog.Debug("Created / Updated CiliumEndpoint")
		if e.SetCiliumEndpointUID(newCEP.UID) {
			e.SyncEndpointHeaderFile()
		}
		epSync.statusMU.Lock()
		defer epSync.statusMU.Unlock()
		// jitter next resync +- 1 minute
		jitter := time.Duration(rand.Int64N(int64(2*time.Minute))) - (1 * time.Minute)
		epSync.nextSyncDue[e] = time.Now().Add(epSync.resyncInterval + jitter)
		epSync.lastWritten[e] = newCEP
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
		},
		Status: *status,
	}

	return cep
}

// canSkipWrite determines if a given endpoint update can be skipped.
//
// It returns whether or not the CEP exists at all, and whether or not
// the proposed CEP is identical to the last CEP written.
func (epSync *endpointSynchronizer) canSkipWrite(scopedLog *slog.Logger, e *endpoint.Endpoint, newCEP *cilium_v2.CiliumEndpoint) (exists, skip bool) {
	// Determine if a CEP already exists.
	// If not, we must definitively write.
	row, _, exists := epSync.endpoints.Get(epSync.db.ReadTxn(), tables.EndpointByName(newCEP.Namespace, newCEP.Name))
	if !exists {
		if e.GetCiliumEndpointUID() != "" {
			scopedLog.Info("CEP was deleted externally or there is a significant delay on the CEP informer, will recreate")
		}
		return
	}

	// Check if the existing CoreCiliumEndpoint has diverged.
	want := k8s.ConvertCEPToCoreCEP(newCEP)
	if !want.DeepEqual(row.CoreCiliumEndpoint) {
		// This shouldn't really happen -- CEPs should mirror the lifecycle of the PodSandbox.
		scopedLog.Info("CiliumEndpoint does not match existing state, updating")
		return
	}

	epSync.statusMU.Lock()
	defer epSync.statusMU.Unlock()

	// Check to see if the last CEP we wrote is the same.
	// If not, we should definitely write
	lastCEP := epSync.lastWritten[e]
	if lastCEP == nil || !lastCEP.Status.DeepEqual(&newCEP.Status) {
		return
	}

	// At this point, the proposed CEP matches the last-written CEP
	// However, we periodically force a re-sync regardless
	nextForceSync, ok := epSync.nextSyncDue[e]
	if ok && nextForceSync.After(time.Now()) {
		scopedLog.Debug("Skipping CEP update (unchanged)")
		skip = true
	}
	return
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

// updateCEP updates the Status of a given CiliumEndpoint.
//
// This is done as a JSON patch with the condition that the owning resource matches
// our understanding of the owner. This is to prevent us from editing the CEP
// of a pod we don't own.
// Note that we **do not** check the ResourceVersion, as that's not relevant. The
// Status field is entirely owned by the agent.
//
// It is not possible for there to be a CEP with an owner reference pointing to a non-existent Pod.
// The APIServer will delete it instantly. So, if the owner reference test fails, it means there
// is a CEP already in the apiserver with this exact name owned by an extant pod (most likely a StatefulSet)
// but with a different UID.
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

	for epSync.processNextWorkItem(ctx) {
	}
	return ctx.Err()
}

func (epSync *endpointSynchronizer) processNextWorkItem(ctx context.Context) bool {
	e, quit := epSync.deleteQueue.Get()
	if quit {
		return false
	}
	defer epSync.deleteQueue.Done(e)

	err := epSync.deleteCEP(ctx, e)
	if err != nil {
		epSync.deleteQueue.AddRateLimited(e)
		return true
	}

	epSync.deleteQueue.Forget(e)
	return true
}

// deleteCEP deletes the CEP for the given endpoint, if it is safe to do so.
// This runs about 10 seconds after the Endpoint is deleted. This is because
// it is only for corner cases where the CEP is not automatically deleted
// by the apiserver on Pod deletion.
//
// A CEP is safe to delete by this agent if:
// - the nodename matches our nodename (or is empty due to upgrade)
// - the CEP's owner reference is a pod with the UID we expect
// - the CNI attachment ID matches that of the endpoint
// - the endpoint ID matches
//
// Deleting CEPs via the agent is best-effort; it's OK if this fails. CEPs should also be
// deleted automatically by the k8s apiserver's garbage collector (via the OwnerReference
// mechanism). There is also a garbage collection routine in the operator for any CEPs
// that fall through the cracks.
func (epSync *endpointSynchronizer) deleteCEP(ctx context.Context, e *endpoint.Endpoint) error {
	var (
		cepName   = e.GetK8sCEPName()
		scopedLog = e.Logger(subsysEndpointSync)
		ns        = e.GetK8sNamespace()
		owner     = e.GetCEPOwner()
	)

	epSync.statusMU.Lock()
	delete(epSync.nextSyncDue, e)
	delete(epSync.lastWritten, e)
	epSync.statusMU.Unlock()

	if owner.IsNil() || cepName == "" {
		return nil
	}

	// Check if the CEP exists in the informer's store. If not, we're done.
	_, _, exists := epSync.endpoints.Get(epSync.db.ReadTxn(), tables.EndpointByName(ns, cepName))
	if !exists {
		scopedLog.Debug("CiliumEndpoint already deleted, nothing to do.")
		return nil
	}

	api := epSync.clientset.CiliumV2().CiliumEndpoints(ns)

	// The CEP was not deleted (unlikely). There are two main possibilities:
	// 1: The CNI ADD failed after endpoint creation. This leaves us - temporarily - with two endpoints
	//    for the same CEP. (see GH-49573)
	// 2: The Pod was deleted with --cascade=orphan, which caused the CEP to have its owner references zeroed
	//
	// In both cases, we must account for running Endpoint with the same name, maybe even on this node. We can only
	// delete the existing CEP if it is owned by this endpoint.

	// Fetch the CEP directly from the API, then check that we still own the CEP.
	existingCEP, err := api.Get(ctx, cepName, meta_v1.GetOptions{ResourceVersion: "0"})
	if k8serrors.IsNotFound(err) {
		return nil
	} else if err != nil {
		return err
	}

	// Verify owner references
	//
	// We are allowed, however, to touch CEPs without an owner. This can happen if someone
	// does `kubectl delete pod --cascade=orphan``, which removes OwnerReferences from
	// any downstream resources directly in the apisever.
	// Since we validate the node name below, this means it's still it's this agent's CEP.
	//
	// In the event that a pod with the same name was immediately re-created by a StatefulSet,
	// then this condition will fail as the UID will mismatch.
	wantOwnerRef := makeOwnerReference(owner)
	if len(existingCEP.OwnerReferences) == 1 && existingCEP.OwnerReferences[0] != wantOwnerRef {
		scopedLog.Info("Skipping CEP deletion as it has a different owner")
		return nil
	} else if len(existingCEP.OwnerReferences) == 0 {
		scopedLog.Info("Found CEP with no owner references. Mostly likely the Pod was deleted with --cascade=orphan, which is not recommended")
	}

	// Check that node name matches.
	if existingCEP.Status.NodeName != "" && existingCEP.Status.NodeName != epSync.nodeName {
		scopedLog.Info("Skipping CEP deletion as it is owned by a different node")
		return nil
	}

	// Skip deletion if CEP is owned by a different CNI attachment.
	// This can happen when a CNI ADD is partially successful
	extids := existingCEP.Status.ExternalIdentifiers
	if extids != nil && extids.CniAttachmentID != "" && extids.CniAttachmentID != e.GetCNIAttachmentID() {
		scopedLog.Info("Skipping CiliumEndpoint deletion because it belongs to another pod sandbox")
		return nil
	}

	// Likewise, require the epID to match
	if existingCEP.Status.ID != int64(e.ID) {
		scopedLog.Info("Skipping CiliumEndpoint deletion because it belongs to another endpoint")
		return nil
	}

	scopedLog.Info("Deleting CiliumEndpoint")
	// Delete the CEP, with a ResourceVersion precondition to protect against the CEP being changed.
	err = api.Delete(ctx, cepName, *meta_v1.NewRVDeletionPrecondition(existingCEP.ResourceVersion))
	if err != nil && !k8serrors.IsNotFound(err) {
		scopedLog.Warn("Failed to delete CiliumEndpoint (will retry)", logfields.Error, err)
		return err
	}

	return nil
}
