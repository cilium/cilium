// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package endpointmanager

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/require"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	k8stypes "k8s.io/apimachinery/pkg/types"
	k8stesting "k8s.io/client-go/testing"
	"k8s.io/client-go/util/workqueue"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/cilium/cilium/api/v1/models"
	"github.com/cilium/cilium/pkg/backoff"
	cmtypes "github.com/cilium/cilium/pkg/clustermesh/types"
	"github.com/cilium/cilium/pkg/endpoint"
	"github.com/cilium/cilium/pkg/identity"
	"github.com/cilium/cilium/pkg/k8s"
	cilium_v2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	"github.com/cilium/cilium/pkg/k8s/client/testutils"
	"github.com/cilium/cilium/pkg/k8s/resource"
	slim_corev1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/api/core/v1"
	slim_metav1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
	k8sTypes "github.com/cilium/cilium/pkg/k8s/types"
	"github.com/cilium/cilium/pkg/node"
	"github.com/cilium/cilium/pkg/policy"
	testpolicy "github.com/cilium/cilium/pkg/testutils/policy"
	"github.com/cilium/cilium/pkg/time"
)

// fakeCEPStore presents no CEPs in the local informer cache.
type fakeCEPStore struct {
	resource.Store[*k8sTypes.CiliumEndpoint]
	cep *k8sTypes.CiliumEndpoint
}

func (s *fakeCEPStore) GetByKey(resource.Key) (*k8sTypes.CiliumEndpoint, bool, error) {
	if s.cep != nil {
		return s.cep, true, nil
	}
	return nil, false, nil
}

type fakeEPM struct {
	e *endpoint.Endpoint
}

func (m *fakeEPM) LookupCEPName(string) *endpoint.Endpoint {
	return m.e
}

type lns struct {
	n node.LocalNode
}

func (l *lns) Get(ctx context.Context) (node.LocalNode, error) {
	return l.n, nil
}

type fakeEncryptionConfig struct {
}

func (*fakeEncryptionConfig) Enabled() bool {
	return false
}

func (*fakeEncryptionConfig) UseCiliumInternalIP() bool {
	return true
}

func (*fakeEncryptionConfig) DNSProxyInsecureSkipTransparentModeCheckEnabled() bool {
	return false
}

func jsonEquivalent(t *testing.T, a, b any, msgAndArgs ...any) {
	ja, err := json.Marshal(a)
	require.NoError(t, err)
	jb, err := json.Marshal(b)
	require.NoError(t, err)
	require.JSONEq(t, string(ja), string(jb), msgAndArgs...)
}

func TestEndpointSync(t *testing.T) {
	t.Parallel()
	log := hivetest.Logger(t)
	nodeStore := &lns{
		n: node.LocalNode{
			Local: &node.LocalNodeInfo{},
		},
	}

	ep, err := endpoint.NewEndpointFromChangeModel(
		endpoint.EndpointParams{
			Logger:         log,
			LocalNodeStore: nodeStore,
			PolicyRepo:     policy.NewPolicyRepository(log, cmtypes.DefaultClusterInfo, nil, nil, nil, nil, testpolicy.NewPolicyMetricsNoop()),
			WgConfig:       &fakeEncryptionConfig{},
			IPSecConfig:    &fakeEncryptionConfig{},
		},
		nil,
		nil,
		&models.EndpointChangeRequest{
			ContainerID:            "container-id",
			ContainerInterfaceName: "eth0",
		},
		nil,
	)
	require.NoError(t, err)

	pod := &slim_corev1.Pod{
		APIVersion: "v1",
		Kind:       "Pod",

		Name:      "pod",
		Namespace: "ns",
		UID:       "pod-uid",
	}
	ep.SetPod(pod)
	ep.K8sPodName = pod.Name
	ep.K8sNamespace = pod.Namespace

	epStore := &fakeCEPStore{}
	epm := &fakeEPM{e: ep}

	var lastVerb string
	var onAPICall k8stesting.ReactionFunc
	fakeClient, clientset := testutils.NewFakeClientset(hivetest.Logger(t))
	fakeClient.CiliumFakeClientset.PrependReactor("*", "ciliumendpoints",
		func(action k8stesting.Action) (bool, runtime.Object, error) {
			if action.GetVerb() == "get" {
				return false, nil, nil
			}
			lastVerb = action.GetVerb()
			return onAPICall(action)
		})

	initialized := make(chan struct{})
	close(initialized)
	epSync := &endpointSynchronizer{
		clientset: clientset,
		cepStore:  epStore,
		epmgr:     epm,

		initialized: initialized,
		nodeName:    "test-node",

		deleteQueue: workqueue.NewTypedRateLimitingQueueWithConfig(
			workqueue.NewTypedItemExponentialFailureRateLimiter[*endpoint.Endpoint](minDeleteBackoff, maxDeleteBackoff),
			workqueue.TypedRateLimitingQueueConfig[*endpoint.Endpoint]{
				Name: "ciliumendpoint_deferred_delete",
			}),
		resyncInterval: backoff.ClusterSizeDependantInterval(baseResyncInterval, 0),
		nextSyncDue:    make(map[*endpoint.Endpoint]time.Time),
	}

	doSync := func() *cilium_v2.CiliumEndpoint {
		err = epSync.runK8sCiliumEndpointSync(t.Context(), ep)
		require.NoError(t, err)

		cep, err := fakeClient.CiliumV2().CiliumEndpoints(ep.K8sNamespace).Get(t.Context(), ep.GetK8sCEPName(), metav1.GetOptions{})
		require.NoError(t, err)
		require.NotEmpty(t, cep.UID)
		cep = cep.DeepCopy()

		// update the slim cep watcher
		epStore.cep, err = k8s.TransformToCiliumEndpoint(cep)
		require.NoError(t, err)

		return cep
	}

	// First-time synchronize.
	//
	// Ensure it is created.
	onAPICall = func(action k8stesting.Action) (bool, runtime.Object, error) {
		require.Equal(t, "create", action.GetVerb())
		require.Equal(t, "ns", action.GetNamespace())
		return false, nil, nil
	}

	lastCEP := doSync()
	require.Equal(t, lastCEP.UID, ep.GetCiliumEndpointUID(), "ensure endpoint has CEP uid")
	require.NotEmpty(t, ep.GetCiliumEndpointUID())
	require.Equal(t, "create", lastVerb)
	lastVerb = ""

	require.Equal(t, slim_metav1.OwnerReference{
		APIVersion: "v1",
		Kind:       "Pod",
		Name:       "pod",
		UID:        "pod-uid",
	}, epStore.cep.OwnerReferences[0])

	// Check that the next synchronization time is sane
	require.GreaterOrEqual(t, epSync.nextSyncDue[ep], time.Now().Add(20*time.Minute))

	// Run synchronization again, ensure that no updates were made
	lastCEP = doSync()
	require.Empty(t, lastVerb)

	// Change some affected value of the endpoint, ensure a patch is issued
	ep.SecurityIdentity = &identity.Identity{ID: 42}

	onAPICall = func(action k8stesting.Action) (bool, runtime.Object, error) {
		require.Equal(t, "patch", action.GetVerb())
		pa, ok := action.(k8stesting.PatchAction)
		require.True(t, ok)
		require.Equal(t, "ns", action.GetNamespace())
		require.Equal(t, k8stypes.JSONPatchType, pa.GetPatchType())
		var patch []k8s.JSONPatch
		err := json.Unmarshal(pa.GetPatch(), &patch)
		require.NoError(t, err)
		require.Len(t, patch, 2)

		// Check that the patch makes sense.
		// Unstructured mania

		jsonEquivalent(t, lastCEP.OwnerReferences, patch[0].Value)
		wantStatus := ep.GetCiliumEndpointStatus()
		require.NotNil(t, wantStatus)
		jsonEquivalent(t, wantStatus, patch[1].Value)

		return false, nil, nil
	}
	lastCEP = doSync()
	require.Equal(t, "patch", lastVerb)
}

func TestEnsureCEPCreate(t *testing.T) {
	t.Parallel()

	var actions []k8stesting.Action
	var firstError error

	otherError := k8serrors.NewInternalError(fmt.Errorf("you must construct additional pylons"))

	fakeClient, clientset := testutils.NewFakeClientset(hivetest.Logger(t))
	fakeClient.CiliumFakeClientset.PrependReactor("*", "ciliumendpoints",
		func(action k8stesting.Action) (bool, runtime.Object, error) {
			if action.GetVerb() == "get" {
				return false, nil, nil
			}
			actions = append(actions, action)
			if firstError != nil {
				e := firstError
				firstError = nil
				return true, nil, e
			}
			return false, nil, nil
		})

	epSync := &endpointSynchronizer{
		clientset: clientset,
	}

	// test that create falls back appropriately
	newCEP := &cilium_v2.CiliumEndpoint{
		Namespace: "ns",
		Name:      "name",
	}

	// create tests

	// create, no failure
	cep, err := epSync.ensureCEP(t.Context(), newCEP, true)
	require.Len(t, actions, 1)
	require.NotNil(t, cep)
	require.NoError(t, err)

	// server failure: we should not retry
	actions = nil
	firstError = otherError
	cep, err = epSync.ensureCEP(t.Context(), newCEP, true)
	require.Len(t, actions, 1)
	require.Equal(t, "create", actions[0].GetVerb())
	require.Nil(t, cep)
	require.Error(t, err)

	// attempt to create when existing: we should retry
	// (the fake client does this for us)
	actions = nil
	cep, err = epSync.ensureCEP(t.Context(), newCEP, true)
	require.Len(t, actions, 2)
	require.NotNil(t, cep)
	require.NoError(t, err)
	require.Equal(t, "create", actions[0].GetVerb())
	require.Equal(t, "patch", actions[1].GetVerb())

	// update tests

	// update with existing should succeed
	actions = nil
	cep, err = epSync.ensureCEP(t.Context(), newCEP, false)
	require.Len(t, actions, 1)
	require.NotNil(t, cep)
	require.NoError(t, err)
	require.Equal(t, "patch", actions[0].GetVerb())

	// server failure: we should not retry
	actions = nil
	firstError = otherError
	cep, err = epSync.ensureCEP(t.Context(), newCEP, false)
	require.Len(t, actions, 1)
	require.Equal(t, "patch", actions[0].GetVerb())
	require.Nil(t, cep)
	require.Error(t, err)

	// Update with no object in apiserver.
	// should retry with create
	err = fakeClient.CiliumV2().
		CiliumEndpoints(newCEP.Namespace).
		Delete(t.Context(), newCEP.Name, metav1.DeleteOptions{})
	require.NoError(t, err)
	actions = nil
	cep, err = epSync.ensureCEP(t.Context(), newCEP, false)
	require.Len(t, actions, 2)
	require.NotNil(t, cep)
	require.NoError(t, err)
	require.Equal(t, "patch", actions[0].GetVerb())
	require.Equal(t, "create", actions[1].GetVerb())

}

func TestDeleteCEP(t *testing.T) {
	t.Parallel()
	log := hivetest.Logger(t)
	nodeStore := &lns{
		n: node.LocalNode{
			Local: &node.LocalNodeInfo{},
		},
	}

	ep, err := endpoint.NewEndpointFromChangeModel(
		endpoint.EndpointParams{
			Logger:         log,
			LocalNodeStore: nodeStore,
			PolicyRepo:     policy.NewPolicyRepository(log, cmtypes.DefaultClusterInfo, nil, nil, nil, nil, testpolicy.NewPolicyMetricsNoop()),
			WgConfig:       &fakeEncryptionConfig{},
			IPSecConfig:    &fakeEncryptionConfig{},
		},
		nil,
		nil,
		&models.EndpointChangeRequest{
			ContainerID:            "container-id",
			ContainerInterfaceName: "eth0",
		},
		nil,
	)
	require.NoError(t, err)

	pod := &slim_corev1.Pod{
		APIVersion: "v1",
		Kind:       "Pod",

		Name:      "pod",
		Namespace: "ns",
		UID:       "pod-uid",
	}
	ep.SetPod(pod)
	ep.K8sPodName = pod.Name
	ep.K8sNamespace = pod.Namespace

	epStore := &fakeCEPStore{}
	epm := &fakeEPM{e: ep}

	var actions []k8stesting.Action
	var firstError error

	var currentCEP *cilium_v2.CiliumEndpoint
	fakeClient, clientset := testutils.NewFakeClientset(hivetest.Logger(t))
	fakeClient.CiliumFakeClientset.PrependReactor("*", "ciliumendpoints",
		func(action k8stesting.Action) (bool, runtime.Object, error) {
			if action.GetVerb() == "get" {
				return false, nil, nil
			}
			actions = append(actions, action)

			// Enforce deletion conditions
			if action.GetVerb() == "delete" && currentCEP != nil {
				deleteAction := action.(k8stesting.DeleteAction)
				opts := deleteAction.GetDeleteOptions()
				if opts.Preconditions != nil && opts.Preconditions.UID != nil {
					if currentCEP != nil && currentCEP.UID != *opts.Preconditions.UID {
						return true, nil, k8serrors.NewConflict(
							schema.GroupResource{Group: "cilium.io", Resource: "ciliumendpoints"},
							deleteAction.GetName(),
							fmt.Errorf("precondition failed"))
					}
				}
			}

			if firstError != nil {
				e := firstError
				firstError = nil
				return true, nil, e
			}
			return false, nil, nil
		})
	cepClient := clientset.CiliumV2().CiliumEndpoints("ns")

	initialized := make(chan struct{})
	close(initialized)
	epSync := &endpointSynchronizer{
		clientset: clientset,
		cepStore:  epStore,
		epmgr:     epm,

		initialized: initialized,
		nodeName:    "test-node",

		deleteQueue: workqueue.NewTypedRateLimitingQueueWithConfig(
			workqueue.NewTypedItemExponentialFailureRateLimiter[*endpoint.Endpoint](minDeleteBackoff, maxDeleteBackoff),
			workqueue.TypedRateLimitingQueueConfig[*endpoint.Endpoint]{
				Name: "ciliumendpoint_deferred_delete",
			}),
		resyncInterval: backoff.ClusterSizeDependantInterval(baseResyncInterval, 0),
		nextSyncDue:    make(map[*endpoint.Endpoint]time.Time),
	}

	doSync := func() {
		err = epSync.runK8sCiliumEndpointSync(t.Context(), ep)
		require.NoError(t, err)

		cep, err := fakeClient.CiliumV2().CiliumEndpoints(ep.K8sNamespace).Get(t.Context(), ep.GetK8sCEPName(), metav1.GetOptions{})
		require.NoError(t, err)
		require.NotEmpty(t, cep.UID)
		currentCEP = cep.DeepCopy()
	}

	// create the CEP in the fake api server
	doSync()

	// delete it. It should go away
	actions = nil
	err = epSync.deleteCEP(t.Context(), ep)
	require.NoError(t, err)
	_, err = cepClient.Get(t.Context(), "pod", metav1.GetOptions{})
	require.True(t, k8serrors.IsNotFound(err))

	require.Len(t, actions, 1)
	action := actions[0]
	delAction, ok := action.(k8stesting.DeleteAction)
	require.True(t, ok)
	require.Equal(t, ep.GetCiliumEndpointUID(), *(delAction.GetDeleteOptions().Preconditions.UID))

	// delete again.
	actions = nil
	err = epSync.deleteCEP(t.Context(), ep)
	require.NoError(t, err)

	// re-create the CEP
	doSync()

	// fake the endpoint having the wrong uid
	// Deletion should have two actions: a precondition failure
	// and a second deletion
	ep.SetCiliumEndpointUID("wrong")
	actions = nil
	err = epSync.deleteCEP(t.Context(), ep)
	require.NoError(t, err)
	require.Len(t, actions, 2)

	// re-create the CEP
	doSync()
	ep.SetCiliumEndpointUID("wrong")

	// Update the CEP to have a different owner.
	// This can happen with stateful sets
	currentCEP.OwnerReferences[0].UID = "new-uid"
	currentCEP, err = cepClient.Update(t.Context(), currentCEP, metav1.UpdateOptions{})
	require.NoError(t, err)

	// Ensure that we do not delete because the owner is divergent
	actions = nil
	err = epSync.deleteCEP(t.Context(), ep)
	require.NoError(t, err)
	require.Len(t, actions, 1)
	currentCEP, err = cepClient.Get(t.Context(), "pod", metav1.GetOptions{})
	require.NoError(t, err)
	require.NotNil(t, currentCEP)

	// re-create the CEP
	cepClient.Delete(t.Context(), "pod", metav1.DeleteOptions{})
	doSync()
	ep.SetCiliumEndpointUID("wrong")

	// Update the CEP to have a different node name.
	// This can happen with stateful sets
	currentCEP.Status.NodeName = "some-other-node"
	currentCEP, err = cepClient.Update(t.Context(), currentCEP, metav1.UpdateOptions{})
	require.NoError(t, err)

	// Ensure we do not touch a CEP we do not own
	actions = nil
	err = epSync.deleteCEP(t.Context(), ep)
	require.NoError(t, err)
	require.Len(t, actions, 1)
	currentCEP, err = cepClient.Get(t.Context(), "pod", metav1.GetOptions{})
	require.NoError(t, err)
	require.NotNil(t, currentCEP)
}
