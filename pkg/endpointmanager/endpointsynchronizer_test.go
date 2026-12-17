// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package endpointmanager

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/cilium/hive/hivetest"
	"github.com/cilium/statedb"
	"github.com/stretchr/testify/require"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	k8stypes "k8s.io/apimachinery/pkg/types"
	k8stesting "k8s.io/client-go/testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/cilium/cilium/api/v1/models"
	cmtypes "github.com/cilium/cilium/pkg/clustermesh/types"
	"github.com/cilium/cilium/pkg/endpoint"
	"github.com/cilium/cilium/pkg/identity"
	"github.com/cilium/cilium/pkg/k8s"
	cilium_v2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	"github.com/cilium/cilium/pkg/k8s/client/testutils"
	slim_corev1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/api/core/v1"
	"github.com/cilium/cilium/pkg/k8s/tables"
	"github.com/cilium/cilium/pkg/node"
	"github.com/cilium/cilium/pkg/policy"
	testpolicy "github.com/cilium/cilium/pkg/testutils/policy"
	"github.com/cilium/cilium/pkg/time"
)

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
	db := statedb.New()
	require.NoError(t, db.Start())
	t.Cleanup(func() {
		db.Stop()
	})

	epTbl, err := tables.NewCiliumEndpointTable(db)
	require.NoError(t, err)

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
	ep.SecurityIdentity = &identity.Identity{ID: 42}
	ep.K8sPodName = pod.Name
	ep.K8sNamespace = pod.Namespace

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

	epSync := newEndpointSynchronizer(endpointSynchronizerParams{
		Clientset: clientset,
		DB:        db,
		Endpoints: epTbl,
	})
	epSync.epmgr = epm
	epSync.nodeName = "test-node"
	close(epSync.initialized)

	doSync := func() *cilium_v2.CiliumEndpoint {
		err = epSync.runK8sCiliumEndpointSync(t.Context(), ep)
		require.NoError(t, err)

		cep, err := fakeClient.CiliumV2().CiliumEndpoints(ep.K8sNamespace).Get(t.Context(), ep.GetK8sCEPName(), metav1.GetOptions{})
		require.NoError(t, err)
		require.NotEmpty(t, cep.UID)
		cep = cep.DeepCopy()

		// update the cep table.
		wtx := db.WriteTxn(epTbl)
		_, _, err = epTbl.Insert(wtx, tables.CoreCiliumEndpoint{Namespace: cep.Namespace, CoreCiliumEndpoint: k8s.ConvertCEPToCoreCEP(cep)})
		require.NoError(t, err)
		wtx.Commit()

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

	require.Equal(t, metav1.OwnerReference{
		APIVersion: "v1",
		Kind:       "Pod",
		Name:       "pod",
		UID:        "pod-uid",
	}, lastCEP.OwnerReferences[0])

	// Check that the next synchronization time is sane
	require.GreaterOrEqual(t, epSync.nextSyncDue[ep], time.Now().Add(20*time.Minute))

	// Run synchronization again, ensure that no updates were made
	lastCEP = doSync()
	require.Empty(t, lastVerb)

	// Change some affected value of the endpoint, ensure a patch is issued
	ep.SecurityIdentity = &identity.Identity{ID: 43}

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

// Test that we do not update or delete endpoints
// when there are two for the same pod.
func TestDuplicateEndpoints(t *testing.T) {
	t.Parallel()
	log := hivetest.Logger(t)
	db := statedb.New()
	require.NoError(t, db.Start())
	t.Cleanup(func() {
		db.Stop()
	})

	epTbl, err := tables.NewCiliumEndpointTable(db)
	require.NoError(t, err)

	nodeStore := &lns{
		n: node.LocalNode{
			Local: &node.LocalNodeInfo{},
		},
	}

	ep1, err := endpoint.NewEndpointFromChangeModel(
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
			ContainerID:            "container-id-old",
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
	ep1.SetPod(pod)
	ep1.SecurityIdentity = &identity.Identity{ID: 42}
	ep1.K8sPodName = pod.Name
	ep1.K8sNamespace = pod.Namespace

	ep2, err := endpoint.NewEndpointFromChangeModel(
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
			ContainerID:            "container-id-new",
			ContainerInterfaceName: "eth0",
		},
		nil,
	)
	require.NoError(t, err)

	ep2.SetPod(pod)
	ep2.SecurityIdentity = &identity.Identity{ID: 42}
	ep2.K8sPodName = pod.Name
	ep2.K8sNamespace = pod.Namespace

	epm := &fakeEPM{e: ep1}

	var lastVerb string
	fakeClient, clientset := testutils.NewFakeClientset(hivetest.Logger(t))
	fakeClient.CiliumFakeClientset.PrependReactor("*", "ciliumendpoints",
		func(action k8stesting.Action) (bool, runtime.Object, error) {
			if action.GetVerb() == "get" {
				return false, nil, nil
			}
			lastVerb = action.GetVerb()
			return false, nil, nil
		})

	epSync := newEndpointSynchronizer(endpointSynchronizerParams{
		Clientset: clientset,
		DB:        db,
		Endpoints: epTbl,
	})
	epSync.epmgr = epm
	epSync.nodeName = "test-node"
	close(epSync.initialized)

	doSync := func(e *endpoint.Endpoint) *cilium_v2.CiliumEndpoint {
		err = epSync.runK8sCiliumEndpointSync(t.Context(), e)
		require.NoError(t, err)

		cep, err := fakeClient.CiliumV2().CiliumEndpoints(ep1.K8sNamespace).Get(t.Context(), e.GetK8sCEPName(), metav1.GetOptions{})
		require.NoError(t, err)
		require.NotEmpty(t, cep.UID)
		cep = cep.DeepCopy()

		// update the cep table.
		wtx := db.WriteTxn(epTbl)
		_, _, err = epTbl.Insert(wtx, tables.CoreCiliumEndpoint{Namespace: cep.Namespace, CoreCiliumEndpoint: k8s.ConvertCEPToCoreCEP(cep)})
		require.NoError(t, err)
		wtx.Commit()

		return cep
	}

	lastCEP := doSync(ep1)
	require.Equal(t, lastCEP.UID, ep1.GetCiliumEndpointUID(), "ensure endpoint has CEP uid")
	require.NotEmpty(t, ep1.GetCiliumEndpointUID())
	require.Equal(t, "create", lastVerb)
	require.Equal(t, ep1.GetCNIAttachmentID(), lastCEP.Status.ExternalIdentifiers.CniAttachmentID)
	lastVerb = ""

	// Now, ep2 "takes over"
	epm.e = ep2
	lastCEP = doSync(ep2)
	require.Equal(t, lastCEP.UID, ep2.GetCiliumEndpointUID(), "ensure endpoint has CEP uid")
	require.NotEmpty(t, ep2.GetCiliumEndpointUID())
	require.Equal(t, "patch", lastVerb)
	require.Equal(t, ep2.GetCNIAttachmentID(), lastCEP.Status.ExternalIdentifiers.CniAttachmentID)
	lastVerb = ""

	// Expect that ep1 does not update
	lastCEP = doSync(ep1)
	require.Empty(t, lastVerb)
	require.Equal(t, ep2.GetCNIAttachmentID(), lastCEP.Status.ExternalIdentifiers.CniAttachmentID)

	// Finally, ensure that ep2 does not

}

func TestDeleteCEP(t *testing.T) {
	t.Parallel()
	log := hivetest.Logger(t)
	nodeStore := &lns{
		n: node.LocalNode{
			Local: &node.LocalNodeInfo{},
		},
	}
	db := statedb.New()
	require.NoError(t, db.Start())
	t.Cleanup(func() {
		db.Stop()
	})

	epTbl, err := tables.NewCiliumEndpointTable(db)
	require.NoError(t, err)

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
	ep.SecurityIdentity = &identity.Identity{ID: 42}
	ep.K8sPodName = pod.Name
	ep.K8sNamespace = pod.Namespace
	ep.ID = 42

	epm := &fakeEPM{e: ep}

	var lastAction k8stesting.Action

	var currentCEP *cilium_v2.CiliumEndpoint
	fakeClient, clientset := testutils.NewFakeClientset(hivetest.Logger(t))
	fakeClient.CiliumFakeClientset.PrependReactor("*", "ciliumendpoints",
		func(action k8stesting.Action) (bool, runtime.Object, error) {
			if action.GetVerb() == "get" {
				return false, nil, nil
			}
			lastAction = action

			// Enforce deletion conditions
			if action.GetVerb() == "delete" && currentCEP != nil {
				deleteAction := action.(k8stesting.DeleteAction)
				opts := deleteAction.GetDeleteOptions()
				if opts.Preconditions != nil && opts.Preconditions.ResourceVersion != nil {
					if currentCEP != nil && currentCEP.ResourceVersion != *opts.Preconditions.ResourceVersion {
						return true, nil, k8serrors.NewConflict(
							schema.GroupResource{Group: "cilium.io", Resource: "ciliumendpoints"},
							deleteAction.GetName(),
							fmt.Errorf("precondition failed"))
					}
				}
			}

			return false, nil, nil
		})
	cepClient := clientset.CiliumV2().CiliumEndpoints("ns")

	epSync := newEndpointSynchronizer(endpointSynchronizerParams{
		Clientset: clientset,
		DB:        db,
		Endpoints: epTbl,
	})
	epSync.epmgr = epm
	epSync.nodeName = "test-node"
	close(epSync.initialized)

	reset := func() {
		// delete from the store
		wtx := db.WriteTxn(epTbl)
		epTbl.DeleteAll(wtx)
		wtx.Commit()

		cepClient.Delete(t.Context(), ep.GetK8sCEPName(), metav1.DeleteOptions{})

		err = epSync.runK8sCiliumEndpointSync(t.Context(), ep)
		require.NoError(t, err)

		cep, err := cepClient.Get(t.Context(), ep.GetK8sCEPName(), metav1.GetOptions{})
		require.NoError(t, err)
		require.NotEmpty(t, cep.UID)
		currentCEP = cep.DeepCopy()

		// update the cep table.
		wtx = db.WriteTxn(epTbl)
		_, _, err = epTbl.Insert(wtx, tables.CoreCiliumEndpoint{Namespace: cep.Namespace, CoreCiliumEndpoint: k8s.ConvertCEPToCoreCEP(cep)})
		require.NoError(t, err)
		wtx.Commit()
	}

	// create the CEP in the fake api server
	reset()

	// delete it. It should go away
	err = epSync.deleteCEP(t.Context(), ep)
	require.NoError(t, err)
	_, err = cepClient.Get(t.Context(), "pod", metav1.GetOptions{})
	require.True(t, k8serrors.IsNotFound(err))

	delAction, ok := lastAction.(k8stesting.DeleteAction)
	require.True(t, ok)
	require.Equal(t, currentCEP.ResourceVersion, *(delAction.GetDeleteOptions().Preconditions.ResourceVersion))

	// delete again.
	err = epSync.deleteCEP(t.Context(), ep)
	require.NoError(t, err)

	// Test all the various conflict scenarios:
	setCEP := func() {
		var err error
		currentCEP, err = cepClient.Update(t.Context(), currentCEP, metav1.UpdateOptions{})
		require.NoError(t, err)
	}

	ensureNoDelete := func() {
		lastAction = nil
		err = epSync.deleteCEP(t.Context(), ep)
		require.NoError(t, err)
		require.Nil(t, lastAction)
		currentCEP, err = cepClient.Get(t.Context(), "pod", metav1.GetOptions{})
		require.NoError(t, err)
		require.NotNil(t, currentCEP)
	}

	// different owner references
	reset()
	currentCEP.OwnerReferences[0].UID = "new-uid"
	setCEP()
	ensureNoDelete()

	// Ensure that we do not delete because the owner is divergent

	// Dififerent node name
	reset()
	currentCEP.Status.NodeName = "different"
	setCEP()
	ensureNoDelete()

	// Different CNI attachment ID
	reset()
	currentCEP.Status.ExternalIdentifiers.CniAttachmentID = "something-else"
	setCEP()
	ensureNoDelete()

	// Different endpoint ID
	reset()
	currentCEP.Status.ID = 43
	setCEP()
	ensureNoDelete()

	// Check that deletion succeeds
	reset()
	err = epSync.deleteCEP(t.Context(), ep)
	require.NoError(t, err)
	require.Equal(t, "delete", lastAction.GetVerb())
}
