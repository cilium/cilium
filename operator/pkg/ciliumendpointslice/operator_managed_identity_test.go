// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package ciliumendpointslice

import (
	"context"
	"maps"
	"strconv"
	"testing"
	"time"

	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	meta_v1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/cilium/cilium/operator/k8s"
	tu "github.com/cilium/cilium/operator/pkg/ciliumendpointslice/testutils"
	"github.com/cilium/cilium/operator/pkg/ciliumidentity"
	idtu "github.com/cilium/cilium/operator/pkg/ciliumidentity/testutils"
	cmtypes "github.com/cilium/cilium/pkg/clustermesh/types"
	"github.com/cilium/cilium/pkg/datapath/linux/ipsec"
	"github.com/cilium/cilium/pkg/hive"
	"github.com/cilium/cilium/pkg/identity/key"
	k8sUtils "github.com/cilium/cilium/pkg/k8s"
	ciliumio "github.com/cilium/cilium/pkg/k8s/apis/cilium.io"
	cilium_v2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	cilium_v2a1 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2alpha1"
	k8sClient "github.com/cilium/cilium/pkg/k8s/client"
	k8sFakeClient "github.com/cilium/cilium/pkg/k8s/client/testutils"
	idbackend "github.com/cilium/cilium/pkg/k8s/identitybackend"
	"github.com/cilium/cilium/pkg/k8s/resource"
	slim_corev1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/api/core/v1"
	"github.com/cilium/cilium/pkg/labels"
	"github.com/cilium/cilium/pkg/labelsfilter"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/testutils"
	wgAgent "github.com/cilium/cilium/pkg/wireguard/agent"
)

const (
	omiWaitTimeout = 5 * time.Second
	omiTick        = 50 * time.Millisecond
	// omiSettleTime bounds negative assertions: changes that must not happen
	// are expected to show up within this window if the controllers make them.
	omiSettleTime = time.Second
)

var (
	omiPodLabels = map[string]string{"app": "probe", "ignored": "value"}
	omiHTTPPorts = []slim_corev1.ContainerPort{
		{Name: "http", ContainerPort: 8080, Protocol: slim_corev1.ProtocolTCP},
	}
	omiMetricsPorts = []slim_corev1.ContainerPort{
		{Name: "metrics", ContainerPort: 9090, Protocol: slim_corev1.ProtocolTCP},
	}
)

// TestOperatorManagedIdentityCESPublication verifies that every pod gets the
// identity cilium-agent would compute and is published in a CES with it.
// Pods that differ only by named ports must not share an identity, while pods
// with the same labels and named ports must.
func TestOperatorManagedIdentityCESPublication(t *testing.T) {
	defer omiGoleakVerifyNone(t)

	runOperatorManagedIdentityMatrix(t, func(t *testing.T, f *omiFixture) {
		f.start()

		expected := map[string]*key.GlobalIdentity{
			"plain":        f.createPod(f.newPod("plain", omiPodLabels)),
			"http":         f.createPod(f.newPod("http", omiPodLabels, omiHTTPPorts...)),
			"http-replica": f.createPod(f.newPod("http-replica", omiPodLabels, omiHTTPPorts...)),
			"metrics":      f.createPod(f.newPod("metrics", omiPodLabels, omiMetricsPorts...)),
		}
		ids := f.waitForPodCIDs(expected)
		f.waitForCIDCount(3)

		assert.Equal(t, ids["http"], ids["http-replica"], "pods with the same labels and named ports must share an identity")
		assert.NotEqual(t, ids["plain"], ids["http"], "a named port must produce a distinct identity")
		assert.NotEqual(t, ids["http"], ids["metrics"], "different named ports must produce distinct identities")

		f.publishAndWait(ids)
	})
}

// TestOperatorManagedIdentityRestart starts the controllers against identities
// and CESs written by a previous operator instance. Existing identities must be
// reused as-is, without creating duplicates or rewriting their labels.
func TestOperatorManagedIdentityRestart(t *testing.T) {
	defer omiGoleakVerifyNone(t)

	runOperatorManagedIdentityMatrix(t, func(t *testing.T, f *omiFixture) {
		ctx := t.Context()
		plain := f.newPod("plain", omiPodLabels)
		http := f.newPod("http", omiPodLabels, omiHTTPPorts...)
		metrics := f.newPod("metrics", omiPodLabels, omiMetricsPorts...)
		// Pod created before the restart but not yet published in a CES.
		unpublished := f.newPod("http-unpublished", omiPodLabels, omiHTTPPorts...)

		ids := map[string]int64{"plain": 1000, "http": 2000, "metrics": 3000}
		var endpoints []cilium_v2a1.CoreCiliumEndpoint
		for _, pod := range []*slim_corev1.Pod{plain, http, metrics} {
			id := ids[pod.Name]
			f.createPod(pod)
			cid := newCIDFromKey(id, agentIdentityKey(t, pod, f.ns))
			_, err := f.client.CiliumV2().CiliumIdentities().Create(ctx, cid, meta_v1.CreateOptions{})
			require.NoError(t, err)
			if f.mode == defaultMode {
				f.upsertCEP(pod.Name, id)
			}
			endpoints = append(endpoints, tu.CreateManagerEndpoint(pod.Name, id, "node1"))
		}
		f.createPod(unpublished)
		ces := tu.CreateStoreEndpointSlice("ces-restored", f.ns.Name, endpoints)
		_, err := f.client.CiliumV2alpha1().CiliumEndpointSlices().Create(ctx, ces, meta_v1.CreateOptions{})
		require.NoError(t, err)

		cidList, err := f.client.CiliumV2().CiliumIdentities().List(ctx, meta_v1.ListOptions{})
		require.NoError(t, err)
		before := make(map[string]cilium_v2.CiliumIdentity, len(cidList.Items))
		for _, cid := range cidList.Items {
			before[cid.Name] = cid
		}

		f.start()

		want := maps.Clone(ids)
		want[unpublished.Name] = ids[http.Name]
		f.publishAndWait(want)

		require.Never(t, func() bool {
			cids := f.cidStore.List()
			if len(cids) != len(before) {
				return true
			}
			for _, cid := range cids {
				prev, ok := before[cid.Name]
				if !ok || prev.ResourceVersion != cid.ResourceVersion || !maps.Equal(prev.SecurityLabels, cid.SecurityLabels) {
					return true
				}
			}
			return false
		}, omiSettleTime, omiTick, "restored identities must be reused without being created or rewritten")
	})
}

// TestOperatorManagedIdentityNamedPortChange updates the named ports of a
// running pod. Like cilium-agent, which only derives named-port labels for new
// endpoints, the operator must keep the pod on its existing identity. A new pod
// with the updated ports gets a new identity.
func TestOperatorManagedIdentityNamedPortChange(t *testing.T) {
	defer omiGoleakVerifyNone(t)

	runOperatorManagedIdentityMatrix(t, func(t *testing.T, f *omiFixture) {
		f.start()

		http := f.newPod("http", omiPodLabels, omiHTTPPorts...)
		expected := map[string]*key.GlobalIdentity{
			"plain": f.createPod(f.newPod("plain", omiPodLabels)),
			"http":  f.createPod(http),
		}
		ids := f.waitForPodCIDs(expected)
		f.publishAndWait(ids)

		changedPorts := []slim_corev1.ContainerPort{
			{Name: "http", ContainerPort: 8081, Protocol: slim_corev1.ProtocolTCP},
		}
		updated := http.DeepCopy()
		updated.Spec.Containers = []slim_corev1.Container{{Ports: changedPorts}}
		f.updatePod(updated)

		require.Never(t, func() bool {
			return len(f.cidStore.List()) != len(ids) || !maps.Equal(ids, f.publishedIdentities())
		}, omiSettleTime, omiTick, "a running pod must keep its identity when its named ports change")

		newPod := f.newPod("http-new", omiPodLabels, changedPorts...)
		expected = map[string]*key.GlobalIdentity{"http-new": f.createPod(newPod)}
		newIDs := f.waitForPodCIDs(expected)
		require.NotEqual(t, ids["http"], newIDs["http-new"], "a new pod with the updated ports must get a new identity")
		maps.Copy(ids, newIDs)
		f.publishAndWait(ids)
	})
}

// TestOperatorManagedIdentityPodLabelChange updates the labels of a running pod
// that has a named port. The identity must follow what cilium-agent computes:
// filtered-out labels do not affect it, kept labels do, and the named-port
// labels are carried over to the new identity.
func TestOperatorManagedIdentityPodLabelChange(t *testing.T) {
	defer omiGoleakVerifyNone(t)

	runOperatorManagedIdentityMatrix(t, func(t *testing.T, f *omiFixture) {
		f.start()

		http := f.newPod("http", omiPodLabels, omiHTTPPorts...)
		expected := map[string]*key.GlobalIdentity{"http": f.createPod(http)}
		ids := f.waitForPodCIDs(expected)
		f.publishAndWait(ids)

		for _, change := range []struct {
			name   string
			labels map[string]string
		}{
			{name: "change ignored label", labels: map[string]string{"app": "probe", "ignored": "changed"}},
			{name: "change app label", labels: map[string]string{"app": "other", "ignored": "changed"}},
		} {
			prevKey, prevID := expected["http"], ids["http"]

			http = http.DeepCopy()
			http.Labels = change.labels
			f.updatePod(http)
			expected["http"] = agentIdentityKey(t, http, f.ns)

			ids = f.waitForPodCIDs(expected)
			if expected["http"].Equals(prevKey) {
				require.Equal(t, prevID, ids["http"], "%s: identity must not change when identity labels do not", change.name)
			} else {
				require.NotEqual(t, prevID, ids["http"], "%s: identity must change with identity labels", change.name)
			}
			f.publishAndWait(ids)
		}
	})
}

// TestOperatorManagedIdentityCIDRepair modifies and deletes the identity of a
// named-port pod outside the operator. The operator must restore it with the
// same name and the full labels, including the generated named-port labels.
func TestOperatorManagedIdentityCIDRepair(t *testing.T) {
	defer omiGoleakVerifyNone(t)

	runOperatorManagedIdentityMatrix(t, func(t *testing.T, f *omiFixture) {
		f.start()
		ctx := t.Context()

		expected := map[string]*key.GlobalIdentity{
			"http": f.createPod(f.newPod("http", omiPodLabels, omiHTTPPorts...)),
		}
		ids := f.waitForPodCIDs(expected)
		f.publishAndWait(ids)
		cidName := strconv.FormatInt(ids["http"], 10)

		cid, err := f.client.CiliumV2().CiliumIdentities().Get(ctx, cidName, meta_v1.GetOptions{})
		require.NoError(t, err)
		tampered := cid.DeepCopy()
		for k, v := range tampered.SecurityLabels {
			if lbl := labels.NewLabel(k, v, ""); lbl.Source == labels.LabelSourceGenerated && ciliumio.IsNamedPortsIdentityLabelName(lbl.Key) {
				delete(tampered.SecurityLabels, k)
			}
		}
		tampered.SecurityLabels["k8s:tampered"] = "true"
		_, err = f.client.CiliumV2().CiliumIdentities().Update(ctx, tampered, meta_v1.UpdateOptions{})
		require.NoError(t, err)

		require.Equal(t, ids, f.waitForPodCIDs(expected), "modified identity must be restored under the same name")
		f.publishAndWait(ids)

		require.NoError(t, f.client.CiliumV2().CiliumIdentities().Delete(ctx, cidName, meta_v1.DeleteOptions{}))

		require.Equal(t, ids, f.waitForPodCIDs(expected), "deleted identity must be recreated under the same name")
		f.publishAndWait(ids)
	})
}

// TestOperatorManagedIdentityAgentRestart covers the operator side of a
// cilium-agent restart in default CES mode, where the agent publishes CEPs.
// The CEPs may be gone while the agent is down; the restored agent then
// republishes them with its persisted identities, including named-port labels
// (see TestRestoreIdentityNamedPorts in pkg/endpoint). The operator must keep
// serving the same identities throughout, without creating or rewriting any.
// Slim mode is not covered as the agent does not publish endpoints there.
func TestOperatorManagedIdentityAgentRestart(t *testing.T) {
	defer omiGoleakVerifyNone(t)

	runOperatorManagedIdentityMatrixForModes(t, []string{defaultMode}, func(t *testing.T, f *omiFixture) {
		f.start()
		ctx := t.Context()

		expected := map[string]*key.GlobalIdentity{
			"plain":   f.createPod(f.newPod("plain", omiPodLabels)),
			"http":    f.createPod(f.newPod("http", omiPodLabels, omiHTTPPorts...)),
			"metrics": f.createPod(f.newPod("metrics", omiPodLabels, omiMetricsPorts...)),
		}
		ids := f.waitForPodCIDs(expected)
		f.publishAndWait(ids)
		before := f.cidSnapshot()

		for podName := range ids {
			require.NoError(t, f.client.CiliumV2().CiliumEndpoints(f.ns.Name).Delete(ctx, podName, meta_v1.DeleteOptions{}))
		}
		require.EventuallyWithT(t, func(ct *assert.CollectT) {
			assert.Empty(ct, f.publishedIdentities(), "endpoints must be unpublished while their CEPs are gone")
		}, omiWaitTimeout, omiTick)

		require.Never(t, func() bool {
			return !maps.Equal(before, f.cidSnapshot())
		}, omiSettleTime, omiTick, "identities still used by pods must be kept unchanged while the agent is down")

		// The restored agent republishes its CEPs with the persisted identities.
		f.publishAndWait(ids)
		require.Equal(t, ids, f.waitForPodCIDs(expected))
		require.Equal(t, before, f.cidSnapshot(), "agent restart must not create or rewrite identities")
	})
}

type omiFixture struct {
	t    *testing.T
	mode string
	hive *hive.Hive
	ns   *slim_corev1.Namespace

	client      k8sClient.Clientset
	cidResource resource.Resource[*cilium_v2.CiliumIdentity]
	cesResource resource.Resource[*cilium_v2a1.CiliumEndpointSlice]
	cidStore    resource.Store[*cilium_v2.CiliumIdentity]
	cesStore    resource.Store[*cilium_v2a1.CiliumEndpointSlice]
}

// runOperatorManagedIdentityMatrix runs fn for each CES controller mode with
// the default and a custom identity label filter.
func runOperatorManagedIdentityMatrix(t *testing.T, fn func(t *testing.T, f *omiFixture)) {
	runOperatorManagedIdentityMatrixForModes(t, []string{defaultMode, slimMode}, fn)
}

func runOperatorManagedIdentityMatrixForModes(t *testing.T, modes []string, fn func(t *testing.T, f *omiFixture)) {
	for _, mode := range modes {
		for _, filter := range []struct {
			name     string
			prefixes []string
		}{
			{name: "default label filter"},
			{name: "custom label filter", prefixes: []string{"k8s:app"}},
		} {
			t.Run(mode+"/"+filter.name, func(t *testing.T) {
				logger := hivetest.Logger(t)
				require.NoError(t, labelsfilter.ParseLabelPrefixCfg(logger, filter.prefixes, nil, ""))
				t.Cleanup(func() {
					require.NoError(t, labelsfilter.ParseLabelPrefixCfg(logger, nil, nil, ""))
				})
				fn(t, newOMIFixture(t, mode))
			})
		}
	}
}

// newOMIFixture builds a hive running the CID and CES controllers with
// operator-managed identities, and creates a node and a namespace. The hive is
// not started, so tests can seed state left behind by a previous operator.
func newOMIFixture(t *testing.T, cesMode string) *omiFixture {
	f := &omiFixture{t: t, mode: cesMode}
	f.hive = hive.New(
		k8sFakeClient.FakeClientBuilderCell(),
		k8s.ResourcesCell,
		ipsec.OperatorCell,
		wgAgent.OperatorCell,
		cell.Provide(func() cmtypes.ClusterInfo {
			return cmtypes.DefaultClusterInfo
		}),
		cell.Provide(func(b k8sClient.ClientBuilderFunc) k8sClient.Clientset {
			clientset, _ := b("test-operator-managed-identity")
			return clientset
		}),
		cell.Provide(func() ciliumidentity.SharedConfig {
			return ciliumidentity.SharedConfig{EnableCiliumEndpointSlice: true}
		}),
		cell.Provide(func() SharedConfig {
			return SharedConfig{EnableCiliumEndpointSlice: true}
		}),
		ciliumidentity.Cell,
		Cell,
		cell.Invoke(func(
			c k8sClient.Clientset,
			cid resource.Resource[*cilium_v2.CiliumIdentity],
			ces resource.Resource[*cilium_v2a1.CiliumEndpointSlice],
		) {
			f.client = c
			f.cidResource = cid
			f.cesResource = ces
		}),
	)
	f.hive.Viper().Set(option.IdentityManagementMode, option.IdentityManagementModeOperator)
	f.hive.Viper().Set(CESControllerMode, cesMode)
	require.NoError(t, f.hive.Populate(hivetest.Logger(t)))

	ctx := t.Context()
	_, err := f.client.CiliumV2().CiliumNodes().Create(ctx, tu.CreateStoreNode("node1"), meta_v1.CreateOptions{})
	require.NoError(t, err)
	f.ns = idtu.NewNamespace("ns", nil)
	_, err = f.client.Slim().CoreV1().Namespaces().Create(ctx, f.ns, meta_v1.CreateOptions{})
	require.NoError(t, err)
	return f
}

func (f *omiFixture) start() {
	t := f.t
	logger := hivetest.Logger(t)
	require.NoError(t, f.hive.Start(logger, t.Context()))
	t.Cleanup(func() {
		require.NoError(t, f.hive.Stop(logger, context.Background()))
	})

	var err error
	f.cidStore, err = f.cidResource.Store(t.Context())
	require.NoError(t, err)
	f.cesStore, err = f.cesResource.Store(t.Context())
	require.NoError(t, err)
}

func (f *omiFixture) newPod(name string, lbls map[string]string, ports ...slim_corev1.ContainerPort) *slim_corev1.Pod {
	pod := idtu.NewPod(name, f.ns.Name, maps.Clone(lbls), "node1")
	if len(ports) > 0 {
		pod.Spec.Containers = []slim_corev1.Container{{Ports: ports}}
	}
	return pod
}

// createPod creates the pod and returns the identity key cilium-agent would
// compute for it.
func (f *omiFixture) createPod(pod *slim_corev1.Pod) *key.GlobalIdentity {
	_, err := f.client.Slim().CoreV1().Pods(pod.Namespace).Create(f.t.Context(), pod, meta_v1.CreateOptions{})
	require.NoError(f.t, err)
	return agentIdentityKey(f.t, pod, f.ns)
}

func (f *omiFixture) updatePod(pod *slim_corev1.Pod) {
	ctx := f.t.Context()
	current, err := f.client.Slim().CoreV1().Pods(pod.Namespace).Get(ctx, pod.Name, meta_v1.GetOptions{})
	require.NoError(f.t, err)
	pod.SetResourceVersion(current.GetResourceVersion())
	_, err = f.client.Slim().CoreV1().Pods(pod.Namespace).Update(ctx, pod, meta_v1.UpdateOptions{})
	require.NoError(f.t, err)
}

// upsertCEP plays the role of cilium-agent in default CES mode, which
// publishes a CEP with the identity allocated by the operator.
func (f *omiFixture) upsertCEP(podName string, id int64) {
	ctx := f.t.Context()
	ceps := f.client.CiliumV2().CiliumEndpoints(f.ns.Name)
	cep, err := ceps.Get(ctx, podName, meta_v1.GetOptions{})
	if k8serrors.IsNotFound(err) {
		_, err = ceps.Create(ctx, tu.CreateStoreEndpoint(podName, f.ns.Name, id), meta_v1.CreateOptions{})
		require.NoError(f.t, err)
		return
	}
	require.NoError(f.t, err)
	if cep.Status.Identity.ID == id {
		return
	}
	cep.Status.Identity.ID = id
	_, err = ceps.Update(ctx, cep, meta_v1.UpdateOptions{})
	require.NoError(f.t, err)
}

// waitForPodCIDs waits until a CID with the expected labels exists for each
// pod and returns the pods' numeric identities.
func (f *omiFixture) waitForPodCIDs(expected map[string]*key.GlobalIdentity) map[string]int64 {
	ids := make(map[string]int64, len(expected))
	require.EventuallyWithT(f.t, func(ct *assert.CollectT) {
		cids := f.cidStore.List()
		for podName, want := range expected {
			cid := findCIDForKey(cids, want)
			if !assert.NotNil(ct, cid, "no CID with agent identity labels for pod %s: want %v", podName, want.GetAsMap()) {
				continue
			}
			id, err := strconv.ParseInt(cid.Name, 10, 64)
			if assert.NoError(ct, err) {
				ids[podName] = id
			}
		}
	}, omiWaitTimeout, omiTick)
	return ids
}

func (f *omiFixture) waitForCIDCount(n int) {
	require.EventuallyWithT(f.t, func(ct *assert.CollectT) {
		assert.Len(ct, f.cidStore.List(), n, "each distinct identity label set must get exactly one CID")
	}, omiWaitTimeout, omiTick)
}

// publishAndWait waits until exactly the given pods are published in CESs
// with the given identities. In default mode it first publishes their CEPs.
func (f *omiFixture) publishAndWait(want map[string]int64) {
	if f.mode == defaultMode {
		for podName, id := range want {
			f.upsertCEP(podName, id)
		}
	}
	require.EventuallyWithT(f.t, func(ct *assert.CollectT) {
		assert.Equal(ct, want, f.publishedIdentities(), "every pod must be published in a CES with its operator-managed identity")
	}, omiWaitTimeout, omiTick)
}

// cidSnapshot returns the resource version and labels of each CID by name.
func (f *omiFixture) cidSnapshot() map[string]string {
	snapshot := make(map[string]string)
	for _, cid := range f.cidStore.List() {
		snapshot[cid.Name] = cid.ResourceVersion + "/" + key.NewGlobalIdentity(labels.Map2Labels(cid.SecurityLabels, "")).GetKey()
	}
	return snapshot
}

func (f *omiFixture) publishedIdentities() map[string]int64 {
	published := make(map[string]int64)
	for _, ces := range f.cesStore.List() {
		if ces.Namespace != f.ns.Name {
			continue
		}
		for _, ep := range ces.Endpoints {
			published[ep.Name] = ep.IdentityID
		}
	}
	return published
}

// agentIdentityKey models how cilium-agent derives the identity labels of a
// new pod (see pkg/endpoint/metadata/k8s_metadatafetcher.go): the label filter
// applies to the pod's k8s labels, and named-port labels are added afterwards.
func agentIdentityKey(t *testing.T, pod *slim_corev1.Pod, ns *slim_corev1.Namespace) *key.GlobalIdentity {
	t.Helper()
	namedPorts, lbls := k8sUtils.GetPodMetadata(hivetest.Logger(t), cmtypes.DefaultClusterInfo, ns, pod)
	idLabels, _ := labelsfilter.Filter(labels.Map2Labels(lbls, labels.LabelSourceK8s))
	for _, lbl := range k8sUtils.NamedPortsIdentityLabels(namedPorts) {
		idLabels[lbl.Key] = lbl
	}
	return key.NewGlobalIdentity(idLabels)
}

func newCIDFromKey(id int64, k *key.GlobalIdentity) *cilium_v2.CiliumIdentity {
	secLabels := k.GetAsMap()
	return &cilium_v2.CiliumIdentity{
		ObjectMeta: meta_v1.ObjectMeta{
			Name:   strconv.FormatInt(id, 10),
			Labels: idbackend.SelectK8sLabels(secLabels),
		},
		SecurityLabels: secLabels,
	}
}

func findCIDForKey(cids []*cilium_v2.CiliumIdentity, want *key.GlobalIdentity) *cilium_v2.CiliumIdentity {
	for _, cid := range cids {
		if key.NewGlobalIdentity(labels.Map2Labels(cid.SecurityLabels, "")).Equals(want) {
			return cid
		}
	}
	return nil
}

func omiGoleakVerifyNone(t *testing.T) {
	testutils.GoleakVerifyNone(
		t,
		// The workqueue reports metrics on unfinished work every 0.5s and
		// stops no later than that after the workqueue is shut down.
		testutils.GoleakIgnoreTopFunction("k8s.io/client-go/util/workqueue.(*Type).updateUnfinishedWorkLoop"),
	)
}
