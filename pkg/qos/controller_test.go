// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package qos

import (
	"maps"
	"testing"

	"github.com/cilium/hive/hivetest"
	"github.com/cilium/statedb"
	"github.com/stretchr/testify/require"

	"github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2alpha1"
	slim_corev1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/api/core/v1"
	slim_metav1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
	k8sTables "github.com/cilium/cilium/pkg/k8s/tables"
	"github.com/cilium/cilium/pkg/maps/qosmap"
)

type fakeEndpoints []localEndpoint

func (f fakeEndpoints) endpoints() []localEndpoint { return f }
func (f fakeEndpoints) changed() <-chan struct{}   { return nil }

type controllerFixture struct {
	db           *statedb.DB
	mechanisms   statedb.RWTable[Mechanism]
	classes      statedb.RWTable[QoSClass]
	policies     statedb.RWTable[Policy]
	pods         statedb.RWTable[k8sTables.LocalPod]
	namespaces   statedb.RWTable[k8sTables.Namespace]
	qosEndpoints statedb.RWTable[qosmap.Endpoint]
	controller   *controller
}

func newControllerFixture(t *testing.T, eps fakeEndpoints) *controllerFixture {
	t.Helper()

	f := &controllerFixture{db: statedb.New()}
	var err error
	f.mechanisms, err = statedb.NewTable(f.db, MechanismsTableName, mechanismNameIndex)
	require.NoError(t, err)
	f.classes, err = statedb.NewTable(f.db, ClassesTableName, classNameIndex)
	require.NoError(t, err)
	f.policies, err = statedb.NewTable(f.db, PoliciesTableName, policyNameIndex)
	require.NoError(t, err)
	f.pods, err = k8sTables.NewPodTable(f.db)
	require.NoError(t, err)
	f.namespaces, err = k8sTables.NewNamespaceTable(f.db)
	require.NoError(t, err)
	f.qosEndpoints, err = qosmap.NewTable(f.db)
	require.NoError(t, err)

	f.controller = &controller{
		log:          hivetest.Logger(t),
		db:           f.db,
		mechanisms:   f.mechanisms,
		classes:      f.classes,
		policies:     f.policies,
		pods:         f.pods,
		namespaces:   f.namespaces,
		qosEndpoints: f.qosEndpoints,
		eps:          eps,
		reported:     map[string]struct{}{},
	}

	wtxn := f.db.WriteTxn(f.mechanisms, f.classes)
	f.mechanisms.Insert(wtxn, Mechanism{mechanism("dscp", v2alpha1.QoSMechanismDSCP)})
	f.classes.Insert(wtxn, QoSClass{dscpClass("voice", "dscp", 100, 46)})
	f.classes.Insert(wtxn, QoSClass{dscpClass("bulk", "dscp", 10, 8)})
	wtxn.Commit()

	return f
}

func (f *controllerFixture) addPod(namespace, name string, labels map[string]string) {
	wtxn := f.db.WriteTxn(f.pods)
	f.pods.Insert(wtxn, k8sTables.LocalPod{Pod: &slim_corev1.Pod{
		ObjectMeta: slim_metav1.ObjectMeta{Namespace: namespace, Name: name, Labels: labels},
	}})
	wtxn.Commit()
}

func (f *controllerFixture) addNamespace(name string, labels map[string]string) {
	wtxn := f.db.WriteTxn(f.namespaces)
	f.namespaces.Insert(wtxn, k8sTables.Namespace{Name: name, Labels: labels})
	wtxn.Commit()
}

func (f *controllerFixture) setPolicy(p *v2alpha1.CiliumQoSPolicy) {
	wtxn := f.db.WriteTxn(f.policies)
	f.policies.Insert(wtxn, Policy{p})
	wtxn.Commit()
}

func (f *controllerFixture) deletePolicy(p *v2alpha1.CiliumQoSPolicy) {
	wtxn := f.db.WriteTxn(f.policies)
	f.policies.Delete(wtxn, Policy{p})
	wtxn.Commit()
}

// reconcile runs one computation and returns the resulting markings.
func (f *controllerFixture) reconcile() map[uint16]uint8 {
	wtxn := f.db.WriteTxn(f.qosEndpoints)
	f.controller.reconcile(wtxn)
	wtxn.Commit()

	out := map[uint16]uint8{}
	for e := range f.qosEndpoints.All(f.db.ReadTxn()) {
		out[e.EndpointID] = e.DSCP
	}
	return out
}

func withSelector(p *v2alpha1.CiliumQoSPolicy, labels map[string]string) *v2alpha1.CiliumQoSPolicy {
	p.Spec.PodSelector = &slim_metav1.LabelSelector{MatchLabels: maps.Clone(labels)}
	return p
}

func TestControllerMarksSelectedEndpoints(t *testing.T) {
	f := newControllerFixture(t, fakeEndpoints{
		{id: 1, namespace: "prod", podName: "voip"},
		{id: 2, namespace: "prod", podName: "web"},
		{id: 3, namespace: "dev", podName: "voip"},
	})
	f.addNamespace("prod", nil)
	f.addNamespace("dev", nil)
	f.addPod("prod", "voip", map[string]string{"app": "voip"})
	f.addPod("prod", "web", map[string]string{"app": "web"})
	f.addPod("dev", "voip", map[string]string{"app": "voip"})

	require.Empty(t, f.reconcile(), "no policy, no marking")

	voip := withSelector(policy("prod", "voip", v2alpha1.QoSEgressRule{QoSClassRefs: classRefs("voice")}),
		map[string]string{"app": "voip"})
	f.setPolicy(voip)
	require.Equal(t, map[uint16]uint8{1: 46}, f.reconcile(),
		"only the selected pod in the policy's namespace is marked")

	voip = withSelector(policy("prod", "voip", v2alpha1.QoSEgressRule{QoSClassRefs: classRefs("bulk")}),
		map[string]string{"app": "voip"})
	f.setPolicy(voip)
	require.Equal(t, map[uint16]uint8{1: 8}, f.reconcile(), "a policy update changes the marking")

	f.deletePolicy(voip)
	require.Empty(t, f.reconcile(), "deleting the policy withdraws the marking")
}

func TestControllerIgnoresPerFlowRules(t *testing.T) {
	f := newControllerFixture(t, fakeEndpoints{{id: 1, namespace: "prod", podName: "voip"}})
	f.addNamespace("prod", nil)
	f.addPod("prod", "voip", nil)

	f.setPolicy(policy("prod", "cidr", v2alpha1.QoSEgressRule{
		ToCIDR:       prefixes("192.168.1.0/24"),
		QoSClassRefs: classRefs("voice"),
	}))
	require.Empty(t, f.reconcile())
}

func TestControllerSkipsEndpointsWithoutPod(t *testing.T) {
	f := newControllerFixture(t, fakeEndpoints{{id: 1, namespace: "prod", podName: "gone"}})
	f.addNamespace("prod", nil)
	f.setPolicy(policy("prod", "all", v2alpha1.QoSEgressRule{QoSClassRefs: classRefs("voice")}))

	require.Empty(t, f.reconcile())
}

func TestControllerNamespaceSelectorFailsClosed(t *testing.T) {
	f := newControllerFixture(t, fakeEndpoints{{id: 1, namespace: "prod", podName: "voip"}})
	f.addPod("prod", "voip", nil)

	// A class that excludes the "restricted" namespaces, which an empty label
	// set would match.
	restricted := dscpClass("restricted", "dscp", 100, 46)
	restricted.Spec.NamespaceSelector = &slim_metav1.LabelSelector{
		MatchExpressions: []slim_metav1.LabelSelectorRequirement{{
			Key:      "tier",
			Operator: slim_metav1.LabelSelectorOpNotIn,
			Values:   []string{"restricted"},
		}},
	}
	wtxn := f.db.WriteTxn(f.classes)
	f.classes.Insert(wtxn, QoSClass{restricted})
	wtxn.Commit()

	f.setPolicy(policy("prod", "all", v2alpha1.QoSEgressRule{QoSClassRefs: classRefs("restricted")}))
	require.Empty(t, f.reconcile(), "the class is not granted before the namespace is known")

	f.addNamespace("prod", map[string]string{"tier": "restricted"})
	require.Empty(t, f.reconcile(), "the class is not granted to an excluded namespace")

	f.addNamespace("prod", map[string]string{"tier": "standard"})
	require.Equal(t, map[uint16]uint8{1: 46}, f.reconcile(), "the class is granted once allowed")
}
