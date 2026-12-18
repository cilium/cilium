// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package tests

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	resourceapi "k8s.io/api/resource/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/utils/ptr"

	"github.com/cilium/cilium/cilium-cli/connectivity/check"
	"github.com/cilium/cilium/cilium-cli/defaults"
	"github.com/cilium/cilium/cilium-cli/k8s"
	"github.com/cilium/cilium/cilium-cli/utils/features"
)

// networkDriverEnv is one scenario's view of the cluster: the dummy devices each node
// publishes, the agents to inspect those nodes with, and the objects the
// scenario created. No node is chosen up front: pods only claim devices and
// the scheduler places them on a node that publishes enough of them.
type networkDriverEnv struct {
	t      *check.Test
	ns     string
	prefix string

	agents map[string]check.Pod // node name -> Cilium agent pod

	// ipv4Enabled/ipv6Enabled mirror enable-network-driver-ipv4/ipv6: the
	// address families the driver accepts and reports in claim status.
	ipv4Enabled bool
	ipv6Enabled bool

	created []func(context.Context) error
}

func (e *networkDriverEnv) k8sClient() *k8s.Client {
	return e.t.Context().K8sClient()
}

// newNetworkDriverEnv collects the dummy devices published in the cluster and creates
// a DeviceClass selecting them. It returns nil (after failing the test) when
// no node publishes dummy devices.
func newNetworkDriverEnv(t *check.Test, scenario string) *networkDriverEnv {
	ct := t.Context()
	env := &networkDriverEnv{
		t: t, ns: ct.Params().TestNamespace, prefix: "nd-" + scenario,
		agents: map[string]check.Pod{},
	}

	for _, pod := range ct.CiliumPods() {
		env.agents[pod.NodeName()] = pod
	}

	ip4, ok := ct.Feature(features.IPv4)
	if !ok {
		t.Fatalf("IPv4 feature not found")
	}
	env.ipv4Enabled = ip4.Enabled

	ip6, ok := ct.Feature(features.IPv6)
	if !ok {
		t.Fatalf("IPv6 feature not found")
	}
	env.ipv6Enabled = ip6.Enabled

	t.Debugf("Network driver %s: (ipv4=%t ipv6=%t)",
		networkDriverName, env.ipv4Enabled, env.ipv6Enabled)

	return env
}

// cleanup deletes everything the scenario created, newest first, and waits
// for the scenario's pods to be gone so devices are free for the next one.
func (e *networkDriverEnv) cleanup() {
	ctx, cancel := context.WithTimeout(context.Background(), networkDriverTimeout)
	defer cancel()
	for _, c := range slices.Backward(e.created) {
		if err := c(ctx); err != nil && !k8serrors.IsNotFound(err) {
			e.t.Infof("Network driver cleanup: %s", err)
		}
	}
	if err := e.waitPodsGone(ctx); err != nil {
		e.t.Infof("Network driver cleanup: %s", err)
	}
}

// networkDriverClaim is the opaque config of one device request, as the driver reads it.
type networkDriverClaim struct {
	PodIfName           string            `json:"podIfName,omitempty"`
	IPv4Addr            string            `json:"ipv4Addr,omitempty"`
	IPv6Addr            string            `json:"ipv6Addr,omitempty"`
	InterfaceSysctlIPv4 map[string]string `json:"interfaceSysctlIPv4,omitempty"`
	InterfaceSysctlIPv6 map[string]string `json:"interfaceSysctlIPv6,omitempty"`
}

// createPod creates a pod with one single-device claim, from its own
// ResourceClaimTemplate, per entry in claims. The pod claims are named c0,
// c1, ... It returns the pod name.
func (e *networkDriverEnv) createPod(ctx context.Context, claims ...networkDriverClaim) string {
	return e.createPodOnNode(ctx, "", claims...)
}

// createPodOnNode is like createPod but, when node is non-empty, constrains the
// pod to that node via node affinity. Affinity (not spec.nodeName) is used so
// the DRA scheduler still allocates the ResourceClaim on the chosen node.
func (e *networkDriverEnv) createPodOnNode(ctx context.Context, node string, claims ...networkDriverClaim) string {
	client := e.k8sClient().Clientset

	var podClaims []corev1.PodResourceClaim
	for i, claim := range claims {
		raw, err := json.Marshal(claim)
		if err != nil {
			e.t.Fatalf("Encoding claim config: %s", err)
		}
		tmpl := &resourceapi.ResourceClaimTemplate{
			ObjectMeta: metav1.ObjectMeta{GenerateName: e.prefix + "-", Namespace: e.ns},
			Spec: resourceapi.ResourceClaimTemplateSpec{Spec: resourceapi.ResourceClaimSpec{
				Devices: resourceapi.DeviceClaim{
					Requests: []resourceapi.DeviceRequest{{
						Name:    "dev",
						Exactly: &resourceapi.ExactDeviceRequest{DeviceClassName: networkDriverDeviceClassName},
					}},
					Config: []resourceapi.DeviceClaimConfiguration{{
						Requests: []string{"dev"},
						DeviceConfiguration: resourceapi.DeviceConfiguration{
							Opaque: &resourceapi.OpaqueDeviceConfiguration{
								Driver:     networkDriverName,
								Parameters: runtime.RawExtension{Raw: raw},
							},
						},
					}},
				},
			}},
		}
		tmpl, err = client.ResourceV1().ResourceClaimTemplates(e.ns).Create(ctx, tmpl, metav1.CreateOptions{})
		if err != nil {
			e.t.Fatalf("Creating ResourceClaimTemplate: %s", err)
		}
		e.created = append(e.created, func(ctx context.Context) error {
			return client.ResourceV1().ResourceClaimTemplates(e.ns).Delete(ctx, tmpl.Name, metav1.DeleteOptions{})
		})
		podClaims = append(podClaims, corev1.PodResourceClaim{
			Name:                      fmt.Sprintf("c%d", i),
			ResourceClaimTemplateName: ptr.To(tmpl.Name),
		})
	}

	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			GenerateName: e.prefix + "-",
			Namespace:    e.ns,
			Labels:       map[string]string{"app": e.prefix},
		},
		Spec: corev1.PodSpec{
			// No node selection: the scheduler places the pod on a node
			// whose published devices satisfy its claims.
			TerminationGracePeriodSeconds: ptr.To[int64](0),
			Containers: []corev1.Container{{
				Name:    "c",
				Image:   e.t.Context().Params().CurlImage,
				Command: []string{"sleep", "infinity"},
			}},
			ResourceClaims: podClaims,
		},
	}

	if node != "" {
		pod.Spec.Affinity = &corev1.Affinity{
			NodeAffinity: &corev1.NodeAffinity{
				RequiredDuringSchedulingIgnoredDuringExecution: &corev1.NodeSelector{
					NodeSelectorTerms: []corev1.NodeSelectorTerm{{
						MatchFields: []corev1.NodeSelectorRequirement{{
							Key:      "metadata.name",
							Operator: corev1.NodeSelectorOpIn,
							Values:   []string{node},
						}},
					}},
				},
			},
		}
	}

	pod, err := client.CoreV1().Pods(e.ns).Create(ctx, pod, metav1.CreateOptions{})
	if err != nil {
		e.t.Fatalf("Creating pod: %s", err)
	}
	e.created = append(e.created, func(ctx context.Context) error {
		return client.CoreV1().Pods(e.ns).Delete(ctx, pod.Name, metav1.DeleteOptions{GracePeriodSeconds: ptr.To[int64](0)})
	})
	return pod.Name
}

// ndDeviceStatus is what the driver is expected to report for one device in
// ResourceClaim.status.devices.
type ndDeviceStatus struct {
	InterfaceName string
	IPs           []string
}

// expectClaimStatus checks the driver's device status entries of the pod
// claim podClaim (c0, c1, ...) match want, in any order. Address families
// the driver has disabled are dropped from want: the driver does not report
// them.
func (e *networkDriverEnv) expectClaimStatus(ctx context.Context, pod, podClaim string, want ...ndDeviceStatus) []string {
	var devices []string

	for i := range want {
		want[i].IPs = slices.DeleteFunc(slices.Clone(want[i].IPs), func(ip string) bool {
			v6 := strings.Contains(ip, ":")
			return (v6 && !e.ipv6Enabled) || (!v6 && !e.ipv4Enabled)
		})
		slices.Sort(want[i].IPs)
	}
	key := func(d ndDeviceStatus) string { return d.InterfaceName + "=" + strings.Join(d.IPs, ",") }
	wantKeys := make([]string, 0, len(want))
	for _, w := range want {
		wantKeys = append(wantKeys, key(w))
	}
	slices.Sort(wantKeys)

	client := e.k8sClient().Clientset
	var got []string
	err := wait.PollUntilContextTimeout(ctx, networkDriverPollInterval, networkDriverTimeout, true,
		func(ctx context.Context) (bool, error) {
			p, err := client.CoreV1().Pods(e.ns).Get(ctx, pod, metav1.GetOptions{})
			if err != nil {
				return false, nil
			}
			var claimName string
			for _, s := range p.Status.ResourceClaimStatuses {
				if s.Name == podClaim && s.ResourceClaimName != nil {
					claimName = *s.ResourceClaimName
				}
			}
			if claimName == "" {
				return false, nil
			}
			c, err := client.ResourceV1().ResourceClaims(e.ns).Get(ctx, claimName, metav1.GetOptions{})
			if err != nil {
				return false, nil
			}
			got = got[:0]
			for _, d := range c.Status.Devices {
				if d.Driver != networkDriverName {
					continue
				}
				devices = append(devices, d.Device)
				st := ndDeviceStatus{}
				if d.NetworkData != nil {
					st.InterfaceName = d.NetworkData.InterfaceName
					st.IPs = slices.Clone(d.NetworkData.IPs)
					slices.Sort(st.IPs)
				}
				got = append(got, key(st))
			}
			slices.Sort(got)
			return slices.Equal(got, wantKeys), nil
		})
	if err != nil {
		e.t.Fatalf("Pod %s claim %s device status = %v, want %v", pod, podClaim, got, wantKeys)
	}

	return devices
}

// expectPodLink checks the pod has link ifName, up, carrying every address
// in addrs (CIDR notation).
func (e *networkDriverEnv) expectPodLink(ctx context.Context, pod, ifName string, addrs ...string) {
	out, err := e.podExec(ctx, pod, "ip", "addr", "show", "dev", ifName)
	if err != nil {
		e.t.Fatalf("Pod %s has no %s: %s", pod, ifName, err)
	}
	for _, a := range addrs {
		family := "inet "
		if strings.Contains(a, ":") {
			family = "inet6 "
		}
		if !strings.Contains(out, family+a) {
			e.t.Fatalf("Pod %s link %s lacks %s: %s", pod, ifName, a, out)
		}
	}
	state, err := e.podExec(ctx, pod, "cat", "/sys/class/net/"+ifName+"/operstate")
	if err != nil || strings.TrimSpace(state) == "down" {
		e.t.Fatalf("Pod %s link %s not up: %q %v", pod, ifName, state, err)
	}
}

func (e *networkDriverEnv) podPhase(ctx context.Context, name string) corev1.PodPhase {
	p, err := e.k8sClient().Clientset.CoreV1().Pods(e.ns).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return ""
	}
	return p.Status.Phase
}

func (e *networkDriverEnv) waitRunning(ctx context.Context, name string) {
	err := wait.PollUntilContextTimeout(ctx, networkDriverPollInterval, networkDriverTimeout, true,
		func(ctx context.Context) (bool, error) { return e.podPhase(ctx, name) == corev1.PodRunning, nil })
	if err != nil {
		e.t.Fatalf("Pod %s not Running: %s; events: %s", name, err, e.podEvents(ctx, name))
	}
}

func (e *networkDriverEnv) deletePod(ctx context.Context, name string) {
	err := e.k8sClient().Clientset.CoreV1().Pods(e.ns).Delete(ctx, name,
		metav1.DeleteOptions{GracePeriodSeconds: ptr.To[int64](0)})
	if err != nil && !k8serrors.IsNotFound(err) {
		e.t.Fatalf("Deleting pod %s: %s", name, err)
	}
	err = wait.PollUntilContextTimeout(ctx, networkDriverPollInterval, networkDriverTimeout, true,
		func(ctx context.Context) (bool, error) {
			_, err := e.k8sClient().Clientset.CoreV1().Pods(e.ns).Get(ctx, name, metav1.GetOptions{})
			return k8serrors.IsNotFound(err), nil
		})
	if err != nil {
		e.t.Fatalf("Pod %s not deleted: %s", name, err)
	}
}

func (e *networkDriverEnv) waitPodsGone(ctx context.Context) error {
	return wait.PollUntilContextTimeout(ctx, networkDriverPollInterval, networkDriverTimeout, true,
		func(ctx context.Context) (bool, error) {
			l, err := e.k8sClient().Clientset.CoreV1().Pods(e.ns).List(ctx,
				metav1.ListOptions{LabelSelector: "app=" + e.prefix})
			return err == nil && len(l.Items) == 0, nil
		})
}

// podEvents returns the events of the pod, one per line, for diagnostics
// and for asserting on prepare errors.
func (e *networkDriverEnv) podEvents(ctx context.Context, name string) string {
	l, err := e.k8sClient().Clientset.CoreV1().Events(e.ns).List(ctx,
		metav1.ListOptions{FieldSelector: "involvedObject.name=" + name})
	if err != nil {
		return fmt.Sprintf("(listing events: %s)", err)
	}
	var out []string
	for _, ev := range l.Items {
		out = append(out, ev.Reason+": "+ev.Message)
	}
	return strings.Join(out, "\n")
}

// podExec runs cmd in the pod's container.
func (e *networkDriverEnv) podExec(ctx context.Context, name string, cmd ...string) (string, error) {
	out, err := e.k8sClient().ExecInPod(ctx, e.ns, name, "c", cmd)
	return out.String(), err
}

// podNode returns the node the pod was scheduled to, or "" if none yet.
func (e *networkDriverEnv) podNode(ctx context.Context, name string) string {
	p, err := e.k8sClient().Clientset.CoreV1().Pods(e.ns).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return ""
	}
	return p.Spec.NodeName
}

// hostLinks returns the dummy links present in node's host netns, read from
// the devices table of the node's Cilium agent. The table mirrors every link
// of the host netns, selected or not.
func (e *networkDriverEnv) hostLinks(ctx context.Context, node string) []string {
	agent, ok := e.agents[node]
	if !ok {
		e.t.Fatalf("No Cilium agent on node %s", node)
	}
	out, err := agent.K8sClient.ExecInPod(ctx, agent.Pod.Namespace, agent.Pod.Name,
		defaults.AgentContainerName, []string{"cilium-dbg", "shell", "--", "db/show", "devices", "--format=json"})
	if err != nil {
		e.t.Fatalf("Listing devices on %s: %s", node, err)
	}
	names, err := dummyLinkNames(out.Bytes())
	if err != nil {
		e.t.Fatalf("Parsing devices on %s: %s", node, err)
	}
	return names
}

// dummyLinkNames returns the names of the dummy devices in the output of
// 'db/show devices --format=json', a stream of JSON objects.
func dummyLinkNames(out []byte) ([]string, error) {
	var names []string
	dec := json.NewDecoder(bytes.NewReader(out))
	for {
		var dev struct {
			Name string
			Type string
		}
		if err := dec.Decode(&dev); err == io.EOF {
			return names, nil
		} else if err != nil {
			return nil, err
		}
		if dev.Type == "dummy" {
			names = append(names, dev.Name)
		}
	}
}

// expectDevicesNotOnHost checks none of the dummy devices node publishes is
// left in its host netns: a freed device is either inside a pod netns or
// deleted.
func (e *networkDriverEnv) expectDevicesNotOnHost(ctx context.Context, node string, devices []string) {
	err := wait.PollUntilContextTimeout(ctx, networkDriverPollInterval, networkDriverTimeout, true,
		func(ctx context.Context) (bool, error) {
			for _, l := range e.hostLinks(ctx, node) {
				if slices.Contains(devices, l) {
					return false, nil
				}
			}
			return true, nil
		})
	if err != nil {
		e.t.Fatalf("Dummy devices left on host %s: %v", node, e.hostLinks(ctx, node))
	}
}

// deletePodCheckHost deletes the pod and checks the node it ran on has none
// of its dummy devices left in the host netns. A pod that was never
// scheduled has no node to check.
func (e *networkDriverEnv) deletePodCheckHost(ctx context.Context, pod string, devices []string) {
	node := e.podNode(ctx, pod)
	e.deletePod(ctx, pod)
	if node != "" {
		e.expectDevicesNotOnHost(ctx, node, devices)
	}
}

// podReady reports whether p is Running with a true Ready condition.
func podReady(p *corev1.Pod) bool {
	if p.Status.Phase != corev1.PodRunning {
		return false
	}
	for _, c := range p.Status.Conditions {
		if c.Type == corev1.PodReady {
			return c.Status == corev1.ConditionTrue
		}
	}
	return false
}

// restartAgent deletes the Cilium agent pod on node, waits for the DaemonSet to
// bring up a new Ready agent there, and refreshes e.agents[node] so later host
// inspections run through the restarted agent.
func (e *networkDriverEnv) restartAgent(ctx context.Context, node string) {
	ct := e.t.Context()
	ns := ct.Params().CiliumNamespace
	selector := ct.Params().AgentPodSelector
	client := e.k8sClient()

	old, ok := e.agents[node]
	if !ok {
		e.t.Fatalf("No Cilium agent on node %s", node)
	}
	oldName := old.Pod.Name

	err := client.Clientset.CoreV1().Pods(ns).Delete(ctx, oldName,
		metav1.DeleteOptions{GracePeriodSeconds: ptr.To[int64](0)})
	if err != nil && !k8serrors.IsNotFound(err) {
		e.t.Fatalf("Deleting Cilium agent %s on node %s: %s", oldName, node, err)
	}

	var fresh *corev1.Pod

	if err := wait.PollUntilContextTimeout(ctx, networkDriverPollInterval, networkDriverTimeout, true,
		func(ctx context.Context) (bool, error) {
			pods, err := client.Clientset.CoreV1().Pods(ns).List(ctx, metav1.ListOptions{LabelSelector: selector})
			if err != nil {
				return false, nil
			}

			for i := range pods.Items {
				p := &pods.Items[i]
				if p.Spec.NodeName != node || p.Name == oldName || p.DeletionTimestamp != nil {
					continue
				}

				if !podReady(p) {
					return false, nil
				}

				fresh = p
				return true, nil
			}

			return false, nil
		}); err != nil {
		e.t.Fatalf("Cilium agent on node %s did not restart: %s", node, err)
	}

	refreshed := check.Pod{K8sClient: client, Pod: fresh}
	e.agents[node] = refreshed
	// Keep the shared Cilium agent cache coherent: later scenarios build their
	// env from ct.CiliumPods(), which still lists the deleted agent otherwise.
	cache := ct.CiliumPods()
	delete(cache, oldName)
	cache[fresh.Name] = refreshed
}

func (e *networkDriverEnv) networkDriverAddrs() (v4, v6 string) {
	const (
		testIPv4Addr = "192.0.2.10/24"
		testIPv6Addr = "2001:db8::a/64"
	)

	if e.ipv4Enabled {
		v4 = testIPv4Addr
	}
	if e.ipv6Enabled {
		v6 = testIPv6Addr
	}
	return v4, v6
}

// nonEmpty returns its non-empty arguments.
func nonEmpty(ss ...string) []string {
	return slices.DeleteFunc(ss, func(s string) bool { return s == "" })
}
