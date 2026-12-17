// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package tests

import (
	"context"
	"fmt"
	"net/netip"
	"slices"

	corev1 "k8s.io/api/core/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/utils/ptr"

	"github.com/cilium/cilium/cilium-cli/connectivity/check"
	"github.com/cilium/cilium/cilium-cli/k8s"
	"github.com/cilium/cilium/cilium-cli/utils/features"
	"github.com/cilium/cilium/pkg/annotation"
	iputil "github.com/cilium/cilium/pkg/ip"
	ciliumv2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
)

const skipMasqPoolName = "skip-masquerade-test-pool"

// The CIDRs of the pool come from the ranges that RFC 2544 and RFC 3849 reserve for benchmarking
// and documentation, so that they are unlikely to overlap with the pools of the cluster.
var skipMasqPoolCIDRs = map[features.IPFamily]netip.Prefix{
	features.IPFamilyV4: netip.MustParsePrefix("198.18.0.0/24"),
	features.IPFamilyV6: netip.MustParsePrefix("2001:db8:5c11::/120"),
}

// MultiPoolSkipMasquerade checks the source IP that an external server sees for the traffic of pods
// with IPs from a pool annotated with ipam.cilium.io/skip-masquerade: the pod IP for the IP
// families that come from the pool, and the node IP for the other ones.
func MultiPoolSkipMasquerade() check.Scenario {
	return &multiPoolSkipMasquerade{ScenarioBase: check.NewScenarioBase()}
}

type multiPoolSkipMasquerade struct {
	check.ScenarioBase
}

func (s *multiPoolSkipMasquerade) Name() string {
	return "multi-pool-skip-masquerade"
}

func (s *multiPoolSkipMasquerade) Run(ctx context.Context, t *check.Test) {
	ct := t.Context()
	families := ct.Features.IPFamilies()

	createSkipMasqPool(ctx, t, families)
	pods := skipMasqPods(families)
	createSkipMasqPods(ctx, t, pods)
	addSkipMasqRoutes(ctx, t, families, pods)

	// The client pods are the control: their traffic is masqueraded, which shows that the traffic
	// to the external server is masqueraded at all.
	sources := slices.Clone(pods)
	for _, client := range ct.ClientPods() {
		sources = append(sources, skipMasqPod{Pod: client})
	}

	for _, externalEcho := range ct.ExternalEchoPods() {
		externalEcho := externalEcho.ToEchoIPPod()
		for _, src := range sources {
			t.ForEachIPFamily(func(family features.IPFamily) {
				var want netip.Addr
				if src.fromPool(family) {
					want = podAddr(t, src.Pod, family)
				} else {
					want = nodeInternalIP(t, src.NodeName(), family)
				}

				name := fmt.Sprintf("%s-%s", src.NameWithoutNamespace(), family)
				t.NewAction(s, name, &src.Pod, externalEcho, family).Run(func(a *check.Action) {
					a.ExecInPod(ctx, a.CurlCommandWithOutput(externalEcho, "--retry", "3"))
					validateClientIP(a, want)
				})
			})
		}
	}
}

func createSkipMasqPool(ctx context.Context, t *check.Test, families []features.IPFamily) {
	pool := &ciliumv2.CiliumPodIPPool{
		Name:        skipMasqPoolName,
		Annotations: map[string]string{annotation.IPAMSkipMasquerade: "true"},
	}
	if slices.Contains(families, features.IPFamilyV4) {
		pool.Spec.IPv4 = &ciliumv2.IPv4PoolSpec{
			CIDRs:    []iputil.Prefix{iputil.PrefixFrom(skipMasqPoolCIDRs[features.IPFamilyV4])},
			MaskSize: 28,
		}
	}
	if slices.Contains(families, features.IPFamilyV6) {
		pool.Spec.IPv6 = &ciliumv2.IPv6PoolSpec{
			CIDRs:    []iputil.Prefix{iputil.PrefixFrom(skipMasqPoolCIDRs[features.IPFamilyV6])},
			MaskSize: 124,
		}
	}

	pools := t.Context().K8sClient().CiliumClientset.CiliumV2().CiliumPodIPPools()
	if _, err := pools.Create(ctx, pool, metav1.CreateOptions{}); err != nil {
		t.Fatalf("Creating CiliumPodIPPool %s: %s", pool.Name, err)
	}
	t.WithFinalizer(func(ctx context.Context) error {
		err := pools.Delete(ctx, pool.Name, metav1.DeleteOptions{})
		if k8serrors.IsNotFound(err) {
			return nil
		}
		return err
	})
}

// skipMasqPod is a pod of the scenario. The embedded pod is set once it runs.
type skipMasqPod struct {
	check.Pod
	name           string
	poolAnnotation string
	poolFamilies   []features.IPFamily
}

func (p skipMasqPod) fromPool(family features.IPFamily) bool {
	return slices.Contains(p.poolFamilies, family)
}

// skipMasqPods returns the pods to create. One pod takes all its IPs from the pool. On dual stack,
// as the IPs of a pod are allocated one at a time and can come from different pools, one more pod
// per IP family takes only that IP from the pool.
func skipMasqPods(families []features.IPFamily) []skipMasqPod {
	pods := []skipMasqPod{{
		name:           "skip-masq-all",
		poolAnnotation: annotation.IPAMPoolKey,
		poolFamilies:   families,
	}}
	if len(families) > 1 {
		pods = append(pods,
			skipMasqPod{
				name:           "skip-masq-v4",
				poolAnnotation: annotation.IPAMIPv4PoolKey,
				poolFamilies:   []features.IPFamily{features.IPFamilyV4},
			},
			skipMasqPod{
				name:           "skip-masq-v6",
				poolAnnotation: annotation.IPAMIPv6PoolKey,
				poolFamilies:   []features.IPFamily{features.IPFamilyV6},
			},
		)
	}
	return pods
}

func createSkipMasqPods(ctx context.Context, t *check.Test, pods []skipMasqPod) {
	ct := t.Context()
	client := ct.K8sClient()
	namespace := ct.Params().TestNamespace

	for _, p := range pods {
		pod := &corev1.Pod{
			Name:        p.name,
			Namespace:   namespace,
			Annotations: map[string]string{p.poolAnnotation: skipMasqPoolName},
			Spec: corev1.PodSpec{
				// Let kubelet tear down the pod sandbox before the Pod is removed
				// and Kubernetes garbage-collects its CiliumEndpoint.
				TerminationGracePeriodSeconds: ptr.To[int64](10),
				Containers: []corev1.Container{{
					Name:    "curl",
					Image:   ct.Params().CurlImage,
					Command: []string{"/usr/bin/pause"},
				}},
			},
		}
		if _, err := client.CreatePod(ctx, namespace, pod, metav1.CreateOptions{}); err != nil {
			t.Fatalf("Creating pod %s: %s", p.name, err)
		}
		t.WithFinalizer(func(ctx context.Context) error {
			return deleteSkipMasqPod(ctx, client, namespace, p.name)
		})
	}

	for i := range pods {
		pod, err := waitForSkipMasqPod(ctx, client, namespace, pods[i].name)
		if err != nil {
			t.Fatal(err)
		}
		pods[i].Pod = check.NewPod(client, pod, "", "", 0)
	}
}

func waitForSkipMasqPod(
	ctx context.Context, client *k8s.Client, namespace, name string,
) (*corev1.Pod, error) {
	var pod *corev1.Pod
	err := wait.PollUntilContextTimeout(ctx, check.PollInterval, check.LongTimeout, true,
		func(ctx context.Context) (bool, error) {
			p, err := client.GetPod(ctx, namespace, name, metav1.GetOptions{})
			if err != nil {
				return false, err
			}
			pod = p
			return p.Status.Phase == corev1.PodRunning, nil
		})
	if err != nil {
		return nil, fmt.Errorf("waiting for pod %s to run: %w", name, err)
	}
	return pod, nil
}

// deleteSkipMasqPod deletes the pod and waits until it is gone.
func deleteSkipMasqPod(ctx context.Context, client *k8s.Client, namespace, name string) error {
	err := client.DeletePod(ctx, namespace, name, metav1.DeleteOptions{})
	if err != nil && !k8serrors.IsNotFound(err) {
		return err
	}
	err = wait.PollUntilContextTimeout(ctx, check.PollInterval, check.ShortTimeout, true,
		func(ctx context.Context) (bool, error) {
			_, err := client.GetPod(ctx, namespace, name, metav1.GetOptions{})
			if k8serrors.IsNotFound(err) {
				return true, nil
			}
			return false, err
		})
	if err != nil {
		return fmt.Errorf("waiting for pod %s to be deleted: %w", name, err)
	}
	return nil
}

// addSkipMasqRoutes checks that the IPs of the pods come from the pool when they must. The traffic
// from the pool is not masqueraded, so it adds the routes that the nodes without Cilium need to
// reply to it.
func addSkipMasqRoutes(
	ctx context.Context, t *check.Test, families []features.IPFamily, pods []skipMasqPod,
) {
	ct := t.Context()

	for _, pod := range pods {
		for _, family := range families {
			addr := podAddr(t, pod.Pod, family)
			inPool := skipMasqPoolCIDRs[family].Contains(addr)
			if inPool != pod.fromPool(family) {
				t.Fatalf("The %s IP %s of pod %s is in the CIDR of pool %s: %t, expected: %t",
					family, addr, pod.name, skipMasqPoolName, inPool, pod.fromPool(family))
			}
			if !inPool {
				continue
			}

			dst, via := addr.String(), nodeInternalIP(t, pod.NodeName(), family).String()
			t.WithFinalizer(func(ctx context.Context) error {
				ct.DeleteRouteOnNodesWithoutCilium(ctx, dst, via)
				return nil
			})
			if err := ct.AddRouteOnNodesWithoutCilium(ctx, dst, via); err != nil {
				t.Fatalf("Adding the route to %s through %s on the nodes without Cilium: %s",
					dst, via, err)
			}
		}
	}
}

func podAddr(t *check.Test, pod check.Pod, family features.IPFamily) netip.Addr {
	addr, err := netip.ParseAddr(pod.Address(family))
	if err != nil {
		t.Fatalf("Cannot get the %s IP of pod %s: %s", family, pod.NameWithoutNamespace(), err)
	}
	return addr
}

func nodeInternalIP(t *check.Test, nodeName string, family features.IPFamily) netip.Addr {
	addr := t.Context().GetGatewayNodeInternalIP(nodeName, family == features.IPFamilyV6)
	if !addr.IsValid() {
		t.Fatalf("Cannot get the %s internal IP of node %s", family, nodeName)
	}
	return addr
}
