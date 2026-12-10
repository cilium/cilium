// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package tests

import (
	"context"
	"fmt"
	"slices"
	"time"

	resourceapi "k8s.io/api/resource/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/wait"

	"github.com/cilium/cilium/cilium-cli/connectivity/check"
	ciliumv2alpha1 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2alpha1"
)

const (
	networkDriverName            = "networkdriver.cilium.io"
	networkDriverDummyManager    = "dummy"
	networkDriverPoolName        = "network-driver-dummy-pool"
	networkDriverDummyCount      = 8
	networkDriverPollInterval    = 5 * time.Second
	networkDriverTimeout         = 5 * time.Minute
	networkDriverDeviceClassName = "deviceclass-dummy-nd"
)

// NetworkDriverScenarios returns the scenarios exercising the network driver with
// the dummy device manager. They need dummy devices to be published already:
// the agent reads its network driver config once, at start, so the cluster
// must be set up with a CiliumNetworkDriverNodeConfig or ClusterConfig that
// enables the dummy manager before the test runs. Each scenario creates its
// own DeviceClass, ResourceClaimTemplates and pods, and removes them.
func NetworkDriverScenarios() []check.Scenario {
	return []check.Scenario{
		newNetworkDriverScenario("pod-interface", runNetworkDriverPodInterface),
		newNetworkDriverScenario("agent-restart", runNetworkDriverAgentRestart),
	}
}

func NetworkDriverSetup(ctx context.Context, t *check.Test, ct *check.ConnectivityTest) error {
	clusterConfig := fmt.Sprintf("clusterconfig-nd-%s", ct.Params().TestNamespace)

	// Create cluster-wide network driver configuration
	cfg := &ciliumv2alpha1.CiliumNetworkDriverClusterConfig{
		ObjectMeta: metav1.ObjectMeta{Name: clusterConfig},
		Spec: ciliumv2alpha1.CiliumNetworkDriverClusterConfigSpec{
			Spec: ciliumv2alpha1.CiliumNetworkDriverNodeConfigSpec{
				DeviceManagerConfigs: &ciliumv2alpha1.CiliumNetworkDriverDeviceManagerConfig{
					Dummy: &ciliumv2alpha1.DummyDeviceManagerConfig{Enabled: true, Count: networkDriverDummyCount},
				},
				Pools: []ciliumv2alpha1.CiliumNetworkDriverDevicePoolConfig{{
					PoolName: networkDriverPoolName,
					Filter:   &ciliumv2alpha1.CiliumNetworkDriverDeviceFilter{DeviceManagers: []string{networkDriverDummyManager}},
				}},
			},
		},
	}

	client := ct.K8sClient()
	createdConfig, err := client.CiliumClientset.CiliumV2alpha1().
		CiliumNetworkDriverClusterConfigs().Create(ctx, cfg, metav1.CreateOptions{})
	if err != nil {
		return fmt.Errorf("creating ClusterConfig %s: %w", cfg.Name, err)
	}
	t.WithFinalizer(func(ctx context.Context) error {
		err := client.CiliumClientset.CiliumV2alpha1().
			CiliumNetworkDriverClusterConfigs().Delete(ctx, cfg.Name, metav1.DeleteOptions{})
		if k8serrors.IsNotFound(err) {
			return nil
		}
		return err
	})

	// Each node should have its network driver node config ready
	if err := waitForNetworkDriverNodeConfigs(ctx, ct, createdConfig.Spec.Spec); err != nil {
		return fmt.Errorf("waiting for node configs: %w", err)
	}

	// Each node should have its network driver resource slices ready
	if err := waitForNetworkDriverResourceSlices(ctx, ct); err != nil {
		return fmt.Errorf("waiting for resource slices: %w", err)
	}

	// Create the DeviceClass for the network driver dummy devices
	dc := &resourceapi.DeviceClass{
		ObjectMeta: metav1.ObjectMeta{Name: networkDriverDeviceClassName},
		Spec: resourceapi.DeviceClassSpec{
			Selectors: []resourceapi.DeviceSelector{{CEL: &resourceapi.CELDeviceSelector{
				Expression: fmt.Sprintf(`device.driver == %q && device.attributes[%q].deviceManager == %q`,
					networkDriverName, networkDriverName, networkDriverDummyManager),
			}}},
		},
	}

	if _, err := client.Clientset.ResourceV1().DeviceClasses().Create(ctx, dc, metav1.CreateOptions{}); err != nil {
		return fmt.Errorf("creating DeviceClass %s: %w", networkDriverDeviceClassName, err)
	}
	t.WithFinalizer(func(ctx context.Context) error {
		err := client.Clientset.ResourceV1().DeviceClasses().Delete(ctx, dc.Name, metav1.DeleteOptions{})
		if k8serrors.IsNotFound(err) {
			return nil
		}
		return err
	})

	return nil
}

func waitForNetworkDriverNodeConfigs(
	ctx context.Context,
	ct *check.ConnectivityTest,
	want ciliumv2alpha1.CiliumNetworkDriverNodeConfigSpec,
) error {
	return wait.PollUntilContextTimeout(
		ctx,
		networkDriverPollInterval,
		networkDriverTimeout,
		true,
		func(ctx context.Context) (bool, error) {
			configs, err := ct.K8sClient().CiliumClientset.CiliumV2alpha1().
				CiliumNetworkDriverNodeConfigs().List(ctx, metav1.ListOptions{})
			if err != nil {
				return false, nil
			}
			if len(configs.Items) == 0 ||
				len(configs.Items) != len(ct.CiliumNodes()) {
				return false, nil
			}

			// For each node config, check the specs are ok
			for i := range configs.Items {
				if !configs.Items[i].Spec.DeepEqual(&want) {
					return false, fmt.Errorf("node config spec does not match cluster config spec for node %q",
						configs.Items[i].Name)
				}
			}
			return true, nil
		},
	)
}

func waitForNetworkDriverResourceSlices(
	ctx context.Context,
	ct *check.ConnectivityTest,
) error {
	return wait.PollUntilContextTimeout(
		ctx,
		networkDriverPollInterval,
		networkDriverTimeout,
		true,
		func(ctx context.Context) (bool, error) {
			resourceSlices, err := ct.K8sClient().Clientset.ResourceV1().
				ResourceSlices().List(ctx, metav1.ListOptions{})
			if err != nil {
				return false, err
			}

			slicePerNode := map[string]resourceapi.ResourceSlice{}
			for _, slice := range resourceSlices.Items {
				spec := slice.Spec
				if spec.Driver != networkDriverName ||
					spec.NodeName == nil {
					continue
				}
				nodeName := *spec.NodeName
				if _, ok := slicePerNode[nodeName]; ok {
					return false, fmt.Errorf("multiple resource slices for node %q", nodeName)
				}
				slicePerNode[nodeName] = slice
			}

			for _, node := range ct.CiliumNodes() {
				rs, ok := slicePerNode[node.Name]
				if !ok {
					ct.Logf("no resource slice found for node %q", node.Name)
					return false, nil
				}
				if node.Name != rs.Spec.Pool.Name {
					ct.Logf("resourceslice pool name (%s) doesn't match node name (%s)", &rs.Spec.Pool.Name, node.Name)
				}
				if len(rs.Spec.Devices) != networkDriverDummyCount {
					ct.Logf("expected %d devices in resource slice for node %q, found %d",
						networkDriverDummyCount, node.Name, len(rs.Spec.Devices))
					return false, nil
				}
			}
			return true, nil
		},
	)
}

type networkDriverDummy struct {
	check.ScenarioBase

	name string
	run  func(ctx context.Context, t *check.Test, env *networkDriverEnv)
}

func newNetworkDriverScenario(name string, run func(context.Context, *check.Test, *networkDriverEnv)) check.Scenario {
	return &networkDriverDummy{
		ScenarioBase: check.NewScenarioBase(),
		name:         name,
		run:          run,
	}
}

func (s *networkDriverDummy) Name() string { return "network-driver-dummy-" + s.name }

// Run runs the test scenario. Tests may call t.Fatalf, failing the whole test on
// the first failure encountered.
func (s *networkDriverDummy) Run(ctx context.Context, t *check.Test) {
	env := newNetworkDriverEnv(t, s.name)
	if env == nil {
		return
	}
	defer env.cleanup()
	s.run(ctx, t, env)
}

// runNetworkDriverPodInterface: a claim with podIfName and a static address of each
// enabled family gives the pod a link with that name, up, with the
// addresses, and the claim status reports them. eth0 is untouched. Deleting
// the pod leaves no dummy device on the host.
func runNetworkDriverPodInterface(ctx context.Context, t *check.Test, e *networkDriverEnv) {
	const ifName = "net1"
	v4, v6 := e.networkDriverAddrs()
	pod := e.createPod(ctx, networkDriverClaim{PodIfName: ifName, IPv4Addr: v4, IPv6Addr: v6})
	e.waitRunning(ctx, pod)

	e.expectPodLink(ctx, pod, ifName, nonEmpty(v4, v6)...)
	devNames := e.expectClaimStatus(ctx, pod, "c0", ndDeviceStatus{InterfaceName: ifName, IPs: nonEmpty(v4, v6)})
	// The pod's own interface from CNI must be untouched.
	if _, err := e.podExec(ctx, pod, "cat", "/sys/class/net/eth0/ifindex"); err != nil {
		t.Fatalf("Pod %s lost eth0: %s", pod, err)
	}

	e.deletePodCheckHost(ctx, pod, devNames)
}

// runNetworkDriverAgentRestart: a pod is allocated a dummy device, then the
// Cilium agent on its node is restarted. The restarted agent must re-publish
// the node's resource slice, the pod's device must stay up with its addresses,
// and the restored allocation must still be freed cleanly when the pod is
// deleted.
func runNetworkDriverAgentRestart(ctx context.Context, t *check.Test, e *networkDriverEnv) {
	const ifName = "net1"
	v4, v6 := e.networkDriverAddrs()
	pod := e.createPod(ctx, networkDriverClaim{PodIfName: ifName, IPv4Addr: v4, IPv6Addr: v6})
	e.waitRunning(ctx, pod)

	e.expectPodLink(ctx, pod, ifName, nonEmpty(v4, v6)...)
	devNames := e.expectClaimStatus(ctx, pod, "c0", ndDeviceStatus{InterfaceName: ifName, IPs: nonEmpty(v4, v6)})

	node := e.podNode(ctx, pod)
	if node == "" {
		t.Fatalf("Pod %s has no node to restart the agent on", pod)
	}
	e.restartAgent(ctx, node)

	// The restarted agent must re-publish every node's slice with its devices.
	if err := waitForNetworkDriverResourceSlices(ctx, t.Context()); err != nil {
		t.Fatalf("Resource slices not re-published after agent restart: %s", err)
	}
	// The device inside the still-running pod must be unaffected by the restart.
	e.expectPodLink(ctx, pod, ifName, nonEmpty(v4, v6)...)

	// A brand-new pod on the restarted node must still get a working device: it
	// exercises the restarted agent's DRA/NRI prepare path, and its device must
	// differ from the one still held by the first pod.
	pod2 := e.createPodOnNode(ctx, node, networkDriverClaim{PodIfName: ifName, IPv4Addr: v4, IPv6Addr: v6})
	e.waitRunning(ctx, pod2)
	e.expectPodLink(ctx, pod2, ifName, nonEmpty(v4, v6)...)
	dev2 := e.expectClaimStatus(ctx, pod2, "c0", ndDeviceStatus{InterfaceName: ifName, IPs: nonEmpty(v4, v6)})
	for _, d := range dev2 {
		if slices.Contains(devNames, d) {
			t.Fatalf("Pod %s reused device %s still allocated to %s after agent restart", pod2, d, pod)
		}
	}

	e.deletePodCheckHost(ctx, pod2, dev2)
	e.deletePodCheckHost(ctx, pod, devNames)
}
