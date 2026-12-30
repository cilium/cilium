// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package genericveth

import (
	"fmt"
	"strconv"
	"testing"

	"github.com/cilium/hive/hivetest"
	"github.com/containernetworking/cni/pkg/skel"
	cniTypes "github.com/containernetworking/cni/pkg/types"
	cniTypesVer "github.com/containernetworking/cni/pkg/types/100"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"

	clientapi "github.com/cilium/cilium/api/v1/client"
	"github.com/cilium/cilium/api/v1/client/endpoint"
	"github.com/cilium/cilium/api/v1/models"
	"github.com/cilium/cilium/pkg/client"
	"github.com/cilium/cilium/pkg/datapath/linux/safenetlink"
	"github.com/cilium/cilium/pkg/mac"
	"github.com/cilium/cilium/pkg/netns"
	"github.com/cilium/cilium/pkg/testutils"
	testutilsnetns "github.com/cilium/cilium/pkg/testutils/netns"
	chainingapi "github.com/cilium/cilium/plugins/cilium-cni/chaining/api"
	"github.com/cilium/cilium/plugins/cilium-cni/types"
)

type fakeEndpointClient struct {
	endpoint.ClientService
	createdEp *models.EndpointChangeRequest
}

func (f *fakeEndpointClient) PutEndpointID(params *endpoint.PutEndpointIDParams, _ ...endpoint.ClientOption) (*endpoint.PutEndpointIDCreated, error) {
	f.createdEp = params.Endpoint
	return &endpoint.PutEndpointIDCreated{Payload: &models.Endpoint{}}, nil
}

func TestPrivilegedGenericVethChainerAdd(t *testing.T) {
	testutils.PrivilegedTest(t)

	hostNS := testutilsnetns.NewNetNS(t)
	podNS := testutilsnetns.NewNetNS(t)

	var (
		hostCookie uint64
		hostIndex  int
		hostMac    mac.MAC
	)
	require.NoError(t, hostNS.Do(func() error {
		veth := &netlink.Veth{
			LinkAttrs: netlink.LinkAttrs{Name: "veth-host"},
			PeerName:  "veth-pod",
		}
		if err := netlink.LinkAdd(veth); err != nil {
			return err
		}
		peer, err := safenetlink.LinkByName("veth-pod")
		if err != nil {
			return err
		}
		if err := netlink.LinkSetNsFd(peer, podNS.FD()); err != nil {
			return err
		}
		hostLink, err := safenetlink.LinkByName("veth-host")
		if err != nil {
			return err
		}
		hostIndex = hostLink.Attrs().Index
		hostMac, err = mac.FromHardwareAddr(hostLink.Attrs().HardwareAddr)
		if err != nil {
			return err
		}
		hostCookie, err = netns.GetNetNSCookie()
		return err
	}))

	var (
		podCookie uint64
		podMac    mac.MAC
	)
	require.NoError(t, podNS.Do(func() error {
		peer, err := safenetlink.LinkByName("veth-pod")
		if err != nil {
			return err
		}
		podMac, err = mac.FromHardwareAddr(peer.Attrs().HardwareAddr)
		if err != nil {
			return err
		}
		for _, cidr := range []string{"10.0.0.2/24", "2001:db8::2/64"} {
			addr, err := netlink.ParseAddr(cidr)
			if err != nil {
				return err
			}
			if err := netlink.AddrAdd(peer, addr); err != nil {
				return err
			}
		}
		podCookie, err = netns.GetNetNSCookie()
		return err
	}))
	require.NotZero(t, podCookie)
	require.NotEqual(t, hostCookie, podCookie)

	fakeEndpoint := &fakeEndpointClient{}
	cli := &client.Client{
		CiliumAPI: clientapi.CiliumAPI{
			Endpoint: fakeEndpoint,
		},
	}

	pluginCtx := chainingapi.PluginContext{
		Logger: hivetest.Logger(t),
		Args: &skel.CmdArgs{
			ContainerID: "test-container",
			Netns:       fmt.Sprintf("/proc/self/fd/%d", podNS.FD()),
			IfName:      "veth-pod",
		},
		CniArgs: &types.ArgsSpec{
			K8S_POD_NAME:      "test-pod",
			K8S_POD_NAMESPACE: "test-ns",
			K8S_POD_UID:       "test-uid",
		},
		NetConf: &types.NetConf{
			NetConf: cniTypes.NetConf{
				CNIVersion: "0.4.0",
				RawPrevResult: map[string]any{
					"cniVersion": "0.4.0",
					"interfaces": []map[string]any{
						{
							"name": "veth-pod",
							"mac":  podMac.String(),
						},
					},
				},
			},
		},
		CiliumConf: &models.DaemonConfigurationStatus{},
	}

	chainer := &GenericVethChainer{}
	var res *cniTypesVer.Result
	require.NoError(t, hostNS.Do(func() error {
		var err error
		res, err = chainer.Add(t.Context(), pluginCtx, cli)
		return err
	}))

	require.NotNil(t, res)
	require.Len(t, res.Interfaces, 1)
	require.Equal(t, "veth-pod", res.Interfaces[0].Name)
	require.Equal(t, podMac.String(), res.Interfaces[0].Mac)

	disabled := false
	require.Equal(t, &models.EndpointChangeRequest{
		Addressing: &models.AddressPair{
			IPv4: "10.0.0.2",
			IPv6: "2001:db8::2",
		},
		ContainerID:            "test-container",
		State:                  models.EndpointStateWaitingDashForDashIdentity.Pointer(),
		HostMac:                hostMac,
		InterfaceIndex:         int64(hostIndex),
		Mac:                    podMac,
		InterfaceName:          "veth-host",
		ContainerInterfaceName: "veth-pod",
		K8sPodName:             "test-pod",
		K8sNamespace:           "test-ns",
		K8sUID:                 "test-uid",
		NetnsCookie:            strconv.FormatUint(podCookie, 10),
		SyncBuildEndpoint:      true,
		DatapathConfiguration: &models.EndpointDatapathConfiguration{
			RequireArpPassthrough: true,
			RequireEgressProg:     true,
			ExternalIpam:          true,
			RequireBPFRouting:     &disabled,
		},
	}, fakeEndpoint.createdEp)
}
