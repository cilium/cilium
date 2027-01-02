// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package reflectors

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"testing"

	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/hivetest"
	"github.com/cilium/statedb"
	"github.com/cilium/stream"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	k8sTypes "k8s.io/apimachinery/pkg/types"

	"github.com/cilium/cilium/pkg/annotation"
	cmtypes "github.com/cilium/cilium/pkg/clustermesh/types"
	"github.com/cilium/cilium/pkg/datapath/tables"
	"github.com/cilium/cilium/pkg/hive"
	"github.com/cilium/cilium/pkg/k8s"
	slim_corev1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/api/core/v1"
	slim_discovery_v1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/api/discovery/v1"
	slim_metav1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
	"github.com/cilium/cilium/pkg/k8s/testutils"
	"github.com/cilium/cilium/pkg/loadbalancer"
	"github.com/cilium/cilium/pkg/loadbalancer/redirectpolicy/types"
	reflectorEndpoints "github.com/cilium/cilium/pkg/loadbalancer/reflectors/endpoints"
	"github.com/cilium/cilium/pkg/loadbalancer/writer"
	"github.com/cilium/cilium/pkg/node"
	"github.com/cilium/cilium/pkg/source"
)

var (
	benchmarkExternalConfig = loadbalancer.ExternalConfig{
		EnableIPv4:           true,
		EnableIPv6:           true,
		KubeProxyReplacement: true,
	}
)

func BenchmarkConvertService(b *testing.B) {
	obj, err := testutils.DecodeFile("../benchmark/testdata/service.yaml")
	if err != nil {
		panic(err)
	}
	svc := obj.(*slim_corev1.Service)

	for b.Loop() {
		convertService(loadbalancer.DefaultConfig, benchmarkExternalConfig, slog.New(slog.DiscardHandler), nil, svc, source.Kubernetes)
	}
	b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "services/sec")
}

func getFullEpslice() *slim_discovery_v1.EndpointSlice {
	parsed, err := testutils.DecodeFile("../benchmark/testdata/endpointslice.yaml")
	if err != nil {
		panic(err)
	}
	parsedEpSlice := parsed.(*slim_discovery_v1.EndpointSlice)

	epSlice := parsedEpSlice.DeepCopy()
	epSlice.Endpoints = make([]slim_discovery_v1.Endpoint, 0, 100)
	for i := range 100 {
		epSlice.Endpoints = append(epSlice.Endpoints, parsedEpSlice.Endpoints[0])
		epSlice.Endpoints[i].Addresses = []string{fmt.Sprintf("10.244.0.%d", i)}
	}
	return epSlice
}

func BenchmarkParseEndpointSlice(b *testing.B) {
	logger := hivetest.Logger(b)

	for _, epsNum := range []int{1, 100} {
		b.Run(fmt.Sprintf("%d-endpoints", epsNum), func(b *testing.B) {
			var epSlice *slim_discovery_v1.EndpointSlice
			switch epsNum {
			case 1:
				obj, err := testutils.DecodeFile("../benchmark/testdata/endpointslice.yaml")
				if err != nil {
					panic(err)
				}
				epSlice = obj.(*slim_discovery_v1.EndpointSlice)
			case 100:
				epSlice = getFullEpslice()
			}

			b.ReportAllocs()
			for b.Loop() {
				k8s.ParseEndpointSliceV1(logger, epSlice)
			}
			b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "endpointslices/sec")
		})
	}
}

func BenchmarkConvertEndpoints(b *testing.B) {
	obj, err := testutils.DecodeFile("../benchmark/testdata/endpointslice.yaml")
	if err != nil {
		panic(err)
	}
	epSlice := obj.(*slim_discovery_v1.EndpointSlice)
	logger := hivetest.Logger(b)
	eps := k8s.ParseEndpointSliceV1(logger, epSlice)
	backends := maps.All(eps.Backends)

	for b.Loop() {
		reflectorEndpoints.Convert(logger, benchmarkExternalConfig, eps.ServiceName, backends)
	}
	b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "endpoints/sec")
}

func TestConvertEndpointsRespectsEndpointSliceWeight(t *testing.T) {
	logger := hivetest.Logger(t)
	eps := k8s.ParseEndpointSliceV1(logger, &slim_discovery_v1.EndpointSlice{
		ObjectMeta: slim_metav1.ObjectMeta{
			Name:      "slice",
			Namespace: "default",
			Labels: map[string]string{
				slim_discovery_v1.LabelServiceName: "svc",
			},
			Annotations: map[string]string{
				annotation.EndpointSliceWeight: "42",
			},
		},
		AddressType: slim_discovery_v1.AddressTypeIPv4,
		Endpoints: []slim_discovery_v1.Endpoint{
			{Addresses: []string{"10.0.0.1"}},
		},
		Ports: []slim_discovery_v1.EndpointPort{
			{
				Name:     func() *string { a := "http"; return &a }(),
				Protocol: func() *slim_corev1.Protocol { a := slim_corev1.ProtocolTCP; return &a }(),
				Port:     func() *int32 { a := int32(80); return &a }(),
			},
		},
	})

	backends := slices.Collect(reflectorEndpoints.Convert(logger, benchmarkExternalConfig, eps.ServiceName, maps.All(eps.Backends)))
	require.Len(t, backends, 1)
	require.Equal(t, uint16(42), backends[0].Weight)
	require.Equal(t, loadbalancer.BackendStateActive, backends[0].State)
	require.Equal(t, cmtypes.MustParseAddrCluster("10.0.0.1"), backends[0].Address.AddrCluster())
}

func TestConvertEndpointsWeightZeroForcesMaintenance(t *testing.T) {
	logger := hivetest.Logger(t)
	eps := k8s.ParseEndpointSliceV1(logger, &slim_discovery_v1.EndpointSlice{
		ObjectMeta: slim_metav1.ObjectMeta{
			Name:      "slice",
			Namespace: "default",
			Labels: map[string]string{
				slim_discovery_v1.LabelServiceName: "svc",
			},
			Annotations: map[string]string{
				annotation.EndpointSliceWeight: "0",
			},
		},
		AddressType: slim_discovery_v1.AddressTypeIPv4,
		Endpoints: []slim_discovery_v1.Endpoint{
			{
				Addresses: []string{"10.0.0.1"},
				Conditions: slim_discovery_v1.EndpointConditions{
					Ready: func() *bool { b := true; return &b }(),
				},
			},
		},
		Ports: []slim_discovery_v1.EndpointPort{
			{
				Name:     func() *string { a := "http"; return &a }(),
				Protocol: func() *slim_corev1.Protocol { a := slim_corev1.ProtocolTCP; return &a }(),
				Port:     func() *int32 { a := int32(80); return &a }(),
			},
		},
	})

	backends := slices.Collect(reflectorEndpoints.Convert(logger, benchmarkExternalConfig, eps.ServiceName, maps.All(eps.Backends)))
	require.Len(t, backends, 1)
	require.Zero(t, backends[0].Weight)
	require.Equal(t, loadbalancer.BackendStateMaintenance, backends[0].State)
}

type serviceEndpointReflectorTestParams struct {
	cell.In

	DB     *statedb.DB
	Writer *writer.Writer
	Nodes  statedb.Table[*node.LocalNode]
}

func TestServiceEndpointReflectorPreservesSyntheticServices(t *testing.T) {
	ctx := context.Background()
	logger := hivetest.Logger(t)

	var p serviceEndpointReflectorTestParams
	h := hive.New(
		writer.Cell,
		cell.Provide(
			func() loadbalancer.Config { return loadbalancer.DefaultConfig },
			node.NewNodeTable,
			statedb.RWTable[*node.LocalNode].ToTable,
			tables.NewNodeAddressTable,
			statedb.RWTable[tables.NodeAddress].ToTable,
			source.NewSources,
		),
		cell.Invoke(func(p_ serviceEndpointReflectorTestParams) { p = p_ }),
	)

	require.NoError(t, h.Start(logger, ctx))
	t.Cleanup(func() { h.Stop(logger, ctx) })

	testCases := []struct {
		serviceName loadbalancer.ServiceName
		src         source.Source
		kept        bool
	}{
		{
			serviceName: loadbalancer.NewServiceName("test", "pod-hostport"+hostPortServiceNameInfix+"8080-tcp"),
			src:         source.Kubernetes,
			kept:        true,
		},
		{
			serviceName: loadbalancer.NewServiceName("test", "lrp-service"+types.LRPServiceNameSuffix),
			src:         source.Kubernetes,
			kept:        true,
		},
		{
			serviceName: loadbalancer.NewServiceName("test", "ordinary-service"),
			src:         source.Kubernetes,
			kept:        false,
		},
		{
			serviceName: loadbalancer.NewServiceName("test", "file-service"),
			src:         source.LocalAPI,
			kept:        true,
		},
		{
			serviceName: loadbalancer.NewServiceName("test", "ordinary-service:healthserver"),
			src:         source.Local,
			kept:        true,
		},
	}

	// Upsert all services before we run the ServiceEndpointReflector.
	wtxn := p.Writer.WriteTxn()
	for _, tc := range testCases {
		_, err := p.Writer.UpsertService(wtxn, &loadbalancer.Service{
			Name:   tc.serviceName,
			Source: tc.src,
		})
		require.NoError(t, err)
	}
	wtxn.Commit()

	// Trigger reflector resync.
	params := reflectorParams{
		DB:          p.DB,
		Log:         logger,
		Writer:      p.Writer,
		Nodes:       p.Nodes,
		EventStream: stream.Just[event](replaceServicesEvent{}),
		Config:      loadbalancer.DefaultConfig,
		SVCMetrics:  NewSVCMetricsNoop(),
	}
	require.NoError(t, runServiceEndpointsReflector(
		context.Background(),
		&cell.SimpleHealth{},
		params,
		func(writer.WriteTxn) {},
		func(writer.WriteTxn) {},
	))

	// The sync deletes only the non-synthetic Kubernetes service.
	rtxn := p.DB.ReadTxn()
	for _, tc := range testCases {
		_, _, found := p.Writer.Services().Get(rtxn, loadbalancer.ServiceByName(tc.serviceName))
		assert.Equalf(t, tc.kept, found, "Unexpected orphan handling: %v (%s)", tc.serviceName, tc.src)
	}
}

// hostPortWriter starts a hive with the load-balancer writer and returns it.
func hostPortWriter(t *testing.T) *writer.Writer {
	t.Helper()

	logger := hivetest.Logger(t)

	var w *writer.Writer
	h := hive.New(
		writer.Cell,
		cell.Provide(
			func() loadbalancer.Config { return loadbalancer.DefaultConfig },
			node.NewNodeTable,
			statedb.RWTable[*node.LocalNode].ToTable,
			tables.NewNodeAddressTable,
			statedb.RWTable[tables.NodeAddress].ToTable,
			source.NewSources,
		),
		cell.Invoke(func(w_ *writer.Writer) { w = w_ }),
	)
	require.NoError(t, h.Start(logger, context.Background()))
	t.Cleanup(func() { h.Stop(logger, context.Background()) })

	return w
}

// TestUpsertHostPortUnspecifiedHostIP verifies that a hostPort with an explicit
// unspecified hostIP (0.0.0.0 / ::) gets its HostPort frontends. Such an address
// is valid and unspecified, so it used to be skipped by both the explicit-address
// and the unset-address branch, leaving the service with backends but no frontend.
func TestUpsertHostPortUnspecifiedHostIP(t *testing.T) {
	const hostPort = 18080

	// newPod returns a dual-stack pod with a single hostPort.
	newPod := func(hostIP string) *slim_corev1.Pod {
		return &slim_corev1.Pod{
			ObjectMeta: slim_metav1.ObjectMeta{
				Namespace: "default",
				Name:      "pod",
				UID:       k8sTypes.UID("pod-uid"),
			},
			Spec: slim_corev1.PodSpec{
				Containers: []slim_corev1.Container{{
					Name: "container",
					Ports: []slim_corev1.ContainerPort{{
						ContainerPort: 8080,
						HostPort:      hostPort,
						HostIP:        hostIP,
						Protocol:      slim_corev1.ProtocolTCP,
					}},
				}},
			},
			Status: slim_corev1.PodStatus{
				PodIPs: []slim_corev1.PodIP{{IP: "10.0.0.1"}, {IP: "fd00::1"}},
			},
		}
	}

	for _, tc := range []struct {
		name   string
		hostIP string
		ipv6   bool
		want   []netip.Addr
	}{
		{
			name:   "unset hostIP, IPv4 only",
			hostIP: "",
			want:   []netip.Addr{netip.IPv4Unspecified()},
		},
		{
			name:   "explicit 0.0.0.0, IPv4 only",
			hostIP: "0.0.0.0",
			want:   []netip.Addr{netip.IPv4Unspecified()},
		},
		{
			name:   "unset hostIP, dual stack",
			hostIP: "",
			ipv6:   true,
			want:   []netip.Addr{netip.IPv4Unspecified(), netip.IPv6Unspecified()},
		},
		{
			// Unlike an unset hostIP, an explicit 0.0.0.0 only covers IPv4.
			name:   "explicit 0.0.0.0, dual stack",
			hostIP: "0.0.0.0",
			ipv6:   true,
			want:   []netip.Addr{netip.IPv4Unspecified()},
		},
		{
			name:   "explicit ::, dual stack",
			hostIP: "::",
			ipv6:   true,
			want:   []netip.Addr{netip.IPv6Unspecified()},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logger := hivetest.Logger(t)
			lbWriter := hostPortWriter(t)

			pod := newPod(tc.hostIP)
			extConfig := loadbalancer.ExternalConfig{
				EnableIPv4:           true,
				EnableIPv6:           tc.ipv6,
				KubeProxyReplacement: true,
			}

			wtxn := lbWriter.WriteTxn()
			require.NoError(t, upsertHostPort(
				func() bool { return true },
				loadbalancer.DefaultConfig,
				extConfig,
				logger,
				wtxn,
				lbWriter,
				pod,
			))
			wtxn.Commit()

			serviceName := hostPortServiceNamePrefix(pod).AppendSuffix(
				fmt.Sprintf("%d:%s", hostPort, pod.UID),
			)

			var addrs []netip.Addr
			for fe := range lbWriter.Frontends().List(lbWriter.ReadTxn(), loadbalancer.FrontendByServiceName(serviceName)) {
				require.Equal(t, loadbalancer.SVCTypeHostPort, fe.Type)
				require.Equal(t, uint16(hostPort), fe.ServicePort)
				addrs = append(addrs, fe.Address.AddrCluster().Addr())
			}
			slices.SortFunc(addrs, netip.Addr.Compare)

			require.Equal(t, tc.want, addrs)
		})
	}
}
