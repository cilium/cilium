// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Hubble

package filters

import (
	"flag"
	"fmt"
	"math"
	"net/url"
	"slices"
	"testing"

	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/wrapperspb"

	flowpb "github.com/cilium/cilium/api/v1/flow"
	v1 "github.com/cilium/cilium/pkg/hubble/api/v1"
)

// costEvent is the flow the field cost cases evaluate. It sets every
// attribute that a FlowFilter field compares, so that no filter returns early
// on a missing attribute. Its lists and names have the sizes the costs of the
// label, HTTP header and FQDN filters assume, as the cost of these fields
// grows with them: endpointLabelCount labels per endpoint, nodeLabelCount node
// labels, httpHeaderCount HTTP headers, fqdnCount DNS names per endpoint of
// dnsNameLength characters, a node name of nodeNameLength characters with its
// cluster name, and an HTTP URL of httpURLLength characters whose path has
// httpPathLength. It has 1 workload per endpoint. Labels, HTTP
// headers and DNS names are sorted, and HTTP header keys are in canonical
// form, as in flows decoded by Hubble. Its addresses are IPv6 addresses with
// eight groups of four digits, the longest to parse, as the IP filter parses
// the flow's address to compare it with prefixes.
var costEvent = &v1.Event{Event: &flowpb.Flow{
	Uuid:             "8f2d1c3e-5b6a-4f7e-9d0c-1a2b3c4d5e6f",
	Verdict:          flowpb.Verdict_DROPPED,
	DropReasonDesc:   flowpb.DropReason_POLICY_DENIED,
	TrafficDirection: flowpb.TrafficDirection_EGRESS,
	IsReply:          wrapperspb.Bool(true),
	EventType:        &flowpb.CiliumEventType{Type: 4, SubType: 3},
	IP: &flowpb.IP{
		Source:       "fd12:3456:789a:bcde:f012:3456:789a:1023",
		Destination:  "fd12:3456:789a:bcde:f012:3456:789a:2045",
		SourceXlated: "fd12:3456:789a:bcde:f012:3456:789a:3007",
		IpVersion:    flowpb.IPVersion_IPv6,
		Encrypted:    true,
	},
	L4: &flowpb.Layer4{Protocol: &flowpb.Layer4_TCP{TCP: &flowpb.TCP{
		SourcePort:      41234,
		DestinationPort: 8080,
		Flags:           &flowpb.TCPFlags{SYN: true, ACK: true},
	}}},
	Source: &flowpb.Endpoint{
		Identity:    1234,
		ClusterName: "cluster-a",
		Namespace:   "default",
		PodName:     "frontend-7d9f8b6c5-x2k4p",
		Labels: []string{
			"k8s:app.kubernetes.io/component=web",
			"k8s:app.kubernetes.io/instance=shop-frontend",
			"k8s:app.kubernetes.io/managed-by=Helm",
			"k8s:app.kubernetes.io/name=frontend",
			"k8s:app.kubernetes.io/part-of=shop",
			"k8s:app.kubernetes.io/version=v1",
			"k8s:app=frontend",
			"k8s:helm.sh/chart=frontend-v1",
			"k8s:io.cilium.k8s.namespace.labels.kubernetes.io/metadata.name=default",
			"k8s:io.cilium.k8s.namespace.labels.pod-security.kubernetes.io/audit=restricted",
			"k8s:io.cilium.k8s.namespace.labels.pod-security.kubernetes.io/enforce=baseline",
			"k8s:io.cilium.k8s.namespace.labels.pod-security.kubernetes.io/warn=restricted",
			"k8s:io.cilium.k8s.namespace.labels.team=shop",
			"k8s:io.cilium.k8s.policy.cluster=cluster-a",
			"k8s:io.cilium.k8s.policy.serviceaccount=frontend",
			"k8s:io.kubernetes.pod.namespace=default",
			"k8s:sidecar.istio.io/inject=false",
			"k8s:tier=web",
			"k8s:track=stable",
			"k8s:version=v1",
		},
		Workloads: []*flowpb.Workload{{Name: "frontend", Kind: "Deployment"}},
	},
	Destination: &flowpb.Endpoint{
		Identity:    5678,
		ClusterName: "cluster-b",
		Namespace:   "default",
		PodName:     "backend-5c8d7f9b4-q7m2n",
		Labels: []string{
			"k8s:app.kubernetes.io/component=api",
			"k8s:app.kubernetes.io/instance=shop-backend",
			"k8s:app.kubernetes.io/managed-by=Helm",
			"k8s:app.kubernetes.io/name=backend",
			"k8s:app.kubernetes.io/part-of=shop",
			"k8s:app.kubernetes.io/version=v2",
			"k8s:app=backend",
			"k8s:helm.sh/chart=backend-v2",
			"k8s:io.cilium.k8s.namespace.labels.kubernetes.io/metadata.name=default",
			"k8s:io.cilium.k8s.namespace.labels.pod-security.kubernetes.io/audit=restricted",
			"k8s:io.cilium.k8s.namespace.labels.pod-security.kubernetes.io/enforce=baseline",
			"k8s:io.cilium.k8s.namespace.labels.pod-security.kubernetes.io/warn=restricted",
			"k8s:io.cilium.k8s.namespace.labels.team=shop",
			"k8s:io.cilium.k8s.policy.cluster=cluster-b",
			"k8s:io.cilium.k8s.policy.serviceaccount=backend",
			"k8s:io.kubernetes.pod.namespace=default",
			"k8s:sidecar.istio.io/inject=false",
			"k8s:tier=api",
			"k8s:track=canary",
			"k8s:version=v2",
		},
		Workloads: []*flowpb.Workload{{Name: "backend", Kind: "Deployment"}},
	},
	SourceService:      &flowpb.Service{Namespace: "default", Name: "frontend"},
	DestinationService: &flowpb.Service{Namespace: "default", Name: "backend"},
	SourceNames: []string{
		"frontend-0123456789abcdef0123456789abcdef01234.0123456789abcdef0123456789abcdef01234.shop.eu-west-1.compute.internal.example.com",
		"internal-shop-frontend-prod-0123456789abcdef0123456789abcdef012.0123456789abcdef0123456789abcdef0123.eu-west-1.elb.amazonaws.com",
		"shop-frontend-0123456789abcdef0123456789abcdef0123456.0123456789abcdef0123456789abcdef012345.execute-api.eu-west-1.amazonaws.com",
	},
	DestinationNames: []string{
		"backend-0123456789abcdef0123456789abcdef012345.0123456789abcdef0123456789abcdef01234.shop.eu-west-1.compute.internal.example.com",
		"internal-shop-backend-prod-0123456789abcdef0123456789abcdef0123.0123456789abcdef0123456789abcdef0123.eu-west-1.elb.amazonaws.com",
		"shop-backend-0123456789abcdef0123456789abcdef0123456.0123456789abcdef0123456789abcdef0123456.execute-api.eu-west-1.amazonaws.com",
	},
	Interface: &flowpb.NetworkInterface{Index: 5, Name: "eth0"},
	NodeName:  "cluster-a/ip-10-0-1-23.0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcd.0123456789abcde.eu-west-1.compute.internal",
	L7: &flowpb.Layer7{Record: &flowpb.Layer7_Http{Http: &flowpb.HTTP{
		Code:   200,
		Method: "GET",
		Url:    "http://backend.default.svc.cluster.local:8080/api/v1/shops/shop-0123/orders/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789a/items?include=items&fields=id,name,price&sort=-created&cursor=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0&limit=50",
		Headers: []*flowpb.HTTPHeader{
			{Key: "Accept", Value: "application/json"},
			{Key: "Accept-Encoding", Value: "gzip"},
			{Key: "Accept-Language", Value: "en-US"},
			{Key: "Authorization", Value: "HUBBLE_REDACTED"},
			{Key: "Cache-Control", Value: "no-cache"},
			{Key: "Connection", Value: "keep-alive"},
			{Key: "Content-Length", Value: "128"},
			{Key: "Content-Type", Value: "application/json"},
			{Key: "Cookie", Value: "HUBBLE_REDACTED"},
			{Key: "Origin", Value: "http://frontend.default.svc"},
			{Key: "User-Agent", Value: "Go-http-client/1.1"},
			{Key: "X-B3-Parentspanid", Value: "a3ce929d0e0e4736"},
			{Key: "X-B3-Sampled", Value: "1"},
			{Key: "X-B3-Spanid", Value: "00f067aa0ba902b7"},
			{Key: "X-B3-Traceid", Value: "4bf92f3577b34da6a3ce929d0e0e4736"},
			{Key: "X-Envoy-Attempt-Count", Value: "1"},
			{Key: "X-Envoy-Internal", Value: "true"},
			{Key: "X-Forwarded-For", Value: "fd12:3456:789a:bcde:f012:3456:789a:1023"},
			{Key: "X-Forwarded-Proto", Value: "http"},
			{Key: "X-Request-Id", Value: "6f1c2a9e-3b7d-4c8a-9e5f-0d1b2c3a4e5f"},
		},
	}}},
	TraceContext: &flowpb.TraceContext{Parent: &flowpb.TraceParent{TraceId: "4bf92f3577b34da6a3ce929d0e0e4736"}},
	IpTraceId:    &flowpb.IPTraceID{TraceId: 42},
	NodeLabels: []string{
		"alpha.eksctl.io/cluster-name=shop",
		"alpha.eksctl.io/nodegroup-name=workers",
		"beta.kubernetes.io/arch=amd64",
		"beta.kubernetes.io/instance-type=t3.medium",
		"beta.kubernetes.io/os=linux",
		"cost-center=shop-1234",
		"eks.amazonaws.com/capacityType=ON_DEMAND",
		"eks.amazonaws.com/nodegroup-image=ami-0abcdef1234567890",
		"eks.amazonaws.com/nodegroup=workers",
		"eks.amazonaws.com/sourceLaunchTemplateId=lt-0abcdef1234567890",
		"eks.amazonaws.com/sourceLaunchTemplateVersion=1",
		"environment=production",
		"failure-domain.beta.kubernetes.io/region=eu-west-1",
		"failure-domain.beta.kubernetes.io/zone=eu-west-1a",
		"k8s.io/cloud-provider-aws=d1e2f3a4b5c6",
		"karpenter.k8s.aws/ec2nodeclass=general",
		"karpenter.k8s.aws/instance-category=t",
		"karpenter.k8s.aws/instance-cpu=2",
		"karpenter.k8s.aws/instance-family=t3",
		"karpenter.k8s.aws/instance-generation=3",
		"karpenter.k8s.aws/instance-memory=4096",
		"karpenter.k8s.aws/instance-size=medium",
		"karpenter.sh/capacity-type=on-demand",
		"karpenter.sh/initialized=true",
		"karpenter.sh/nodepool=shop",
		"kubernetes.io/arch=amd64",
		"kubernetes.io/hostname=ip-10-0-1-23.eu-west-1.compute.internal",
		"kubernetes.io/os=linux",
		"node-role.kubernetes.io/worker=",
		"node.kubernetes.io/instance-type=t3.medium",
		"owner=platform",
		"team=shop",
		"topology.ebs.csi.aws.com/zone=eu-west-1a",
		"topology.k8s.aws/network-node-layer-1=nn-1a2b3c4d5e6f7a8b9",
		"topology.k8s.aws/network-node-layer-2=nn-2b3c4d5e6f7a8b9c0",
		"topology.k8s.aws/network-node-layer-3=nn-3c4d5e6f7a8b9c0d1",
		"topology.k8s.aws/zone-id=euw1-az1",
		"topology.kubernetes.io/region=eu-west-1",
		"topology.kubernetes.io/zone=eu-west-1a",
		"workload-type=general",
	},
}}

// costDNSEvent is costEvent with a DNS record instead of its HTTP one, for
// the dns_query case: a flow's Layer7 record is one or the other. Its query
// has dnsNameLength characters, the length the cost of the DNS query filter
// assumes.
var costDNSEvent = func() *v1.Event {
	flow := proto.Clone(costEvent.GetFlow()).(*flowpb.Flow)
	flow.L7 = &flowpb.Layer7{
		Record: &flowpb.Layer7_Dns{
			Dns: &flowpb.DNS{
				Query: "api-0123456789abcdef0123456789abcdef0123456.0123456789abcdef0123456789abcdef0123456.shop.eu-west-1.compute.internal.example.com.",
			},
		},
	}
	return &v1.Event{Event: flow}
}()

// TestCostEventLabels checks that costEvent has the number of labels the
// cost of the label filter assumes, so that the label cases measure the flow
// they are charged for.
func TestCostEventLabels(t *testing.T) {
	assert.Len(t, costEvent.GetFlow().GetSource().GetLabels(), endpointLabelCount, "source labels of costEvent")
	assert.Len(t, costEvent.GetFlow().GetDestination().GetLabels(), endpointLabelCount, "destination labels of costEvent")
	assert.Len(t, costEvent.GetFlow().GetNodeLabels(), nodeLabelCount, "node labels of costEvent")
}

// TestCostEventHTTPURL checks that costEvent's HTTP URL and its path have the
// lengths the costs of the HTTP URL and path filters assume, so that their
// cases measure the flow they are charged for.
func TestCostEventHTTPURL(t *testing.T) {
	httpURL := costEvent.GetFlow().GetL7().GetHttp().GetUrl()
	assert.Len(t, httpURL, httpURLLength, "length of costEvent's HTTP URL %q", httpURL)
	uri, err := url.ParseRequestURI(httpURL)
	require.NoError(t, err, "parsing costEvent's HTTP URL %q", httpURL)
	assert.Len(t, uri.Path, httpPathLength, "length of the path of costEvent's HTTP URL %q", uri.Path)
}

// TestCostEventNodeName checks that costEvent's node name has the length the
// cost of the node name filter assumes, with its cluster name, so that the
// node name case measures the flow it is charged for.
func TestCostEventNodeName(t *testing.T) {
	nodeName := costEvent.GetFlow().GetNodeName()
	assert.Contains(t, nodeName, "/", "costEvent's node name %q has a cluster name", nodeName)
	assert.Len(t, nodeName, nodeNameLength, "length of costEvent's node name %q", nodeName)
}

// TestCostEventDNSNames checks that costEvent's DNS names and costDNSEvent's
// query have the number and length the costs of the FQDN and DNS query
// filters assume, so that their cases measure the flows they are charged for.
func TestCostEventDNSNames(t *testing.T) {
	names := map[string][]string{
		"source names":      costEvent.GetFlow().GetSourceNames(),
		"destination names": costEvent.GetFlow().GetDestinationNames(),
	}
	for side, sideNames := range names {
		assert.Len(t, sideNames, fqdnCount, "%s of costEvent", side)
		for _, name := range sideNames {
			assert.Len(t, name, dnsNameLength, "length of %q, in the %s of costEvent", name, side)
		}
	}
	query := costDNSEvent.GetFlow().GetL7().GetDns().GetQuery()
	assert.Len(t, query, dnsNameLength, "length of costDNSEvent's query %q", query)
}

// TestCostEventHTTPHeaders checks that costEvent has the number of HTTP
// headers the cost of the HTTP header filter assumes, so that the http_header
// case measures the flow it is charged for.
func TestCostEventHTTPHeaders(t *testing.T) {
	assert.Len(t, costEvent.GetFlow().GetL7().GetHttp().GetHeaders(), httpHeaderCount, "HTTP headers of costEvent")
}

// measureCost enables TestFieldCostCategory and TestCostlyFieldCharge, which
// measure the cost of each FlowFilter field and take too long, and depend too
// much on the machine, to run by default.
var measureCost = flag.Bool("measure-cost", false, "measure the cost of each FlowFilter field in TestFieldCostCategory and TestCostlyFieldCharge")

// measureCostRuns is how many times TestFieldCostCategory and
// TestCostlyFieldCharge measure a field and the reference. More runs give a
// more stable ratio, and take longer.
var measureCostRuns = flag.Int("measure-cost-runs", 3, "how many times TestFieldCostCategory and TestCostlyFieldCharge measure each field and the reference")

// measureCostCommand returns the command that runs TestFieldCostCategory and
// TestCostlyFieldCharge for field only.
func measureCostCommand(field protoreflect.Name) string {
	return fmt.Sprintf("go test ./pkg/hubble/filters -run '^(TestFieldCostCategory|TestCostlyFieldCharge)$/^%s$' -measure-cost -v", field)
}

// costCategory says how the cost of evaluating a FlowFilter field compares
// with that of the reference field, verdict.
type costCategory int

const (
	// cheapCategory is a field whose entry costs no more than CheapCost(1):
	// its filter only compares each entry with a value of the flow, and it
	// charges CheapCost for its entries.
	cheapCategory costCategory = iota + 1
	// costlyCategory is a field whose entry costs more than CheapCost(1): its
	// filter does more than compare each entry with a value of the flow, and
	// it needs a cost of its own.
	costlyCategory
)

// referenceField is the FlowFilter field whose cost with one entry is the
// unit of the other fields' costs.
const referenceField protoreflect.Name = "verdict"

// fieldCostCase is the cost benchmark of one FlowFilter field.
type fieldCostCase struct {
	// field is the name of the FlowFilter field, the one set in noMatch and
	// match.
	field protoreflect.Name
	// event is the flow the case evaluates.
	event *v1.Event
	// match is a FlowFilter with the same field holding a single entry that
	// matches event, which shows that event reaches the comparison of the
	// field.
	match *flowpb.FlowFilter
	// noMatch is a FlowFilter with a single field holding a single entry that
	// doesn't match event. The benchmarks repeat that entry, so that every
	// entry is compared.
	noMatch *flowpb.FlowFilter
	// category is the cost category of the field, as measured by
	// TestFieldCostCategory.
	category costCategory
	// unmeasured marks a case whose field isn't measured yet: tests and
	// benchmarks skip it, and it only sets field.
	unmeasured bool
}

// name returns the name of the case's benchmark and test: its field.
func (c fieldCostCase) name() string {
	return string(c.field)
}

// setFields returns the fields set in m.
func setFields(m protoreflect.Message) []protoreflect.FieldDescriptor {
	var fields []protoreflect.FieldDescriptor
	m.Range(func(fd protoreflect.FieldDescriptor, _ protoreflect.Value) bool {
		fields = append(fields, fd)
		return true
	})
	return fields
}

// repeated returns a copy of ff whose only field, a list or a message such as
// experimental whose only field is a list, holds n copies of its first entry.
func repeated(ff *flowpb.FlowFilter, n int) *flowpb.FlowFilter {
	out := proto.Clone(ff).(*flowpb.FlowFilter)
	repeatEntries(out.ProtoReflect(), n)
	return out
}

// repeatEntries makes the only field set in m hold n copies of its first
// entry: a list, or the only field of a message, recursively.
func repeatEntries(m protoreflect.Message, n int) {
	fields := setFields(m)
	if len(fields) != 1 {
		panic("repeated needs a FlowFilter with a single field set")
	}
	field := fields[0]
	switch {
	case field.IsList():
		list := m.Mutable(field).List()
		entry := list.Get(0)
		list.Truncate(1)
		for list.Len() < n {
			list.Append(entry)
		}
	case field.Message() != nil:
		repeatEntries(m.Mutable(field).Message(), n)
	default:
		panic("repeated needs a list, or a message holding one")
	}
}

// fieldCostEntries are the number of entries benchmarked for each field.
var fieldCostEntries = []int{1, 10, 100}

// fieldCostCases has one case for each FlowFilter field.
var fieldCostCases = []fieldCostCase{
	{
		field:    "uuid",
		event:    costEvent,
		match:    &flowpb.FlowFilter{Uuid: []string{"8f2d1c3e-5b6a-4f7e-9d0c-1a2b3c4d5e6f"}},
		noMatch:  &flowpb.FlowFilter{Uuid: []string{"8f2d1c3e-5b6a-4f7e-9d0c-1a2b3c4d5e6X"}},
		category: cheapCategory,
	},
	// The IP cases hold prefixes rather than addresses: a prefix makes the
	// filter parse the flow's address, which costs more than comparing it.
	{
		field:    "source_ip",
		event:    costEvent,
		match:    &flowpb.FlowFilter{SourceIp: []string{"fd12:3456:789a:bcde::/64"}},
		noMatch:  &flowpb.FlowFilter{SourceIp: []string{"fd12:3456:789a:bcdf::/64"}},
		category: costlyCategory,
	},
	{
		field:    "source_ip_xlated",
		event:    costEvent,
		match:    &flowpb.FlowFilter{SourceIpXlated: []string{"fd12:3456:789a:bcde::/64"}},
		noMatch:  &flowpb.FlowFilter{SourceIpXlated: []string{"fd12:3456:789a:bcdf::/64"}},
		category: costlyCategory,
	},
	{
		field:    "destination_ip",
		event:    costEvent,
		match:    &flowpb.FlowFilter{DestinationIp: []string{"fd12:3456:789a:bcde::/64"}},
		noMatch:  &flowpb.FlowFilter{DestinationIp: []string{"fd12:3456:789a:bcdf::/64"}},
		category: costlyCategory,
	},
	{
		field:    "source_pod",
		event:    costEvent,
		match:    &flowpb.FlowFilter{SourcePod: []string{"default/frontend-7d9f8b6c5-x2k4p"}},
		noMatch:  &flowpb.FlowFilter{SourcePod: []string{"default/frontend-7d9f8b6c5-x2k4X"}},
		category: cheapCategory,
	},
	{
		field:    "destination_pod",
		event:    costEvent,
		match:    &flowpb.FlowFilter{DestinationPod: []string{"default/backend-5c8d7f9b4-q7m2n"}},
		noMatch:  &flowpb.FlowFilter{DestinationPod: []string{"default/backend-5c8d7f9b4-q7m2X"}},
		category: cheapCategory,
	},
	{
		field:    "source_service",
		event:    costEvent,
		match:    &flowpb.FlowFilter{SourceService: []string{"default/frontend"}},
		noMatch:  &flowpb.FlowFilter{SourceService: []string{"default/frontenX"}},
		category: cheapCategory,
	},
	{
		field:    "destination_service",
		event:    costEvent,
		match:    &flowpb.FlowFilter{DestinationService: []string{"default/backend"}},
		noMatch:  &flowpb.FlowFilter{DestinationService: []string{"default/backenX"}},
		category: cheapCategory,
	},
	// The label cases select costEvent's last label, so that the lookup of
	// their key scans every label of the flow before comparing the value.
	{
		field:    "source_label",
		event:    costEvent,
		match:    &flowpb.FlowFilter{SourceLabel: []string{"k8s:version=v1"}},
		noMatch:  &flowpb.FlowFilter{SourceLabel: []string{"k8s:version=v3"}},
		category: costlyCategory,
	},
	{
		field:    "destination_label",
		event:    costEvent,
		match:    &flowpb.FlowFilter{DestinationLabel: []string{"k8s:version=v2"}},
		noMatch:  &flowpb.FlowFilter{DestinationLabel: []string{"k8s:version=v3"}},
		category: costlyCategory,
	},
	{
		field:    "node_labels",
		event:    costEvent,
		match:    &flowpb.FlowFilter{NodeLabels: []string{"workload-type=general"}},
		noMatch:  &flowpb.FlowFilter{NodeLabels: []string{"workload-type=generaX"}},
		category: costlyCategory,
	},
	{
		field:    "source_workload",
		event:    costEvent,
		match:    &flowpb.FlowFilter{SourceWorkload: []*flowpb.Workload{{Name: "frontend", Kind: "Deployment"}}},
		noMatch:  &flowpb.FlowFilter{SourceWorkload: []*flowpb.Workload{{Name: "frontenX", Kind: "Deployment"}}},
		category: cheapCategory,
	},
	{
		field:    "destination_workload",
		event:    costEvent,
		match:    &flowpb.FlowFilter{DestinationWorkload: []*flowpb.Workload{{Name: "backend", Kind: "Deployment"}}},
		noMatch:  &flowpb.FlowFilter{DestinationWorkload: []*flowpb.Workload{{Name: "backenX", Kind: "Deployment"}}},
		category: cheapCategory,
	},
	{
		field:    "source_cluster_name",
		event:    costEvent,
		match:    &flowpb.FlowFilter{SourceClusterName: []string{"cluster-a"}},
		noMatch:  &flowpb.FlowFilter{SourceClusterName: []string{"cluster-X"}},
		category: cheapCategory,
	},
	{
		field:    "destination_cluster_name",
		event:    costEvent,
		match:    &flowpb.FlowFilter{DestinationClusterName: []string{"cluster-b"}},
		noMatch:  &flowpb.FlowFilter{DestinationClusterName: []string{"cluster-X"}},
		category: cheapCategory,
	},
	{
		field:    "traffic_direction",
		event:    costEvent,
		match:    &flowpb.FlowFilter{TrafficDirection: []flowpb.TrafficDirection{flowpb.TrafficDirection_EGRESS}},
		noMatch:  &flowpb.FlowFilter{TrafficDirection: []flowpb.TrafficDirection{flowpb.TrafficDirection_INGRESS}},
		category: cheapCategory,
	},
	{
		field:    "verdict",
		event:    costEvent,
		match:    &flowpb.FlowFilter{Verdict: []flowpb.Verdict{flowpb.Verdict_DROPPED}},
		noMatch:  &flowpb.FlowFilter{Verdict: []flowpb.Verdict{flowpb.Verdict_FORWARDED}},
		category: cheapCategory,
	},
	{
		field:    "drop_reason_desc",
		event:    costEvent,
		match:    &flowpb.FlowFilter{DropReasonDesc: []flowpb.DropReason{flowpb.DropReason_POLICY_DENIED}},
		noMatch:  &flowpb.FlowFilter{DropReasonDesc: []flowpb.DropReason{flowpb.DropReason_INVALID_SOURCE_IP}},
		category: cheapCategory,
	},
	{
		field:    "interface",
		event:    costEvent,
		match:    &flowpb.FlowFilter{Interface: []*flowpb.NetworkInterface{{Name: "eth0"}}},
		noMatch:  &flowpb.FlowFilter{Interface: []*flowpb.NetworkInterface{{Name: "ethX"}}},
		category: cheapCategory,
	},
	{
		field:    "event_type",
		event:    costEvent,
		match:    &flowpb.FlowFilter{EventType: []*flowpb.EventTypeFilter{{Type: 4, MatchSubType: true, SubType: 3}}},
		noMatch:  &flowpb.FlowFilter{EventType: []*flowpb.EventTypeFilter{{Type: 4, MatchSubType: true, SubType: 2}}},
		category: cheapCategory,
	},
	{
		field:    "http_status_code",
		event:    costEvent,
		match:    &flowpb.FlowFilter{HttpStatusCode: []string{"200"}},
		noMatch:  &flowpb.FlowFilter{HttpStatusCode: []string{"201"}},
		category: cheapCategory,
	},
	{
		field:    "protocol",
		event:    costEvent,
		match:    &flowpb.FlowFilter{Protocol: []string{"tcp"}},
		noMatch:  &flowpb.FlowFilter{Protocol: []string{"udp"}},
		category: cheapCategory,
	},
	{
		field:    "source_port",
		event:    costEvent,
		match:    &flowpb.FlowFilter{SourcePort: []string{"41234"}},
		noMatch:  &flowpb.FlowFilter{SourcePort: []string{"41235"}},
		category: cheapCategory,
	},
	{
		field:    "destination_port",
		event:    costEvent,
		match:    &flowpb.FlowFilter{DestinationPort: []string{"8080"}},
		noMatch:  &flowpb.FlowFilter{DestinationPort: []string{"8081"}},
		category: cheapCategory,
	},
	{
		field:    "reply",
		event:    costEvent,
		match:    &flowpb.FlowFilter{Reply: []bool{true}},
		noMatch:  &flowpb.FlowFilter{Reply: []bool{false}},
		category: cheapCategory,
	},
	{
		field:    "source_identity",
		event:    costEvent,
		match:    &flowpb.FlowFilter{SourceIdentity: []uint32{1234}},
		noMatch:  &flowpb.FlowFilter{SourceIdentity: []uint32{1235}},
		category: cheapCategory,
	},
	{
		field:    "destination_identity",
		event:    costEvent,
		match:    &flowpb.FlowFilter{DestinationIdentity: []uint32{5678}},
		noMatch:  &flowpb.FlowFilter{DestinationIdentity: []uint32{5679}},
		category: cheapCategory,
	},
	{
		field:    "http_method",
		event:    costEvent,
		match:    &flowpb.FlowFilter{HttpMethod: []string{"GET"}},
		noMatch:  &flowpb.FlowFilter{HttpMethod: []string{"GEX"}},
		category: cheapCategory,
	},
	{
		field:    "http_header",
		event:    costEvent,
		match:    &flowpb.FlowFilter{HttpHeader: []*flowpb.HTTPHeader{{Key: "X-Request-Id", Value: "6f1c2a9e-3b7d-4c8a-9e5f-0d1b2c3a4e5f"}}},
		noMatch:  &flowpb.FlowFilter{HttpHeader: []*flowpb.HTTPHeader{{Key: "X-Request-Id", Value: "6f1c2a9e-3b7d-4c8a-9e5f-0d1b2c3a4e5X"}}},
		category: costlyCategory,
	},
	{
		field:    "tcp_flags",
		event:    costEvent,
		match:    &flowpb.FlowFilter{TcpFlags: []*flowpb.TCPFlags{{SYN: true}}},
		noMatch:  &flowpb.FlowFilter{TcpFlags: []*flowpb.TCPFlags{{NS: true}}},
		category: cheapCategory,
	},
	{
		field:    "ip_version",
		event:    costEvent,
		match:    &flowpb.FlowFilter{IpVersion: []flowpb.IPVersion{flowpb.IPVersion_IPv6}},
		noMatch:  &flowpb.FlowFilter{IpVersion: []flowpb.IPVersion{flowpb.IPVersion_IPv4}},
		category: cheapCategory,
	},
	{
		field:    "trace_id",
		event:    costEvent,
		match:    &flowpb.FlowFilter{TraceId: []string{"4bf92f3577b34da6a3ce929d0e0e4736"}},
		noMatch:  &flowpb.FlowFilter{TraceId: []string{"4bf92f3577b34da6a3ce929d0e0e473X"}},
		category: cheapCategory,
	},
	{
		field:    "ip_trace_id",
		event:    costEvent,
		match:    &flowpb.FlowFilter{IpTraceId: []uint64{42}},
		noMatch:  &flowpb.FlowFilter{IpTraceId: []uint64{43}},
		category: cheapCategory,
	},
	{
		field:    "encrypted",
		event:    costEvent,
		match:    &flowpb.FlowFilter{Encrypted: []bool{true}},
		noMatch:  &flowpb.FlowFilter{Encrypted: []bool{false}},
		category: cheapCategory,
	},
	// The FQDN cases have a middle segment that the noMatch pattern's two
	// amazonaws.com names lack, so that its search scans the whole of them.
	{
		field:    "source_fqdn",
		event:    costEvent,
		match:    &flowpb.FlowFilter{SourceFqdn: []string{"*.eu-west-1.*.amazonaws.com"}},
		noMatch:  &flowpb.FlowFilter{SourceFqdn: []string{"*.eu-west-2.*.amazonaws.com"}},
		category: costlyCategory,
	},
	{
		field:    "destination_fqdn",
		event:    costEvent,
		match:    &flowpb.FlowFilter{DestinationFqdn: []string{"*.eu-west-1.*.amazonaws.com"}},
		noMatch:  &flowpb.FlowFilter{DestinationFqdn: []string{"*.eu-west-2.*.amazonaws.com"}},
		category: costlyCategory,
	},
	// The DNS query case has a regular expression that reads the whole query.
	{
		field:    "dns_query",
		event:    costDNSEvent,
		match:    &flowpb.FlowFilter{DnsQuery: []string{`.*\.example\.com\.$`}},
		noMatch:  &flowpb.FlowFilter{DnsQuery: []string{`.*\.example\.cox\.$`}},
		category: costlyCategory,
	},
	// The HTTP path and URL cases have a regular expression that reads the
	// whole path or URL.
	{
		field:    "http_path",
		event:    costEvent,
		match:    &flowpb.FlowFilter{HttpPath: []string{`.*/items$`}},
		noMatch:  &flowpb.FlowFilter{HttpPath: []string{`.*/itemX$`}},
		category: costlyCategory,
	},
	{
		field:    "http_url",
		event:    costEvent,
		match:    &flowpb.FlowFilter{HttpUrl: []string{`.*&limit=50$`}},
		noMatch:  &flowpb.FlowFilter{HttpUrl: []string{`.*&limit=5X$`}},
		category: costlyCategory,
	},
	// The node name case has a middle segment that the noMatch pattern's node
	// name lacks, so that its search scans the whole of it.
	{
		field:    "node_name",
		event:    costEvent,
		match:    &flowpb.FlowFilter{NodeName: []string{"cluster-a/*.eu-west-1.*.internal"}},
		noMatch:  &flowpb.FlowFilter{NodeName: []string{"cluster-a/*.eu-west-2.*.internal"}},
		category: costlyCategory,
	},
	// The CEL expression case has a comprehension over the source labels,
	// which compares every label with the noMatch expression's.
	{
		field:    "experimental",
		event:    costEvent,
		match:    &flowpb.FlowFilter{Experimental: &flowpb.FlowFilter_Experimental{CelExpression: []string{`_flow.source.labels.exists(l, l == "k8s:version=v1")`}}},
		noMatch:  &flowpb.FlowFilter{Experimental: &flowpb.FlowFilter_Experimental{CelExpression: []string{`_flow.source.labels.exists(l, l == "k8s:version=v3")`}}},
		category: costlyCategory,
	},
}

// TestFieldCostCasesCoverFlowFilterFields checks that every FlowFilter field
// has a case in fieldCostCases, so that a new field cannot be added without
// a corresponding case.
func TestFieldCostCasesCoverFlowFilterFields(t *testing.T) {
	allFlowFilterFields := (&flowpb.FlowFilter{}).ProtoReflect().Descriptor().Fields()
	require.NotZero(t, allFlowFilterFields.Len(), "FlowFilter has no fields")

	for i := range allFlowFilterFields.Len() {
		name := allFlowFilterFields.Get(i).Name()
		hasCase := slices.ContainsFunc(fieldCostCases, func(c fieldCostCase) bool { return c.field == name })
		// Use t.Errorf rather than an assert: this message guides contributors, and
		// an assert would bury it under its own error and values.
		if !hasCase {
			t.Errorf("FlowFilter field %q has no case in fieldCostCases. Add one in "+
				"pkg/hubble/filters/cost_benchmark_test.go, as the %q case: its event, costEvent unless the field needs another flow, "+
				"a match FlowFilter whose entry matches the event, and a noMatch FlowFilter whose entry doesn't. Then run %q to find its cost category",
				name, referenceField, measureCostCommand(name))
		}
	}
}

// TestFieldCostCasesCompareEveryEntry checks that each case measures what
// BenchmarkFieldCost claims: that its match FlowFilter matches its event, so
// the event reaches the field's comparison, and that its noMatch FlowFilter
// does not. The benchmark repeats that same entry, so none of the repeated
// entries match either, and every entry is compared.
func TestFieldCostCasesCompareEveryEntry(t *testing.T) {
	for _, c := range fieldCostCases {
		t.Run(c.name(), func(t *testing.T) {
			if c.unmeasured {
				t.Skip("not measured yet")
			}
			require.NotNil(t, c.event, "the event of the case")
			auxFilters := DefaultFilters(hivetest.Logger(t))

			match, err := buildFilter(t.Context(), c.match, unlimitedBudget(), auxFilters)
			require.NoError(t, err, "building the match FlowFilter")
			require.Len(t, match, 1, "filter functions built for the match FlowFilter")
			assert.True(t, match.MatchAll(c.event), "the match FlowFilter must match the event")

			noMatch, err := buildFilter(t.Context(), c.noMatch, unlimitedBudget(), auxFilters)
			require.NoError(t, err, "building the noMatch FlowFilter")
			require.Len(t, noMatch, 1, "filter functions built for the noMatch FlowFilter")
			assert.False(t, noMatch.MatchAll(c.event), "the noMatch FlowFilter must not match the event")

			// Use t.Errorf rather than an assert: this message guides contributors, and
			// an assert would bury it under its own error and values.
			if c.category == 0 {
				t.Errorf("%s has no cost category: run %q to find it", c.field, measureCostCommand(c.field))
			}
		})
	}
}

// TestFieldCostCategory measures each case with one entry against the
// reference field, and checks that its category matches the measurement. It
// only runs with -measure-cost, and tells what to do for each category. Select
// a field with -run, as in measureCostCommand, to measure only that field and
// the reference.
func TestFieldCostCategory(t *testing.T) {
	if !*measureCost {
		t.Skipf("measures costs, run for example %q", measureCostCommand("source_identity"))
	}
	reference := fieldCostCases[slices.IndexFunc(fieldCostCases, func(c fieldCostCase) bool { return c.field == referenceField })]

	for _, c := range fieldCostCases {
		t.Run(c.name(), func(t *testing.T) {
			if c.unmeasured {
				t.Skip("not measured yet")
			}
			// Measure noMatch, the worst case: a matching entry stops the
			// comparison, while a non-matching one compares every entry.
			referenceNs, fieldNs := measureFieldCost(t, c.event, reference.noMatch, c.noMatch)
			ratio := fieldNs / referenceNs

			measured := cheapCategory
			advice := "set its cost category in its case, category: cheapCategory, and charge it as VerdictFilter does: " +
				"b.Charge(CheapCost(len(entries)))"
			// A field is cheap only if CheapCost doesn't undercharge it.
			if ratio > float64(CheapCost(1)) {
				measured = costlyCategory
				advice = "its filter does more than compare each entry with a value of the flow: " +
					"set its cost category in its case, category: costlyCategory, give it a cost of its own that TestCostlyFieldCharge accepts, " +
					"and ask a reviewer to check it"
			}

			t.Logf("%s: %.1f ns, %s: %.1f ns, %.1f× %s", c.field, fieldNs, referenceField, referenceNs, ratio, referenceField)
			// Use t.Errorf rather than an assert: this message guides contributors, and
			// an assert would bury it under its own error and values.
			if c.category != measured {
				t.Errorf("%s costs %.1f× %s with one entry: %s", c.field, ratio, referenceField, advice)
			}
		})
	}
}

// measureFieldCost returns the time in nanoseconds of evaluating reference
// and ff against ev. It measures them alternately, measureCostRuns
// times each, so that a change in the machine's load affects both, and keeps
// the shortest time of each to reduce noise.
func measureFieldCost(t *testing.T, ev *v1.Event, reference, ff *flowpb.FlowFilter) (referenceNs, ffNs float64) {
	measure := func(ff *flowpb.FlowFilter) float64 {
		result := testing.Benchmark(func(b *testing.B) {
			runFilterBenchmark(b, ff, []*v1.Event{ev})
		})
		require.NotZero(t, result.N, "the benchmark of %v did not run", ff)
		return float64(result.T.Nanoseconds()) / float64(result.N)
	}
	require.Positive(t, *measureCostRuns, "-measure-cost-runs")

	// Keep the shortest time rather than the average: noise, such as another
	// process or a garbage collection, only ever adds time to a measurement,
	// so the shortest one is the closest to the cost of the code itself, while
	// a single slow run would shift an average.
	referenceNs, ffNs = math.Inf(1), math.Inf(1)
	for range *measureCostRuns {
		referenceNs = min(referenceNs, measure(reference))
		ffNs = min(ffNs, measure(ff))
	}
	return referenceNs, ffNs
}

// TestCostlyFieldCharge checks that each costly case charges at least its
// measured cost, in units of the reference field with one entry, for each
// number of entries in fieldCostEntries. Its measurements are those of
// BenchmarkFieldCost, compared with the reference as TestFieldCostCategory
// does. It only runs with -measure-cost: a cheap field charges CheapCost,
// which TestFieldCostCategory already checks with one entry.
func TestCostlyFieldCharge(t *testing.T) {
	if !*measureCost {
		t.Skipf("measures costs, run for example %q", measureCostCommand("source_ip"))
	}
	reference := fieldCostCases[slices.IndexFunc(fieldCostCases, func(c fieldCostCase) bool { return c.field == referenceField })]

	for _, c := range fieldCostCases {
		t.Run(c.name(), func(t *testing.T) {
			if c.unmeasured {
				t.Skip("not measured yet")
			}
			if c.category != costlyCategory {
				t.Skip("not a costly field")
			}
			auxFilters := DefaultFilters(hivetest.Logger(t))

			for _, n := range fieldCostEntries {
				ff := repeated(c.noMatch, n)
				// Build the filter for its charge to b: the measurement builds
				// its own.
				b := unlimitedBudget()
				_, err := buildFilter(t.Context(), ff, b, auxFilters)
				require.NoError(t, err, "building the FlowFilter with %d entries", n)

				referenceNs, fieldNs := measureFieldCost(t, c.event, reference.noMatch, ff)
				// A Cost unit is the time the reference takes with one entry,
				// so the ratio of the times is the measured cost, rounded up
				// to whole units as a charge is.
				measured := Cost(math.Ceil(fieldNs / referenceNs))

				t.Logf("%s with %d entries: charges %d, measured %d (%.1f ns, %s: %.1f ns)",
					c.field, n, b.spent, measured, fieldNs, referenceField, referenceNs)
				// Use t.Errorf rather than an assert: this message guides
				// contributors, and an assert would bury it under its own
				// error and values.
				if b.spent < measured {
					t.Errorf("%s charges %d for %d entries, less than its measured cost of %d: "+
						"raise its cost in its OnBuildFilter, and ask a reviewer to check it",
						c.field, b.spent, n, measured)
				}
			}
		})
	}
}

// TestFieldCostCasesChargeCheapCost checks that every measured case charges
// at least CheapCost for its number of entries, so that a cheap field cannot
// be added without a Budget.Charge call, and that it is not undercharged.
// This does not check a costly field's own cost against CheapCost, since a
// costly field may cost more, not less.
func TestFieldCostCasesChargeCheapCost(t *testing.T) {
	for _, c := range fieldCostCases {
		t.Run(c.name(), func(t *testing.T) {
			if c.unmeasured {
				t.Skip("not measured yet")
			}
			auxFilters := DefaultFilters(hivetest.Logger(t))

			for _, n := range []int{1, 10} {
				b := &Budget{limit: NoLimit}
				_, err := buildFilter(t.Context(), repeated(c.noMatch, n), b, auxFilters)
				require.NoError(t, err, "building the FlowFilter with %d entries", n)
				if b.spent < CheapCost(n) {
					mistake := "doesn't charge its cost"
					if b.spent > 0 {
						mistake = "doesn't charge for each of its entries"
					}
					// How to charge depends on the field's cost category.
					var advice string
					switch c.category {
					case cheapCategory:
						advice = "In its OnBuildFilter, call b.Charge(CheapCost(len(entries))) as VerdictFilter does"
					case costlyCategory:
						advice = "As a costly field, it needs a cost of its own, at least CheapCost of its entries: " +
							"charge it in its OnBuildFilter, and ask a reviewer to check it"
					default:
						advice = fmt.Sprintf("Find its cost category first, with %q, to know how to charge it",
							measureCostCommand(c.field))
					}
					// Use t.Errorf rather than an assert: this message guides
					// contributors, and an assert would bury it under its own
					// error and values.
					t.Errorf("%s charges %d for %d entries, less than CheapCost(%d) = %d: it %s. %s",
						c.field, b.spent, n, n, CheapCost(n), mistake, advice)
					return
				}
			}
		})
	}
}

// BenchmarkFieldCost measures the cost of evaluating each FlowFilter field
// against the event of its case, for each number of entries in fieldCostEntries. It
// complements TestFieldCostCategory, which only measures one entry: it shows
// how a field's cost grows with its entries, to design the cost of a costly
// field, and its results can be compared with benchstat, to measure a change
// to a filter's implementation.
func BenchmarkFieldCost(b *testing.B) {
	for _, c := range fieldCostCases {
		for _, n := range fieldCostEntries {
			b.Run(fmt.Sprintf("%s/entries=%d", c.name(), n), func(b *testing.B) {
				if c.unmeasured {
					b.Skip("not measured yet")
				}
				runFilterBenchmark(b, repeated(c.noMatch, n), []*v1.Event{c.event})
			})
		}
	}
}
