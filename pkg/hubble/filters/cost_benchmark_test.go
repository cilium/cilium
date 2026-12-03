// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Hubble

package filters

import (
	"fmt"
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

// costEvent is the flow every field cost benchmark evaluates. It sets every
// attribute that a FlowFilter field compares, so that no filter returns early
// on a missing attribute. Its lists have typical sizes, as the cost of some
// fields grows with them: 10 labels per endpoint, 15 node labels, 1 workload
// per endpoint and 10 HTTP headers. Labels and HTTP headers are sorted, and
// HTTP header keys are in canonical form, as in flows decoded by Hubble.
var costEvent = &v1.Event{Event: &flowpb.Flow{
	Uuid:             "8f2d1c3e-5b6a-4f7e-9d0c-1a2b3c4d5e6f",
	Verdict:          flowpb.Verdict_DROPPED,
	DropReasonDesc:   flowpb.DropReason_POLICY_DENIED,
	TrafficDirection: flowpb.TrafficDirection_EGRESS,
	IsReply:          wrapperspb.Bool(true),
	EventType:        &flowpb.CiliumEventType{Type: 4, SubType: 3},
	IP: &flowpb.IP{
		Source:       "10.0.1.23",
		Destination:  "10.0.2.45",
		SourceXlated: "192.168.0.7",
		IpVersion:    flowpb.IPVersion_IPv4,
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
			"k8s:app.kubernetes.io/name=frontend",
			"k8s:app.kubernetes.io/part-of=shop",
			"k8s:app=frontend",
			"k8s:io.cilium.k8s.namespace.labels.kubernetes.io/metadata.name=default",
			"k8s:io.cilium.k8s.policy.cluster=cluster-a",
			"k8s:io.cilium.k8s.policy.serviceaccount=frontend",
			"k8s:io.kubernetes.pod.namespace=default",
			"k8s:pod-template-hash=7d9f8b6c5",
			"k8s:tier=web",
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
			"k8s:app.kubernetes.io/name=backend",
			"k8s:app.kubernetes.io/part-of=shop",
			"k8s:app=backend",
			"k8s:io.cilium.k8s.namespace.labels.kubernetes.io/metadata.name=default",
			"k8s:io.cilium.k8s.policy.cluster=cluster-b",
			"k8s:io.cilium.k8s.policy.serviceaccount=backend",
			"k8s:io.kubernetes.pod.namespace=default",
			"k8s:pod-template-hash=5c8d7f9b4",
			"k8s:tier=api",
			"k8s:version=v2",
		},
		Workloads: []*flowpb.Workload{{Name: "backend", Kind: "Deployment"}},
	},
	SourceService:      &flowpb.Service{Namespace: "default", Name: "frontend"},
	DestinationService: &flowpb.Service{Namespace: "default", Name: "backend"},
	Interface:          &flowpb.NetworkInterface{Index: 5, Name: "eth0"},
	L7: &flowpb.Layer7{Record: &flowpb.Layer7_Http{Http: &flowpb.HTTP{
		Code:   200,
		Method: "GET",
		Headers: []*flowpb.HTTPHeader{
			{Key: "Accept", Value: "application/json"},
			{Key: "Accept-Encoding", Value: "gzip"},
			{Key: "Connection", Value: "keep-alive"},
			{Key: "Content-Length", Value: "128"},
			{Key: "Content-Type", Value: "application/json"},
			{Key: "User-Agent", Value: "Go-http-client/1.1"},
			{Key: "X-B3-Traceid", Value: "4bf92f3577b34da6a3ce929d0e0e4736"},
			{Key: "X-Forwarded-For", Value: "10.0.1.23"},
			{Key: "X-Forwarded-Proto", Value: "http"},
			{Key: "X-Request-Id", Value: "6f1c2a9e-3b7d-4c8a-9e5f-0d1b2c3a4e5f"},
		},
	}}},
	TraceContext: &flowpb.TraceContext{Parent: &flowpb.TraceParent{TraceId: "4bf92f3577b34da6a3ce929d0e0e4736"}},
	IpTraceId:    &flowpb.IPTraceID{TraceId: 42},
	NodeLabels: []string{
		"beta.kubernetes.io/arch=amd64",
		"beta.kubernetes.io/instance-type=m5.xlarge",
		"beta.kubernetes.io/os=linux",
		"failure-domain.beta.kubernetes.io/region=eu-west-1",
		"failure-domain.beta.kubernetes.io/zone=eu-west-1a",
		"k8s.io/cloud-provider-aws=d1e2f3a4b5c6",
		"kubernetes.io/arch=amd64",
		"kubernetes.io/hostname=ip-10-0-1-23.eu-west-1.compute.internal",
		"kubernetes.io/os=linux",
		"node.kubernetes.io/instance-type=m5.xlarge",
		"node-role.kubernetes.io/worker=",
		"topology.ebs.csi.aws.com/zone=eu-west-1a",
		"topology.k8s.aws/zone-id=euw1-az1",
		"topology.kubernetes.io/region=eu-west-1",
		"topology.kubernetes.io/zone=eu-west-1a",
	},
}}

// fieldCostCase is the cost benchmark of one FlowFilter field.
type fieldCostCase struct {
	// field is the name of the FlowFilter field, the one set in noMatch and
	// match.
	field protoreflect.Name
	// match is a FlowFilter with the same field holding a single entry that
	// matches costEvent, which shows that costEvent reaches the comparison of
	// the field.
	match *flowpb.FlowFilter
	// noMatch is a FlowFilter with a single field holding a single entry that
	// doesn't match costEvent. The benchmarks repeat that entry, so that every
	// entry is compared.
	noMatch *flowpb.FlowFilter
	// unmeasured marks a case whose field isn't measured yet: tests and
	// benchmarks skip it, and it only sets field.
	unmeasured bool
}

// name returns the name of the case's benchmark and test: its field.
func (c fieldCostCase) name() string {
	return string(c.field)
}

// setFields returns the fields set in ff.
func setFields(ff *flowpb.FlowFilter) []protoreflect.FieldDescriptor {
	var fields []protoreflect.FieldDescriptor
	ff.ProtoReflect().Range(func(fd protoreflect.FieldDescriptor, _ protoreflect.Value) bool {
		fields = append(fields, fd)
		return true
	})
	return fields
}

// repeated returns a copy of ff whose only field, a list, holds n copies of
// its first entry.
func repeated(ff *flowpb.FlowFilter, n int) *flowpb.FlowFilter {
	out := proto.Clone(ff).(*flowpb.FlowFilter)
	fields := setFields(out)
	if len(fields) != 1 || !fields[0].IsList() {
		panic("repeated needs a FlowFilter with a single list field set")
	}
	list := out.ProtoReflect().Mutable(fields[0]).List()
	entry := list.Get(0)
	list.Truncate(1)
	for list.Len() < n {
		list.Append(entry)
	}
	return out
}

// fieldCostEntries are the number of entries benchmarked for each field.
var fieldCostEntries = []int{1, 10, 100}

// fieldCostCases has one case for each FlowFilter field.
var fieldCostCases = []fieldCostCase{
	{field: "uuid", unmeasured: true},
	{field: "source_ip", unmeasured: true},
	{field: "source_ip_xlated", unmeasured: true},
	{field: "destination_ip", unmeasured: true},
	{field: "source_pod", unmeasured: true},
	{field: "destination_pod", unmeasured: true},
	{field: "source_service", unmeasured: true},
	{field: "destination_service", unmeasured: true},
	{field: "source_label", unmeasured: true},
	{field: "destination_label", unmeasured: true},
	{field: "node_labels", unmeasured: true},
	{field: "source_workload", unmeasured: true},
	{field: "destination_workload", unmeasured: true},
	{field: "source_cluster_name", unmeasured: true},
	{field: "destination_cluster_name", unmeasured: true},
	{field: "traffic_direction", unmeasured: true},
	{
		field:   "verdict",
		match:   &flowpb.FlowFilter{Verdict: []flowpb.Verdict{flowpb.Verdict_DROPPED}},
		noMatch: &flowpb.FlowFilter{Verdict: []flowpb.Verdict{flowpb.Verdict_FORWARDED}},
	},
	{field: "drop_reason_desc", unmeasured: true},
	{field: "interface", unmeasured: true},
	{field: "event_type", unmeasured: true},
	{field: "http_status_code", unmeasured: true},
	{field: "protocol", unmeasured: true},
	{field: "source_port", unmeasured: true},
	{field: "destination_port", unmeasured: true},
	{field: "reply", unmeasured: true},
	{field: "source_identity", unmeasured: true},
	{field: "destination_identity", unmeasured: true},
	{field: "http_method", unmeasured: true},
	{field: "http_header", unmeasured: true},
	{field: "tcp_flags", unmeasured: true},
	{field: "ip_version", unmeasured: true},
	{field: "trace_id", unmeasured: true},
	{field: "ip_trace_id", unmeasured: true},
	{field: "encrypted", unmeasured: true},
	{field: "source_fqdn", unmeasured: true},
	{field: "destination_fqdn", unmeasured: true},
	{field: "dns_query", unmeasured: true},
	{field: "http_path", unmeasured: true},
	{field: "http_url", unmeasured: true},
	{field: "node_name", unmeasured: true},
	{field: "experimental", unmeasured: true},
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
		assert.True(t, hasCase, "FlowFilter field %q has no case in fieldCostCases", name)
	}
}

// TestFieldCostCasesCompareEveryEntry checks that each case measures what
// BenchmarkFieldCost claims: that its match FlowFilter matches costEvent, so
// costEvent reaches the field's comparison, and that its noMatch FlowFilter
// does not. The benchmark repeats that same entry, so none of the repeated
// entries match either, and every entry is compared.
func TestFieldCostCasesCompareEveryEntry(t *testing.T) {
	for _, c := range fieldCostCases {
		t.Run(c.name(), func(t *testing.T) {
			if c.unmeasured {
				t.Skip("not measured yet")
			}
			auxFilters := DefaultFilters(hivetest.Logger(t))

			match, err := buildFilter(t.Context(), c.match, unlimitedBudget(), auxFilters)
			require.NoError(t, err, "building the match FlowFilter")
			require.Len(t, match, 1, "filter functions built for the match FlowFilter")
			assert.True(t, match.MatchAll(costEvent), "the match FlowFilter must match costEvent")

			noMatch, err := buildFilter(t.Context(), c.noMatch, unlimitedBudget(), auxFilters)
			require.NoError(t, err, "building the noMatch FlowFilter")
			require.Len(t, noMatch, 1, "filter functions built for the noMatch FlowFilter")
			assert.False(t, noMatch.MatchAll(costEvent), "the noMatch FlowFilter must not match costEvent")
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
				assert.GreaterOrEqual(t, b.spent, CheapCost(n), "cost charged for %d entries", n)
			}
		})
	}
}

// BenchmarkFieldCost measures the cost of evaluating each FlowFilter field
// against costEvent, for each number of entries in fieldCostEntries. It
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
				runFilterBenchmark(b, repeated(c.noMatch, n), []*v1.Event{costEvent})
			})
		}
	}
}
