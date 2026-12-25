// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Hubble

package dns

import (
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/wrapperspb"

	pb "github.com/cilium/cilium/api/v1/flow"
	"github.com/cilium/cilium/pkg/hubble/metrics/api"
)

// nineContextLabelsConfig matches the reporter config that triggered duplicate
// label names and a startup panic when query is enabled (issue #50975).
func nineContextLabelsConfig() *api.MetricConfig {
	return &api.MetricConfig{
		ContextOptionConfigs: []*api.ContextOptionConfig{
			{Name: "query"},
			{
				Name:   "sourceContext",
				Values: []string{"workload-name", "reserved-identity"},
			},
			{
				Name:   "destinationContext",
				Values: []string{"workload-name", "reserved-identity"},
			},
			{
				Name: "labelsContext",
				Values: []string{
					"source_ip",
					"source_namespace",
					"source_workload",
					"destination_ip",
					"destination_namespace",
					"destination_workload",
					"traffic_direction",
				},
			},
		},
	}
}

// fiveContextLabelsConfig matches the reporter config where responses used a
// type label instead of rcode (issue #50975).
func fiveContextLabelsConfig() *api.MetricConfig {
	return &api.MetricConfig{
		ContextOptionConfigs: []*api.ContextOptionConfig{
			{
				Name:   "sourceContext",
				Values: []string{"pod"},
			},
			{
				Name:   "destinationContext",
				Values: []string{"pod"},
			},
			{
				Name: "labelsContext",
				Values: []string{
					"source_namespace",
					"destination_namespace",
					"traffic_direction",
				},
			},
		},
	}
}

func labelNamesForMetric(t *testing.T, registry *prometheus.Registry, metricFamily string) []string {
	t.Helper()

	mfs, err := registry.Gather()
	require.NoError(t, err)
	for _, mf := range mfs {
		if mf.GetName() != metricFamily || len(mf.GetMetric()) == 0 {
			continue
		}
		names := make([]string, 0, len(mf.GetMetric()[0].GetLabel()))
		for _, lp := range mf.GetMetric()[0].GetLabel() {
			names = append(names, lp.GetName())
		}
		return names
	}
	t.Fatalf("metric family %q not found or has no samples", metricFamily)
	return nil
}

func TestDNSHandlerInitManyContextLabelsWithQuery(t *testing.T) {
	registry := prometheus.NewRegistry()
	handler := &dnsHandler{}

	require.NotPanics(t, func() {
		require.NoError(t, handler.Init(registry, nineContextLabelsConfig()))
	})

	names := handler.context.GetLabelNames()
	require.Len(t, names, 9)

	// Ensure query appears only once on query/response metrics.
	queryLabels := make([]string, 0, len(names)+4)
	queryLabels = append(queryLabels, names...)
	queryLabels = append(queryLabels, "rcode", "qtypes", "ips_returned", "query")
	handler.queries.WithLabelValues(makeLabelValues(t, len(queryLabels))...)

	metricNames := labelNamesForMetric(t, registry, "hubble_dns_queries_total")
	assert.ElementsMatch(t, queryLabels, metricNames)
}

func TestDNSHandlerResponsesMetricUsesRcodeLabel(t *testing.T) {
	registry := prometheus.NewRegistry()
	handler := &dnsHandler{}
	require.NoError(t, handler.Init(registry, fiveContextLabelsConfig()))

	flow := &pb.Flow{
		IsReply: wrapperspb.Bool(true),
		Source: &pb.Endpoint{
			Namespace: "kube-system",
			PodName:   "coredns-abc",
		},
		Destination: &pb.Endpoint{
			Namespace: "default",
			PodName:   "client",
		},
		TrafficDirection: pb.TrafficDirection_EGRESS,
		L7: &pb.Layer7{
			Record: &pb.Layer7_Dns{
				Dns: &pb.DNS{
					Query:   "kubernetes.default.svc.cluster.local.",
					Qtypes:  []string{"A"},
					Rcode:   0,
					Rrtypes: []string{"A"},
					Ips:     []string{"10.96.0.1"},
				},
			},
		},
	}
	require.NoError(t, handler.ProcessFlow(t.Context(), flow))

	metricNames := labelNamesForMetric(t, registry, "hubble_dns_responses_total")
	require.Contains(t, metricNames, "rcode")
	assert.NotContains(t, metricNames, "type")

	mfs, err := registry.Gather()
	require.NoError(t, err)
	for _, mf := range mfs {
		if mf.GetName() != "hubble_dns_responses_total" {
			continue
		}
		require.Len(t, mf.GetMetric(), 1)
		for _, lp := range mf.GetMetric()[0].GetLabel() {
			if lp.GetName() == "rcode" {
				assert.Equal(t, "No Error", lp.GetValue())
				return
			}
		}
		t.Fatal("rcode label missing on hubble_dns_responses_total")
	}
}

func makeLabelValues(t *testing.T, n int) []string {
	t.Helper()
	values := make([]string, n)
	for i := range values {
		values[i] = "v"
	}
	return values
}
