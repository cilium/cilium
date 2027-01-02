// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Hubble

package dns

import (
	"fmt"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/wrapperspb"

	pb "github.com/cilium/cilium/api/v1/flow"
	"github.com/cilium/cilium/pkg/hubble/metrics/api"
)

// The label names are built on top of the context labels, so check them for any
// number of labelsContext values.
func TestDNSHandler_Labels(t *testing.T) {
	contextLabels := []string{
		"source_ip", "source_pod", "source_namespace", "source_workload", "source_workload_kind", "source_app",
		"destination_ip", "destination_pod", "destination_namespace", "destination_workload", "destination_workload_kind", "destination_app",
		"traffic_direction",
	}
	request := &pb.Flow{
		L7: &pb.Layer7{Record: &pb.Layer7_Dns{Dns: &pb.DNS{
			Query:  "cilium.io.",
			Qtypes: []string{"A"},
		}}},
	}
	response := &pb.Flow{
		IsReply: wrapperspb.Bool(true),
		L7: &pb.Layer7{Record: &pb.Layer7_Dns{Dns: &pb.DNS{
			Query:   "cilium.io.",
			Qtypes:  []string{"A"},
			Rrtypes: []string{"A"},
			Ips:     []string{"192.0.2.1"},
		}}},
	}

	for n := range len(contextLabels) + 1 {
		for _, query := range []bool{false, true} {
			t.Run(fmt.Sprintf("context labels=%d query=%t", n, query), func(t *testing.T) {
				want := map[string]map[string]string{
					"hubble_dns_queries_total":        {"rcode": "", "qtypes": "A", "ips_returned": "0"},
					"hubble_dns_responses_total":      {"rcode": "No Error", "qtypes": "A", "ips_returned": "1"},
					"hubble_dns_response_types_total": {"type": "A", "qtypes": "A"},
				}
				cfg := &api.MetricConfig{
					ContextOptionConfigs: []*api.ContextOptionConfig{
						{Name: "labelsContext", Values: contextLabels[:n]},
					},
				}
				if query {
					cfg.ContextOptionConfigs = append(cfg.ContextOptionConfigs, &api.ContextOptionConfig{Name: "query"})
					for _, labels := range want {
						labels["query"] = "cilium.io."
					}
				}

				registry := prometheus.NewPedanticRegistry()
				h := &dnsHandler{}
				require.NoError(t, h.Init(registry, cfg))
				require.NoError(t, h.ProcessFlow(t.Context(), request))
				require.NoError(t, h.ProcessFlow(t.Context(), response))

				families, err := registry.Gather()
				require.NoError(t, err)
				got := make(map[string]map[string]string)
				for _, family := range families {
					require.Len(t, family.GetMetric(), 1)
					labels := make(map[string]string)
					for _, label := range family.GetMetric()[0].GetLabel() {
						labels[label.GetName()] = label.GetValue()
					}
					for _, name := range contextLabels[:n] {
						require.Contains(t, labels, name)
						delete(labels, name)
					}
					got[family.GetName()] = labels
				}
				require.Equal(t, want, got)
			})
		}
	}
}
