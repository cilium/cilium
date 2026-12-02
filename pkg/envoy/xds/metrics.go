// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package xds

import (
	envoy_resource "github.com/envoyproxy/go-control-plane/pkg/resource/v3"

	"github.com/cilium/cilium/pkg/metrics"
	"github.com/cilium/cilium/pkg/metrics/metric"
)

const (
	subsystem         = "xds"
	typeURLLabel      = "type_url"
	statusLabel       = "status"
	statusACKValue    = "ack"
	statusNACKValue   = "nack"
	statusCancelValue = "cancel"
)

type Metrics interface {
	IncreaseNACK(string)
	IncreaseACK(string)
	IncreaseCancel(string)
}

var _ Metrics = (*XDSMetrics)(nil)

type XDSMetrics struct {
	// EventCount records xDS ACK/NACK messages and canceled caller completions.
	EventCount metric.Vec[metric.Counter]
}

func NewXDSMetric() *XDSMetrics {
	m := &XDSMetrics{
		EventCount: metric.NewCounterVec(metric.CounterOpts{
			Namespace: metrics.Namespace,
			Subsystem: subsystem,
			Name:      "events_count",
			Help:      "The number of xDS ACK/NACK messages and canceled caller completions",
		}, []string{typeURLLabel, statusLabel}),
	}
	// Export zero-valued series so a scrape can establish the baseline before the first event.
	for _, typeURL := range [...]string{
		envoy_resource.EndpointType,
		envoy_resource.ClusterType,
		envoy_resource.RouteType,
		envoy_resource.ListenerType,
		envoy_resource.SecretType,
		"type.googleapis.com/cilium.NetworkPolicy",
		"type.googleapis.com/cilium.NetworkPolicyHosts",
	} {
		for _, status := range [...]string{statusACKValue, statusNACKValue, statusCancelValue} {
			m.EventCount.WithLabelValues(typeURL, status)
		}
	}
	return m
}

func (x *XDSMetrics) IncreaseNACK(typeURL string) {
	x.EventCount.WithLabelValues(typeURL, statusNACKValue).Inc()
}

func (x *XDSMetrics) IncreaseACK(typeURL string) {
	x.EventCount.WithLabelValues(typeURL, statusACKValue).Inc()
}

func (x *XDSMetrics) IncreaseCancel(typeURL string) {
	x.EventCount.WithLabelValues(typeURL, statusCancelValue).Inc()
}
