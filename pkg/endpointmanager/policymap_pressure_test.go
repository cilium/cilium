// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package endpointmanager

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cilium/cilium/pkg/endpoint"
	"github.com/cilium/cilium/pkg/maps/policymap"
)

func TestPolicyMapPressure(t *testing.T) {
	assert := assert.New(t)
	policyMapPressureMinInterval = 0
	p := newPolicyMapPressure(hivetest.Logger(t), nil, 0)
	p.gauge = &fakeGauge{}
	assert.Equal(float64(0), p.gauge.(*fakeGauge).Load())
	p.Update(endpoint.PolicyMapPressureEvent{
		EndpointID: 1,
		Value:      .5,
	})
	assertMetricEq := func(expected float64) {
		assert.Eventually(func() bool {
			return p.gauge.(*fakeGauge).Load() == expected
		}, time.Second, 1*time.Millisecond)
	}
	assertMetricEq(.5)
	p.Update(endpoint.PolicyMapPressureEvent{
		EndpointID: 2,
		Value:      1,
	})
	assertMetricEq(1)
	p.Remove(2)
	assertMetricEq(.5)
}

type fakeGauge struct {
	lastValue atomic.Value
}

func (f *fakeGauge) Set(value float64) {
	f.lastValue.Store(value)
}

func (f *fakeGauge) Load() float64 {
	v := f.lastValue.Load()
	if v == nil {
		return 0
	}
	return v.(float64)
}

func TestProvidePolicyMapPressureThreshold(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   float64
		want float64
	}{
		{name: "zero", in: 0, want: 0},
		{name: "default", in: defaultEndpointManagerConfig.BPFPolicyMapPressureMetricsThreshold, want: policymap.DefaultPolicyMapPressureMetricsThreshold},
		{name: "custom", in: 0.25, want: 0.25},
		{name: "negative falls back to default", in: -0.5, want: policymap.DefaultPolicyMapPressureMetricsThreshold},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := providePolicyMapPressureThreshold(EndpointManagerConfig{
				BPFPolicyMapPressureMetricsThreshold: tc.in,
			})
			require.NotNil(t, got)
			require.Equal(t, policymap.PressureMetricThreshold(tc.want), *got)
		})
	}
}
