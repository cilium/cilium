// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Hubble

package parser

import (
	"net/netip"
	"testing"
	"time"

	"github.com/cilium/hive/hivetest"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	flowpb "github.com/cilium/cilium/api/v1/flow"
	v1 "github.com/cilium/cilium/pkg/hubble/api/v1"
	observerTypes "github.com/cilium/cilium/pkg/hubble/observer/types"
	"github.com/cilium/cilium/pkg/hubble/parser/errors"
	"github.com/cilium/cilium/pkg/hubble/parser/options"
	"github.com/cilium/cilium/pkg/hubble/testutils"
	"github.com/cilium/cilium/pkg/identity"
	"github.com/cilium/cilium/pkg/labels"
	"github.com/cilium/cilium/pkg/monitor"
	"github.com/cilium/cilium/pkg/monitor/api"
	"github.com/cilium/cilium/pkg/proxy/accesslog"
)

func Test_InvalidPayloads(t *testing.T) {
	p, err := New(hivetest.Logger(t), nil, nil, nil, nil, nil, nil, nil, nil, nil)
	assert.NoError(t, err)

	_, err = p.Decode(nil)
	assert.Equal(t, err, errors.ErrEmptyData)

	_, err = p.Decode(&observerTypes.MonitorEvent{
		Payload: nil,
	})
	assert.Equal(t, err, errors.ErrEmptyData)

	_, err = p.Decode(&observerTypes.MonitorEvent{
		Payload: &observerTypes.PerfEvent{
			Data: []byte{100},
		},
	})
	assert.Equal(t, err, errors.NewErrInvalidType(100))

	_, err = p.Decode(&observerTypes.MonitorEvent{
		Payload: "not valid",
	})
	assert.Equal(t, err, errors.ErrUnknownEventType)
}

func Test_ParserDispatch(t *testing.T) {
	p, err := New(hivetest.Logger(t), &testutils.NoopEndpointGetter, nil, nil, nil, nil, nil, nil, nil, nil)
	assert.NoError(t, err)

	// Test L3/L4 record
	tn := monitor.TraceNotify{
		Type: byte(api.MessageTypeTrace),
	}
	data, err := testutils.CreateL3L4Payload(tn)
	assert.NoError(t, err)

	id := uuid.New()
	e, err := p.Decode(&observerTypes.MonitorEvent{
		UUID: id,
		Payload: &observerTypes.PerfEvent{
			Data: data,
		},
	})
	assert.NoError(t, err)
	assert.Equal(t, flowpb.FlowType_L3_L4, e.GetFlow().GetType())
	assert.Equal(t, id.String(), e.GetFlow().GetUuid())
	assert.Equal(t, &flowpb.Emitter{Name: v1.FlowEmitter, Version: v1.FlowEmitterVersion}, e.GetFlow().GetEmitter())

	// Test L7 dispatch
	node := "k8s1"
	e, err = p.Decode(&observerTypes.MonitorEvent{
		UUID:     id,
		NodeName: node,
		Payload: &observerTypes.AgentEvent{
			Type: api.MessageTypeAccessLog,
			Message: accesslog.LogRecord{
				Timestamp: "2006-01-02T15:04:05.999999999Z",
			},
		},
	})
	assert.NoError(t, err)
	assert.Equal(t, node, e.GetFlow().GetNodeName())
	assert.Equal(t, flowpb.FlowType_L7, e.GetFlow().GetType())
	assert.Equal(t, id.String(), e.GetFlow().GetUuid())
	assert.Equal(t, &flowpb.Emitter{Name: v1.FlowEmitter, Version: v1.FlowEmitterVersion}, e.GetFlow().GetEmitter())
}

func Test_EventType_RecordLost(t *testing.T) {
	p, err := New(hivetest.Logger(t), &testutils.NoopEndpointGetter, nil, nil, nil, nil, nil, nil, nil, nil)
	assert.NoError(t, err)

	ts := time.Now()
	ev, err := p.Decode(&observerTypes.MonitorEvent{
		Timestamp: ts,
		Payload: &observerTypes.LostEvent{
			Source:        observerTypes.LostEventSourcePerfRingBuffer,
			NumLostEvents: 1001,
			CPU:           3,
		},
	})
	assert.NoError(t, err)

	protoTimestamp := timestamppb.New(ts)
	assert.NoError(t, protoTimestamp.CheckValid())
	assert.Equal(t, &v1.Event{
		Timestamp: protoTimestamp,
		Event: &flowpb.LostEvent{
			NumEventsLost: 1001,
			Cpu:           &wrapperspb.Int32Value{Value: 3},
			Source:        flowpb.LostEventSource_PERF_EVENT_RING_BUFFER,
		},
	}, ev)
}

type fakeLocalNodeGetter struct {
	name   string
	labels []string
}

func (f fakeLocalNodeGetter) NodeInfo() (string, []string) {
	return f.name, f.labels
}

func Test_EnrichDirectionalNodeLabels(t *testing.T) {
	localLabels := []string{"topology.kubernetes.io/zone=zone-a"}
	remoteLabels := []string{"topology.kubernetes.io/zone=zone-b"}

	remoteCalls := 0
	nodeLabelsGetter := &testutils.FakeNodeLabelsGetter{
		OnGetNodeLabels: func(ip netip.Addr, clusterName string) []string {
			remoteCalls++
			if ip == netip.MustParseAddr("10.0.2.20") && clusterName == "default" {
				return remoteLabels
			}
			return nil
		},
	}

	p, err := New(
		hivetest.Logger(t),
		&testutils.NoopEndpointGetter,
		nil, nil, nil, nil, nil, nil,
		fakeLocalNodeGetter{name: "worker-a", labels: localLabels},
		nodeLabelsGetter,
	)
	require.NoError(t, err)

	t.Run("local pod to remote pod uses local fast-path and remote lookup", func(t *testing.T) {
		remoteCalls = 0
		flow := &flowpb.Flow{
			NodeLabels: localLabels,
			IP: &flowpb.IP{
				Source:      "10.0.1.10",
				Destination: "10.0.2.20",
			},
			Source: &flowpb.Endpoint{
				ID:          42,
				ClusterName: "default",
			},
			Destination: &flowpb.Endpoint{
				ID:          0,
				ClusterName: "default",
			},
		}
		p.enrichNodeLabels(flow)
		assert.Equal(t, localLabels, flow.GetSourceNodeLabels())
		assert.Equal(t, remoteLabels, flow.GetDestinationNodeLabels())
		assert.Equal(t, 1, remoteCalls, "local source endpoint should skip remote lookup")
	})

	t.Run("host to world sets only host side", func(t *testing.T) {
		remoteCalls = 0
		flow := &flowpb.Flow{
			NodeLabels: localLabels,
			IP: &flowpb.IP{
				Source:      "192.168.1.11",
				Destination: "8.8.8.8",
			},
			Source: &flowpb.Endpoint{
				Identity: uint32(identity.ReservedIdentityHost),
			},
			Destination: &flowpb.Endpoint{
				Identity: uint32(identity.ReservedIdentityWorld),
			},
		}
		p.enrichNodeLabels(flow)
		assert.Equal(t, localLabels, flow.GetSourceNodeLabels())
		assert.Nil(t, flow.GetDestinationNodeLabels())
		assert.Equal(t, 1, remoteCalls)
	})

	t.Run("L7 access log decode enriches directional node labels", func(t *testing.T) {
		ev, err := p.Decode(&observerTypes.MonitorEvent{
			UUID: uuid.New(),
			Payload: &observerTypes.AgentEvent{
				Type: api.MessageTypeAccessLog,
				Message: accesslog.LogRecord{
					Timestamp: "2006-01-02T15:04:05.999999999Z",
					SourceEndpoint: accesslog.EndpointInfo{
						ID:   42,
						IPv4: "10.0.1.10",
					},
					DestinationEndpoint: accesslog.EndpointInfo{
						IPv4:   "10.0.2.20",
						Labels: labels.NewLabelsFromModel([]string{"k8s:io.cilium.k8s.policy.cluster=default"}),
					},
				},
			},
		})
		require.NoError(t, err)
		assert.Equal(t, localLabels, ev.GetFlow().GetNodeLabels())
		assert.Equal(t, localLabels, ev.GetFlow().GetSourceNodeLabels())
		assert.Equal(t, remoteLabels, ev.GetFlow().GetDestinationNodeLabels())
	})

	t.Run("local pod skips remote lookup even when local node has no labels", func(t *testing.T) {
		remoteCalls = 0
		pEmptyLocal, err := New(
			hivetest.Logger(t),
			&testutils.NoopEndpointGetter,
			nil, nil, nil, nil, nil, nil,
			fakeLocalNodeGetter{name: "worker-a", labels: nil},
			nodeLabelsGetter,
		)
		require.NoError(t, err)

		flow := &flowpb.Flow{
			IP: &flowpb.IP{
				Source:      "10.0.1.10",
				Destination: "10.0.2.20",
			},
			Source: &flowpb.Endpoint{
				ID:          42,
				ClusterName: "default",
			},
			Destination: &flowpb.Endpoint{
				ID:          0,
				ClusterName: "default",
			},
		}
		pEmptyLocal.enrichNodeLabels(flow)
		assert.Nil(t, flow.GetSourceNodeLabels())
		assert.Equal(t, remoteLabels, flow.GetDestinationNodeLabels())
		assert.Equal(t, 1, remoteCalls, "local endpoint should not fall back to remote lookup when localNodeGetter is configured")
	})

	t.Run("WithEndpointNodeLabels(false) disables source and destination node labels", func(t *testing.T) {
		remoteCalls = 0
		pDisabled, err := New(
			hivetest.Logger(t),
			&testutils.NoopEndpointGetter,
			nil, nil, nil, nil, nil, nil,
			fakeLocalNodeGetter{name: "worker-a", labels: localLabels},
			nodeLabelsGetter,
			options.WithEndpointNodeLabels(false),
		)
		require.NoError(t, err)

		ev, err := pDisabled.Decode(&observerTypes.MonitorEvent{
			UUID: uuid.New(),
			Payload: &observerTypes.AgentEvent{
				Type: api.MessageTypeAccessLog,
				Message: accesslog.LogRecord{
					Timestamp: "2006-01-02T15:04:05.999999999Z",
					SourceEndpoint: accesslog.EndpointInfo{
						ID:   42,
						IPv4: "10.0.1.10",
					},
					DestinationEndpoint: accesslog.EndpointInfo{
						IPv4:   "10.0.2.20",
						Labels: labels.NewLabelsFromModel([]string{"k8s:io.cilium.k8s.policy.cluster=default"}),
					},
				},
			},
		})
		require.NoError(t, err)
		assert.Equal(t, localLabels, ev.GetFlow().GetNodeLabels())
		assert.Nil(t, ev.GetFlow().GetSourceNodeLabels())
		assert.Nil(t, ev.GetFlow().GetDestinationNodeLabels())
		assert.Zero(t, remoteCalls)
	})
}
