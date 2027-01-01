// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Hubble

// Copyright Authors of Cilium

package parser

import (
	"log/slog"
	"net/netip"

	"google.golang.org/protobuf/types/known/timestamppb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	pb "github.com/cilium/cilium/api/v1/flow"
	v1 "github.com/cilium/cilium/pkg/hubble/api/v1"
	observerTypes "github.com/cilium/cilium/pkg/hubble/observer/types"
	"github.com/cilium/cilium/pkg/hubble/parser/agent"
	"github.com/cilium/cilium/pkg/hubble/parser/debug"
	"github.com/cilium/cilium/pkg/hubble/parser/errors"
	"github.com/cilium/cilium/pkg/hubble/parser/options"
	"github.com/cilium/cilium/pkg/hubble/parser/seven"
	"github.com/cilium/cilium/pkg/hubble/parser/sock"
	"github.com/cilium/cilium/pkg/hubble/parser/threefour"
	resolverTypes "github.com/cilium/cilium/pkg/hubble/resolver/types"
	"github.com/cilium/cilium/pkg/identity"
	monitorAPI "github.com/cilium/cilium/pkg/monitor/api"
	"github.com/cilium/cilium/pkg/proxy/accesslog"
)

// Decoder is an interface for the parser.
// It decodes a monitor event into a hubble event.
type Decoder interface {
	// Decode transforms a monitor event into a hubble event.
	Decode(monitorEvent *observerTypes.MonitorEvent) (*v1.Event, error)
}

// Parser for all flows
type Parser struct {
	l34              *threefour.Parser
	l7               *seven.Parser
	dbg              *debug.Parser
	sock             *sock.Parser
	localNodeGetter  resolverTypes.LocalNodeGetter
	nodeLabelsGetter resolverTypes.NodeLabelsGetter
}

// New creates a new parser
func New(
	log *slog.Logger,
	endpointGetter resolverTypes.EndpointGetter,
	identityGetter resolverTypes.IdentityGetter,
	dnsGetter resolverTypes.DNSGetter,
	ipGetter resolverTypes.IPGetter,
	serviceGetter resolverTypes.ServiceGetter,
	linkGetter resolverTypes.LinkGetter,
	cgroupGetter resolverTypes.PodMetadataGetter,
	localNodeGetter resolverTypes.LocalNodeGetter,
	nodeLabelsGetter resolverTypes.NodeLabelsGetter,
	opts ...options.Option,
) (*Parser, error) {

	args := &options.Options{
		EnableEndpointNodeLabels: true,
	}
	for _, opt := range opts {
		opt(args)
	}
	if !args.EnableEndpointNodeLabels {
		nodeLabelsGetter = nil
	}

	l34, err := threefour.New(log, endpointGetter, dnsGetter, serviceGetter, linkGetter, opts...)
	if err != nil {
		return nil, err
	}

	l7, err := seven.New(log, dnsGetter, ipGetter, serviceGetter, endpointGetter, opts...)
	if err != nil {
		return nil, err
	}

	dbg, err := debug.New(log, endpointGetter, opts...)
	if err != nil {
		return nil, err
	}

	sock, err := sock.New(log, endpointGetter, dnsGetter, serviceGetter, cgroupGetter, opts...)
	if err != nil {
		return nil, err
	}

	return &Parser{
		l34:              l34,
		l7:               l7,
		dbg:              dbg,
		sock:             sock,
		localNodeGetter:  localNodeGetter,
		nodeLabelsGetter: nodeLabelsGetter,
	}, nil
}

func lostEventSourceToProto(source int) pb.LostEventSource {
	switch source {
	case observerTypes.LostEventSourcePerfRingBuffer:
		return pb.LostEventSource_PERF_EVENT_RING_BUFFER
	case observerTypes.LostEventSourceEventsQueue:
		return pb.LostEventSource_OBSERVER_EVENTS_QUEUE
	case observerTypes.LostEventSourceHubbleRingBuffer:
		return pb.LostEventSource_HUBBLE_RING_BUFFER
	default:
		return pb.LostEventSource_UNKNOWN_LOST_EVENT_SOURCE
	}
}

// Decode decodes a cilium monitor 'payload' and returns a v1.Event with
// the Event field populated.
func (p *Parser) Decode(monitorEvent *observerTypes.MonitorEvent) (*v1.Event, error) {
	if monitorEvent == nil {
		return nil, errors.ErrEmptyData
	}

	// TODO: Pool decoded flows instead of allocating new objects each time.
	ts := timestamppb.New(monitorEvent.Timestamp)
	ev := &v1.Event{
		Timestamp: ts,
	}

	switch payload := monitorEvent.Payload.(type) {
	case *observerTypes.PerfEvent:
		if len(payload.Data) == 0 {
			return nil, errors.ErrEmptyData
		}

		flow := &pb.Flow{
			Emitter: &pb.Emitter{
				Name:    v1.FlowEmitter,
				Version: v1.FlowEmitterVersion,
			},
			Uuid: monitorEvent.UUID.String(),
		}
		switch payload.Data[0] {
		case monitorAPI.MessageTypeDebug:
			// Debug and TraceSock are both perf ring buffer events without any
			// associated captured network packet header, so we treat them
			// separately
			dbg, err := p.dbg.Decode(payload.Data, payload.CPU)
			if err != nil {
				return nil, err
			}
			ev.Event = dbg
			return ev, nil
		case monitorAPI.MessageTypeTraceSock:
			if err := p.sock.Decode(payload.Data, flow); err != nil {
				return nil, err
			}
		default:
			if err := p.l34.Decode(payload.Data, flow); err != nil {
				return nil, err
			}
		}
		// FIXME: Time and NodeName are now part of GetFlowsResponse. We
		// populate these fields for compatibility with old clients.
		flow.Time = ts
		flow.NodeName = monitorEvent.NodeName
		if p.localNodeGetter != nil {
			flow.NodeName, flow.NodeLabels = p.localNodeGetter.NodeInfo()
		}
		p.enrichNodeLabels(flow)
		ev.Event = flow
		return ev, nil
	case *observerTypes.AgentEvent:
		switch payload.Type {
		case monitorAPI.MessageTypeAccessLog:
			flow := &pb.Flow{
				Emitter: &pb.Emitter{
					Name:    v1.FlowEmitter,
					Version: v1.FlowEmitterVersion,
				},
				Uuid: monitorEvent.UUID.String(),
			}
			logrecord, ok := payload.Message.(accesslog.LogRecord)
			if !ok {
				return nil, errors.ErrInvalidAgentMessageType
			}
			if err := p.l7.Decode(&logrecord, flow); err != nil {
				return nil, err
			}
			// FIXME: Time and NodeName are now part of GetFlowsResponse. We
			// populate these fields for compatibility with old clients.
			flow.Time = ts
			flow.NodeName = monitorEvent.NodeName
			if p.localNodeGetter != nil {
				flow.NodeName, flow.NodeLabels = p.localNodeGetter.NodeInfo()
			}
			p.enrichNodeLabels(flow)
			ev.Event = flow
			return ev, nil
		case monitorAPI.MessageTypeAgent:
			agentNotifyMessage, ok := payload.Message.(monitorAPI.AgentNotifyMessage)
			if !ok {
				return nil, errors.ErrInvalidAgentMessageType
			}
			ev.Event = agent.NotifyMessageToProto(agentNotifyMessage)
			return ev, nil
		default:
			return nil, errors.ErrUnknownEventType
		}
	case *observerTypes.LostEvent:
		lostEvent := &pb.LostEvent{
			Source:        lostEventSourceToProto(payload.Source),
			NumEventsLost: payload.NumLostEvents,
			Cpu: &wrapperspb.Int32Value{
				Value: int32(payload.CPU),
			},
		}
		if !payload.First.IsZero() {
			lostEvent.First = timestamppb.New(payload.First)
		}
		if !payload.Last.IsZero() {
			lostEvent.Last = timestamppb.New(payload.Last)
		}
		ev.Event = lostEvent
		return ev, nil
	case nil:
		return ev, errors.ErrEmptyData
	default:
		return nil, errors.ErrUnknownEventType
	}
}

func (p *Parser) enrichNodeLabels(flow *pb.Flow) {
	if flow == nil || p.nodeLabelsGetter == nil {
		return
	}
	ip := flow.GetIP()
	flow.SourceNodeLabels = p.resolveEndpointNodeLabels(ip.GetSource(), flow.GetSource(), flow.NodeLabels)
	flow.DestinationNodeLabels = p.resolveEndpointNodeLabels(ip.GetDestination(), flow.GetDestination(), flow.NodeLabels)
}

func (p *Parser) resolveEndpointNodeLabels(rawIP string, ep *pb.Endpoint, localNodeLabels []string) []string {
	if ep != nil && (ep.GetID() != 0 || identity.NumericIdentity(ep.GetIdentity()) == identity.ReservedIdentityHost) {
		if p.localNodeGetter != nil || len(localNodeLabels) > 0 {
			return localNodeLabels
		}
	}
	if rawIP == "" {
		return nil
	}
	addr, err := netip.ParseAddr(rawIP)
	if err != nil {
		return nil
	}
	return p.nodeLabelsGetter.GetNodeLabels(addr, ep.GetClusterName())
}
