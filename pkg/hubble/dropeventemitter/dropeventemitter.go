// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package dropeventemitter

import (
	"context"
	"log/slog"
	"slices"
	"strconv"
	"strings"

	v1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	typedv1 "k8s.io/client-go/kubernetes/typed/core/v1"
	"k8s.io/client-go/tools/record"

	flowpb "github.com/cilium/cilium/api/v1/flow"
	"github.com/cilium/cilium/api/v1/models"
	"github.com/cilium/cilium/pkg/container/set"
	"github.com/cilium/cilium/pkg/endpoint"
	"github.com/cilium/cilium/pkg/identity"
	"github.com/cilium/cilium/pkg/k8s/apis/cilium.io/utils"
	client "github.com/cilium/cilium/pkg/k8s/client"
	slimv1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/api/core/v1"
	metaslimv1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
	slimscheme "github.com/cilium/cilium/pkg/k8s/slim/k8s/client/clientset/versioned/scheme"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/rate"
	"github.com/cilium/cilium/pkg/time"
)

type endpointsLookup interface {
	LookupCiliumID(id uint16) *endpoint.Endpoint
}

type endpointInterface interface {
	GetRealizedL4PolicyRuleOriginModel() (policy *models.L4Policy, policyRevision uint64, err error)
}

type dropEventEmitter struct {
	broadcaster     record.EventBroadcaster
	recorder        record.EventRecorder
	showPolicies    bool
	rateLimiter     *rate.Limiter
	reasons         []flowpb.DropReason
	endpointsLookup endpointsLookup
}

func new(log *slog.Logger, interval time.Duration, reasons []string, showPolicies bool, rateLimit int64, k8s client.Clientset, endpointsLookup endpointsLookup) *dropEventEmitter {
	broadcaster := record.NewBroadcasterWithCorrelatorOptions(record.CorrelatorOptions{
		BurstSize:            1,
		QPS:                  1 / float32(interval.Seconds()),
		MaxEvents:            1,
		MaxIntervalInSeconds: int(interval.Seconds()),
		MessageFunc:          func(event *v1.Event) string { return event.Message },
	})
	broadcaster.StartRecordingToSink(&typedv1.EventSinkImpl{Interface: k8s.CoreV1().Events("")})

	rs := make([]flowpb.DropReason, 0, len(reasons))
	for _, reason := range reasons {
		if v, ok := flowpb.DropReason_value[strings.ToUpper(reason)]; ok {
			rs = append(rs, flowpb.DropReason(v))
		} else {
			log.Warn("Ignoring invalid drop reason", logfields.Reason, reason)
		}
	}
	var rateLimiter *rate.Limiter
	if rateLimit > 0 {
		rateLimiter = rate.NewLimiter(time.Second, rateLimit)
	}
	return &dropEventEmitter{
		broadcaster:     broadcaster,
		recorder:        broadcaster.NewRecorder(slimscheme.Scheme, v1.EventSource{Component: "cilium"}),
		reasons:         rs,
		showPolicies:    showPolicies,
		endpointsLookup: endpointsLookup,
		rateLimiter:     rateLimiter,
	}
}

func (e *dropEventEmitter) ProcessFlow(ctx context.Context, flow *flowpb.Flow) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}

	// Only handle packet drops due to policy related to a Pod
	if flow.GetVerdict() != flowpb.Verdict_DROPPED ||
		!slices.Contains(e.reasons, flow.GetDropReasonDesc()) ||
		(flow.GetTrafficDirection() == flowpb.TrafficDirection_INGRESS && flow.GetDestination().GetPodName() == "") ||
		(flow.GetTrafficDirection() == flowpb.TrafficDirection_EGRESS && flow.GetSource().GetPodName() == "") {
		return nil
	}

	// Charge the budget only for flows that become events.
	if e.rateLimiter != nil && !e.rateLimiter.Allow() {
		return nil
	}

	reason := strings.ToLower(flow.GetDropReasonDesc().String())

	typeMeta := metaslimv1.TypeMeta{
		Kind:       "Pod",
		APIVersion: "v1",
	}

	if flow.GetTrafficDirection() == flowpb.TrafficDirection_INGRESS {
		message := "Incoming packet dropped (" + reason + ") from " +
			endpointToString(flow.GetIP().GetSource(), flow.GetSource()) + " " +
			l4protocolToString(flow.GetL4()) + "."

		if e.showPolicies {
			policies, err := e.dropEventPoliciesToString(flow)
			if err != nil {
				return err
			}
			if policies != "" {
				message += " " + policies
			}
		}

		e.recorder.Event(podFromEndpoint(typeMeta, flow.GetDestination()), v1.EventTypeWarning, "PacketDrop", message)
	} else {
		message := "Outgoing packet dropped (" + reason + ") to " +
			endpointToString(flow.GetIP().GetDestination(), flow.GetDestination()) + " " +
			l4protocolToString(flow.GetL4()) + "."

		if e.showPolicies {
			policies, err := e.dropEventPoliciesToString(flow)
			if err != nil {
				return err
			}
			if policies != "" {
				message += " " + policies
			}
		}

		e.recorder.Event(podFromEndpoint(typeMeta, flow.GetSource()), v1.EventTypeWarning, "PacketDrop", message)
	}

	return nil
}

func (e *dropEventEmitter) Shutdown() {
	e.broadcaster.Shutdown()
}

func podFromEndpoint(typeMeta metaslimv1.TypeMeta, endpoint *flowpb.Endpoint) *slimv1.Pod {
	// Leave UID empty when the flow does not include it. Looking up a Pod by its
	// current name could associate a delayed flow with a replacement Pod.
	return &slimv1.Pod{
		TypeMeta: typeMeta,
		ObjectMeta: metaslimv1.ObjectMeta{
			Name:      endpoint.GetPodName(),
			Namespace: endpoint.GetNamespace(),
			UID:       types.UID(endpoint.GetPodUid()),
		},
	}
}

func endpointToString(ip string, endpoint *flowpb.Endpoint) string {
	if endpoint.GetPodName() != "" {
		return endpoint.GetNamespace() + "/" + endpoint.GetPodName() + " (" + ip + ")"
	}
	if identity.NumericIdentity(endpoint.GetIdentity()).IsReservedIdentity() {
		return identity.NumericIdentity(endpoint.GetIdentity()).String() + " (" + ip + ")"
	}
	return ip
}

func l4protocolToString(l4 *flowpb.Layer4) string {
	switch l4.GetProtocol().(type) {
	case *flowpb.Layer4_TCP:
		return "TCP/" + strconv.Itoa(int(l4.GetTCP().GetDestinationPort()))
	case *flowpb.Layer4_UDP:
		return "UDP/" + strconv.Itoa(int(l4.GetUDP().GetDestinationPort()))
	case *flowpb.Layer4_ICMPv4:
		return "ICMPv4"
	case *flowpb.Layer4_ICMPv6:
		return "ICMPv6"
	case *flowpb.Layer4_SCTP:
		return "SCTP"
	case *flowpb.Layer4_IGMP:
		return "IGMP"
	case *flowpb.Layer4_VRRP:
		return "VRRP"
	}
	return ""
}

func (e *dropEventEmitter) getLocalEndpoint(flow *flowpb.Flow) *endpoint.Endpoint {
	var endpointID uint16
	if flow.GetTrafficDirection() == flowpb.TrafficDirection_INGRESS {
		endpointID = uint16(flow.GetDestination().GetID())
	} else {
		endpointID = uint16(flow.GetSource().GetID())
	}
	return e.endpointsLookup.LookupCiliumID(endpointID)
}

func getPolicyRulesFromEndpoint(direction flowpb.TrafficDirection, ep endpointInterface) ([]*models.PolicyRule, uint64, error) {
	if ep == nil {
		return nil, 0, nil
	}
	realizedPolicy, policyRevision, err := ep.GetRealizedL4PolicyRuleOriginModel()
	if err != nil || realizedPolicy == nil {
		return nil, 0, err
	}
	if direction == flowpb.TrafficDirection_INGRESS {
		return realizedPolicy.Ingress, policyRevision, nil
	}
	return realizedPolicy.Egress, policyRevision, nil
}

func parsePolicyRules(l4Rules []*models.PolicyRule, policyRevision uint64) (networkPolicies set.Set[string], clusterwideNetworkPolicies set.Set[string]) {
	for _, rules := range l4Rules {
		if rules == nil {
			continue
		}
		for _, policyLabels := range rules.DerivedFromRules {
			policy := utils.GetPolicyFromLabels(policyLabels, policyRevision)
			if policy == nil {
				continue
			}
			if policy.Namespace == "" {
				clusterwideNetworkPolicies.Insert(policy.Kind + "/" + policy.Name)
				continue
			}
			networkPolicies.Insert(policy.Kind + "/" + policy.Name)
		}
	}
	return
}

func parsePolicyCorrelation(direction flowpb.TrafficDirection, ingressDeniedBy []*flowpb.Policy, egressDeniedBy []*flowpb.Policy) (networkPolicies set.Set[string], clusterwideNetworkPolicies set.Set[string]) {
	var policies []*flowpb.Policy
	if direction == flowpb.TrafficDirection_INGRESS {
		policies = ingressDeniedBy
	} else {
		policies = egressDeniedBy
	}
	for _, policy := range policies {
		if policy.GetNamespace() == "" {
			clusterwideNetworkPolicies.Insert(policy.GetKind() + "/" + policy.GetName())
			continue
		}
		networkPolicies.Insert(policy.GetKind() + "/" + policy.GetName())
	}
	return
}

func (e *dropEventEmitter) dropEventPoliciesToString(flow *flowpb.Flow) (string, error) {
	var parts []string
	prefix := "Denied by"
	var networkPolicies, clusterwideNetworkPolicies set.Set[string]
	// If the drop event is caused by a deny policy, policy correlation will identify the denying policy.
	if flow.GetDropReasonDesc() == flowpb.DropReason_POLICY_DENY {
		networkPolicies, clusterwideNetworkPolicies = parsePolicyCorrelation(flow.GetTrafficDirection(), flow.GetIngressDeniedBy(), flow.GetEgressDeniedBy())
	}
	// If the drop event is not caused by a direct deny policy or policy correlation is turned off,
	// show all applied network policies.
	if networkPolicies.Empty() && clusterwideNetworkPolicies.Empty() {
		prefix = "Applied"
		flowPolicyRules, policyRevision, err := getPolicyRulesFromEndpoint(flow.GetTrafficDirection(), e.getLocalEndpoint(flow))
		if err != nil {
			return "", err
		}
		networkPolicies, clusterwideNetworkPolicies = parsePolicyRules(flowPolicyRules, policyRevision)
	}
	if !networkPolicies.Empty() {
		parts = append(parts, prefix+" policies: "+networkPolicies.String()+".")
	}
	if !clusterwideNetworkPolicies.Empty() {
		parts = append(parts, prefix+" clusterwide policies: "+clusterwideNetworkPolicies.String()+".")
	}
	return strings.Join(parts, " "), nil
}
