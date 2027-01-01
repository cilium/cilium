package routepolicies

import (
	"slices"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/cilium/cilium/operator/pkg/gateway-api/loading/extensioninputs"
)

const MaxAncestors = 16

type GatewayAncestor struct {
	status     *gatewayv1.PolicyStatus
	index      int
	gateway    client.ObjectKey
	controller gatewayv1.GatewayController
}

func (input Input) GatewayAncestor(namespace string, status *gatewayv1.PolicyStatus) GatewayAncestor {
	gateways, _ := extensioninputs.Get[loadedAncestorGateways](input.Extensions)
	gateway := client.ObjectKeyFromObject(input.Gateway)
	index := -1
	ancestors := status.Ancestors[:0]
	for _, ancestor := range status.Ancestors {
		if key, ok := input.managedGatewayKey(namespace, ancestor); ok {
			if key == gateway {
				index = len(ancestors)
			} else if ancestorGateway, loaded := gateways[key]; loaded && ancestorGateway == nil {
				continue
			}
		}
		ancestors = append(ancestors, ancestor)
	}
	status.Ancestors = ancestors
	return GatewayAncestor{status: status, index: index, gateway: gateway, controller: input.Controller}
}

func (a GatewayAncestor) AtLimit() bool {
	return a.index < 0 && len(a.status.Ancestors) >= MaxAncestors
}

func (a *GatewayAncestor) Remove() {
	if a.index >= 0 {
		a.status.Ancestors = slices.Delete(a.status.Ancestors, a.index, a.index+1)
		a.index = -1
	}
}

func (a *GatewayAncestor) SetCondition(condition metav1.Condition) {
	if a.index < 0 {
		a.index = len(a.status.Ancestors)
		a.status.Ancestors = append(a.status.Ancestors, gatewayv1.PolicyAncestorStatus{
			ControllerName: a.controller,
			AncestorRef: gatewayv1.ParentReference{
				Group:     new(gatewayv1.Group(gatewayv1.GroupName)),
				Kind:      new(gatewayv1.Kind("Gateway")),
				Namespace: new(gatewayv1.Namespace(a.gateway.Namespace)),
				Name:      gatewayv1.ObjectName(a.gateway.Name),
			},
		})
	}
	meta.SetStatusCondition(&a.status.Ancestors[a.index].Conditions, condition)
}
