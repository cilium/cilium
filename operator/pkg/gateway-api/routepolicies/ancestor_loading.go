package routepolicies

import (
	"context"
	"fmt"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/cilium/cilium/operator/pkg/gateway-api/helpers"
	"github.com/cilium/cilium/operator/pkg/gateway-api/loading/extensioninputs"
)

type loadedAncestorGateways map[client.ObjectKey]*gatewayv1.Gateway

func LoadGatewayAncestors(
	ctx context.Context, reader client.Reader, input Input, namespace string, status gatewayv1.PolicyStatus,
) error {
	gateways, ok := extensioninputs.Get[loadedAncestorGateways](input.Extensions)
	if !ok {
		gateways = make(loadedAncestorGateways)
		extensioninputs.Set(input.Extensions, gateways)
	}
	current := client.ObjectKeyFromObject(input.Gateway)
	for _, ancestor := range status.Ancestors {
		key, ok := input.managedGatewayKey(namespace, ancestor)
		if !ok || key == current {
			continue
		}
		if _, loaded := gateways[key]; loaded {
			continue
		}
		gateway := &gatewayv1.Gateway{}
		if err := reader.Get(ctx, key, gateway); err != nil {
			if !apierrors.IsNotFound(err) {
				return fmt.Errorf("read policy ancestor Gateway %s: %w", key, err)
			}
			gateway = nil
		}
		gateways[key] = gateway
	}
	return nil
}

func (input Input) managedGatewayKey(
	namespace string, ancestor gatewayv1.PolicyAncestorStatus,
) (client.ObjectKey, bool) {
	ref := ancestor.AncestorRef
	if ancestor.ControllerName != input.Controller || !helpers.IsGateway(ref) {
		return client.ObjectKey{}, false
	}
	return client.ObjectKey{
		Namespace: string(ptr.Deref(ref.Namespace, gatewayv1.Namespace(namespace))),
		Name:      string(ref.Name),
	}, true
}
