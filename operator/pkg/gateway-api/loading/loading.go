// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package loading

import (
	"log/slog"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gateway_inf_ext "sigs.k8s.io/gateway-api-inference-extension/api/v1"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
	mcsapiv1beta1 "sigs.k8s.io/mcs-api/pkg/apis/v1beta1"

	"github.com/cilium/cilium/operator/pkg/gateway-api/helpers"
	"github.com/cilium/cilium/operator/pkg/gateway-api/loading/extensioninputs"
	"github.com/cilium/cilium/operator/pkg/model"
	"github.com/cilium/cilium/operator/pkg/model/ingestion"
	ciliumv2alpha1 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2alpha1"
)

type TranslationInputs struct {
	GatewayClass           gatewayv1.GatewayClass
	GatewayClassConfig     *ciliumv2alpha1.CiliumGatewayClassConfig
	MergedListeners        []ingestion.ListenerWithContext
	AttachedListenerSets   []gatewayv1.ListenerSet
	DisallowedListenerSets []gatewayv1.ListenerSet
	HTTPRoutes             []gatewayv1.HTTPRoute
	TLSRoutes              []gatewayv1.TLSRoute
	GRPCRoutes             []gatewayv1.GRPCRoute
	TCPRoutes              []gatewayv1.TCPRoute
	UDPRoutes              []gatewayv1.UDPRoute
	ReferenceGrants        []gatewayv1.ReferenceGrant
	NamespaceLabels        helpers.NamespaceLabelIndex
	BackendTLSPolicies     []gatewayv1.BackendTLSPolicy
	Services               []corev1.Service
	ServiceImports         []mcsapiv1beta1.ServiceImport
	InferencePools         []gateway_inf_ext.InferencePool
	Extensions             extensioninputs.Inputs
}

// The Gateway-level filters only select Routes with an accepted parent belonging
// to the Gateway or one of its attached ListenerSets. Listener-specific policy
// and hostname checks happen during model ingestion, where the parent source is
// known and the correct listener can be evaluated.

func (r *TranslationInputs) AttachedHTTPRoutes(gw *gatewayv1.Gateway) []gatewayv1.HTTPRoute {
	var filtered []gatewayv1.HTTPRoute
	for _, route := range r.HTTPRoutes {
		if helpers.IsParentAttachable(gw, &route, route.Status.Parents, string(r.GatewayClass.Spec.ControllerName), r.AttachedListenerSets) {
			filtered = append(filtered, route)
		}
	}
	return filtered
}

func (r *TranslationInputs) AttachedGRPCRoutes(gw *gatewayv1.Gateway) []gatewayv1.GRPCRoute {
	var filtered []gatewayv1.GRPCRoute
	for _, route := range r.GRPCRoutes {
		if helpers.IsParentAttachable(gw, &route, route.Status.Parents, string(r.GatewayClass.Spec.ControllerName), r.AttachedListenerSets) {
			filtered = append(filtered, route)
		}
	}
	return filtered
}

func (r *TranslationInputs) AttachedTLSRoutes(gw *gatewayv1.Gateway) []gatewayv1.TLSRoute {
	var filtered []gatewayv1.TLSRoute
	for _, route := range r.TLSRoutes {
		if helpers.IsParentAttachable(gw, &route, route.Status.Parents, string(r.GatewayClass.Spec.ControllerName), r.AttachedListenerSets) {
			filtered = append(filtered, route)
		}
	}
	return filtered
}

// AttachedTerminatingTLSRoutes selects routes attached to at least one TLS listener in Terminate mode.
func (r *TranslationInputs) AttachedTerminatingTLSRoutes(attached []gatewayv1.TLSRoute) []gatewayv1.TLSRoute {
	var filtered []gatewayv1.TLSRoute
	seen := map[types.NamespacedName]struct{}{}
	for _, listener := range r.MergedListeners {
		if !listener.TerminatesTLS() {
			continue
		}
		for _, route := range listener.FilterTLSRoutes(attached) {
			key := client.ObjectKeyFromObject(&route)
			if _, ok := seen[key]; ok {
				continue
			}
			hostnames := make([]string, 0, len(route.Spec.Hostnames))
			for _, hostname := range route.Spec.Hostnames {
				hostnames = append(hostnames, string(hostname))
			}
			if len(model.ComputeHosts(hostnames, (*string)(listener.Hostname), nil)) == 0 {
				continue
			}
			seen[key] = struct{}{}
			filtered = append(filtered, route)
		}
	}
	return filtered
}

func (r *TranslationInputs) AttachedTCPRoutes(gw *gatewayv1.Gateway) []gatewayv1.TCPRoute {
	var filtered []gatewayv1.TCPRoute
	for _, route := range r.TCPRoutes {
		if helpers.IsParentAttachable(gw, &route, route.Status.Parents, string(r.GatewayClass.Spec.ControllerName), r.AttachedListenerSets) {
			filtered = append(filtered, route)
		}
	}
	return filtered
}

func (r *TranslationInputs) AttachedUDPRoutes(gw *gatewayv1.Gateway) []gatewayv1.UDPRoute {
	var filtered []gatewayv1.UDPRoute
	for _, route := range r.UDPRoutes {
		if helpers.IsParentAttachable(gw, &route, route.Status.Parents, string(r.GatewayClass.Spec.ControllerName), r.AttachedListenerSets) {
			filtered = append(filtered, route)
		}
	}
	return filtered
}

// LoadState holds the inputs accumulated by loaders for one reconciliation.
type LoadState struct {
	Gateway *gatewayv1.Gateway
	Logger  *slog.Logger
	Inputs  TranslationInputs

	backendRefs *backendReferenceSet
}

func NewLoadState(gw *gatewayv1.Gateway, gatewayClass *gatewayv1.GatewayClass, logger *slog.Logger) *LoadState {
	return &LoadState{
		Gateway: gw,
		Logger:  logger,
		Inputs: TranslationInputs{
			GatewayClass:    *gatewayClass,
			NamespaceLabels: helpers.NewNamespaceLabelIndex(nil),
			Extensions:      extensioninputs.New(),
		},
	}
}
