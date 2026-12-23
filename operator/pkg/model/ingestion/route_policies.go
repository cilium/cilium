package ingestion

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/cilium/cilium/operator/pkg/gateway-api/helpers"
	"github.com/cilium/cilium/operator/pkg/gateway-api/routeeffects"
	"github.com/cilium/cilium/operator/pkg/gateway-api/routepolicies"
	"github.com/cilium/cilium/operator/pkg/model"
)

func applyHTTPSectionPolicies(
	routes []model.HTTPRoute, protocol gatewayv1.ProtocolType, policies routepolicies.ExtensionPolicyResults,
) {
	for i := range routes {
		route := &routes[i]
		source := route.SourceRule
		if source == nil || source.SectionName == "" || route.DirectResponse != nil {
			continue
		}
		section := routepolicies.SectionKey{
			Route: helpers.NewRouteKey(gatewayv1.Kind(source.Source.Kind), source.Source.Namespace, source.Source.Name),
			Name:  gatewayv1.SectionName(source.SectionName),
		}
		routeeffects.Apply(policies.ForSection(section), protocol, route)
	}
}

func policyServiceAnnotations(
	policies routepolicies.ExtensionPolicyResults, route helpers.RouteKey, port uint32, protocol model.L4Protocol,
) []model.L4ServiceAnnotation {
	var annotations []model.L4ServiceAnnotation
	for _, effect := range policies.ForRoute(route) {
		for _, prefix := range slices.Sorted(maps.Keys(effect.ServiceAnnotations)) {
			annotations = append(annotations, model.L4ServiceAnnotation{
				Key:           fmt.Sprintf("%s%d-%s", prefix, port, strings.ToLower(string(protocol))),
				Value:         effect.ServiceAnnotations[prefix],
				ConflictValue: policies.ServiceAnnotationConflictValue(prefix),
			})
		}
	}
	return annotations
}
