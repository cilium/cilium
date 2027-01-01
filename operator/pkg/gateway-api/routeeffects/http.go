package routeeffects

import (
	"net/http"
	"slices"

	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/cilium/cilium/operator/pkg/model"
)

type HTTPRuleEffect struct {
	Protocol             gatewayv1.ProtocolType
	Filter               *model.HTTPFilterActivation
	RemoveRequestHeaders []string
	DirectResponse       *model.DirectResponse
}

func (effect HTTPRuleEffect) AppliesTo(protocol gatewayv1.ProtocolType) bool {
	return effect.Protocol == "" || effect.Protocol == protocol
}

func Apply(effects []HTTPRuleEffect, protocol gatewayv1.ProtocolType, route *model.HTTPRoute) {
	var response *model.DirectResponse
	for _, effect := range effects {
		if !effect.AppliesTo(protocol) || effect.DirectResponse == nil {
			continue
		}
		if response != nil && *response != *effect.DirectResponse {
			SetDirectResponse(route, &model.DirectResponse{StatusCode: http.StatusInternalServerError})
			return
		}
		response = effect.DirectResponse
	}
	if response != nil {
		SetDirectResponse(route, response)
		return
	}
	if route.DirectResponse != nil {
		return
	}

	for _, effect := range effects {
		if !effect.AppliesTo(protocol) {
			continue
		}
		if effect.Filter != nil {
			route.HTTPFilterActivations = append(route.HTTPFilterActivations, *effect.Filter)
		}
		if route.RequestRedirect == nil && len(effect.RemoveRequestHeaders) != 0 {
			headers := model.HTTPHeaderFilter{}
			if route.RequestHeaderFilter != nil {
				headers = *route.RequestHeaderFilter
			}
			headers.HeadersToRemove = append(slices.Clone(headers.HeadersToRemove), effect.RemoveRequestHeaders...)
			route.RequestHeaderFilter = &headers
		}
	}
}

func SetDirectResponse(route *model.HTTPRoute, response *model.DirectResponse) {
	route.DirectResponse = response
	route.HTTPFilterActivations = nil
	route.RequestHeaderFilter = nil
	route.RequestRedirect = nil
	route.Rewrite = nil
}
