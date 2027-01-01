// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package routefilters

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/utils/ptr"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/cilium/cilium/operator/pkg/gateway-api/helpers"
	"github.com/cilium/cilium/operator/pkg/gateway-api/loading/extensioninputs"
	"github.com/cilium/cilium/operator/pkg/gateway-api/routeeffects"
	"github.com/cilium/cilium/operator/pkg/model"
	"github.com/cilium/cilium/operator/pkg/model/translation"
)

type ExtensionFilterResolver interface {
	FilterKind() schema.GroupKind

	SupportsRouteKind(gatewayv1.Kind) bool

	Resolve(context.Context, extensioninputs.Inputs, []Reference) (ExtensionFilterResult, error)
}

type Reference struct {
	Route       helpers.RouteKey
	RuleIndex   int
	FilterIndex int
	Object      gatewayv1.LocalObjectReference
}

type ExtensionFilterResult struct {
	References            []ReferenceResult
	HTTPFilterDefinitions translation.HTTPFilterDefinitions
}

type ReferenceResult struct {
	Rejection        *RejectedReference
	Effects          []routeeffects.HTTPRuleEffect
	ListenerMessages []ListenerMessage
}

type ListenerMessage struct {
	Protocol gatewayv1.ProtocolType
	Message  string
}

type RejectedReference struct {
	Reason  gatewayv1.RouteConditionReason
	Message string
}

type ExtensionFilterResolvers map[schema.GroupKind]ExtensionFilterResolver

type ExtensionFilterResults struct {
	routes                map[helpers.RouteKey]map[int][]ReferenceResult
	HTTPFilterDefinitions translation.HTTPFilterDefinitions
}

func (r ExtensionFilterResults) ForRule(route helpers.RouteKey, rule int) []ReferenceResult {
	return r.routes[route][rule]
}

func (r ExtensionFilterResults) ForRoute(route helpers.RouteKey) map[int][]ReferenceResult {
	return r.routes[route]
}

func (r *ExtensionFilterResults) add(route helpers.RouteKey, rule int, result ReferenceResult) {
	if r.routes == nil {
		r.routes = make(map[helpers.RouteKey]map[int][]ReferenceResult)
	}
	if r.routes[route] == nil {
		r.routes[route] = make(map[int][]ReferenceResult)
	}
	rules := r.routes[route]
	rules[rule] = append(rules[rule], result)
}

func unsupportedReference(message string) ReferenceResult {
	return ReferenceResult{Rejection: &RejectedReference{
		Reason:  gatewayv1.RouteReasonUnsupportedValue,
		Message: message,
	}}
}

func collectReferences(
	httpRoutes []gatewayv1.HTTPRoute, grpcRoutes []gatewayv1.GRPCRoute,
) ([]Reference, ExtensionFilterResults) {
	var refs []Reference
	var results ExtensionFilterResults
	unsupportedBackend := unsupportedReference("ExtensionRef filters are not supported on backend references")
	for _, route := range httpRoutes {
		key := helpers.NewRouteKey("HTTPRoute", route.Namespace, route.Name)
		for ruleIndex, rule := range route.Spec.Rules {
			for filterIndex, filter := range rule.Filters {
				if filter.Type == gatewayv1.HTTPRouteFilterExtensionRef {
					object := ptr.Deref(filter.ExtensionRef, gatewayv1.LocalObjectReference{})
					refs = append(refs, Reference{key, ruleIndex, filterIndex, object})
				}
			}
			for _, backend := range rule.BackendRefs {
				if slices.ContainsFunc(backend.Filters, func(filter gatewayv1.HTTPRouteFilter) bool {
					return filter.Type == gatewayv1.HTTPRouteFilterExtensionRef
				}) {
					results.add(key, ruleIndex, unsupportedBackend)
					break
				}
			}
		}
	}
	for _, route := range grpcRoutes {
		key := helpers.NewRouteKey("GRPCRoute", route.Namespace, route.Name)
		for ruleIndex, rule := range route.Spec.Rules {
			for filterIndex, filter := range rule.Filters {
				if filter.Type == gatewayv1.GRPCRouteFilterExtensionRef {
					object := ptr.Deref(filter.ExtensionRef, gatewayv1.LocalObjectReference{})
					refs = append(refs, Reference{key, ruleIndex, filterIndex, object})
				}
			}
			for _, backend := range rule.BackendRefs {
				if slices.ContainsFunc(backend.Filters, func(filter gatewayv1.GRPCRouteFilter) bool {
					return filter.Type == gatewayv1.GRPCRouteFilterExtensionRef
				}) {
					results.add(key, ruleIndex, unsupportedBackend)
					break
				}
			}
		}
	}
	return refs, results
}

func (resolvers ExtensionFilterResolvers) Resolve(
	ctx context.Context, inputs extensioninputs.Inputs,
	httpRoutes []gatewayv1.HTTPRoute, grpcRoutes []gatewayv1.GRPCRoute,
) (ExtensionFilterResults, error) {
	refs, results := collectReferences(httpRoutes, grpcRoutes)
	if len(refs) == 0 {
		return results, nil
	}

	referencesByKind := make(map[schema.GroupKind][]Reference)
	resolved := make(map[Reference]ReferenceResult)
	for _, ref := range refs {
		if ref.Object.Kind == "" || ref.Object.Name == "" {
			resolved[ref] = unsupportedReference("ExtensionRef must specify a kind and name")
			continue
		}
		kind := schema.GroupKind{Group: string(ref.Object.Group), Kind: string(ref.Object.Kind)}
		resolver, ok := resolvers[kind]
		if !ok {
			resolved[ref] = unsupportedReference(fmt.Sprintf(
				"ExtensionRef kind %s has no registered extension filter resolver", kind,
			))
			continue
		}
		if !resolver.SupportsRouteKind(ref.Route.Kind) {
			resolved[ref] = unsupportedReference(fmt.Sprintf("%s is not supported on %s", kind.Kind, ref.Route.Kind))
			continue
		}
		referencesByKind[kind] = append(referencesByKind[kind], ref)
	}

	results.HTTPFilterDefinitions = make(translation.HTTPFilterDefinitions)
	kinds := slices.SortedFunc(maps.Keys(referencesByKind), func(a, b schema.GroupKind) int {
		return strings.Compare(a.String(), b.String())
	})
	for _, kind := range kinds {
		resolver := resolvers[kind]
		extensionRefs := referencesByKind[kind]
		result, err := resolver.Resolve(ctx, inputs, extensionRefs)
		if err != nil && (ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)) {
			return ExtensionFilterResults{}, fmt.Errorf("resolve route filters for %s: %w", kind, err)
		}
		if err != nil || len(result.References) != len(extensionRefs) {
			rejected := unsupportedReference(fmt.Sprintf("Could not resolve ExtensionRefs for %s", kind))
			for _, ref := range extensionRefs {
				resolved[ref] = rejected
			}
			continue
		}

		accepted := make(translation.HTTPFilterDefinitions)
		rejected := make(map[string]error)
		for name, definition := range result.HTTPFilterDefinitions {
			contribution := translation.HTTPFilterDefinitions{name: definition}
			if err := results.HTTPFilterDefinitions.Add(contribution, kind, resolver); err != nil {
				rejected[name] = err
				continue
			}
			accepted[name] = definition
		}
		for index, ref := range extensionRefs {
			reference := result.References[index]
			if reference.Rejection == nil {
				if err := validateReferenceActivations(reference, accepted, rejected); err != nil {
					reference = unsupportedReference(fmt.Sprintf("Invalid filter configuration for %s: %v", kind, err))
				}
			}
			resolved[ref] = reference
		}
	}
	for _, ref := range refs {
		results.add(ref.Route, ref.RuleIndex, resolved[ref])
	}
	return results, nil
}

func validateReferenceActivations(
	reference ReferenceResult, accepted translation.HTTPFilterDefinitions, rejected map[string]error,
) error {
	for _, effect := range reference.Effects {
		if effect.Filter == nil {
			continue
		}
		if err := rejected[effect.Filter.Name]; err != nil {
			return err
		}
		if err := accepted.ValidateActivation(*effect.Filter); err != nil {
			return err
		}
	}
	return nil
}

func Apply(results []ReferenceResult, protocol gatewayv1.ProtocolType, route *model.HTTPRoute) {
	var effects []routeeffects.HTTPRuleEffect
	for _, result := range results {
		if result.Rejection != nil {
			for _, effect := range result.Effects {
				response := effect.DirectResponse
				if effect.AppliesTo(protocol) && response != nil &&
					response.StatusCode >= http.StatusBadRequest && response.StatusCode <= 599 {
					routeeffects.SetDirectResponse(route, response)
					return
				}
			}
			routeeffects.SetDirectResponse(route, &model.DirectResponse{StatusCode: http.StatusInternalServerError})
			return
		}
		effects = append(effects, result.Effects...)
	}
	routeeffects.Apply(effects, protocol, route)
}
