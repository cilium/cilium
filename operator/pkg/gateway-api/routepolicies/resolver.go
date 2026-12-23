package routepolicies

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"

	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/cilium/cilium/operator/pkg/gateway-api/helpers"
	"github.com/cilium/cilium/operator/pkg/gateway-api/loading/extensioninputs"
	"github.com/cilium/cilium/operator/pkg/gateway-api/routeeffects"
	"github.com/cilium/cilium/operator/pkg/model"
	"github.com/cilium/cilium/operator/pkg/model/translation"
	"github.com/cilium/cilium/pkg/time"
)

type ExtensionPolicyResolver interface {
	PolicyKind() schema.GroupKind
	ResolvePolicies(context.Context, Input) (ExtensionPolicyResult, error)
}

type Input struct {
	Gateway    *gatewayv1.Gateway
	Controller gatewayv1.GatewayController
	Routes     []helpers.RouteKey
	HTTPRoutes []gatewayv1.HTTPRoute
	GRPCRoutes []gatewayv1.GRPCRoute
	Extensions extensioninputs.Inputs
}

type SectionKey struct {
	Route helpers.RouteKey
	Name  gatewayv1.SectionName
	Index int
}

func RuleSectionKey(route helpers.RouteKey, name gatewayv1.SectionName, index int) SectionKey {
	if name != "" {
		index = 0
	}
	return SectionKey{Route: route, Name: name, Index: index}
}

type L4RouteEffect struct {
	TLSNetworkFilters  []model.NetworkFilter
	ServiceAnnotations map[string]string
}

type StatusUpdate struct {
	Before client.Object
	After  client.Object
}

type ExtensionPolicyResult struct {
	Sections               map[SectionKey][]routeeffects.HTTPRuleEffect
	HTTPFilterDefinitions  translation.HTTPFilterDefinitions
	Routes                 map[helpers.RouteKey]L4RouteEffect
	PolicyStatuses         []StatusUpdate
	GatewayConditions      []metav1.Condition
	ClearGatewayConditions []string
}

type ExtensionPolicyResults struct {
	StatusRetryAfter           time.Duration
	sections                   map[SectionKey][]routeeffects.HTTPRuleEffect
	HTTPFilterDefinitions      translation.HTTPFilterDefinitions
	routes                     map[helpers.RouteKey][]L4RouteEffect
	serviceAnnotationPrefixes  []string
	serviceAnnotationFallbacks map[string]string
}

func (r ExtensionPolicyResults) ForSection(key SectionKey) []routeeffects.HTTPRuleEffect {
	return r.sections[key]
}

func (r ExtensionPolicyResults) ForRoute(route helpers.RouteKey) []L4RouteEffect {
	return r.routes[route]
}

func (r ExtensionPolicyResults) ServiceAnnotationConflictValue(prefix string) string {
	return r.serviceAnnotationFallbacks[prefix]
}

type ExtensionPolicyResolvers []ExtensionPolicyResolver

func (r ExtensionPolicyResolvers) ordered() ExtensionPolicyResolvers {
	return slices.SortedStableFunc(slices.Values(r), func(a, b ExtensionPolicyResolver) int {
		return cmp.Compare(a.PolicyKind().String(), b.PolicyKind().String())
	})
}

func (r ExtensionPolicyResolvers) ReservedHTTPPathPrefixes() []string {
	var prefixes []string
	for _, resolver := range r.ordered() {
		if owner, ok := resolver.(interface{ ReservedHTTPPathPrefixes() []string }); ok {
			prefixes = append(prefixes, owner.ReservedHTTPPathPrefixes()...)
		}
	}
	return prefixes
}

func (resolvers ExtensionPolicyResolvers) ResolveAndUpdateStatus(
	ctx context.Context, c client.Client, input Input, filters translation.HTTPFilterDefinitions,
) (ExtensionPolicyResults, error) {
	results := ExtensionPolicyResults{HTTPFilterDefinitions: filters}
	if len(resolvers) == 0 {
		return results, nil
	}

	owners, err := resolvers.serviceAnnotationOwners()
	if err != nil {
		return ExtensionPolicyResults{}, err
	}
	results.serviceAnnotationPrefixes = slices.Sorted(maps.Keys(owners))
	results.serviceAnnotationFallbacks = make(map[string]string, len(owners))
	for prefix, owner := range owners {
		results.serviceAnnotationFallbacks[prefix] = owner.conflictValue
	}
	results.routes = make(map[helpers.RouteKey][]L4RouteEffect)
	results.sections = make(map[SectionKey][]routeeffects.HTTPRuleEffect)
	results.HTTPFilterDefinitions = make(translation.HTTPFilterDefinitions)
	maps.Copy(results.HTTPFilterDefinitions, filters)
	resolved := make([]ExtensionPolicyResult, 0, len(resolvers))
	for _, resolver := range resolvers.ordered() {
		kind := resolver.PolicyKind()
		result, err := resolver.ResolvePolicies(ctx, input)
		if err != nil {
			return ExtensionPolicyResults{}, fmt.Errorf("resolve %s policies: %w", kind, err)
		}
		if err := results.HTTPFilterDefinitions.Add(result.HTTPFilterDefinitions, kind, resolver); err != nil {
			return ExtensionPolicyResults{}, fmt.Errorf("resolve HTTP filter definitions for %s: %w", kind, err)
		}
		for section, effects := range result.Sections {
			results.sections[section] = append(results.sections[section], effects...)
		}
		resolved = append(resolved, result)
		for route, effect := range result.Routes {
			if err := translation.ValidateTLSNetworkFilters(effect.TLSNetworkFilters); err != nil {
				return ExtensionPolicyResults{}, fmt.Errorf("resolve %s policies for %v: %w", kind, route, err)
			}
			for prefix := range effect.ServiceAnnotations {
				if owner, exists := owners[prefix]; !exists || owner.kind != kind {
					return ExtensionPolicyResults{}, fmt.Errorf("%s does not own Service annotation prefix %q", kind, prefix)
				}
			}
			results.routes[route] = append(results.routes[route], effect)
		}
	}

	for _, effects := range results.sections {
		for _, effect := range effects {
			if effect.Filter != nil {
				if err := results.HTTPFilterDefinitions.ValidateActivation(*effect.Filter); err != nil {
					return ExtensionPolicyResults{}, err
				}
			}
		}
	}

	for _, result := range resolved {
		for _, status := range result.PolicyStatuses {
			patch := client.MergeFromWithOptions(status.Before, client.MergeFromWithOptimisticLock{})
			if err := c.Status().Patch(ctx, status.After, patch); err != nil {
				if k8serrors.IsConflict(err) {
					results.StatusRetryAfter = time.Second
					continue
				}
				key := client.ObjectKeyFromObject(status.After)
				return ExtensionPolicyResults{}, fmt.Errorf("update policy status for %s: %w", key, err)
			}
		}
	}
	for _, result := range resolved {
		for _, condition := range result.ClearGatewayConditions {
			meta.RemoveStatusCondition(&input.Gateway.Status.Conditions, condition)
		}
		for _, condition := range result.GatewayConditions {
			meta.SetStatusCondition(&input.Gateway.Status.Conditions, condition)
		}
	}
	return results, nil
}
