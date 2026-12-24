package ingestion

import (
	"context"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/cilium/hive/hivetest"

	"github.com/cilium/cilium/operator/pkg/gateway-api/helpers"
	"github.com/cilium/cilium/operator/pkg/gateway-api/routeeffects"
	"github.com/cilium/cilium/operator/pkg/gateway-api/routefilters"
	"github.com/cilium/cilium/operator/pkg/gateway-api/routepolicies"
	"github.com/cilium/cilium/operator/pkg/model"
)

type fixtureSectionPolicy struct {
	section routepolicies.SectionKey
}

func (fixtureSectionPolicy) PolicyKind() schema.GroupKind {
	return schema.GroupKind{Group: "test.example", Kind: "FixturePolicy"}
}

func (p fixtureSectionPolicy) ResolvePolicies(
	context.Context, routepolicies.Input,
) (routepolicies.ExtensionPolicyResult, error) {
	return routepolicies.ExtensionPolicyResult{
		Sections: map[routepolicies.SectionKey][]routeeffects.HTTPRuleEffect{
			p.section: {{DirectResponse: &model.DirectResponse{StatusCode: http.StatusForbidden}}},
		},
	}, nil
}

func TestGRPCSectionPolicyWithoutFilterReference(t *testing.T) {
	listener := gatewayv1.Listener{Name: "grpc", Protocol: gatewayv1.HTTPProtocolType, Port: 80}
	backend := corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "backend"},
		Spec:       corev1.ServiceSpec{Ports: []corev1.ServicePort{{Port: 8080}}},
	}
	ref := gatewayv1.GRPCBackendRef{BackendRef: gatewayv1.BackendRef{
		BackendObjectReference: gatewayv1.BackendObjectReference{
			Name: "backend", Port: new(gatewayv1.PortNumber(8080)),
		},
	}}
	route := gatewayv1.GRPCRoute{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "grpc"},
		Spec: gatewayv1.GRPCRouteSpec{
			CommonRouteSpec: gatewayv1.CommonRouteSpec{
				ParentRefs: []gatewayv1.ParentReference{{Name: "gateway", SectionName: &listener.Name}},
			},
			Rules: []gatewayv1.GRPCRouteRule{
				{Name: new(gatewayv1.SectionName("protected")), BackendRefs: []gatewayv1.GRPCBackendRef{ref}},
				{Name: new(gatewayv1.SectionName("public")), BackendRefs: []gatewayv1.GRPCBackendRef{ref}},
			},
		},
	}
	resolvers := routepolicies.ExtensionPolicyResolvers{fixtureSectionPolicy{section: routepolicies.SectionKey{
		Route: helpers.NewRouteKey("GRPCRoute", route.Namespace, route.Name),
		Name:  "protected",
	}}}
	policies, err := resolvers.ResolveAndUpdateStatus(t.Context(), nil, routepolicies.Input{}, nil)
	require.NoError(t, err)

	routes := toGRPCRoutes(hivetest.Logger(t), listener, nil, []gatewayv1.GRPCRoute{route},
		[]corev1.Service{backend}, nil, nil, nil, routefilters.ExtensionFilterResults{}, policies)
	require.Len(t, routes, 2)
	require.NotNil(t, routes[0].SourceRule)
	require.Equal(t, "protected", routes[0].SourceRule.SectionName)
	require.Equal(t, &model.DirectResponse{StatusCode: http.StatusForbidden}, routes[0].DirectResponse)
	require.Nil(t, routes[1].DirectResponse)
	require.Equal(t, routes[0].GetMatchKey(), routes[1].GetMatchKey())
	require.NotEqual(t, routes[0].GetBackendAggregationKey(), routes[1].GetBackendAggregationKey())

	withoutPolicy := extractGRPCRoutes(hivetest.Logger(t), nil, route, []corev1.Service{backend}, nil, nil, nil)
	require.Len(t, withoutPolicy, 2)
	require.Equal(t, withoutPolicy[0].GetBackendAggregationKey(), withoutPolicy[1].GetBackendAggregationKey())

	filters := map[int][]routefilters.ReferenceResult{
		0: {{Effects: []routeeffects.HTTPRuleEffect{{Filter: &model.HTTPFilterActivation{Name: "filter"}}}}},
	}
	withFilter := extractGRPCRoutesWithFilters(hivetest.Logger(t), nil, route, []corev1.Service{backend},
		nil, nil, nil, filters, listener.Protocol, routepolicies.ExtensionPolicyResults{})
	require.Len(t, withFilter, 2)
	require.NotEqual(t, withFilter[0].GetBackendAggregationKey(), withFilter[1].GetBackendAggregationKey())
}
