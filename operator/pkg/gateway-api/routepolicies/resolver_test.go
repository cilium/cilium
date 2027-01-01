package routepolicies

import (
	"context"
	"errors"
	"testing"

	envoyrbac "github.com/envoyproxy/go-control-plane/envoy/config/rbac/v3"
	networkrbac "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/rbac/v3"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/wrapperspb"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/cilium/cilium/operator/pkg/gateway-api/helpers"
	"github.com/cilium/cilium/operator/pkg/gateway-api/routeeffects"
	"github.com/cilium/cilium/operator/pkg/model"
	"github.com/cilium/cilium/operator/pkg/model/translation"
)

var fixturePolicyFilterPriority = translation.HTTPFilterPriority{Name: "Policy", Order: 5}

type fixturePolicyExtension struct {
	result ExtensionPolicyResult
	kind   string
}

func (p fixturePolicyExtension) PolicyKind() schema.GroupKind {
	kind := p.kind
	if kind == "" {
		kind = "Policy"
	}
	return schema.GroupKind{Group: "test.example", Kind: kind}
}

func (fixturePolicyExtension) HTTPFilterPriorities() []translation.HTTPFilterPriority {
	return []translation.HTTPFilterPriority{fixturePolicyFilterPriority}
}

func (p fixturePolicyExtension) ResolvePolicies(
	context.Context, Input,
) (ExtensionPolicyResult, error) {
	return p.result, nil
}

type fixtureHTTPConfig struct{}

func (fixtureHTTPConfig) EnvoyConfig() (proto.Message, error) {
	return wrapperspb.String("fixture"), nil
}

func TestInvalidPolicyFilterDefinitionsLeaveStatusUntouched(t *testing.T) {
	kind := fixturePolicyExtension{}.PolicyKind()
	existing := translation.HTTPFilterName(kind, "existing")
	policy := translation.HTTPFilterName(kind, "policy")
	invalidRBAC, err := anypb.New(&networkrbac.RBAC{Rules: &envoyrbac.RBAC{Action: 99}})
	require.NoError(t, err)
	for _, tc := range []struct {
		name         string
		definitions  translation.HTTPFilterDefinitions
		activation   model.HTTPFilterActivation
		network      []model.NetworkFilter
		errorMessage string
	}{
		{
			name:         "duplicate filter definition",
			definitions:  translation.HTTPFilterDefinitions{existing: {Config: fixtureHTTPConfig{}}},
			activation:   model.HTTPFilterActivation{Name: existing},
			errorMessage: "conflicting HTTP filter definitions",
		},
		{
			name:         "missing definition",
			activation:   model.HTTPFilterActivation{Name: "missing"},
			errorMessage: "missing definition for HTTP route filter",
		},
		{
			name: "unqualified filter definition",
			definitions: translation.HTTPFilterDefinitions{
				"unqualified": {Priority: fixturePolicyFilterPriority, Config: fixtureHTTPConfig{}},
			},
			activation:   model.HTTPFilterActivation{Name: "unqualified"},
			errorMessage: "must use its GroupKind prefix",
		},
		{
			name: "undeclared filter priority",
			definitions: translation.HTTPFilterDefinitions{
				policy: {Priority: translation.HTTPFilterPriority{Name: "other", Order: 6}, Config: fixtureHTTPConfig{}},
			},
			activation:   model.HTTPFilterActivation{Name: policy},
			errorMessage: "uses undeclared priority",
		},
		{
			name: "missing route config",
			definitions: translation.HTTPFilterDefinitions{
				policy: {Priority: fixturePolicyFilterPriority, Config: fixtureHTTPConfig{}},
			},
			activation:   model.HTTPFilterActivation{Name: policy, ConfigKey: "missing"},
			errorMessage: "missing route configuration",
		},
		{
			name: "empty required config key",
			definitions: translation.HTTPFilterDefinitions{
				policy: {
					Priority: fixturePolicyFilterPriority, Config: fixtureHTTPConfig{}, RequireConfigKey: true,
				},
			},
			activation:   model.HTTPFilterActivation{Name: policy},
			errorMessage: "requires a non-empty ConfigKey",
		},
		{
			name:         "invalid TLS filter name",
			network:      []model.NetworkFilter{{Config: invalidRBAC}},
			errorMessage: "invalid Envoy filter name",
		},
		{
			name:         "missing TLS filter config",
			network:      []model.NetworkFilter{{Name: "rbac"}},
			errorMessage: "missing configuration for TLS network filter",
		},
		{
			name:         "invalid TLS filter config",
			network:      []model.NetworkFilter{{Name: "rbac", Config: invalidRBAC}},
			errorMessage: "invalid configuration for TLS network filter",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			scheme := runtime.NewScheme()
			require.NoError(t, gatewayv1.Install(scheme))
			before := &gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "gateway"}}
			c := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(before).WithObjects(before).Build()
			key := client.ObjectKeyFromObject(before)
			require.NoError(t, c.Get(ctx, key, before))
			after := before.DeepCopy()
			after.Status.Conditions = []metav1.Condition{{Type: "Accepted", Status: metav1.ConditionTrue}}
			section := SectionKey{Route: helpers.NewRouteKey("HTTPRoute", "apps", "route"), Name: "protected"}
			route := helpers.NewRouteKey("TLSRoute", "apps", "route")
			resolvers := ExtensionPolicyResolvers{fixturePolicyExtension{result: ExtensionPolicyResult{
				Sections:              map[SectionKey][]routeeffects.HTTPRuleEffect{section: {{Filter: &tc.activation}}},
				HTTPFilterDefinitions: tc.definitions,
				PolicyStatuses:        []StatusUpdate{{Before: before, After: after}},
				Routes:                map[helpers.RouteKey]L4RouteEffect{route: {TLSNetworkFilters: tc.network}},
			}}}
			filters := translation.HTTPFilterDefinitions{existing: {Config: fixtureHTTPConfig{}}}
			_, err := resolvers.ResolveAndUpdateStatus(ctx, c, Input{Gateway: before}, filters)
			require.ErrorContains(t, err, tc.errorMessage)
			require.NoError(t, c.Get(ctx, key, before))
			require.Empty(t, before.Status.Conditions)
			require.Len(t, filters, 1)
		})
	}
}

func TestPolicyEffectOrder(t *testing.T) {
	route := helpers.NewRouteKey("TLSRoute", "apps", "route")
	config, err := anypb.New(&networkrbac.RBAC{StatPrefix: "test"})
	require.NoError(t, err)
	first := L4RouteEffect{TLSNetworkFilters: []model.NetworkFilter{
		{Name: "first-in-policy", Config: config}, {Name: "second-in-policy", Config: config},
	}}
	last := L4RouteEffect{TLSNetworkFilters: []model.NetworkFilter{{Name: "last-in-chain", Config: config}}}
	resolvers := ExtensionPolicyResolvers{
		fixturePolicyExtension{kind: "ZPolicy", result: ExtensionPolicyResult{
			Routes: map[helpers.RouteKey]L4RouteEffect{route: last},
		}},
		fixturePolicyExtension{kind: "APolicy", result: ExtensionPolicyResult{
			Routes: map[helpers.RouteKey]L4RouteEffect{route: first},
		}},
	}

	result, err := resolvers.ResolveAndUpdateStatus(t.Context(), nil, Input{}, nil)
	require.NoError(t, err)
	require.Equal(t, []L4RouteEffect{first, last}, result.ForRoute(route))
	require.Equal(t, "ZPolicy", resolvers[0].PolicyKind().Kind)
}

func TestPolicyStatusConflictPreservesEffectsAndRetries(t *testing.T) {
	ctx := t.Context()
	scheme := runtime.NewScheme()
	require.NoError(t, gatewayv1.Install(scheme))
	first := &gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "first"}}
	second := &gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "second"}}
	var conflictInjected bool
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(first, second).WithStatusSubresource(first).
		WithInterceptorFuncs(interceptor.Funcs{
			SubResourcePatch: func(
				ctx context.Context, c client.Client, subResource string, obj client.Object,
				patch client.Patch, opts ...client.SubResourcePatchOption,
			) error {
				if obj.GetName() == first.Name && !conflictInjected {
					conflictInjected = true
					concurrent := first.DeepCopy()
					require.NoError(t, c.Get(ctx, client.ObjectKeyFromObject(first), concurrent))
					meta.SetStatusCondition(&concurrent.Status.Conditions, metav1.Condition{
						Type: "ConcurrentWrite", Status: metav1.ConditionTrue, Reason: "OtherController",
					})
					require.NoError(t, c.Status().Update(ctx, concurrent))
					resource := gatewayv1.SchemeGroupVersion.WithResource("gateways").GroupResource()
					return k8serrors.NewConflict(resource, obj.GetName(), errors.New("concurrent status write"))
				}
				return c.SubResource(subResource).Patch(ctx, obj, patch, opts...)
			},
		}).Build()

	target := SectionKey{Route: helpers.NewRouteKey("HTTPRoute", "apps", "route"), Name: "protected"}
	effect := routeeffects.HTTPRuleEffect{DirectResponse: &model.DirectResponse{StatusCode: 403}}
	resolve := func() ExtensionPolicyResults {
		var updates []StatusUpdate
		for _, gateway := range []*gatewayv1.Gateway{first, second} {
			require.NoError(t, c.Get(ctx, client.ObjectKeyFromObject(gateway), gateway))
			if meta.IsStatusConditionTrue(gateway.Status.Conditions, "Accepted") {
				continue
			}
			after := gateway.DeepCopy()
			meta.SetStatusCondition(&after.Status.Conditions, metav1.Condition{
				Type: "Accepted", Status: metav1.ConditionTrue, Reason: "Accepted",
			})
			updates = append(updates, StatusUpdate{Before: gateway, After: after})
		}
		resolvers := ExtensionPolicyResolvers{fixturePolicyExtension{result: ExtensionPolicyResult{
			Sections:       map[SectionKey][]routeeffects.HTTPRuleEffect{target: {effect}},
			PolicyStatuses: updates,
		}}}
		results, err := resolvers.ResolveAndUpdateStatus(ctx, c, Input{Gateway: first}, nil)
		require.NoError(t, err)
		require.Equal(t, []routeeffects.HTTPRuleEffect{effect}, results.ForSection(target))
		return results
	}

	require.Positive(t, resolve().StatusRetryAfter)
	require.NoError(t, c.Get(ctx, client.ObjectKeyFromObject(first), first))
	require.False(t, meta.IsStatusConditionTrue(first.Status.Conditions, "Accepted"))
	require.True(t, meta.IsStatusConditionTrue(first.Status.Conditions, "ConcurrentWrite"))
	require.NoError(t, c.Get(ctx, client.ObjectKeyFromObject(second), second))
	require.True(t, meta.IsStatusConditionTrue(second.Status.Conditions, "Accepted"))

	require.Zero(t, resolve().StatusRetryAfter)
	require.NoError(t, c.Get(ctx, client.ObjectKeyFromObject(first), first))
	require.True(t, meta.IsStatusConditionTrue(first.Status.Conditions, "Accepted"))
	require.True(t, meta.IsStatusConditionTrue(first.Status.Conditions, "ConcurrentWrite"))
}
