package routepolicies

import (
	"testing"

	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/cilium/cilium/operator/pkg/gateway-api/helpers"
)

type annotationPolicyFixture struct {
	fixturePolicyExtension
	kind     string
	prefixes map[string]string
}

func (f annotationPolicyFixture) PolicyKind() schema.GroupKind {
	return schema.GroupKind{Group: "test.example", Kind: f.kind}
}

func (f annotationPolicyFixture) ServiceAnnotationPrefixes() map[string]string {
	return f.prefixes
}

func TestServiceAnnotationOwnership(t *testing.T) {
	const prefix = "test.example/policy-"
	newResolver := func(kind, prefix string) annotationPolicyFixture {
		return annotationPolicyFixture{kind: kind, prefixes: map[string]string{prefix: "deny"}}
	}
	for _, invalid := range []string{"", "policy-", ServicePolicyAnnotationsKey} {
		require.ErrorContains(t, ExtensionPolicyResolvers{newResolver("A", invalid)}.
			ValidateServiceAnnotationOwnership(), "invalid Service annotation prefix")
	}
	for _, other := range []string{prefix, prefix + "other-"} {
		resolvers := ExtensionPolicyResolvers{newResolver("A", prefix), newResolver("B", other)}
		require.ErrorContains(t, resolvers.ValidateServiceAnnotationOwnership(), "overlapping Service annotation prefixes")
	}

	owner := newResolver("A", prefix)
	other := newResolver("B", "test.example/other-")
	route := helpers.NewRouteKey("TCPRoute", "test", "route")
	other.result.Routes = map[helpers.RouteKey]L4RouteEffect{route: {
		ServiceAnnotations: map[string]string{prefix: "allow"},
	}}
	_, err := (ExtensionPolicyResolvers{owner, other}).ResolveAndUpdateStatus(t.Context(), nil, Input{}, nil)
	require.ErrorContains(t, err, "does not own Service annotation prefix")
}

func TestReconcileServicePolicyAnnotations(t *testing.T) {
	const prefix = "test.example/policy-"
	const key = prefix + "80-tcp"
	const stale = prefix + "81-tcp"
	resolver := annotationPolicyFixture{kind: "A", prefixes: map[string]string{prefix: "deny"}}
	policies, err := (ExtensionPolicyResolvers{resolver}).ResolveAndUpdateStatus(t.Context(), nil, Input{}, nil)
	require.NoError(t, err)
	existing := map[string]string{stale: "allow", "external": "keep"}
	infrastructure := map[string]string{key: "infrastructure", "infra": "keep", ServicePolicyAnnotationsKey: "external"}
	desired := map[string]string{key: "deny", "external": "unowned"}
	reconciled := policies.ReconcileServiceAnnotations(existing, infrastructure, desired)
	require.Equal(t, map[string]string{
		key: "deny", "external": "keep", "infra": "keep", ServicePolicyAnnotationsKey: key,
	}, reconciled)
	require.Equal(t, map[string]string{stale: "allow", "external": "keep"}, existing)
	require.Equal(t, reconciled, policies.ReconcileServiceAnnotations(reconciled, infrastructure, desired))
	require.Equal(t, map[string]string{"external": "keep", "infra": "keep"},
		(ExtensionPolicyResults{}).ReconcileServiceAnnotations(reconciled, nil, nil))
}
