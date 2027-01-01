package resource

import (
	"fmt"

	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/cilium/cilium/operator/pkg/gateway-api/routepolicies"
)

func ExtensionPolicyResolvers(registry Registry) (routepolicies.ExtensionPolicyResolvers, error) {
	var resolvers routepolicies.ExtensionPolicyResolvers
	kinds := make(map[schema.GroupKind]struct{})
	for _, entry := range registry.GetResources() {
		resolver, ok := entry.(routepolicies.ExtensionPolicyResolver)
		if !ok {
			continue
		}
		kind := resolver.PolicyKind()
		if kind.Kind == "" {
			return nil, fmt.Errorf("policy resolver %T has no kind", resolver)
		}
		if _, exists := kinds[kind]; exists {
			return nil, fmt.Errorf("duplicate policy resolver for %s", kind)
		}
		kinds[kind] = struct{}{}
		resolvers = append(resolvers, resolver)
	}
	return resolvers, resolvers.ValidateServiceAnnotationOwnership()
}
