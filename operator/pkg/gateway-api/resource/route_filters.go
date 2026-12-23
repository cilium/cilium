// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package resource

import (
	"fmt"

	"github.com/cilium/cilium/operator/pkg/gateway-api/routefilters"
	"github.com/cilium/cilium/operator/pkg/model/translation"
)

func ValidateHTTPFilterPriorities(registry Registry) error {
	names := make(map[int]string)
	for _, entry := range registry.GetResources() {
		provider, ok := entry.(translation.HTTPFilterPriorityProvider)
		if !ok {
			continue
		}
		for _, priority := range provider.HTTPFilterPriorities() {
			if priority.Name == "" {
				return fmt.Errorf("HTTP filter priority %d from %T has no name", priority.Order, entry)
			}
			if existing, found := names[priority.Order]; found {
				return fmt.Errorf("HTTP filter registrations %q and %q share priority %d",
					existing, priority.Name, priority.Order)
			}
			names[priority.Order] = priority.Name
		}
	}
	return nil
}

func ExtensionFilterResolvers(registry Registry) (routefilters.ExtensionFilterResolvers, error) {
	resolvers := make(routefilters.ExtensionFilterResolvers)
	for _, entry := range registry.GetResources() {
		resolver, ok := entry.(routefilters.ExtensionFilterResolver)
		if !ok {
			continue
		}
		kind := resolver.FilterKind()
		if kind.Kind == "" {
			return nil, fmt.Errorf("route filter resolver %T has no kind", resolver)
		}
		if _, exists := resolvers[kind]; exists {
			return nil, fmt.Errorf("duplicate route filter resolver for %s", kind)
		}
		resolvers[kind] = resolver
	}
	return resolvers, nil
}
