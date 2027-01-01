// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package gateway_api

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"

	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	"google.golang.org/protobuf/proto"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/cilium/cilium/pkg/envoy"
	ciliumv2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
)

// TranslationExtension modifies the translated Envoy configuration before it
// is persisted. Implementations must not persist the configuration themselves.
type TranslationExtension interface {
	// Name returns the stable extension name used in diagnostics.
	Name() string

	// Order controls execution order. Lower values run first and values must be unique.
	Order() int

	// Enabled reports whether the extension should be applied.
	Enabled() bool

	// Apply modifies cec for gateway. The extension may defer reconciliation to
	// preserve the last successfully applied configuration.
	Apply(context.Context, *gatewayv1.Gateway, *ciliumv2.CiliumEnvoyConfig) (TranslationExtensionResult, error)
}

// TranslationExtensionResult controls Gateway reconciliation after an
// extension has been applied.
type TranslationExtensionResult struct {
	DeferReconcile bool
}

func (r *gatewayReconciler) applyTranslationExtensions(
	ctx context.Context,
	gateway *gatewayv1.Gateway,
	cec *ciliumv2.CiliumEnvoyConfig,
) (bool, error) {
	if cec == nil {
		return false, nil
	}

	var original rdsFilterChains
	for _, extension := range r.translationExtensions {
		if !extension.Enabled() {
			continue
		}

		if original == nil {
			var err error
			original, err = readRDSFilterChains(cec)
			if err != nil {
				return false, err
			}
		}

		result, err := extension.Apply(ctx, gateway, cec)
		if err != nil {
			return false, fmt.Errorf("translation extension %q failed: %w", extension.Name(), err)
		}

		if result.DeferReconcile {
			return true, nil
		}

		updated, err := readRDSFilterChains(cec)
		if err != nil {
			return false, fmt.Errorf("translation extension %q: %w", extension.Name(), err)
		}
		for _, name := range slices.Sorted(maps.Keys(updated)) {
			chain := updated[name]
			before, exists := original[name]
			if !exists || !equalHTTPFilters(before, chain) {
				return false, fmt.Errorf(
					"translation extension %q changed the HTTP filter chain for RDS %q", extension.Name(), name,
				)
			}
		}
	}

	return false, nil
}

type rdsFilterChains map[string][]*hcmv3.HttpFilter

func readRDSFilterChains(cec *ciliumv2.CiliumEnvoyConfig) (rdsFilterChains, error) {
	chains := make(rdsFilterChains)
	for _, resource := range cec.Spec.Resources {
		if resource.GetTypeUrl() != envoy.ListenerTypeURL {
			continue
		}
		var listener listenerv3.Listener
		if err := resource.UnmarshalTo(&listener); err != nil {
			return nil, fmt.Errorf("decode listener: %w", err)
		}
		for _, chain := range append(listener.FilterChains, listener.DefaultFilterChain) {
			for _, filter := range chain.GetFilters() {
				config := filter.GetTypedConfig()
				if config.GetTypeUrl() != envoy.HttpConnectionManagerTypeURL {
					continue
				}
				var manager hcmv3.HttpConnectionManager
				if err := config.UnmarshalTo(&manager); err != nil {
					return nil, fmt.Errorf("decode HTTP connection manager in listener %q: %w", listener.Name, err)
				}
				name := manager.GetRds().GetRouteConfigName()
				if name == "" {
					continue
				}
				if existing, exists := chains[name]; exists && !equalHTTPFilters(existing, manager.HttpFilters) {
					return nil, fmt.Errorf("inconsistent HTTP filter chains for RDS %q", name)
				}
				chains[name] = manager.HttpFilters
			}
		}
	}
	return chains, nil
}

func equalHTTPFilters(a, b []*hcmv3.HttpFilter) bool {
	return slices.EqualFunc(a, b, func(a, b *hcmv3.HttpFilter) bool { return proto.Equal(a, b) })
}

func orderTranslationExtensions(extensions []TranslationExtension) ([]TranslationExtension, error) {
	names := make(map[string]struct{}, len(extensions))
	orders := make(map[int]string, len(extensions))
	for _, extension := range extensions {
		if extension == nil {
			return nil, fmt.Errorf("translation extension must not be nil")
		}

		name := extension.Name()
		if name == "" {
			return nil, fmt.Errorf("translation extension name must not be empty")
		}

		if _, exists := names[name]; exists {
			return nil, fmt.Errorf("translation extension name %q is registered more than once", name)
		}

		names[name] = struct{}{}
		order := extension.Order()
		if existing, exists := orders[order]; exists {
			return nil, fmt.Errorf("translation extensions %q and %q use the same order %d", existing, name, order)
		}

		orders[order] = name
	}

	ordered := slices.Clone(extensions)
	slices.SortFunc(ordered, func(a, b TranslationExtension) int {
		return cmp.Compare(a.Order(), b.Order())
	})
	return ordered, nil
}
