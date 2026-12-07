// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package gateway_api

import (
	"cmp"
	"context"
	"fmt"
	"slices"

	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/cilium/cilium/operator/pkg/gateway-api/loading"
	"github.com/cilium/cilium/operator/pkg/model"
)

type IngestionExtension interface {
	Name() string
	Order() int
	Enabled() bool
	Apply(
		ctx context.Context,
		readOnlyGateway *gatewayv1.Gateway,
		readOnlyResourceCandidates *loading.TranslationInputs,
		attachedModel *model.Model,
	) (*model.Model, error)
}

type IngestionExtensions struct {
	ordered []IngestionExtension
}

func NewIngestionExtensions(extensions []IngestionExtension) (IngestionExtensions, error) {
	names := make(map[string]struct{}, len(extensions))
	orders := make(map[int]string, len(extensions))
	for _, extension := range extensions {
		if extension == nil {
			return IngestionExtensions{}, fmt.Errorf("ingestion extension must not be nil")
		}
		name := extension.Name()
		if name == "" {
			return IngestionExtensions{}, fmt.Errorf("ingestion extension name must not be empty")
		}
		if _, exists := names[name]; exists {
			return IngestionExtensions{}, fmt.Errorf("ingestion extension name %q is registered more than once", name)
		}
		names[name] = struct{}{}

		order := extension.Order()
		if existing, exists := orders[order]; exists {
			return IngestionExtensions{}, fmt.Errorf(
				"ingestion extensions %q and %q use the same order %d", existing, name, order,
			)
		}
		orders[order] = name
	}

	ordered := slices.Clone(extensions)
	slices.SortFunc(ordered, func(a, b IngestionExtension) int { return cmp.Compare(a.Order(), b.Order()) })
	return IngestionExtensions{ordered: ordered}, nil
}

func (extensions IngestionExtensions) Apply(
	ctx context.Context, gateway *gatewayv1.Gateway, inputs *loading.TranslationInputs, m *model.Model,
) (*model.Model, error) {
	for _, extension := range extensions.ordered {
		if !extension.Enabled() {
			continue
		}
		updated, err := extension.Apply(ctx, gateway, inputs, m)
		if err != nil {
			return nil, fmt.Errorf("ingestion extension %q failed: %w", extension.Name(), err)
		}
		if updated == nil {
			return nil, fmt.Errorf("ingestion extension %q returned a nil model", extension.Name())
		}
		m = updated
	}
	return m, nil
}
