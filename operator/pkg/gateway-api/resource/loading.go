// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package resource

import (
	"cmp"
	"context"
	"log/slog"
	"slices"

	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/cilium/cilium/operator/pkg/gateway-api/loading"
)

type TranslationInputLoader struct {
	reader  client.Reader
	loaders []Loadable
}

func NewTranslationInputLoader(reader client.Reader, loaders []Loadable) *TranslationInputLoader {
	ordered := slices.Clone(loaders)
	slices.SortStableFunc(ordered, func(a, b Loadable) int {
		return cmp.Compare(a.Priority(), b.Priority())
	})

	return &TranslationInputLoader{reader: reader, loaders: ordered}
}

func (l *TranslationInputLoader) Load(ctx context.Context, scopedLog *slog.Logger, gw *gatewayv1.Gateway, gatewayClass *gatewayv1.GatewayClass) (loading.TranslationInputs, error) {
	state := loading.NewLoadState(gw, gatewayClass, scopedLog)
	for _, loader := range l.loaders {
		if !loader.ShouldLoad(state) {
			continue
		}
		if err := loader.Load(ctx, l.reader, state); err != nil {
			return loading.TranslationInputs{}, err
		}
	}

	return state.Inputs, nil
}
