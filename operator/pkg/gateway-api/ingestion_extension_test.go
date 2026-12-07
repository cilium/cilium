// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package gateway_api

import (
	"context"
	"errors"
	"testing"

	"github.com/cilium/hive"
	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/require"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/cilium/cilium/operator/pkg/gateway-api/loading"
	"github.com/cilium/cilium/operator/pkg/model"
)

type testIngestionExtension struct {
	name     string
	order    int
	disabled bool
	apply    func(*model.Model) (*model.Model, error)
}

func (e testIngestionExtension) Name() string  { return e.name }
func (e testIngestionExtension) Order() int    { return e.order }
func (e testIngestionExtension) Enabled() bool { return !e.disabled }
func (e testIngestionExtension) Apply(
	_ context.Context, _ *gatewayv1.Gateway, _ *loading.TranslationInputs, m *model.Model,
) (*model.Model, error) {
	return e.apply(m)
}

type testIngestionExtensionOut struct {
	cell.Out

	Extensions []IngestionExtension `group:"gateway-api-ingestion-extensions,flatten"`
}

func TestIngestionExtensionsFromHive(t *testing.T) {
	initial := &model.Model{}
	replacement := &model.Model{HTTP: []model.HTTPListener{{Name: "replacement"}}}
	var applied []string
	var runner IngestionExtensions

	h := hive.New(cell.Module("ingestion-extensions", "Ingestion extensions",
		cell.Provide(func() testIngestionExtensionOut {
			return testIngestionExtensionOut{Extensions: []IngestionExtension{
				testIngestionExtension{name: "last", order: 30, apply: func(m *model.Model) (*model.Model, error) {
					applied = append(applied, "last")
					require.Same(t, replacement, m)
					return m, nil
				}},
				testIngestionExtension{name: "disabled", order: 20, disabled: true},
				testIngestionExtension{name: "first", order: 10, apply: func(m *model.Model) (*model.Model, error) {
					applied = append(applied, "first")
					require.Same(t, initial, m)
					return replacement, nil
				}},
			}}
		}),
		cell.Invoke(func(params struct {
			cell.In
			Extensions []IngestionExtension `group:"gateway-api-ingestion-extensions"`
		}) error {
			var err error
			runner, err = NewIngestionExtensions(params.Extensions)
			return err
		}),
	))
	require.NoError(t, h.Populate(hivetest.Logger(t)))
	result, err := runner.Apply(t.Context(), nil, nil, initial)
	require.NoError(t, err)
	require.Same(t, replacement, result)
	require.Equal(t, []string{"first", "last"}, applied)
}

func TestValidateIngestionExtensions(t *testing.T) {
	first := testIngestionExtension{name: "first", order: 10}
	for _, tt := range []struct {
		extensions []IngestionExtension
		message    string
	}{
		{[]IngestionExtension{nil}, "must not be nil"},
		{[]IngestionExtension{testIngestionExtension{}}, "name must not be empty"},
		{[]IngestionExtension{first, first}, "registered more than once"},
		{[]IngestionExtension{first, testIngestionExtension{name: "second", order: 10}}, "use the same order 10"},
	} {
		t.Run(tt.message, func(t *testing.T) {
			_, err := NewIngestionExtensions(tt.extensions)
			require.ErrorContains(t, err, tt.message)
		})
	}
}

func TestGatewayAPIValidatesIngestionExtensionsOnlyWhenEnabled(t *testing.T) {
	duplicate := testIngestionExtension{name: "duplicate", order: 10}
	params := gatewayAPIParams{
		Preconditions:       &gatewayAPIPreconditions{},
		IngestionExtensions: []IngestionExtension{duplicate, duplicate},
	}
	require.NoError(t, initGatewayAPIController(params))

	params.Preconditions.Enabled = true
	require.ErrorContains(
		t, initGatewayAPIController(params), `ingestion extension name "duplicate" is registered more than once`,
	)
}

func TestIngestionExtensionsErrors(t *testing.T) {
	initial := &model.Model{}
	result, err := (IngestionExtensions{}).Apply(t.Context(), nil, nil, initial)
	require.NoError(t, err)
	require.Same(t, initial, result)

	extensionError := errors.New("extension failed")
	for _, tt := range []struct {
		err     error
		message string
	}{
		{extensionError, `ingestion extension "first" failed`},
		{nil, `ingestion extension "first" returned a nil model`},
	} {
		t.Run(tt.message, func(t *testing.T) {
			extensions := IngestionExtensions{ordered: []IngestionExtension{
				testIngestionExtension{name: "first", apply: func(*model.Model) (*model.Model, error) {
					return nil, tt.err
				}},
				testIngestionExtension{name: "unreachable"},
			}}
			_, err := extensions.Apply(t.Context(), nil, nil, initial)
			require.ErrorContains(t, err, tt.message)
			if tt.err != nil {
				require.ErrorIs(t, err, tt.err)
			}
		})
	}
}
