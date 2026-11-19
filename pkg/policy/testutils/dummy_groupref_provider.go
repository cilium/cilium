// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package testutils

import (
	"github.com/cilium/hive/cell"
	"github.com/spf13/pflag"
	"k8s.io/apimachinery/pkg/runtime/schema"

	ciliumio "github.com/cilium/cilium/pkg/k8s/apis/cilium.io"
	"github.com/cilium/cilium/pkg/policy/api"
)

// TestGroupRefProviderCell registers the test-only group provider when explicitly enabled.
var TestGroupRefProviderCell = cell.Module(
	"policy-groupref-dummy",
	"Test-only GroupRef provider",
	cell.Config(dummyConfig{}),
	cell.Invoke(registerDummy),
)

type dummyConfig struct {
	Register bool `mapstructure:"register-dummy-group-ref-provider"`
}

const TestGroupRefProviderOptionName = "register-dummy-group-ref-provider"

func (def dummyConfig) Flags(flags *pflag.FlagSet) {
	flags.Bool(TestGroupRefProviderOptionName, def.Register, "Register the test-only GroupRef selector provider")
	flags.MarkHidden(TestGroupRefProviderOptionName)
}

func registerDummy(cfg dummyConfig) error {
	if !cfg.Register {
		return nil
	}
	// Dummy provider handles CiliumCIDRGroup. This allow us to avoid
	// implementing separate CRD in the test.
	kind := schema.GroupKind{Group: ciliumio.CustomResourceDefinitionGroup, Kind: "CiliumCIDRGroup"}
	return api.RegisterGroupRefProvider(kind, func(ref api.GroupRef) api.EndpointSelector {
		return api.NewESFromLabels(api.LabelForCIDRGroupRef(ref.Name))
	})
}
