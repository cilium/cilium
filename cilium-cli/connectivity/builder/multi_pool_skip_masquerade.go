// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package builder

import (
	"github.com/cilium/cilium/cilium-cli/connectivity/check"
	"github.com/cilium/cilium/cilium-cli/connectivity/tests"
	"github.com/cilium/cilium/cilium-cli/utils/features"
)

type multiPoolSkipMasquerade struct{}

func (t multiPoolSkipMasquerade) build(ct *check.ConnectivityTest, _ map[string]string) {
	newTest("multi-pool-skip-masquerade", ct).
		WithCiliumVersion(">=1.21.0-0").
		WithUnsafeTests().
		WithHostNetNSDaemonSet().
		WithCondition(
			func() bool { return ct.Params().MultiCluster == "" },
			"test requires a single cluster",
		).
		WithFeatureRequirements(
			features.RequireMode(features.CiliumIPAMMode, "multi-pool"),
			features.RequireMode(features.Flavor, "kind"),
			features.RequireEnabled(features.NodeWithoutCilium),
			features.RequireEnabled(features.BPFMasquerade),
			features.RequireDisabled(features.OnlyMasqueradeDefaultPool),
		).
		WithScenarios(tests.MultiPoolSkipMasquerade())
}
