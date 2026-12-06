// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package builder

import (
	_ "embed"

	"github.com/cilium/cilium/cilium-cli/connectivity/check"
	"github.com/cilium/cilium/cilium-cli/connectivity/tests"
	"github.com/cilium/cilium/cilium-cli/utils/features"
)

var (
	//go:embed manifests/groupref-ingress.yaml
	groupRefIngressYAML string

	//go:embed manifests/groupref-egress.yaml
	groupRefEgressYAML string
)

type groupRefIngress struct{}

func (groupRefIngress) build(ct *check.ConnectivityTest, templates map[string]string) {
	newTest("groupref-ingress", ct).
		WithCiliumVersion(">=1.21.0").
		WithUnsafeTests().
		WithFeatureRequirements(
			features.RequireEnabled(features.DummyGroupRefProvider),
			features.RequireEnabled(features.NodeWithoutCilium),
		).
		WithIPRoutesFromOutsideToPodCIDRs().
		WithStaticRoutesHostNetNSDaemonSet().
		WithResources(templates["groupRefIngressYAML"]).
		WithScenarios(tests.FromCIDRToPod(tests.FromCIDRToPodWithRetry(tests.WithRetryAll()))).
		WithExpectations(func(_ *check.Action) (egress, ingress check.Result) {
			return check.ResultNone, check.ResultOK
		})
}

type groupRefEgress struct{}

func (groupRefEgress) build(ct *check.ConnectivityTest, templates map[string]string) {
	newTest("groupref-egress", ct).
		WithCiliumVersion(">=1.21.0").
		WithFeatureRequirements(features.RequireEnabled(features.DummyGroupRefProvider)).
		WithResources(templates["groupRefEgressYAML"]).
		WithScenarios(tests.PodToCIDR(tests.WithRetryAll())).
		WithExpectations(func(_ *check.Action) (egress, ingress check.Result) {
			return check.ResultOK, check.ResultNone
		})
}
