// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package builder

import (
	"github.com/cilium/cilium/cilium-cli/connectivity/check"
	"github.com/cilium/cilium/cilium-cli/connectivity/tests"
	"github.com/cilium/cilium/cilium-cli/utils/features"
	"github.com/cilium/cilium/pkg/versioncheck"
)

type strictModeEncryption struct{}

func (t strictModeEncryption) build(ct *check.ConnectivityTest, _ map[string]string) {
	// Only test the IP families for which strict mode CIDRs are configured.
	families := strictModeEgressIPFamilies(ct)
	newTest("strict-mode-encryption", ct).
		WithUnsafeTests().
		// Until https://github.com/cilium/cilium/pull/35454 is backported to <1.17.0
		WithCiliumVersion(">=1.17.0 <1.18.0").
		WithFeatureRequirements(
			features.RequireEnabled(features.EncryptionStrictModeEgress),
			// Strict mode is only supported with WireGuard
			features.RequireMode(features.EncryptionPod, "wireguard"),
			// Strict mode always allows host-to-host tunnel traffic
			features.RequireDisabled(features.Tunnel),
		).
		WithCondition(func() bool { return len(families) > 0 }).
		WithScenarios(tests.PodToPodMissingIPCache(tests.WithIPFamilies(families...))).
		WithExpectations(func(_ *check.Action) (egress, ingress check.Result) {
			return check.ResultEgressUnencryptedDrop, check.ResultEgressUnencryptedDrop
		})

	newTest("strict-mode-encryption-v2", ct).
		WithUnsafeTests().
		WithCiliumVersion(">=1.18.0").
		WithFeatureRequirements(
			features.RequireEnabled(features.EncryptionStrictModeEgress),
			features.RequireEnabled(features.EncryptionPod),
			// Strict mode always allows host-to-host tunnel traffic
			features.RequireDisabled(features.Tunnel),
		).
		WithCondition(func() bool {
			if len(families) == 0 {
				return false
			}
			if ok, _ := ct.Features.MatchRequirements(features.RequireMode(features.EncryptionPod, "ipsec")); ok {
				if !versioncheck.MustCompile(">=1.19.0")(ct.CiliumVersion) {
					return false
				}
			}
			return true
		}).
		WithScenarios(tests.PodToPodMissingIPCacheV2(tests.WithIPFamilies(families...))).
		WithExpectations(func(_ *check.Action) (egress, ingress check.Result) {
			return check.ResultEgressUnencryptedDrop, check.ResultEgressUnencryptedDrop
		})
}

func strictModeEgressIPFamilies(ct *check.ConnectivityTest) []features.IPFamily {
	var families []features.IPFamily
	if ct.Features[features.EncryptionStrictModeEgressIPv4].Enabled {
		families = append(families, features.IPFamilyV4)
	}
	if ct.Features[features.EncryptionStrictModeEgressIPv6].Enabled {
		families = append(families, features.IPFamilyV6)
	}
	return families
}
