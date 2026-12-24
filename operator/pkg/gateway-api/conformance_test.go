// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package gateway_api

import (
	"context"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"

	gie "sigs.k8s.io/gateway-api-inference-extension/conformance"
	v1 "sigs.k8s.io/gateway-api/apis/v1"
	"sigs.k8s.io/gateway-api/conformance"
	conformancetests "sigs.k8s.io/gateway-api/conformance/tests"
	"sigs.k8s.io/gateway-api/conformance/utils/suite"
	"sigs.k8s.io/gateway-api/conformance/utils/tlog"
	"sigs.k8s.io/gateway-api/pkg/features"

	"github.com/cilium/cilium/operator/pkg/gateway-api/supportedfeatures"
	"github.com/cilium/cilium/pkg/testutils"
	"github.com/cilium/cilium/pkg/time"
)

var (
	usableNetworkAddressesEnv   = "GATEWAY_API_CONFORMANCE_USABLE_NETWORK_ADDRESSES"
	unusableNetworkAddressesEnv = "GATEWAY_API_CONFORMANCE_UNUSABLE_NETWORK_ADDRESSES"
)

// TestConformance runs the conformance tests for Gateway API
// Adapted from https://github.com/kubernetes-sigs/gateway-api/blob/main/conformance/conformance_test.go
// By default, the suite uses Cilium's Gateway and Mesh feature allowlists.
//
// The below command can be used to run the conformance tests locally, you can also run directly from
// IDEs (e.g. Goland, VSCode) with the same settings.
//
//	GATEWAY_API_CONFORMANCE_TESTS=1 go test -v ./operator/pkg/gateway-api \
//		--gateway-class cilium \
//		--supported-features ReferenceGrant,TLSRoute,HTTPRouteQueryParamMatching,HTTPRouteMethodMatching,HTTPResponseHeaderModification,RouteDestinationPortMatching,GatewayClassObservedGenerationBump \
//		--debug -test.run "TestConformance"
//
// You can also pass -test.run to run a specific test
//
//	GATEWAY_API_CONFORMANCE_TESTS=1 go test -v ./operator/pkg/gateway-api \
//		--gateway-class cilium \
//		--supported-features ReferenceGrant,TLSRoute,HTTPRouteQueryParamMatching,HTTPRouteMethodMatching,HTTPResponseHeaderModification,RouteDestinationPortMatching,GatewayClassObservedGenerationBump \
//		--debug -test.run "TestConformance/HTTPRouteDisallowedKind"
func TestConformance(t *testing.T) {
	testutils.GatewayAPIConformanceTest(t)
	var skipTests []string
	options := conformance.DefaultOptions(t)
	if !options.EnableAllSupportedFeatures && len(options.SupportedFeatures) == 0 {
		// Cilium does not publish XMesh status, so use both allowlists for a combined run.
		options.SupportedFeatures = append(supportedfeatures.GatewayAPI(), supportedfeatures.Mesh()...)
	}
	var usableNetworkAddresses []v1.GatewaySpecAddress
	var unusableNetworkAddresses []v1.GatewaySpecAddress
	usableAddresses := os.Getenv(usableNetworkAddressesEnv)
	if usableAddresses == "" {
		t.Logf("Set %s to run this test", features.SupportGatewayStaticAddresses)
		skipTests = append(skipTests, string(features.SupportGatewayStaticAddresses))
	} else {
		addressType := v1.IPAddressType
		for value := range strings.SplitSeq(usableAddresses, ",") {
			usableNetworkAddresses = append(usableNetworkAddresses, v1.GatewaySpecAddress{
				Type:  &addressType,
				Value: value,
			})
		}
	}
	unusableAddresses := os.Getenv(unusableNetworkAddressesEnv)
	if unusableAddresses == "" {
		t.Logf("Set %s to run this test", features.SupportGatewayStaticAddresses)
		skipTests = append(skipTests, string(features.SupportGatewayStaticAddresses))
	} else {
		addressType := v1.IPAddressType
		for value := range strings.SplitSeq(unusableAddresses, ",") {
			unusableNetworkAddresses = append(unusableNetworkAddresses, v1.GatewaySpecAddress{
				Type:  &addressType,
				Value: value,
			})
		}
	}
	options.TimeoutConfig.DefaultPollInterval = 1 * time.Second
	options.UnusableNetworkAddresses = unusableNetworkAddresses
	options.UsableNetworkAddresses = usableNetworkAddresses
	options.SkipTests = append(options.SkipTests, skipTests...)
	if dir := os.Getenv("GATEWAY_API_CONFORMANCE_CILIUM_FAILURE_SYSDUMP_DIR"); dir != "" {
		installCiliumSysdumpHook(t, dir)
	}
	conformance.RunConformanceWithOptions(t, options)
}

func installCiliumSysdumpHook(t *testing.T, dir string) {
	// The suite runner reads a package-global registry. Replace it with a
	// wrapped copy for this run, then restore it after all subtests finish.
	originalTests := conformancetests.ConformanceTests
	t.Cleanup(func() { conformancetests.ConformanceTests = originalTests })
	tests := slices.Clone(originalTests)

	for i, test := range tests {
		// The suite's post-test hook runs after manifest cleanup. Move manifest
		// application into the wrapper so the sysdump can capture cluster state
		// before any test resources are deleted, even if manifest application fails.
		tests[i].Manifests = nil
		tests[i].Test = func(t *testing.T, s *suite.ConformanceTestSuite) {
			// The deferred call runs before the cleanup callback. Both can
			// observe the same failure, so only attempt one dump per case.
			attempted := false
			collect := func() {
				if attempted || !t.Failed() {
					return
				}
				attempted = true
				collectConformanceSysdump(t, dir, test.ShortName)
			}
			defer collect()
			for _, manifest := range test.Manifests {
				tlog.Logf(t, "Applying %s", manifest)
				s.Applier.MustApplyWithCleanup(t, s.Client, s.TimeoutConfig, manifest, s.CleanupTestResources)
			}
			// Cleanup runs after parallel children finish and before the manifest
			// cleanups registered above. The deferred call covers early failures.
			t.Cleanup(collect)
			test.Test(t, s)
		}
	}
	conformancetests.ConformanceTests = tests
}

func collectConformanceSysdump(t *testing.T, dir, testName string) {
	// Go cancels t.Context() before running t.Cleanup callbacks. Use a
	// separate, bounded context so the sysdump can run during cleanup.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	t.Log("Collecting Cilium sysdump before conformance resource cleanup")
	filename := "cilium-sysdump-gateway-api-" + testName + "-<ts>"
	cmd := exec.CommandContext(ctx, "cilium", "sysdump", "--output-filename", filename)
	cmd.Dir = dir
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Logf("Pre-cleanup sysdump failed: %v\n%s", err, output)
	}
}

// Multiple InferencePool backendRefs in a single HTTPRoute rule (weighted split)
// are not supported yet
// use the below command to run the GIE conformance tests:
//
//	GIE_CONFORMANCE_TESTS=1  go test ./operator/pkg/gateway-api \
//	-test.run "TestGIEConformance" --allow-crds-mismatch --gateway-class cilium \
//	-test.skip "TestGIEConformance/GatewayWeightedAcrossTwoInferencePools"
func TestGIEConformance(t *testing.T) {
	testutils.GIEConformanceTest(t)
	var skipTests []string
	options := gie.DefaultOptions(t)
	var usableNetworkAddresses []v1.GatewaySpecAddress
	var unusableNetworkAddresses []v1.GatewaySpecAddress
	usableAddresses := os.Getenv(usableNetworkAddressesEnv)
	if usableAddresses == "" {
		t.Logf("Set %s to run this test", features.SupportGatewayStaticAddresses)
		skipTests = append(skipTests, string(features.SupportGatewayStaticAddresses))
	} else {
		addressType := v1.IPAddressType
		for value := range strings.SplitSeq(usableAddresses, ",") {
			usableNetworkAddresses = append(usableNetworkAddresses, v1.GatewaySpecAddress{
				Type:  &addressType,
				Value: value,
			})
		}
	}
	unusableAddresses := os.Getenv(unusableNetworkAddressesEnv)
	if unusableAddresses == "" {
		t.Logf("Set %s to run this test", features.SupportGatewayStaticAddresses)
		skipTests = append(skipTests, string(features.SupportGatewayStaticAddresses))
	} else {
		addressType := v1.IPAddressType
		for value := range strings.SplitSeq(unusableAddresses, ",") {
			unusableNetworkAddresses = append(unusableNetworkAddresses, v1.GatewaySpecAddress{
				Type:  &addressType,
				Value: value,
			})
		}
	}
	options.TimeoutConfig.DefaultPollInterval = 1 * time.Second
	options.UnusableNetworkAddresses = unusableNetworkAddresses
	options.UsableNetworkAddresses = usableNetworkAddresses
	options.SkipTests = append(options.SkipTests, skipTests...)
	gie.RunConformanceWithOptions(t, options)
}
