// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package install

import (
	"context"
	"errors"
	"fmt"

	"helm.sh/helm/v4/pkg/action"
	chartcommonutil "helm.sh/helm/v4/pkg/chart/common/util"
	"helm.sh/helm/v4/pkg/cli"
	"helm.sh/helm/v4/pkg/getter"
	"helm.sh/helm/v4/pkg/release"
	rcommon "helm.sh/helm/v4/pkg/release/common"
	v1release "helm.sh/helm/v4/pkg/release/v1"
	"helm.sh/helm/v4/pkg/storage/driver"
	"sigs.k8s.io/yaml"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/cilium/cilium/cilium-cli/defaults"
	"github.com/cilium/cilium/cilium-cli/internal/helm"
	"github.com/cilium/cilium/cilium-cli/k8s"
)

func (k *K8sInstaller) shouldReuseReleaseValues(cliVals map[string]any) bool {
	if k.params.HelmResetValues {
		return false
	}
	if k.params.HelmReuseValues || k.params.HelmResetThenReuseValues {
		return true
	}
	return len(cliVals) == 0
}

func (k *K8sInstaller) reusedReleaseValues(k8sClient *k8s.Client, cliVals map[string]any) (map[string]any, error) {
	if !k.shouldReuseReleaseValues(cliVals) {
		return nil, nil
	}
	if k8sClient == nil || k8sClient.HelmActionConfig == nil || k8sClient.HelmActionConfig.Releases == nil {
		return nil, nil
	}

	rel, err := currentReleaseForUpgrade(k8sClient.HelmActionConfig, k.params.HelmReleaseName)
	if errors.Is(err, driver.ErrReleaseNotFound) || errors.Is(err, driver.ErrNoDeployedReleases) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if rel == nil {
		return nil, nil
	}
	// Mirrors action.Upgrade.reuseValues, which sets
	// chart.Values = CoalesceValues(current.Chart, current.Config) under
	// --reuse-values. Use MergeValues so earlier explicit null overrides in
	// rel.Config remain present for preinstall checks.
	if k.params.HelmReuseValues && rel.Chart != nil && rel.Chart.Metadata != nil {
		vals, err := chartcommonutil.MergeValues(rel.Chart, rel.Config)
		if err != nil {
			return nil, fmt.Errorf("failed to merge prior release values: %w", err)
		}
		return vals, nil
	}
	return rel.Config, nil
}

func releaserToV1Release(rel release.Releaser) (*v1release.Release, error) {
	switch r := rel.(type) {
	case v1release.Release:
		return &r, nil
	case *v1release.Release:
		return r, nil
	case nil:
		return nil, nil
	default:
		return nil, fmt.Errorf("unsupported release type: %T", rel)
	}
}

func currentReleaseForUpgrade(actionConfig *action.Configuration, releaseName string) (*v1release.Release, error) {
	lastRel, err := actionConfig.Releases.Last(releaseName)
	if err != nil {
		return nil, err
	}
	v1Last, err := releaserToV1Release(lastRel)
	if err != nil {
		return nil, err
	}
	if v1Last == nil {
		return nil, nil
	}
	if v1Last.Info != nil && v1Last.Info.Status.IsPending() {
		return nil, nil
	}
	if v1Last.Info != nil && v1Last.Info.Status == rcommon.StatusDeployed {
		return v1Last, nil
	}

	deployedRel, err := actionConfig.Releases.Deployed(releaseName)
	if err == nil {
		return releaserToV1Release(deployedRel)
	}
	if errors.Is(err, driver.ErrNoDeployedReleases) {
		if v1Last.Info != nil && (v1Last.Info.Status == rcommon.StatusFailed || v1Last.Info.Status == rcommon.StatusSuperseded) {
			return v1Last, nil
		}
		return nil, nil
	}
	return nil, err
}

func (k *K8sInstaller) UpgradeWithHelm(ctx context.Context, k8sClient *k8s.Client) error {
	if k.params.ListVersions {
		return k.listVersions()
	}
	cliVals, err := k.params.HelmOpts.MergeValues(getter.All(cli.New()))
	if err != nil {
		return err
	}
	existingVals, err := k.reusedReleaseValues(k8sClient, cliVals)
	if err != nil {
		return err
	}
	if err := k.preinstallWithValues(ctx, cliVals, existingVals); err != nil {
		return err
	}

	vals, err := k.params.HelmOpts.MergeValues(getter.All(cli.New()))
	if err != nil {
		return err
	}

	// If all reuse/reset flags are false and the user passed no CLI values,
	// Helm would normally reuse the prior release's Config because newVals is empty.
	// When preinstall appends autodetected keys (e.g. a missing k8sServicePort),
	// enable ResetThenReuseValues so Helm merges those additions over the prior Config
	// instead of discarding keys that preinstall preserved.
	resetThenReuseValues := k.params.HelmResetThenReuseValues
	if !k.params.HelmResetValues && !k.params.HelmReuseValues && !k.params.HelmResetThenReuseValues &&
		len(cliVals) == 0 && len(existingVals) > 0 && len(vals) > 0 {
		resetThenReuseValues = true
	}

	upgradeParams := helm.UpgradeParameters{
		Namespace:            k.params.Namespace,
		Name:                 k.params.HelmReleaseName,
		Chart:                k.chart, // k.chart was initialized in NewK8sInstaller, based on Version and HelmChartDirectory
		Values:               vals,
		ResetValues:          k.params.HelmResetValues,
		ReuseValues:          k.params.HelmReuseValues,
		ResetThenReuseValues: resetThenReuseValues,
		Wait:                 k.params.Wait,
		WaitDuration:         k.params.WaitDuration,
		MaxHistory:           k.params.HelmMaxHistory,

		// In addition to the DryRun i/o, we need to tell Helm not to execute the upgrade
		DryRun:           k.params.DryRun,
		DryRunHelmValues: k.params.DryRunHelmValues,
	}
	rel, err := helm.Upgrade(ctx, k8sClient.HelmActionConfig, upgradeParams)
	if err != nil {
		return err
	}

	if k.params.DryRun {
		accessor, err := release.NewAccessor(rel)
		if err != nil {
			return fmt.Errorf("failed to create release accessor: %w", err)
		}
		fmt.Println(accessor.Manifest())
	}
	if k.params.DryRunHelmValues {
		v1rel, ok := rel.(*v1release.Release)
		if !ok {
			return fmt.Errorf("unsupported release type: %T", rel)
		}
		helmValues, err := yaml.Marshal(v1rel.Config)
		if err != nil {
			return err
		}
		fmt.Println(string(helmValues))
	}
	if !k.params.Restart {
		fmt.Println("⚠️  You maybe need to restart Cilium pods for configmap changes to take effect")
		return nil
	}

	if err := k.client.DeletePodCollection(ctx, k.params.Namespace,
		metav1.DeleteOptions{}, metav1.ListOptions{LabelSelector: defaults.AgentPodSelector}); err != nil {
		return fmt.Errorf("⚠️  unable to restart Cilium pods: %w", err)
	}

	if err := k.client.DeletePodCollection(ctx, k.params.Namespace,
		metav1.DeleteOptions{}, metav1.ListOptions{LabelSelector: defaults.OperatorPodSelector}); err != nil {
		return fmt.Errorf("⚠️  unable to restart Cilium Operator pods: %w", err)
	}

	fmt.Println("♻️  Force restarted Cilium pods")

	return err
}
