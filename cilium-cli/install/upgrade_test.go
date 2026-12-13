// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package install

import (
	"context"
	"io"
	"slices"
	"testing"
	"time"

	"github.com/blang/semver/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"helm.sh/helm/v4/pkg/action"
	chartcommon "helm.sh/helm/v4/pkg/chart/common"
	chartv2 "helm.sh/helm/v4/pkg/chart/v2"
	"helm.sh/helm/v4/pkg/cli/values"
	kubefake "helm.sh/helm/v4/pkg/kube/fake"
	"helm.sh/helm/v4/pkg/registry"
	rcommon "helm.sh/helm/v4/pkg/release/common"
	v1release "helm.sh/helm/v4/pkg/release/v1"
	"helm.sh/helm/v4/pkg/storage"
	"helm.sh/helm/v4/pkg/storage/driver"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/cilium/cilium/cilium-cli/k8s"
)

type fakeK8sInstallerClient struct {
	apiServerHost        string
	apiServerPort        string
	flavor               k8s.Flavor
	daemonSets           *appsv1.DaemonSetList
	patchDaemonSetCalled bool
}

func (f *fakeK8sInstallerClient) ListNodes(context.Context, metav1.ListOptions) (*corev1.NodeList, error) {
	return &corev1.NodeList{}, nil
}

func (f *fakeK8sInstallerClient) GetAPIServerHostAndPort() (string, string) {
	return f.apiServerHost, f.apiServerPort
}

func (f *fakeK8sInstallerClient) ListDaemonSet(context.Context, string, metav1.ListOptions) (*appsv1.DaemonSetList, error) {
	if f.daemonSets != nil {
		return f.daemonSets, nil
	}
	return &appsv1.DaemonSetList{}, nil
}

func (f *fakeK8sInstallerClient) GetDaemonSet(context.Context, string, string, metav1.GetOptions) (*appsv1.DaemonSet, error) {
	return &appsv1.DaemonSet{}, nil
}

func (f *fakeK8sInstallerClient) PatchDaemonSet(context.Context, string, string, types.PatchType, []byte, metav1.PatchOptions) (*appsv1.DaemonSet, error) {
	f.patchDaemonSetCalled = true
	return &appsv1.DaemonSet{}, nil
}

func (f *fakeK8sInstallerClient) GetEndpointSlice(context.Context, string, string, metav1.GetOptions) (*discoveryv1.EndpointSlice, error) {
	return &discoveryv1.EndpointSlice{}, nil
}

func (f *fakeK8sInstallerClient) AutodetectFlavor(context.Context) k8s.Flavor {
	return f.flavor
}

func (f *fakeK8sInstallerClient) ContextName() string {
	return ""
}

func (f *fakeK8sInstallerClient) ClusterName() string {
	return f.flavor.ClusterName
}

func (f *fakeK8sInstallerClient) GetNamespace(context.Context, string, metav1.GetOptions) (*corev1.Namespace, error) {
	return &corev1.Namespace{}, nil
}

func (f *fakeK8sInstallerClient) DeleteNamespace(context.Context, string, metav1.DeleteOptions) error {
	return nil
}

func (f *fakeK8sInstallerClient) DeletePodCollection(context.Context, string, metav1.DeleteOptions, metav1.ListOptions) error {
	return nil
}

func (f *fakeK8sInstallerClient) PatchNode(context.Context, string, types.PatchType, []byte) (*corev1.Node, error) {
	return &corev1.Node{}, nil
}

func newTestHelmChart() *chartv2.Chart {
	now := time.Now()
	return &chartv2.Chart{
		Metadata: &chartv2.Metadata{
			APIVersion: chartv2.APIVersionV2,
			Name:       "cilium",
			Version:    "1.20.5",
		},
		Templates: []*chartcommon.File{
			{
				Name:    "templates/configmap.yaml",
				ModTime: now,
				Data:    []byte("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cilium-test\ndata:\n  host: {{ .Values.k8sServiceHost | quote }}\n"),
			},
		},
		Values: map[string]any{
			"k8sServiceHost":       "",
			"k8sServicePort":       "",
			"kubeProxyReplacement": "false",
			"routingMode":          "",
		},
	}
}

func newTestHelmActionConfig(t *testing.T) *action.Configuration {
	t.Helper()
	t.Setenv("HELM_PLUGINS", t.TempDir())
	t.Setenv("HELM_CONFIG_HOME", t.TempDir())
	t.Setenv("HELM_CACHE_HOME", t.TempDir())
	t.Setenv("HELM_DATA_HOME", t.TempDir())
	registryClient, err := registry.NewClient()
	require.NoError(t, err)
	return &action.Configuration{
		Releases:       storage.Init(driver.NewMemory()),
		KubeClient:     &kubefake.PrintingKubeClient{Out: io.Discard},
		Capabilities:   chartcommon.DefaultCapabilities,
		RegistryClient: registryClient,
	}
}

func TestMaxHistory(t *testing.T) {
	assert := assert.New(t)

	p := Parameters{
		Version:        "1.16.4",
		HelmMaxHistory: 15,
	}

	installer, err := NewK8sInstaller(nil, p)
	assert.NoError(err)
	assert.Equal(15, installer.params.HelmMaxHistory)
}

func seedRelease(t *testing.T, actionConfig *action.Configuration, ch *chartv2.Chart, version int, status rcommon.Status, cfg map[string]any) {
	t.Helper()
	now := time.Now()
	require.NoError(t, actionConfig.Releases.Create(&v1release.Release{
		Name:      "cilium",
		Namespace: "kube-system",
		Version:   version,
		Info: &v1release.Info{
			FirstDeployed: now,
			LastDeployed:  now,
			Status:        status,
			Description:   "Seed release",
		},
		Chart:  ch,
		Config: cfg,
	}))
}

func getReleaseV1(t *testing.T, actionConfig *action.Configuration, version int) *v1release.Release {
	t.Helper()
	reli, err := actionConfig.Releases.Get("cilium", version)
	require.NoError(t, err)
	rel, ok := reli.(*v1release.Release)
	require.True(t, ok)
	return rel
}

func TestUpgradeWithHelm_ReuseValuesPreservesK8sServiceHostAndPort(t *testing.T) {
	actionConfig := newTestHelmActionConfig(t)
	ch := newTestHelmChart()
	seedRelease(t, actionConfig, ch, 1, rcommon.StatusDeployed, map[string]any{
		"kubeProxyReplacement": true,
		"k8sServiceHost":       "172.18.0.2",
		"k8sServicePort":       float64(8443),
	})

	fakeClient := &fakeK8sInstallerClient{
		apiServerHost: "localhost",
		apiServerPort: "11792",
	}
	installer := &K8sInstaller{
		client: fakeClient,
		params: Parameters{
			Writer:                   io.Discard,
			Namespace:                "kube-system",
			HelmReleaseName:          "cilium",
			HelmReuseValues:          true,
			HelmResetThenReuseValues: true,
			HelmOpts: values.Options{
				Values: []string{"encryption.enabled=true", "encryption.type=wireguard"},
			},
		},
		chartVersion: semver.MustParse("1.20.5"),
		chart:        ch,
	}
	k8sClient := &k8s.Client{HelmActionConfig: actionConfig}

	require.NoError(t, installer.UpgradeWithHelm(t.Context(), k8sClient))

	rev2 := getReleaseV1(t, actionConfig, 2)
	assert.Equal(t, "172.18.0.2", rev2.Config["k8sServiceHost"])
	assert.Equal(t, float64(8443), rev2.Config["k8sServicePort"])
	assert.Equal(t, true, rev2.Config["kubeProxyReplacement"])
	assert.Equal(t, map[string]any{"enabled": true, "type": "wireguard"}, rev2.Config["encryption"])
	assert.Equal(t, []string{"encryption.enabled=true", "encryption.type=wireguard"}, installer.params.HelmOpts.Values)
}

func TestUpgradeWithHelm_ValueReuseModes(t *testing.T) {
	tests := []struct {
		name             string
		resetValues      bool
		reuseValues      bool
		resetThenReuse   bool
		cliValues        []string
		priorConfig      map[string]any
		wantHost         any
		wantHostPresent  bool
		wantPort         any
		wantKPR          any
		wantHelmOptCount int
	}{
		{
			name:             "default reset-then-reuse-values preserves prior host and port",
			resetValues:      false,
			reuseValues:      false,
			resetThenReuse:   true,
			priorConfig:      map[string]any{"kubeProxyReplacement": true, "k8sServiceHost": "172.18.0.2", "k8sServicePort": float64(8443)},
			wantHost:         "172.18.0.2",
			wantHostPresent:  true,
			wantPort:         float64(8443),
			wantKPR:          true,
			wantHelmOptCount: 0,
		},
		{
			name:             "reset-values ignores prior config and runs autodetect",
			resetValues:      true,
			reuseValues:      false,
			resetThenReuse:   true,
			priorConfig:      map[string]any{"kubeProxyReplacement": true, "k8sServiceHost": "172.18.0.2", "k8sServicePort": float64(8443)},
			wantHost:         "localhost",
			wantHostPresent:  true,
			wantPort:         int64(11792),
			wantKPR:          true,
			wantHelmOptCount: 3,
		},
		{
			name:             "reset-values and reuse-values both set follows Helm precedence",
			resetValues:      true,
			reuseValues:      true,
			resetThenReuse:   false,
			priorConfig:      map[string]any{"kubeProxyReplacement": true, "k8sServiceHost": "172.18.0.2", "k8sServicePort": float64(8443)},
			wantHost:         "localhost",
			wantHostPresent:  true,
			wantPort:         int64(11792),
			wantKPR:          true,
			wantHelmOptCount: 3,
		},
		{
			name:             "all flags false with empty CLI values preserves prior values without autodetect overwrite",
			resetValues:      false,
			reuseValues:      false,
			resetThenReuse:   false,
			priorConfig:      map[string]any{"kubeProxyReplacement": true, "k8sServiceHost": "172.18.0.2", "k8sServicePort": float64(8443)},
			wantHost:         "172.18.0.2",
			wantHostPresent:  true,
			wantPort:         float64(8443),
			wantKPR:          true,
			wantHelmOptCount: 0,
		},
		{
			name:             "all flags false with CLI values triggers autodetect like Helm upgrade",
			resetValues:      false,
			reuseValues:      false,
			resetThenReuse:   false,
			cliValues:        []string{"encryption.enabled=true"},
			priorConfig:      map[string]any{"kubeProxyReplacement": true, "k8sServiceHost": "172.18.0.2", "k8sServicePort": float64(8443)},
			wantHost:         "localhost",
			wantHostPresent:  true,
			wantPort:         int64(11792),
			wantKPR:          true,
			wantHelmOptCount: 4,
		},
		{
			name:             "explicit CLI k8sServiceHost overrides prior host while keeping prior port",
			resetValues:      false,
			reuseValues:      true,
			resetThenReuse:   false,
			cliValues:        []string{"k8sServiceHost=10.96.0.1"},
			priorConfig:      map[string]any{"kubeProxyReplacement": true, "k8sServiceHost": "172.18.0.2", "k8sServicePort": float64(8443)},
			wantHost:         "10.96.0.1",
			wantHostPresent:  true,
			wantPort:         float64(8443),
			wantKPR:          true,
			wantHelmOptCount: 1,
		},
		{
			// k8sServicePort was omitted from priorConfig, so autodetect legitimately fills only the missing port
			// while leaving prior k8sServiceHost: "" and kubeProxyReplacement: false intact.
			name:             "explicit empty string host and false kubeProxyReplacement in prior release are respected",
			resetValues:      false,
			reuseValues:      true,
			resetThenReuse:   false,
			priorConfig:      map[string]any{"kubeProxyReplacement": false, "k8sServiceHost": ""},
			wantHost:         "",
			wantHostPresent:  true,
			wantPort:         int64(11792),
			wantKPR:          false,
			wantHelmOptCount: 1,
		},
		{
			name:             "all flags false with empty CLI values preserves partial prior config when autodetect fills missing port",
			resetValues:      false,
			reuseValues:      false,
			resetThenReuse:   false,
			priorConfig:      map[string]any{"kubeProxyReplacement": true, "k8sServiceHost": "172.18.0.2"},
			wantHost:         "172.18.0.2",
			wantHostPresent:  true,
			wantPort:         int64(11792),
			wantKPR:          true,
			wantHelmOptCount: 1,
		},
		{
			name:             "explicit CLI nullification clears k8sServiceHost without autodetect re-adding localhost",
			resetValues:      false,
			reuseValues:      true,
			resetThenReuse:   false,
			cliValues:        []string{"k8sServiceHost=null"},
			priorConfig:      map[string]any{"kubeProxyReplacement": true, "k8sServiceHost": "172.18.0.2", "k8sServicePort": float64(8443)},
			wantHostPresent:  false,
			wantPort:         float64(8443),
			wantKPR:          true,
			wantHelmOptCount: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			actionConfig := newTestHelmActionConfig(t)
			ch := newTestHelmChart()
			seedRelease(t, actionConfig, ch, 1, rcommon.StatusDeployed, tt.priorConfig)

			fakeClient := &fakeK8sInstallerClient{
				apiServerHost: "localhost",
				apiServerPort: "11792",
			}
			installer := &K8sInstaller{
				client: fakeClient,
				params: Parameters{
					Writer:                   io.Discard,
					Namespace:                "kube-system",
					HelmReleaseName:          "cilium",
					HelmResetValues:          tt.resetValues,
					HelmReuseValues:          tt.reuseValues,
					HelmResetThenReuseValues: tt.resetThenReuse,
					HelmOpts: values.Options{
						Values: slices.Clone(tt.cliValues),
					},
				},
				chartVersion: semver.MustParse("1.20.5"),
				chart:        ch,
			}

			require.NoError(t, installer.UpgradeWithHelm(t.Context(), &k8s.Client{HelmActionConfig: actionConfig}))

			rev2 := getReleaseV1(t, actionConfig, 2)
			host, hostPresent := rev2.Config["k8sServiceHost"]
			assert.Equal(t, tt.wantHostPresent, hostPresent)
			if tt.wantHostPresent {
				assert.Equal(t, tt.wantHost, host)
			}
			assert.Equal(t, tt.wantPort, rev2.Config["k8sServicePort"])
			assert.Equal(t, tt.wantKPR, rev2.Config["kubeProxyReplacement"])
			assert.Len(t, installer.params.HelmOpts.Values, tt.wantHelmOptCount)
		})
	}
}

func TestUpgradeWithHelm_NestedValuesAndNoMutation(t *testing.T) {
	t.Run("reset-then-reuse-values preserves nested keys without mutating prior config", func(t *testing.T) {
		actionConfig := newTestHelmActionConfig(t)
		ch := newTestHelmChart()

		priorCluster := map[string]any{"name": "prod-cluster", "id": 7}
		priorCNI := map[string]any{"chainingMode": "aws-cni"}
		priorConfig := map[string]any{
			"cluster":              priorCluster,
			"routingMode":          "native",
			"cni":                  priorCNI,
			"kubeProxyReplacement": true,
			"k8sServiceHost":       "172.18.0.2",
			"k8sServicePort":       float64(8443),
		}
		seedRelease(t, actionConfig, ch, 1, rcommon.StatusDeployed, priorConfig)

		fakeClient := &fakeK8sInstallerClient{
			apiServerHost: "localhost",
			apiServerPort: "11792",
			flavor:        k8s.Flavor{Kind: k8s.KindEKS, ClusterName: "ignored-eks-name"},
		}
		installer := &K8sInstaller{
			client: fakeClient,
			params: Parameters{
				Writer:                   io.Discard,
				Namespace:                "kube-system",
				HelmReleaseName:          "cilium",
				HelmResetThenReuseValues: true,
				HelmOpts: values.Options{
					Values: []string{"cluster.id=8"},
				},
			},
			chartVersion: semver.MustParse("1.20.5"),
			chart:        ch,
		}

		require.NoError(t, installer.UpgradeWithHelm(t.Context(), &k8s.Client{HelmActionConfig: actionConfig}))

		assert.Equal(t, "prod-cluster", installer.params.ClusterName)
		assert.Equal(t, DatapathNative, installer.params.DatapathMode)
		assert.False(t, fakeClient.patchDaemonSetCalled, "aws-cni chainingMode from prior release must skip aws-node DaemonSet patching")

		// Verify prior release config and its nested maps were not mutated by MergeMaps/preinstall.
		assert.Equal(t, 7, priorCluster["id"])
		assert.Equal(t, "prod-cluster", priorCluster["name"])
		assert.Equal(t, "aws-cni", priorCNI["chainingMode"])

		rev2 := getReleaseV1(t, actionConfig, 2)
		assert.Equal(t, map[string]any{"name": "prod-cluster", "id": int64(8)}, rev2.Config["cluster"])
		assert.Equal(t, "172.18.0.2", rev2.Config["k8sServiceHost"])
		assert.Equal(t, float64(8443), rev2.Config["k8sServicePort"])
	})

	t.Run("all flags false with empty CLI values preserves prior nested cluster and datapath config", func(t *testing.T) {
		actionConfig := newTestHelmActionConfig(t)
		ch := newTestHelmChart()

		priorConfig := map[string]any{
			"cluster":     map[string]any{"name": "prod-cluster"},
			"routingMode": "native",
		}
		seedRelease(t, actionConfig, ch, 1, rcommon.StatusDeployed, priorConfig)

		fakeClient := &fakeK8sInstallerClient{
			apiServerHost: "localhost",
			apiServerPort: "11792",
			flavor:        k8s.Flavor{Kind: k8s.KindEKS, ClusterName: "ignored-eks-name"},
		}
		installer := &K8sInstaller{
			client: fakeClient,
			params: Parameters{
				Writer:          io.Discard,
				Namespace:       "kube-system",
				HelmReleaseName: "cilium",
			},
			chartVersion: semver.MustParse("1.20.5"),
			chart:        ch,
		}

		require.NoError(t, installer.UpgradeWithHelm(t.Context(), &k8s.Client{HelmActionConfig: actionConfig}))

		rev2 := getReleaseV1(t, actionConfig, 2)
		assert.Equal(t, map[string]any{"name": "prod-cluster"}, rev2.Config["cluster"])
		assert.Equal(t, "native", rev2.Config["routingMode"])
		assert.Equal(t, true, rev2.Config["kubeProxyReplacement"])
		assert.Equal(t, "localhost", rev2.Config["k8sServiceHost"])
		assert.Equal(t, int64(11792), rev2.Config["k8sServicePort"])
	})
}

func TestUpgradeWithHelm_FailedLatestFallsBackToDeployedAndMissingErrors(t *testing.T) {
	t.Run("latest failed revision falls back to last deployed release", func(t *testing.T) {
		actionConfig := newTestHelmActionConfig(t)
		ch := newTestHelmChart()
		seedRelease(t, actionConfig, ch, 1, rcommon.StatusDeployed, map[string]any{
			"kubeProxyReplacement": true,
			"k8sServiceHost":       "172.18.0.2",
			"k8sServicePort":       float64(8443),
		})
		seedRelease(t, actionConfig, ch, 2, rcommon.StatusFailed, map[string]any{
			"kubeProxyReplacement": true,
			"k8sServiceHost":       "198.51.100.42",
			"k8sServicePort":       float64(9999),
		})

		fakeClient := &fakeK8sInstallerClient{
			apiServerHost: "localhost",
			apiServerPort: "11792",
		}
		installer := &K8sInstaller{
			client: fakeClient,
			params: Parameters{
				Writer:          io.Discard,
				Namespace:       "kube-system",
				HelmReleaseName: "cilium",
				HelmReuseValues: true,
			},
			chartVersion: semver.MustParse("1.20.5"),
			chart:        ch,
		}

		require.NoError(t, installer.UpgradeWithHelm(t.Context(), &k8s.Client{HelmActionConfig: actionConfig}))

		rev3 := getReleaseV1(t, actionConfig, 3)
		assert.Equal(t, "172.18.0.2", rev3.Config["k8sServiceHost"])
		assert.Equal(t, float64(8443), rev3.Config["k8sServicePort"])
	})

	t.Run("missing release still returns Helm no deployed releases error", func(t *testing.T) {
		actionConfig := newTestHelmActionConfig(t)
		ch := newTestHelmChart()
		fakeClient := &fakeK8sInstallerClient{
			apiServerHost: "localhost",
			apiServerPort: "11792",
		}
		installer := &K8sInstaller{
			client: fakeClient,
			params: Parameters{
				Writer:          io.Discard,
				Namespace:       "kube-system",
				HelmReleaseName: "cilium",
				HelmReuseValues: true,
			},
			chartVersion: semver.MustParse("1.20.5"),
			chart:        ch,
		}

		err := installer.UpgradeWithHelm(t.Context(), &k8s.Client{HelmActionConfig: actionConfig})
		require.ErrorIs(t, err, driver.ErrNoDeployedReleases)
	})
}
