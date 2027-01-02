// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package helm

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/blang/semver/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"helm.sh/helm/v4/pkg/chart/common"
	"helm.sh/helm/v4/pkg/chart/common/util"
	"helm.sh/helm/v4/pkg/chart/v2/loader"
	"helm.sh/helm/v4/pkg/engine"
	"sigs.k8s.io/yaml"

	"github.com/cilium/cilium/cilium-cli/defaults"
)

func TestResolveHelmChartVersion(t *testing.T) {
	type args struct {
		versionFlag        string
		chartDirectoryFlag string
	}
	tests := []struct {
		name    string
		args    args
		want    semver.Version
		wantErr bool
	}{
		{
			name:    "valid-version",
			args:    args{versionFlag: "v1.11.5", chartDirectoryFlag: ""},
			want:    semver.Version{Major: 1, Minor: 11, Patch: 5},
			wantErr: false,
		},
		{
			name:    "missing-version",
			args:    args{versionFlag: "v0.0.0", chartDirectoryFlag: ""},
			wantErr: true,
		},
		{
			name:    "invalid-version",
			args:    args{versionFlag: "random-version", chartDirectoryFlag: ""},
			wantErr: true,
		},
		{
			name:    "valid-chart-directory",
			args:    args{versionFlag: "", chartDirectoryFlag: "./testdata"},
			want:    semver.Version{Major: 1, Minor: 2, Patch: 3},
			wantErr: false,
		},
		{
			name:    "invalid-chart-directory",
			args:    args{versionFlag: "", chartDirectoryFlag: "/invalid/chart-directory"},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, _, err := ResolveHelmChartVersion(tt.args.versionFlag, tt.args.chartDirectoryFlag, defaults.HelmRepository)
			if (err != nil) != tt.wantErr {
				t.Errorf("ResolveHelmChartVersion() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestParseVals(t *testing.T) {
	tests := []struct {
		name    string
		input   []string
		want    map[string]any
		wantErr bool
	}{
		{
			name:    "simple-val",
			input:   []string{"simple=true"},
			want:    map[string]any{"simple": true},
			wantErr: false,
		},
		{
			name:    "two-levels",
			input:   []string{"two.levels=true"},
			want:    map[string]any{"two": map[string]any{"levels": true}},
			wantErr: false,
		},
		{
			name:    "multiple-keys",
			input:   []string{"multiple=true", "keys=true"},
			want:    map[string]any{"multiple": true, "keys": true},
			wantErr: false,
		},
		{
			name:    "string-type",
			input:   []string{"string=testval"},
			want:    map[string]any{"string": "testval"},
			wantErr: false,
		},
		{
			name:    "mixed-type",
			input:   []string{"string=testval", "bool=false"},
			want:    map[string]any{"string": "testval", "bool": false},
			wantErr: false,
		},
		{
			name:  "mixed-levels",
			input: []string{"two.levels=true", "three.levels.deep=true"},
			want: map[string]any{
				"two":   map[string]any{"levels": true},
				"three": map[string]any{"levels": map[string]any{"deep": true}},
			},
			wantErr: false,
		},
		{
			name:    "invalid-input",
			input:   []string{"invalid"},
			wantErr: true,
		},
		{
			name:    "mixed-invalid",
			input:   []string{"testkey=val", "invalid"},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseVals(tt.input)
			if (err != nil) != tt.wantErr {
				t.Errorf("ParseVals() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestGetDefaultVersionString(t *testing.T) {
	versionString := GetDefaultVersionString()
	version, err := semver.ParseTolerant(versionString)
	assert.NoError(t, err)
	assert.Nil(t, version.Pre)
}

// Render the chart's bootstrap: the embedded Envoy bootstrap uses separate Go
// code, so its tests cannot catch Helm selecting a different EDS transport.
func TestEnvoyLocalityClusterXDSMode(t *testing.T) {
	chart, err := loader.LoadDir("../../../install/kubernetes/cilium")
	require.NoError(t, err)
	// Keep the production ConfigMap and shared helpers, without rendering
	// unrelated Kubernetes objects or generating their certificates.
	const configMapTemplate = "templates/cilium-envoy/configmap.yaml"
	templates := chart.Templates[:0]
	for _, template := range chart.Templates {
		if template.Name == configMapTemplate || strings.HasSuffix(template.Name, ".tpl") {
			templates = append(templates, template)
		}
	}
	chart.Templates = templates

	tests := []struct {
		name                 string
		mode                 string
		upgradeCompatibility string
		ads                  bool
		apiType              string
	}{
		{name: "default", ads: true, apiType: "GRPC"},
		{name: "ads", mode: "ads", ads: true, apiType: "GRPC"},
		{name: "strict-ads", mode: "strict-ads", ads: true, apiType: "GRPC"},
		{name: "delta-ads", mode: "delta-ads", ads: true, apiType: "DELTA_GRPC"},
		{name: "split", mode: "split", apiType: "GRPC"},
		{name: "delta-split", mode: "delta-split", apiType: "DELTA_GRPC"},
		{name: "upgrade compatibility", upgradeCompatibility: "1.19", apiType: "GRPC"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			envoy := map[string]any{
				"enabled":      true,
				"nodeLocality": map[string]any{"enabled": true},
			}
			if tt.mode != "" {
				envoy["xdsMode"] = tt.mode
			}
			values, err := util.ToRenderValues(chart, map[string]any{
				"envoy": envoy, "upgradeCompatibility": tt.upgradeCompatibility,
			}, common.ReleaseOptions{Name: "cilium", Namespace: "kube-system", IsInstall: true}, nil)
			require.NoError(t, err)
			rendered, err := engine.Render(chart, values)
			require.NoError(t, err)
			var configMap struct {
				Data map[string]string
			}
			require.NoError(t, yaml.Unmarshal([]byte(rendered["cilium/"+configMapTemplate]), &configMap))
			require.Contains(t, configMap.Data, "bootstrap-config.json")
			var bootstrap struct {
				StaticResources struct {
					Clusters []struct {
						Name             string
						EdsClusterConfig struct {
							EdsConfig map[string]any
						}
					}
				}
				DynamicResources map[string]any
			}
			require.NoError(t, json.Unmarshal([]byte(configMap.Data["bootstrap-config.json"]), &bootstrap))
			var edsConfig map[string]any
			for _, cluster := range bootstrap.StaticResources.Clusters {
				if cluster.Name == "/cilium-locality-cluster" {
					edsConfig = cluster.EdsClusterConfig.EdsConfig
				}
			}
			require.NotNil(t, edsConfig)
			require.Equal(t, "V3", edsConfig["resourceApiVersion"])
			if tt.ads {
				require.Contains(t, edsConfig, "ads", "the locality cluster must use the same ADS stream as LDS and CDS")
				require.NotContains(t, edsConfig, "apiConfigSource")
				require.Equal(t, tt.apiType, bootstrap.DynamicResources["adsConfig"].(map[string]any)["apiType"])
			} else {
				require.NotContains(t, edsConfig, "ads")
				require.NotContains(t, bootstrap.DynamicResources, "adsConfig")
				require.Equal(t, tt.apiType, edsConfig["apiConfigSource"].(map[string]any)["apiType"])
			}
		})
	}
}

func TestGatewayAPISocketLBAndAlgorithmAnnotation(t *testing.T) {
	chart, err := loader.LoadDir("../../../install/kubernetes/cilium")
	require.NoError(t, err)

	const (
		configMapTemplate = "templates/cilium-configmap.yaml"
		notesTemplate     = "templates/NOTES.txt"
		warningsTemplate  = "templates/warnings.txt"
	)
	templates := chart.Templates[:0]
	for _, template := range chart.Templates {
		if template.Name == configMapTemplate ||
			template.Name == notesTemplate ||
			template.Name == warningsTemplate ||
			strings.HasSuffix(template.Name, ".tpl") {
			templates = append(templates, template)
		}
	}
	chart.Templates = templates

	boolPtr := func(b bool) *bool { return &b }

	tests := []struct {
		name               string
		gatewayAPI         bool
		socketLBNil        bool
		defaultSocketLB    bool
		hostServicesFalse  bool
		hostNamespaceOnly  *bool
		lbAlgorithmAnnot   *bool
		setNilExplicitly   bool
		hubbleRelayNoTLS   bool
		wantAlgorithmAnnot string
		wantHostNSOnly     string
		wantHostNSKey      bool
		wantWarning        bool
	}{
		{
			name:               "defaults with gateway API disabled",
			gatewayAPI:         false,
			defaultSocketLB:    true,
			wantAlgorithmAnnot: "false",
			wantHostNSKey:      false,
			wantWarning:        false,
		},
		{
			name:               "explicit false with gateway API disabled",
			gatewayAPI:         false,
			hostNamespaceOnly:  boolPtr(false),
			lbAlgorithmAnnot:   boolPtr(false),
			wantAlgorithmAnnot: "false",
			wantHostNSOnly:     "false",
			wantHostNSKey:      true,
			wantWarning:        false,
		},
		{
			name:               "explicit nil with gateway API disabled",
			gatewayAPI:         false,
			setNilExplicitly:   true,
			wantAlgorithmAnnot: "false",
			wantHostNSKey:      false,
			wantWarning:        false,
		},
		{
			name:               "explicit true with gateway API disabled",
			gatewayAPI:         false,
			hostNamespaceOnly:  boolPtr(true),
			lbAlgorithmAnnot:   boolPtr(true),
			wantAlgorithmAnnot: "true",
			wantHostNSOnly:     "true",
			wantHostNSKey:      true,
			wantWarning:        false,
		},
		{
			name:               "gateway API enabled defaults both to true",
			gatewayAPI:         true,
			defaultSocketLB:    true,
			wantAlgorithmAnnot: "true",
			wantHostNSOnly:     "true",
			wantHostNSKey:      true,
			wantWarning:        false,
		},
		{
			name:               "gateway API enabled with nil socketLB defaults both to true",
			gatewayAPI:         true,
			socketLBNil:        true,
			wantAlgorithmAnnot: "true",
			wantHostNSOnly:     "true",
			wantHostNSKey:      true,
			wantWarning:        false,
		},
		{
			name:               "gateway API enabled respects legacy hostServices.hostNamespaceOnly=false",
			gatewayAPI:         true,
			socketLBNil:        true,
			hostServicesFalse:  true,
			wantAlgorithmAnnot: "true",
			wantHostNSOnly:     "false",
			wantHostNSKey:      true,
			wantWarning:        true,
		},
		{
			name:               "gateway API enabled respects explicit socketLB.hostNamespaceOnly=false",
			gatewayAPI:         true,
			hostNamespaceOnly:  boolPtr(false),
			wantAlgorithmAnnot: "true",
			wantHostNSOnly:     "false",
			wantHostNSKey:      true,
			wantWarning:        true,
		},
		{
			name:               "gateway API enabled respects explicit bpf.lbAlgorithmAnnotation=false",
			gatewayAPI:         true,
			lbAlgorithmAnnot:   boolPtr(false),
			wantAlgorithmAnnot: "false",
			wantHostNSOnly:     "true",
			wantHostNSKey:      true,
			wantWarning:        true,
		},
		{
			name:               "gateway API enabled respects both explicitly false",
			gatewayAPI:         true,
			hostNamespaceOnly:  boolPtr(false),
			lbAlgorithmAnnot:   boolPtr(false),
			wantAlgorithmAnnot: "false",
			wantHostNSOnly:     "false",
			wantHostNSKey:      true,
			wantWarning:        true,
		},
		{
			name:               "gateway API enabled with both explicitly true has no warning",
			gatewayAPI:         true,
			hostNamespaceOnly:  boolPtr(true),
			lbAlgorithmAnnot:   boolPtr(true),
			wantAlgorithmAnnot: "true",
			wantHostNSOnly:     "true",
			wantHostNSKey:      true,
			wantWarning:        false,
		},
		{
			name:               "gateway API enabled with explicit nil values defaults both to true",
			gatewayAPI:         true,
			setNilExplicitly:   true,
			wantAlgorithmAnnot: "true",
			wantHostNSOnly:     "true",
			wantHostNSKey:      true,
			wantWarning:        false,
		},
		{
			name:               "gateway API warning stays newline-separated from other warnings",
			gatewayAPI:         true,
			hostNamespaceOnly:  boolPtr(false),
			hubbleRelayNoTLS:   true,
			wantAlgorithmAnnot: "true",
			wantHostNSOnly:     "false",
			wantHostNSKey:      true,
			wantWarning:        true,
		},
	}

	const gatewayAPIWarning = "- WARNING: Gateway API is enabled while socketLB.hostNamespaceOnly or bpf.lbAlgorithmAnnotation"

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			userVals := map[string]any{
				"kubeProxyReplacement": true,
				"gatewayAPI":           map[string]any{"enabled": tt.gatewayAPI},
				"bpf":                  map[string]any{},
			}
			if tt.socketLBNil {
				userVals["socketLB"] = nil
			} else if !tt.defaultSocketLB {
				userVals["socketLB"] = map[string]any{"enabled": true}
			}
			if tt.hostServicesFalse {
				userVals["hostServices"] = map[string]any{
					"enabled":           true,
					"hostNamespaceOnly": false,
				}
			}
			if tt.hostNamespaceOnly != nil {
				userVals["socketLB"].(map[string]any)["hostNamespaceOnly"] = *tt.hostNamespaceOnly
			} else if tt.setNilExplicitly {
				userVals["socketLB"].(map[string]any)["hostNamespaceOnly"] = nil
			}
			if tt.lbAlgorithmAnnot != nil {
				userVals["bpf"].(map[string]any)["lbAlgorithmAnnotation"] = *tt.lbAlgorithmAnnot
			} else if tt.setNilExplicitly {
				userVals["bpf"].(map[string]any)["lbAlgorithmAnnotation"] = nil
			}
			if tt.hubbleRelayNoTLS {
				userVals["hubble"] = map[string]any{
					"enabled": true,
					"relay": map[string]any{
						"enabled": true,
						"tls": map[string]any{
							"server": map[string]any{"enabled": false},
						},
					},
				}
			}

			values, err := util.ToRenderValues(chart, userVals, common.ReleaseOptions{
				Name:      "cilium",
				Namespace: "kube-system",
				IsInstall: true,
			}, nil)
			require.NoError(t, err)

			rendered, err := engine.Render(chart, values)
			require.NoError(t, err)

			var configMap struct {
				Data map[string]string
			}
			require.NoError(t, yaml.Unmarshal([]byte(rendered["cilium/"+configMapTemplate]), &configMap))
			assert.Equal(t, tt.wantAlgorithmAnnot, configMap.Data["bpf-lb-algorithm-annotation"])
			if tt.wantHostNSKey {
				assert.Equal(t, tt.wantHostNSOnly, configMap.Data["bpf-lb-sock-hostns-only"])
			} else {
				assert.NotContains(t, configMap.Data, "bpf-lb-sock-hostns-only")
			}

			notes := rendered["cilium/"+notesTemplate]
			if tt.wantWarning {
				assert.Contains(t, notes, gatewayAPIWarning)
				if tt.hubbleRelayNoTLS {
					assert.Contains(t, notes, "WARNINGS:\n- WARNING: TLS is not enabled for the Hubble Relay server")
					assert.Contains(t, notes, "#hubble-data-attacker\n"+gatewayAPIWarning)
				} else {
					assert.Contains(t, notes, "WARNINGS:\n"+gatewayAPIWarning)
				}
			} else {
				assert.NotContains(t, notes, "WARNINGS:")
				assert.NotContains(t, notes, gatewayAPIWarning)
			}
		})
	}

	t.Run("preflight with nil bpf does not panic in warnings", func(t *testing.T) {
		values, err := util.ToRenderValues(chart, map[string]any{
			"preflight": map[string]any{"enabled": true},
			"agent":     false,
			"operator":  map[string]any{"enabled": false},
			"bpf":       nil,
		}, common.ReleaseOptions{
			Name:      "cilium",
			Namespace: "kube-system",
			IsInstall: true,
		}, nil)
		require.NoError(t, err)

		rendered, err := engine.Render(chart, values)
		require.NoError(t, err)
		assert.NotContains(t, rendered["cilium/"+notesTemplate], "WARNINGS:")
	})
}

func TestMergeMaps(t *testing.T) {
	t.Run("nil base map", func(t *testing.T) {
		b := map[string]any{
			"k8sServiceHost": "10.96.0.1",
			"cluster":        map[string]any{"name": "prod"},
		}
		got := MergeMaps(nil, b)
		assert.Equal(t, map[string]any{
			"k8sServiceHost": "10.96.0.1",
			"cluster":        map[string]any{"name": "prod"},
		}, got)

		got["cluster"].(map[string]any)["name"] = "mutated"
		assert.Equal(t, "prod", b["cluster"].(map[string]any)["name"])
	})

	t.Run("nil override map", func(t *testing.T) {
		a := map[string]any{
			"k8sServiceHost": "172.18.0.2",
			"cluster":        map[string]any{"name": "prod", "id": 1},
		}
		got := MergeMaps(a, nil)
		assert.Equal(t, a, got)

		got["k8sServiceHost"] = "changed"
		got["cluster"].(map[string]any)["name"] = "changed"
		assert.Equal(t, "172.18.0.2", a["k8sServiceHost"])
		assert.Equal(t, "prod", a["cluster"].(map[string]any)["name"])
	})

	t.Run("deep nested merge and explicit nil override without mutating inputs", func(t *testing.T) {
		a := map[string]any{
			"k8sServiceHost": "172.18.0.2",
			"k8sServicePort": 8443,
			"cluster": map[string]any{
				"name": "prod",
				"id":   1,
			},
			"nestedOnlyInA": map[string]any{
				"enabled": true,
			},
			"tolerations": []any{
				map[string]any{"key": "node-role", "operator": "Exists"},
			},
		}
		b := map[string]any{
			"k8sServiceHost": nil,
			"cluster": map[string]any{
				"name": "staging",
			},
			"encryption": map[string]any{
				"enabled": true,
			},
		}

		got := MergeMaps(a, b)
		expected := map[string]any{
			"k8sServiceHost": nil,
			"k8sServicePort": 8443,
			"cluster": map[string]any{
				"name": "staging",
				"id":   1,
			},
			"nestedOnlyInA": map[string]any{
				"enabled": true,
			},
			"tolerations": []any{
				map[string]any{"key": "node-role", "operator": "Exists"},
			},
			"encryption": map[string]any{
				"enabled": true,
			},
		}
		assert.Equal(t, expected, got)

		// Mutating merged maps and slices must not affect either input map.
		got["cluster"].(map[string]any)["id"] = 99
		got["nestedOnlyInA"].(map[string]any)["enabled"] = false
		got["tolerations"].([]any)[0].(map[string]any)["operator"] = "Equal"
		got["encryption"].(map[string]any)["enabled"] = false

		assert.Equal(t, "172.18.0.2", a["k8sServiceHost"])
		assert.Equal(t, 1, a["cluster"].(map[string]any)["id"])
		assert.Equal(t, true, a["nestedOnlyInA"].(map[string]any)["enabled"])
		assert.Equal(t, "Exists", a["tolerations"].([]any)[0].(map[string]any)["operator"])
		assert.Equal(t, "staging", b["cluster"].(map[string]any)["name"])
		assert.Equal(t, true, b["encryption"].(map[string]any)["enabled"])
	})
}
