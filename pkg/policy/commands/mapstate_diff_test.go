// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package commands

import (
	"log/slog"
	"testing"

	"github.com/cilium/statedb"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/cilium/cilium/pkg/endpoint"
	ipcacheTypes "github.com/cilium/cilium/pkg/ipcache/types"
	k8sConst "github.com/cilium/cilium/pkg/k8s/apis/cilium.io"
	k8sCiliumUtils "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/utils"
	ciliumv2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	slim_metav1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
	"github.com/cilium/cilium/pkg/labels"
	"github.com/cilium/cilium/pkg/loadbalancer"
	"github.com/cilium/cilium/pkg/policy/api"
)

const (
	testNamespace = "default"
	testService   = "test-svc"
)

// newTestStageCmd returns a stageCmd whose statedb holds one Service with a
// selector, so that ToServices rules resolve to a ToEndpoints selector.
func newTestStageCmd(t *testing.T) *stageCmd {
	t.Helper()

	db := statedb.New()
	services, err := loadbalancer.NewServicesTable(loadbalancer.Config{}, db)
	require.NoError(t, err)
	backends, err := loadbalancer.NewBackendsTable(db)
	require.NoError(t, err)

	wtxn := db.WriteTxn(services)
	_, _, err = services.Insert(wtxn, &loadbalancer.Service{
		Name:     loadbalancer.NewServiceName(testNamespace, testService),
		Selector: map[string]string{"app": "svc"},
	})
	require.NoError(t, err)
	wtxn.Commit()

	return &stageCmd{
		log: slog.Default(),
		ep:  &endpoint.Endpoint{K8sNamespace: testNamespace},
		params: CmdParams{
			DB:       db,
			Services: services,
			Backends: backends,
		},
	}
}

func TestMakeEntries(t *testing.T) {
	// The peer selectors the rules below are expected to turn into. A
	// clusterwide rule keeps its peers namespace agnostic, a namespaced rule
	// pins them to its own namespace.
	ccnpIngress := api.NewESFromK8sLabelSelector("", &slim_metav1.LabelSelector{
		MatchLabels: map[string]string{
			labels.LabelSourceAnyKeyPrefix + "app": "x",
		},
		MatchExpressions: []slim_metav1.LabelSelectorRequirement{{
			Key:      labels.LabelSourceK8sKeyPrefix + k8sConst.PodNamespaceLabel,
			Operator: slim_metav1.LabelSelectorOpExists,
		}},
	}).LabelSelector.String()
	cnpIngress := func(namespace string) string {
		return api.NewESFromK8sLabelSelector("", &slim_metav1.LabelSelector{
			MatchLabels: map[string]string{
				labels.LabelSourceAnyKeyPrefix + "app":                      "x",
				labels.LabelSourceK8sKeyPrefix + k8sConst.PodNamespaceLabel: namespace,
			},
		}).LabelSelector.String()
	}
	serviceSelector := api.NewESFromK8sLabelSelector(labels.LabelSourceK8sKeyPrefix, &slim_metav1.LabelSelector{
		MatchLabels: map[string]string{
			"app":                      "svc",
			k8sConst.PodNamespaceLabel: testNamespace,
		},
	}).LabelSelector.String()

	ingressRule := func() map[string]any {
		return map[string]any{
			"endpointSelector": map[string]any{},
			"ingress": []any{
				map[string]any{
					"fromEndpoints": []any{
						map[string]any{"matchLabels": map[string]any{"app": "x"}},
					},
				},
			},
		}
	}

	tests := []struct {
		name string
		obj  map[string]any

		wantErr     string
		wantKind    ipcacheTypes.ResourceKind
		wantEntries int
		wantIngress string
		wantEgress  string
		wantDerived string
		wantNS      string
	}{
		{
			name: "CCNP with spec",
			obj: map[string]any{
				"apiVersion": "cilium.io/v2",
				"kind":       ciliumv2.CCNPKindDefinition,
				"metadata":   map[string]any{"name": "allow-all"},
				"spec":       ingressRule(),
			},
			wantKind:    ipcacheTypes.ResourceKindCCNP,
			wantEntries: 1,
			wantIngress: ccnpIngress,
			wantDerived: k8sCiliumUtils.ResourceTypeCiliumClusterwideNetworkPolicy,
			wantNS:      "",
		},
		{
			name: "CCNP with specs only",
			obj: map[string]any{
				"apiVersion": "cilium.io/v2",
				"kind":       ciliumv2.CCNPKindDefinition,
				"metadata":   map[string]any{"name": "allow-all"},
				"specs":      []any{ingressRule(), ingressRule()},
			},
			wantKind:    ipcacheTypes.ResourceKindCCNP,
			wantEntries: 2,
			wantIngress: ccnpIngress,
			wantDerived: k8sCiliumUtils.ResourceTypeCiliumClusterwideNetworkPolicy,
			wantNS:      "",
		},
		{
			name: "CCNP with ToServices",
			obj: map[string]any{
				"apiVersion": "cilium.io/v2",
				"kind":       ciliumv2.CCNPKindDefinition,
				"metadata":   map[string]any{"name": "allow-all"},
				"spec": map[string]any{
					"endpointSelector": map[string]any{},
					"ingress": []any{
						map[string]any{
							"fromEndpoints": []any{
								map[string]any{"matchLabels": map[string]any{"app": "x"}},
							},
						},
					},
					"egress": []any{
						map[string]any{
							"toServices": []any{
								map[string]any{
									"k8sService": map[string]any{
										"namespace":   testNamespace,
										"serviceName": testService,
									},
								},
							},
						},
					},
				},
			},
			wantKind:    ipcacheTypes.ResourceKindCCNP,
			wantEntries: 2,
			wantIngress: ccnpIngress,
			wantEgress:  serviceSelector,
			wantDerived: k8sCiliumUtils.ResourceTypeCiliumClusterwideNetworkPolicy,
			wantNS:      "",
		},
		{
			name: "CNP with namespace",
			obj: map[string]any{
				"apiVersion": "cilium.io/v2",
				"kind":       ciliumv2.CNPKindDefinition,
				"metadata":   map[string]any{"name": "allow-all", "namespace": "other"},
				"spec":       ingressRule(),
			},
			wantKind:    ipcacheTypes.ResourceKindCNP,
			wantEntries: 1,
			wantIngress: cnpIngress("other"),
			wantDerived: k8sCiliumUtils.ResourceTypeCiliumNetworkPolicy,
			wantNS:      "other",
		},
		{
			// The endpoint's namespace is used when the manifest has none.
			name: "CNP without namespace",
			obj: map[string]any{
				"apiVersion": "cilium.io/v2",
				"kind":       ciliumv2.CNPKindDefinition,
				"metadata":   map[string]any{"name": "allow-all"},
				"spec":       ingressRule(),
			},
			wantKind:    ipcacheTypes.ResourceKindCNP,
			wantEntries: 1,
			wantIngress: cnpIngress(testNamespace),
			wantDerived: k8sCiliumUtils.ResourceTypeCiliumNetworkPolicy,
			wantNS:      testNamespace,
		},
		{
			name: "CCNP with namespace",
			obj: map[string]any{
				"apiVersion": "cilium.io/v2",
				"kind":       ciliumv2.CCNPKindDefinition,
				"metadata":   map[string]any{"name": "allow-all", "namespace": testNamespace},
				"spec":       ingressRule(),
			},
			wantErr: `CiliumClusterwideNetworkPolicy allow-all is cluster scoped and must not have a namespace, but has "default"`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			obj := &unstructured.Unstructured{Object: tt.obj}
			makeEntries, ok := makeEntriesFuncs[obj.GroupVersionKind().GroupKind()]
			require.True(t, ok, "no entry func registered for %s", obj.GroupVersionKind())

			entries, resourceKind, err := makeEntries(newTestStageCmd(t), obj)
			if tt.wantErr != "" {
				require.EqualError(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.wantKind, resourceKind)
			require.Len(t, entries, tt.wantEntries)

			for _, e := range entries {
				require.Equal(t, tt.wantDerived, e.Labels.Get(k8sConst.PolicyLabelDerivedFrom))
				require.Equal(t, tt.wantNS, e.Labels.Get(k8sConst.PolicyLabelNamespace))

				wantSelector := tt.wantIngress
				if !e.Ingress {
					wantSelector = tt.wantEgress
				}
				require.NotEmpty(t, wantSelector, "no expected selector for ingress=%t", e.Ingress)
				require.Len(t, e.L3, 1)
				require.Equal(t, wantSelector, e.L3[0].Key())
			}
		})
	}
}
