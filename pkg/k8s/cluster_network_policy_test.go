// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package k8s

import (
	"fmt"
	"log/slog"
	"testing"

	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	policyv1beta1 "sigs.k8s.io/network-policy-api/apis/v1beta1"

	cmtypes "github.com/cilium/cilium/pkg/clustermesh/types"
	fqdnconfig "github.com/cilium/cilium/pkg/fqdn/config"
	k8sConst "github.com/cilium/cilium/pkg/k8s/apis/cilium.io"
	slim_metav1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
	"github.com/cilium/cilium/pkg/labels"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/policy/api"
	"github.com/cilium/cilium/pkg/policy/types"

	"github.com/stretchr/testify/require"
)

const (
	namespaceLabelPrefix = "io.cilium.k8s.namespace.labels."
	kcnpTestClusterName  = "testCluster"
	clusterLabel         = "k8s:io.cilium.k8s.policy.cluster"
)

var (
	commonPolicyLabels = labels.LabelArray{
		labels.NewLabel("io.cilium.k8s.policy.derived-from", "ClusterNetworkPolicy", labels.LabelSourceK8s),
		labels.NewLabel("io.cilium.k8s.policy.name", "", labels.LabelSourceK8s),
		labels.NewLabel("io.cilium.k8s.policy.uid", "", labels.LabelSourceK8s),
	}

	subjectNamespacesAppSubject = policyv1beta1.ClusterNetworkPolicySubject{
		Namespaces: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "subject"}},
	}
	envProdSelector          = &metav1.LabelSelector{MatchLabels: map[string]string{"env": "prod"}}
	envDevSelector           = &metav1.LabelSelector{MatchLabels: map[string]string{"env": "dev"}}
	subjectNamespacesAppTest = policyv1beta1.ClusterNetworkPolicySubject{
		Namespaces: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "test"}},
	}

	fromNamespacesEnvDev  = []policyv1beta1.ClusterNetworkPolicyIngressPeer{{Namespaces: envDevSelector}}
	fromNamespacesEnvProd = []policyv1beta1.ClusterNetworkPolicyIngressPeer{{Namespaces: envProdSelector}}
	toNamespacesEnvProd   = []policyv1beta1.ClusterNetworkPolicyEgressPeer{{Namespaces: envProdSelector}}

	subjectAppSubjectSelector = types.NewLabelSelector(api.NewESFromK8sLabelSelector(labels.LabelSourceK8sKeyPrefix, &slim_metav1.LabelSelector{
		MatchLabels: map[string]string{namespaceLabelPrefix + "app": "subject"},
	}))
	subjectAppTestSelector = types.NewLabelSelector(api.NewESFromK8sLabelSelector(labels.LabelSourceK8sKeyPrefix, &slim_metav1.LabelSelector{
		MatchLabels: map[string]string{namespaceLabelPrefix + "app": "test"},
	}))
	l3EnvProdSelector = types.ToSelectors(
		api.NewESFromK8sLabelSelector("", &slim_metav1.LabelSelector{
			MatchLabels: map[string]string{
				"k8s:" + namespaceLabelPrefix + "env": "prod",
				clusterLabel:                          kcnpTestClusterName,
			},
		}),
	)
	l3EnvDevSelector = types.ToSelectors(
		api.NewESFromK8sLabelSelector("", &slim_metav1.LabelSelector{
			MatchLabels: map[string]string{
				"k8s:" + namespaceLabelPrefix + "env": "dev",
				clusterLabel:                          kcnpTestClusterName,
			},
		}),
	)
)

func portNumberRule(num int32, protocol v1.Protocol) []policyv1beta1.ClusterNetworkPolicyProtocol {
	value := policyv1beta1.ClusterNetworkPolicyProtocol{}
	port := &policyv1beta1.Port{Number: num}
	switch protocol {
	case v1.ProtocolTCP:
		value.TCP = &policyv1beta1.ClusterNetworkPolicyProtocolTCP{DestinationPort: port}
	case v1.ProtocolUDP:
		value.UDP = &policyv1beta1.ClusterNetworkPolicyProtocolUDP{DestinationPort: port}
	case v1.ProtocolSCTP:
		value.SCTP = &policyv1beta1.ClusterNetworkPolicyProtocolSCTP{DestinationPort: port}
	}
	return []policyv1beta1.ClusterNetworkPolicyProtocol{value}
}

func portRule(port string, protocol api.L4Proto) []api.PortRule {
	return []api.PortRule{{Ports: []api.PortProtocol{{Port: port, Protocol: protocol}}}}
}

func TestParseClusterNetworkPolicy(t *testing.T) {
	logger := slog.Default()
	clusterName := "testCluster"

	// Fixtures for the DNS server configuration cases.
	fqdnKCNP := &policyv1beta1.ClusterNetworkPolicy{
		Spec: policyv1beta1.ClusterNetworkPolicySpec{
			Subject: subjectNamespacesAppSubject,
			Egress: []policyv1beta1.ClusterNetworkPolicyEgressRule{{
				Action: policyv1beta1.ClusterNetworkPolicyRuleActionAccept,
				To: []policyv1beta1.ClusterNetworkPolicyEgressPeer{{
					DomainNames: []policyv1beta1.DomainName{"example.com"},
				}},
			}},
		},
	}
	fqdnEntry := &types.PolicyEntry{
		Tier:    types.Admin,
		Ingress: false,
		Subject: subjectAppSubjectSelector,
		L3:      types.Selectors{types.ToSelector(api.FQDNSelector{MatchName: "example.com"})},
		Labels:  commonPolicyLabels,
	}
	dnsPorts := func(port string) []api.PortProtocol {
		return []api.PortProtocol{
			{Port: port, Protocol: api.ProtoUDP},
			{Port: port, Protocol: api.ProtoTCP},
		}
	}
	dnsEntry := func(l3 types.Selectors, ports []api.PortProtocol) *types.PolicyEntry {
		return &types.PolicyEntry{
			Tier:    types.Admin,
			Ingress: false,
			Subject: subjectAppSubjectSelector,
			L3:      l3,
			L4: api.PortRules{{
				Ports: ports,
				Rules: &api.L7Rules{DNS: api.PortRulesDNS{{MatchName: "example.com"}}},
			}},
			Labels: commonPolicyLabels,
		}
	}
	dnsPodSelectors := types.ToSelectors(api.NewESFromK8sLabelSelector(
		labels.LabelSourceK8sKeyPrefix,
		&slim_metav1.LabelSelector{
			MatchLabels: map[string]slim_metav1.MatchLabelsValue{
				k8sConst.PodNamespaceLabel:  slim_metav1.NamespaceSystem,
				k8sConst.PolicyLabelCluster: clusterName,
				"k8s-app":                   "kube-dns",
			},
		},
	))
	dnsIPSelectors := types.Selectors{
		types.ToSelector(api.CIDR("10.0.0.10")),
		types.ToSelector(api.CIDR("10.0.0.11")),
	}

	tests := []struct {
		name                     string
		cnp                      *policyv1beta1.ClusterNetworkPolicy
		anyCluster               bool
		enableNodeSelectorLabels bool
		enableL7Proxy            bool
		// fqdnCfg overrides the default DNS server configuration of the test.
		fqdnCfg *fqdnconfig.FQDNPolicyDNSServerConfig
		want    types.PolicyEntries
		wantErr bool
	}{{
		name:    "nil CNP",
		cnp:     nil,
		wantErr: true,
	}, {
		name: "ingress rule with namespace selector",
		cnp: &policyv1beta1.ClusterNetworkPolicy{
			Spec: policyv1beta1.ClusterNetworkPolicySpec{
				Subject: subjectNamespacesAppSubject,
				Ingress: []policyv1beta1.ClusterNetworkPolicyIngressRule{{
					From: fromNamespacesEnvProd,
				}},
			},
		},
		want: types.PolicyEntries{{
			Tier:    types.Admin,
			Ingress: true,
			Subject: subjectAppSubjectSelector,
			L3:      l3EnvProdSelector,
			Labels:  commonPolicyLabels,
		}},
	}, {
		name: "ingress rule with empty namespace selector",
		cnp: &policyv1beta1.ClusterNetworkPolicy{
			Spec: policyv1beta1.ClusterNetworkPolicySpec{
				Subject: subjectNamespacesAppSubject,
				Ingress: []policyv1beta1.ClusterNetworkPolicyIngressRule{{
					From: []policyv1beta1.ClusterNetworkPolicyIngressPeer{{Namespaces: &metav1.LabelSelector{}}},
				}},
			},
		},
		want: types.PolicyEntries{{
			Tier:    types.Admin,
			Ingress: true,
			Subject: subjectAppSubjectSelector,
			L3: types.ToSelectors(
				api.NewESFromK8sLabelSelector("", &slim_metav1.LabelSelector{
					MatchLabels: map[string]string{clusterLabel: kcnpTestClusterName},
					MatchExpressions: []slim_metav1.LabelSelectorRequirement{{
						Key:      "k8s:io.kubernetes.pod.namespace",
						Operator: slim_metav1.LabelSelectorOpExists,
					}},
				}),
			),
			Labels: commonPolicyLabels,
		}},
	}, {
		name:       "ingress rule with namespace selector and policy-default-local-cluster disabled",
		anyCluster: true,
		cnp: &policyv1beta1.ClusterNetworkPolicy{
			Spec: policyv1beta1.ClusterNetworkPolicySpec{
				Subject: subjectNamespacesAppSubject,
				Ingress: []policyv1beta1.ClusterNetworkPolicyIngressRule{{
					From: fromNamespacesEnvProd,
				}},
			},
		},
		want: types.PolicyEntries{{
			Tier:    types.Admin,
			Ingress: true,
			Subject: subjectAppSubjectSelector,
			L3: types.ToSelectors(
				api.NewESFromK8sLabelSelector(labels.LabelSourceK8sKeyPrefix, &slim_metav1.LabelSelector{
					MatchLabels: map[string]string{namespaceLabelPrefix + "env": "prod"},
				}),
			),
			Labels: commonPolicyLabels,
		}},
	}, {
		name:       "egress rule with namespace selector and policy-default-local-cluster disabled",
		anyCluster: true,
		cnp: &policyv1beta1.ClusterNetworkPolicy{
			Spec: policyv1beta1.ClusterNetworkPolicySpec{
				Subject: subjectNamespacesAppSubject,
				Egress: []policyv1beta1.ClusterNetworkPolicyEgressRule{{
					To: toNamespacesEnvProd,
				}},
			},
		},
		want: types.PolicyEntries{{
			Tier:    types.Admin,
			Ingress: false,
			Subject: subjectAppSubjectSelector,
			L3: types.ToSelectors(
				api.NewESFromK8sLabelSelector(labels.LabelSourceK8sKeyPrefix, &slim_metav1.LabelSelector{
					MatchLabels: map[string]string{namespaceLabelPrefix + "env": "prod"},
				}),
			),
			Labels: commonPolicyLabels,
		}},
	}, {
		name: "ingress rule with pod selector",
		cnp: &policyv1beta1.ClusterNetworkPolicy{
			Spec: policyv1beta1.ClusterNetworkPolicySpec{
				Subject: policyv1beta1.ClusterNetworkPolicySubject{
					Pods: &policyv1beta1.NamespacedPod{
						NamespaceSelector: metav1.LabelSelector{
							MatchLabels: map[string]string{"ns": "subject-ns"},
						},
						PodSelector: metav1.LabelSelector{
							MatchLabels: map[string]string{"app": "subject-pod"},
						},
					},
				},
				Ingress: []policyv1beta1.ClusterNetworkPolicyIngressRule{{
					From: []policyv1beta1.ClusterNetworkPolicyIngressPeer{{
						Pods: &policyv1beta1.NamespacedPod{
							NamespaceSelector: metav1.LabelSelector{
								MatchLabels: map[string]string{"ns": "from-ns"},
							},
							PodSelector: metav1.LabelSelector{
								MatchLabels: map[string]string{"app": "from-pod"},
							},
						},
					}},
				}},
			},
		},
		want: types.PolicyEntries{{
			Tier:    types.Admin,
			Ingress: true,
			Subject: types.NewLabelSelector(api.NewESFromK8sLabelSelector(labels.LabelSourceK8sKeyPrefix, &slim_metav1.LabelSelector{
				MatchLabels: map[string]string{namespaceLabelPrefix + "ns": "subject-ns"},
			}, &slim_metav1.LabelSelector{
				MatchLabels: map[string]string{"app": "subject-pod"},
			})),
			L3: types.ToSelectors(
				api.NewESFromK8sLabelSelector("", &slim_metav1.LabelSelector{
					MatchLabels: map[string]string{
						"k8s:" + namespaceLabelPrefix + "ns": "from-ns",
						"k8s:app":                            "from-pod",
						clusterLabel:                         kcnpTestClusterName,
					},
				}),
			),
			Labels: commonPolicyLabels,
		}},
	}, {
		name: "ingress rule with port number",
		cnp: &policyv1beta1.ClusterNetworkPolicy{
			Spec: policyv1beta1.ClusterNetworkPolicySpec{
				Subject: subjectNamespacesAppTest,
				Ingress: []policyv1beta1.ClusterNetworkPolicyIngressRule{{
					From:      fromNamespacesEnvDev,
					Protocols: portNumberRule(80, v1.ProtocolTCP),
				}},
			},
		},
		want: types.PolicyEntries{{
			Tier:    types.Admin,
			Ingress: true,
			Subject: subjectAppTestSelector,
			L3:      l3EnvDevSelector,
			L4:      portRule("80", api.ProtoTCP),
			Labels:  commonPolicyLabels,
		}},
	}, {
		name: "ingress rule with port range",
		cnp: &policyv1beta1.ClusterNetworkPolicy{
			Spec: policyv1beta1.ClusterNetworkPolicySpec{
				Subject: subjectNamespacesAppTest,
				Ingress: []policyv1beta1.ClusterNetworkPolicyIngressRule{{
					From: fromNamespacesEnvDev,
					Protocols: []policyv1beta1.ClusterNetworkPolicyProtocol{{
						UDP: &policyv1beta1.ClusterNetworkPolicyProtocolUDP{
							DestinationPort: &policyv1beta1.Port{
								Range: &policyv1beta1.PortRange{Start: 8080, End: 8090},
							},
						},
					}},
				}},
			},
		},
		want: types.PolicyEntries{{
			Tier:    types.Admin,
			Ingress: true,
			Subject: subjectAppTestSelector,
			L3:      l3EnvDevSelector,
			L4: []api.PortRule{
				{Ports: []api.PortProtocol{{Port: "8080", EndPort: 8090, Protocol: api.ProtoUDP}}},
			},
			Labels: commonPolicyLabels,
		}},
	}, {
		name: "ingress rule with named port",
		cnp: &policyv1beta1.ClusterNetworkPolicy{
			Spec: policyv1beta1.ClusterNetworkPolicySpec{
				Subject: subjectNamespacesAppTest,
				Ingress: []policyv1beta1.ClusterNetworkPolicyIngressRule{{
					From: fromNamespacesEnvDev,
					Protocols: []policyv1beta1.ClusterNetworkPolicyProtocol{{
						DestinationNamedPort: "http",
					}},
				}},
			},
		},
		want: types.PolicyEntries{{
			Tier:    types.Admin,
			Ingress: true,
			Subject: subjectAppTestSelector,
			L3:      l3EnvDevSelector,
			L4: []api.PortRule{
				{Ports: []api.PortProtocol{{Port: "http", Protocol: api.ProtoAny}}},
			},
			Labels: commonPolicyLabels,
		}},
	}, {
		name: "ingress rule with deny action",
		cnp: &policyv1beta1.ClusterNetworkPolicy{
			Spec: policyv1beta1.ClusterNetworkPolicySpec{
				Subject: subjectNamespacesAppTest,
				Ingress: []policyv1beta1.ClusterNetworkPolicyIngressRule{{
					Action: policyv1beta1.ClusterNetworkPolicyRuleActionDeny,
					From:   fromNamespacesEnvDev,
				}},
			},
		},
		want: types.PolicyEntries{{
			Tier:    types.Admin,
			Ingress: true,
			Verdict: types.Deny,
			Subject: subjectAppTestSelector,
			L3:      l3EnvDevSelector,
			Labels:  commonPolicyLabels,
		}},
	}, {
		name: "egress rule with namespace selector",
		cnp: &policyv1beta1.ClusterNetworkPolicy{
			Spec: policyv1beta1.ClusterNetworkPolicySpec{
				Subject: subjectNamespacesAppSubject,
				Egress: []policyv1beta1.ClusterNetworkPolicyEgressRule{{
					To: toNamespacesEnvProd,
				}},
			},
		},
		want: types.PolicyEntries{{
			Tier:    types.Admin,
			Ingress: false,
			Subject: subjectAppSubjectSelector,
			L3:      l3EnvProdSelector,
			Labels:  commonPolicyLabels,
		}},
	}, {
		name: "egress rule with empty namespace selector",
		cnp: &policyv1beta1.ClusterNetworkPolicy{
			Spec: policyv1beta1.ClusterNetworkPolicySpec{
				Subject: subjectNamespacesAppSubject,
				Egress: []policyv1beta1.ClusterNetworkPolicyEgressRule{{
					To: []policyv1beta1.ClusterNetworkPolicyEgressPeer{{Namespaces: &metav1.LabelSelector{}}},
				}},
			},
		},
		want: types.PolicyEntries{{
			Tier:    types.Admin,
			Ingress: false,
			Subject: subjectAppSubjectSelector,
			L3: types.ToSelectors(
				api.NewESFromK8sLabelSelector("", &slim_metav1.LabelSelector{
					MatchLabels: map[string]string{clusterLabel: kcnpTestClusterName},
					MatchExpressions: []slim_metav1.LabelSelectorRequirement{{
						Key:      "k8s:io.kubernetes.pod.namespace",
						Operator: slim_metav1.LabelSelectorOpExists,
					}},
				}),
			),
			Labels: commonPolicyLabels,
		}},
	}, {
		name: "egress rule with node selector",
		cnp: &policyv1beta1.ClusterNetworkPolicy{
			Spec: policyv1beta1.ClusterNetworkPolicySpec{
				Subject: subjectNamespacesAppSubject,
				Egress: []policyv1beta1.ClusterNetworkPolicyEgressRule{{
					To: []policyv1beta1.ClusterNetworkPolicyEgressPeer{{
						Nodes: &metav1.LabelSelector{
							MatchLabels: map[string]string{"kubernetes.io/hostname": "node1"},
						},
					}},
				}},
			},
		},
		enableNodeSelectorLabels: true,
		want: types.PolicyEntries{{
			Tier:    types.Admin,
			Ingress: false,
			Subject: subjectAppSubjectSelector,
			L3: types.ToSelectors(
				api.NewESFromK8sLabelSelector("", &slim_metav1.LabelSelector{
					MatchLabels: map[string]string{
						"node:kubernetes.io/hostname": "node1",
						clusterLabel:                  kcnpTestClusterName,
					},
					MatchExpressions: []slim_metav1.LabelSelectorRequirement{{
						Key:      "reserved:host",
						Operator: "Exists",
						Values:   []string{},
					}},
				}),
				api.NewESFromK8sLabelSelector("", &slim_metav1.LabelSelector{
					MatchLabels: map[string]string{
						"node:kubernetes.io/hostname": "node1",
						clusterLabel:                  kcnpTestClusterName,
					},
					MatchExpressions: []slim_metav1.LabelSelectorRequirement{{
						Key:      "reserved:remote-node",
						Operator: "Exists",
						Values:   []string{},
					}},
				}),
			),
			Labels: commonPolicyLabels,
		}},
	}, {
		name: "egress rule with node selector and node selector labels disabled",
		cnp: &policyv1beta1.ClusterNetworkPolicy{
			Spec: policyv1beta1.ClusterNetworkPolicySpec{
				Subject: subjectNamespacesAppSubject,
				Egress: []policyv1beta1.ClusterNetworkPolicyEgressRule{{
					To: []policyv1beta1.ClusterNetworkPolicyEgressPeer{{
						Nodes: &metav1.LabelSelector{
							MatchLabels: map[string]string{"kubernetes.io/hostname": "node1"},
						},
					}},
				}},
			},
		},
		enableNodeSelectorLabels: false,
		wantErr:                  true,
	}, {
		name: "egress rule with networks (CIDR)",
		cnp: &policyv1beta1.ClusterNetworkPolicy{
			Spec: policyv1beta1.ClusterNetworkPolicySpec{
				Subject: subjectNamespacesAppSubject,
				Egress: []policyv1beta1.ClusterNetworkPolicyEgressRule{{
					To: []policyv1beta1.ClusterNetworkPolicyEgressPeer{{
						Networks: []policyv1beta1.CIDR{"192.168.1.0/24", "10.0.0.0/8"},
					}},
				}},
			},
		},
		want: types.PolicyEntries{{
			Tier:    types.Admin,
			Ingress: false,
			Subject: subjectAppSubjectSelector,
			L3: types.Selectors{
				types.ToSelector(api.CIDR("192.168.1.0/24")),
				types.ToSelector(api.CIDR("10.0.0.0/8")),
			},
			Labels: commonPolicyLabels,
		}},
	}, {
		name: "egress rule with domain names (FQDN)",
		cnp: &policyv1beta1.ClusterNetworkPolicy{
			Spec: policyv1beta1.ClusterNetworkPolicySpec{
				Subject: subjectNamespacesAppSubject,
				Egress: []policyv1beta1.ClusterNetworkPolicyEgressRule{{
					Action: policyv1beta1.ClusterNetworkPolicyRuleActionAccept,
					To: []policyv1beta1.ClusterNetworkPolicyEgressPeer{{
						DomainNames: []policyv1beta1.DomainName{"example.com", "*.another.org"},
					}},
				}},
			},
		},
		enableL7Proxy: true,
		want: types.PolicyEntries{{
			Tier:    types.Admin,
			Ingress: false,
			Subject: subjectAppSubjectSelector,
			L3: types.ToSelectors(
				api.NewESFromK8sLabelSelector(
					labels.LabelSourceK8sKeyPrefix,
					&slim_metav1.LabelSelector{
						MatchLabels: map[string]slim_metav1.MatchLabelsValue{
							k8sConst.PodNamespaceLabel:  slim_metav1.NamespaceSystem,
							k8sConst.PolicyLabelCluster: clusterName,
							"k8s-app":                   "kube-dns",
						},
					},
				),
			),
			L4: api.PortRules{{
				Ports: []api.PortProtocol{
					{Port: "53", Protocol: api.ProtoUDP},
					{Port: "53", Protocol: api.ProtoTCP},
				},
				Rules: &api.L7Rules{
					DNS: api.PortRulesDNS{
						api.PortRuleDNS{MatchName: "example.com"},
						api.PortRuleDNS{MatchPattern: "**.another.org"},
					},
				},
			}},
			Labels: commonPolicyLabels,
		}, {
			Tier:    types.Admin,
			Ingress: false,
			Subject: subjectAppSubjectSelector,
			L3: types.Selectors{
				types.ToSelector(api.FQDNSelector{MatchName: "example.com"}),
				types.ToSelector(api.FQDNSelector{MatchPattern: "**.another.org"}),
			},
			Labels: commonPolicyLabels,
		}},
	}, {
		name:          "egress rule with domain names (FQDN) and DNS server IPs",
		cnp:           fqdnKCNP,
		enableL7Proxy: true,
		fqdnCfg: &fqdnconfig.FQDNPolicyDNSServerConfig{
			FQDNPolicyDNSServerIPs:   []string{"10.0.0.10", "10.0.0.11"},
			FQDNPolicyDNSServerPorts: []string{"53", "5353"},
		},
		want: types.PolicyEntries{
			dnsEntry(dnsIPSelectors, append(dnsPorts("53"), dnsPorts("5353")...)),
			fqdnEntry,
		},
	}, {
		name:          "egress rule with domain names (FQDN) and DNS server service",
		cnp:           fqdnKCNP,
		enableL7Proxy: true,
		fqdnCfg: &fqdnconfig.FQDNPolicyDNSServerConfig{
			FQDNPolicyDNSServerService: "kube-system/kube-dns",
			FQDNPolicyDNSServerPorts:   []string{"53"},
		},
		want: types.PolicyEntries{
			dnsEntry(dnsPodSelectors, dnsPorts("53")),
			fqdnEntry,
		},
	}, {
		name:          "egress rule with domain names (FQDN) and policy-default-local-cluster disabled pins DNS service to local cluster",
		cnp:           fqdnKCNP,
		anyCluster:    true,
		enableL7Proxy: true,
		fqdnCfg: &fqdnconfig.FQDNPolicyDNSServerConfig{
			FQDNPolicyDNSServerService: "kube-system/kube-dns",
			FQDNPolicyDNSServerPorts:   []string{"53"},
		},
		want: types.PolicyEntries{
			dnsEntry(dnsPodSelectors, dnsPorts("53")),
			fqdnEntry,
		},
	}, {
		name:          "egress rule with domain names (FQDN) without DNS server configuration",
		cnp:           fqdnKCNP,
		enableL7Proxy: true,
		fqdnCfg:       &fqdnconfig.FQDNPolicyDNSServerConfig{FQDNPolicyDNSServerPorts: []string{"53"}},
		want:          types.PolicyEntries{fqdnEntry},
	}, {
		name:          "egress rule with domain names (FQDN) and default DNS server configuration",
		cnp:           fqdnKCNP,
		enableL7Proxy: true,
		fqdnCfg:       &fqdnconfig.DefaultFQDNPolicyDNSServerConfig,
		want: types.PolicyEntries{
			dnsEntry(dnsPodSelectors, dnsPorts("53")),
			fqdnEntry,
		},
	}, {
		name: "egress rule with domain names (FQDN) with L7 proxy disabled",
		cnp: &policyv1beta1.ClusterNetworkPolicy{
			Spec: policyv1beta1.ClusterNetworkPolicySpec{
				Subject: subjectNamespacesAppSubject,
				Egress: []policyv1beta1.ClusterNetworkPolicyEgressRule{{
					Action: policyv1beta1.ClusterNetworkPolicyRuleActionAccept,
					To: []policyv1beta1.ClusterNetworkPolicyEgressPeer{{
						DomainNames: []policyv1beta1.DomainName{"example.com", "**.another.org"},
					}},
				}},
			},
		},
		enableL7Proxy: false,
		wantErr:       true,
	}, {
		name: "egress rule with ports and deny action",
		cnp: &policyv1beta1.ClusterNetworkPolicy{
			Spec: policyv1beta1.ClusterNetworkPolicySpec{
				Subject: subjectNamespacesAppSubject,
				Egress: []policyv1beta1.ClusterNetworkPolicyEgressRule{{
					Action:    policyv1beta1.ClusterNetworkPolicyRuleActionDeny,
					To:        toNamespacesEnvProd,
					Protocols: portNumberRule(443, v1.ProtocolTCP),
				}},
			},
		},
		want: types.PolicyEntries{{
			Tier:    types.Admin,
			Ingress: false,
			Verdict: types.Deny,
			Subject: subjectAppSubjectSelector,
			L3:      l3EnvProdSelector,
			L4:      portRule("443", api.ProtoTCP),
			Labels:  commonPolicyLabels,
		}},
	}, {
		name: "combined ingress and egress rules",
		cnp: &policyv1beta1.ClusterNetworkPolicy{
			Spec: policyv1beta1.ClusterNetworkPolicySpec{
				Subject: policyv1beta1.ClusterNetworkPolicySubject{
					Namespaces: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "main"}},
				},
				Ingress: []policyv1beta1.ClusterNetworkPolicyIngressRule{{
					From: []policyv1beta1.ClusterNetworkPolicyIngressPeer{
						{Namespaces: &metav1.LabelSelector{MatchLabels: map[string]string{"role": "ingress-source"}}},
					},
					Protocols: portNumberRule(80, v1.ProtocolTCP),
				}},
				Egress: []policyv1beta1.ClusterNetworkPolicyEgressRule{{
					To: []policyv1beta1.ClusterNetworkPolicyEgressPeer{
						{Namespaces: &metav1.LabelSelector{MatchLabels: map[string]string{"role": "egress-dest"}}},
					},
					Protocols: portNumberRule(53, v1.ProtocolUDP),
				}},
			},
		},
		want: types.PolicyEntries{{
			Tier:    types.Admin,
			Ingress: true,
			Subject: types.NewLabelSelector(api.NewESFromK8sLabelSelector(labels.LabelSourceK8sKeyPrefix, &slim_metav1.LabelSelector{
				MatchLabels: map[string]string{namespaceLabelPrefix + "app": "main"},
			})),
			L3: types.ToSelectors(
				api.NewESFromK8sLabelSelector("", &slim_metav1.LabelSelector{
					MatchLabels: map[string]string{
						"k8s:" + namespaceLabelPrefix + "role": "ingress-source",
						clusterLabel:                           kcnpTestClusterName,
					},
				}),
			),
			L4:     portRule("80", api.ProtoTCP),
			Labels: commonPolicyLabels,
		}, {
			Tier:    types.Admin,
			Ingress: false,
			Subject: types.NewLabelSelector(api.NewESFromK8sLabelSelector(labels.LabelSourceK8sKeyPrefix, &slim_metav1.LabelSelector{
				MatchLabels: map[string]string{namespaceLabelPrefix + "app": "main"},
			})),
			L3: types.ToSelectors(
				api.NewESFromK8sLabelSelector("", &slim_metav1.LabelSelector{
					MatchLabels: map[string]string{
						"k8s:" + namespaceLabelPrefix + "role": "egress-dest",
						clusterLabel:                           kcnpTestClusterName,
					},
				}),
			),
			L4:     portRule("53", api.ProtoUDP),
			Labels: commonPolicyLabels,
		}},
	}}

	mockResolver := fqdnconfig.ServiceResolver(func(ns, name string, _ []uint16) fqdnconfig.ServiceBackends {
		if ns == "kube-system" && name == "kube-dns" {
			return fqdnconfig.ServiceBackends{
				PodSelector: map[string]string{"k8s-app": "kube-dns"},
				Ports: []api.PortProtocol{
					{Port: "53", Protocol: api.ProtoUDP},
					{Port: "53", Protocol: api.ProtoTCP},
				},
			}
		}
		return fqdnconfig.ServiceBackends{}
	})

	fqdnCfg := fqdnconfig.FQDNPolicyDNSServerConfig{
		FQDNPolicyDNSServerService: "kube-system/kube-dns",
		FQDNPolicyDNSServerPorts:   []string{"53"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			option.Config.EnableNodeSelectorLabels = tt.enableNodeSelectorLabels
			option.Config.EnableL7Proxy = tt.enableL7Proxy
			clusterName := kcnpTestClusterName
			if tt.anyCluster {
				clusterName = cmtypes.PolicyAnyCluster
			}
			cfg := fqdnCfg
			if tt.fqdnCfg != nil {
				cfg = *tt.fqdnCfg
			}
			got, err := ParseClusterNetworkPolicy(logger, clusterName, tt.cnp,
				WithFQDNPolicyDNSServerConfig(cfg),
				WithServiceResolver(mockResolver),
				WithLocalClusterName(kcnpTestClusterName),
			)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.want, got)
		})
	}
}

// TestToSlimLabelSelectorMatchExpressionsValues is a regression test ensuring that the
// Values of a matchExpression survive the metav1 -> slim conversion. A previous
// implementation allocated the destination slice with make([]string, 0, len(values))
// and then copy()ed into it; because copy is bounded by the destination length (0), the
// values were silently dropped. That turned every In/Equals requirement into one that
// matches nothing and every NotIn/NotEquals requirement into one that matches
// everything, silently corrupting ClusterNetworkPolicy enforcement (policy bypass).
func TestToSlimLabelSelectorMatchExpressionsValues(t *testing.T) {
	tests := []struct {
		name string
		in   *metav1.LabelSelector
		want *slim_metav1.LabelSelector
	}{
		{
			name: "nil selector",
			in:   nil,
			want: nil,
		},
		{
			name: "In operator preserves all values",
			in: &metav1.LabelSelector{
				MatchExpressions: []metav1.LabelSelectorRequirement{
					{
						Key:      "tier",
						Operator: metav1.LabelSelectorOpIn,
						Values:   []string{"untrusted", "external"},
					},
				},
			},
			want: &slim_metav1.LabelSelector{
				MatchLabels: map[string]slim_metav1.MatchLabelsValue{},
				MatchExpressions: []slim_metav1.LabelSelectorRequirement{
					{
						Key:      "tier",
						Operator: slim_metav1.LabelSelectorOpIn,
						Values:   []string{"untrusted", "external"},
					},
				},
			},
		},
		{
			name: "NotIn operator preserves all values",
			in: &metav1.LabelSelector{
				MatchExpressions: []metav1.LabelSelectorRequirement{
					{
						Key:      "env",
						Operator: metav1.LabelSelectorOpNotIn,
						Values:   []string{"prod"},
					},
				},
			},
			want: &slim_metav1.LabelSelector{
				MatchLabels: map[string]slim_metav1.MatchLabelsValue{},
				MatchExpressions: []slim_metav1.LabelSelectorRequirement{
					{
						Key:      "env",
						Operator: slim_metav1.LabelSelectorOpNotIn,
						Values:   []string{"prod"},
					},
				},
			},
		},
		{
			name: "Exists operator has no values",
			in: &metav1.LabelSelector{
				MatchExpressions: []metav1.LabelSelectorRequirement{
					{
						Key:      "tier",
						Operator: metav1.LabelSelectorOpExists,
					},
				},
			},
			want: &slim_metav1.LabelSelector{
				MatchLabels: map[string]slim_metav1.MatchLabelsValue{},
				MatchExpressions: []slim_metav1.LabelSelectorRequirement{
					{
						Key:      "tier",
						Operator: slim_metav1.LabelSelectorOpExists,
					},
				},
			},
		},
		{
			name: "MatchLabels and MatchExpressions combined",
			in: &metav1.LabelSelector{
				MatchLabels: map[string]string{"app": "subject"},
				MatchExpressions: []metav1.LabelSelectorRequirement{
					{
						Key:      "tier",
						Operator: metav1.LabelSelectorOpIn,
						Values:   []string{"a", "b", "c"},
					},
				},
			},
			want: &slim_metav1.LabelSelector{
				MatchLabels: map[string]slim_metav1.MatchLabelsValue{"app": "subject"},
				MatchExpressions: []slim_metav1.LabelSelectorRequirement{
					{
						Key:      "tier",
						Operator: slim_metav1.LabelSelectorOpIn,
						Values:   []string{"a", "b", "c"},
					},
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := toSlimLabelSelector(tt.in)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestParseClusterNetworkPolicyNamespacePeerClusterScope(t *testing.T) {
	logger := slog.Default()

	podLabels := func(cluster string) labels.Labels {
		return labels.Map2Labels(map[string]string{
			k8sConst.PodNamespaceLabel:   "prod-ns",
			namespaceLabelPrefix + "env": "prod",
			k8sConst.PolicyLabelCluster:  cluster,
		}, labels.LabelSourceK8s)
	}
	localPod := podLabels("cluster-a")
	remotePod := podLabels("cluster-b")

	tests := []struct {
		name string
		cnp  *policyv1beta1.ClusterNetworkPolicy
	}{{
		name: "ingress namespaces match",
		cnp: &policyv1beta1.ClusterNetworkPolicy{
			Spec: policyv1beta1.ClusterNetworkPolicySpec{
				Subject: subjectNamespacesAppSubject,
				Ingress: []policyv1beta1.ClusterNetworkPolicyIngressRule{{
					From: fromNamespacesEnvProd,
				}},
			},
		},
	}, {
		name: "ingress namespaces empty",
		cnp: &policyv1beta1.ClusterNetworkPolicy{
			Spec: policyv1beta1.ClusterNetworkPolicySpec{
				Subject: subjectNamespacesAppSubject,
				Ingress: []policyv1beta1.ClusterNetworkPolicyIngressRule{{
					From: []policyv1beta1.ClusterNetworkPolicyIngressPeer{{Namespaces: &metav1.LabelSelector{}}},
				}},
			},
		},
	}, {
		name: "egress namespaces match",
		cnp: &policyv1beta1.ClusterNetworkPolicy{
			Spec: policyv1beta1.ClusterNetworkPolicySpec{
				Subject: subjectNamespacesAppSubject,
				Egress: []policyv1beta1.ClusterNetworkPolicyEgressRule{{
					To: toNamespacesEnvProd,
				}},
			},
		},
	}, {
		name: "egress namespaces empty",
		cnp: &policyv1beta1.ClusterNetworkPolicy{
			Spec: policyv1beta1.ClusterNetworkPolicySpec{
				Subject: subjectNamespacesAppSubject,
				Egress: []policyv1beta1.ClusterNetworkPolicyEgressRule{{
					To: []policyv1beta1.ClusterNetworkPolicyEgressPeer{{Namespaces: &metav1.LabelSelector{}}},
				}},
			},
		},
	}}

	for _, tt := range tests {
		for _, clusterName := range []string{"cluster-a", cmtypes.PolicyAnyCluster} {
			t.Run(fmt.Sprintf("%s/cluster=%q", tt.name, clusterName), func(t *testing.T) {
				entries, err := ParseClusterNetworkPolicy(logger, clusterName, tt.cnp)
				require.NoError(t, err)
				require.Len(t, entries, 1)
				require.True(t, entries[0].L3.Matches(localPod))
				// Remote pods are only matched when no local cluster name is set.
				require.Equal(t, clusterName == cmtypes.PolicyAnyCluster, entries[0].L3.Matches(remotePod))
			})
		}
	}
}
