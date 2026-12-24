// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package api

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/util/intstr"

	slim_metav1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
	"github.com/cilium/cilium/pkg/labels"
	"github.com/cilium/cilium/pkg/option"
)

// This test ensures that only PortRules which have L7Rules associated with them
// are invalid if any protocol except TCP is used as a protocol for any port
// in the list of PortProtocol supplied to the rule.
func TestL7RulesWithNonTCPProtocols(t *testing.T) {
	// Rule is valid because only ProtoTCP is allowed for L7 rules (except with ToFQDNs, below).
	validPortRule := Rule{
		EndpointSelector: WildcardEndpointSelector,
		Ingress: []IngressRule{
			{
				IngressCommonRule: IngressCommonRule{
					FromEndpoints: []EndpointSelector{WildcardEndpointSelector},
				},
				ToPorts: []PortRule{{
					Ports: []PortProtocol{
						{Port: "80", Protocol: ProtoTCP},
						{Port: "81", Protocol: ProtoTCP},
					},
					Rules: &L7Rules{
						HTTP: []PortRuleHTTP{
							{Method: "GET", Path: "/"},
						},
					},
				}},
			},
		},
	}

	err := validPortRule.Validate()
	require.NoError(t, err)

	// Rule is invalid because no port is specified for DNS proxy rule.
	validPortRule = Rule{
		EndpointSelector: WildcardEndpointSelector,
		Egress: []EgressRule{
			{
				EgressCommonRule: EgressCommonRule{
					ToEndpoints: []EndpointSelector{WildcardEndpointSelector},
				},
				ToPorts: []PortRule{{
					Rules: &L7Rules{
						DNS: []PortRuleDNS{
							{MatchName: "domain.com"},
						},
					},
				}},
			},
		},
	}

	err = validPortRule.Validate()
	require.Error(t, err, "Port 53 must be specified for DNS rules")

	// Rule is valid because all protocols are allowed for L7 rules with ToFQDNs.
	validPortRule = Rule{
		EndpointSelector: WildcardEndpointSelector,
		Egress: []EgressRule{
			{
				EgressCommonRule: EgressCommonRule{
					ToEndpoints: []EndpointSelector{WildcardEndpointSelector},
				},
				ToPorts: []PortRule{{
					Ports: []PortProtocol{
						{Port: "53", Protocol: ProtoTCP},
						{Port: "53", Protocol: ProtoUDP},
					},
					Rules: &L7Rules{
						DNS: []PortRuleDNS{
							{MatchName: "domain.com"},
						},
					},
				}},
			},
		},
	}

	err = validPortRule.Validate()
	require.NoError(t, err, "Saw an error for a L7 rule with DNS rules. This should be allowed.")

	validSCTPRule := Rule{
		EndpointSelector: WildcardEndpointSelector,
		Egress: []EgressRule{
			{
				EgressCommonRule: EgressCommonRule{
					ToEndpoints: []EndpointSelector{WildcardEndpointSelector},
				},
				ToPorts: []PortRule{{
					Ports: []PortProtocol{
						{Port: "4000", Protocol: ProtoSCTP},
					},
				}},
			},
		},
	}

	err = validSCTPRule.Validate()
	require.NoError(t, err, "Saw an error for an SCTP rule.")

	validSCTPDenyRule := Rule{
		EndpointSelector: WildcardEndpointSelector,
		EgressDeny: []EgressDenyRule{
			{
				EgressCommonRule: EgressCommonRule{
					ToEndpoints: []EndpointSelector{WildcardEndpointSelector},
				},
				ToPorts: []PortDenyRule{{
					Ports: []PortProtocol{
						{Port: "4000", Protocol: ProtoSCTP},
					},
				}},
			},
		},
	}

	err = validSCTPDenyRule.Validate()
	require.NoError(t, err, "Saw an error for an SCTP deny rule.")

	// Rule is invalid because only ProtoTCP is allowed for L7 rules (except with DNS, below).
	invalidPortRule := Rule{
		EndpointSelector: WildcardEndpointSelector,
		Ingress: []IngressRule{
			{
				IngressCommonRule: IngressCommonRule{
					FromEndpoints: []EndpointSelector{WildcardEndpointSelector},
				},
				ToPorts: []PortRule{{
					Ports: []PortProtocol{
						{Port: "80", Protocol: ProtoUDP},
					},
					Rules: &L7Rules{
						HTTP: []PortRuleHTTP{
							{Method: "GET", Path: "/"},
						},
					},
				}},
			},
		},
	}

	err = invalidPortRule.Validate()
	require.ErrorContains(t, err, "L7 rules can only apply to TCP (not UDP) except for DNS rules")

	// Rule is invalid because DNS proxy rules are not allowed on ingress rules.
	invalidPortRule = Rule{
		EndpointSelector: WildcardEndpointSelector,
		Ingress: []IngressRule{
			{
				IngressCommonRule: IngressCommonRule{
					FromEndpoints: []EndpointSelector{WildcardEndpointSelector},
				},
				ToPorts: []PortRule{{
					Ports: []PortProtocol{
						{Port: "53", Protocol: ProtoAny},
					},
					Rules: &L7Rules{
						DNS: []PortRuleDNS{
							{MatchName: "domain.com"},
						},
					},
				}},
			},
		},
	}

	err = invalidPortRule.Validate()
	require.Error(t, err, "DNS rule should not be allowed on ingress")

	// Rule is invalid because only ProtoTCP is allowed for L7 rules (except with DNS, below).
	invalidPortRule = Rule{
		EndpointSelector: WildcardEndpointSelector,
		Ingress: []IngressRule{
			{
				IngressCommonRule: IngressCommonRule{
					FromEndpoints: []EndpointSelector{WildcardEndpointSelector},
				},
				ToPorts: []PortRule{{
					Ports: []PortProtocol{
						{Port: "80", Protocol: ProtoAny},
					},
					Rules: &L7Rules{
						HTTP: []PortRuleHTTP{
							{Method: "GET", Path: "/"},
						},
					},
				}},
			},
		},
	}

	err = invalidPortRule.Validate()
	require.Error(t, err)
	require.Equal(t, "L7 rules can only apply to TCP (not ANY) except for DNS rules", err.Error())

	// Rule is invalid because only ProtoTCP is allowed for L7 rules (except with DNS, below).
	invalidPortRule = Rule{
		EndpointSelector: WildcardEndpointSelector,
		Ingress: []IngressRule{
			{
				IngressCommonRule: IngressCommonRule{
					FromEndpoints: []EndpointSelector{WildcardEndpointSelector},
				},
				ToPorts: []PortRule{{
					Ports: []PortProtocol{
						{Port: "80", Protocol: ProtoTCP},
						{Port: "12345", Protocol: ProtoUDP},
					},
					Rules: &L7Rules{
						HTTP: []PortRuleHTTP{
							{Method: "GET", Path: "/"},
						},
					},
				}},
			},
		},
	}

	err = invalidPortRule.Validate()
	require.Error(t, err)
	require.Equal(t, "L7 rules can only apply to TCP (not UDP) except for DNS rules", err.Error())

	// Same as previous rule, but ensure ordering doesn't affect validation.
	invalidPortRule = Rule{
		EndpointSelector: WildcardEndpointSelector,
		Ingress: []IngressRule{
			{
				IngressCommonRule: IngressCommonRule{
					FromEndpoints: []EndpointSelector{WildcardEndpointSelector},
				},
				ToPorts: []PortRule{{
					Ports: []PortProtocol{
						{Port: "80", Protocol: ProtoUDP},
						{Port: "12345", Protocol: ProtoTCP},
					},
					Rules: &L7Rules{
						HTTP: []PortRuleHTTP{
							{Method: "GET", Path: "/"},
						},
					},
				}},
			},
		},
	}

	err = invalidPortRule.Validate()
	require.Error(t, err)
	require.Equal(t, "L7 rules can only apply to TCP (not UDP) except for DNS rules", err.Error())

	// Rule is valid because ServerNames are allowed for SNI enforcement.
	validPortRule = Rule{
		EndpointSelector: WildcardEndpointSelector,
		Egress: []EgressRule{
			{
				EgressCommonRule: EgressCommonRule{
					ToEndpoints: []EndpointSelector{WildcardEndpointSelector},
				},
				ToPorts: []PortRule{{
					Ports: []PortProtocol{
						{Port: "443", Protocol: ProtoTCP},
					},
					ServerNames: []ServerName{"foo.bar.com", "bar.foo.com"},
				}},
			},
		},
	}
	err = validPortRule.Validate()
	require.NoError(t, err)

	// Rule is invalid because empty ServerNames are not allowed
	invalidPortRule = Rule{
		EndpointSelector: WildcardEndpointSelector,
		Egress: []EgressRule{
			{
				EgressCommonRule: EgressCommonRule{
					ToEndpoints: []EndpointSelector{WildcardEndpointSelector},
				},
				ToPorts: []PortRule{{
					Ports: []PortProtocol{
						{Port: "443", Protocol: ProtoTCP},
					},
					ServerNames: []ServerName{""},
				}},
			},
		},
	}
	err = invalidPortRule.Validate()
	require.ErrorIs(t, err, errEmptyServerName)

	//  Rule is invalid because ServerNames with L7 rules are not allowed without TLS termination.
	invalidPortRule = Rule{
		EndpointSelector: WildcardEndpointSelector,
		Egress: []EgressRule{
			{
				EgressCommonRule: EgressCommonRule{
					ToEndpoints: []EndpointSelector{WildcardEndpointSelector},
				},
				ToPorts: []PortRule{{
					Ports: []PortProtocol{
						{Port: "443", Protocol: ProtoTCP},
					},
					ServerNames: []ServerName{"foo.bar.com", "bar.foo.com"},
					Rules: &L7Rules{
						HTTP: []PortRuleHTTP{
							{Method: "GET", Path: "/"},
						},
					},
				}},
			},
		},
	}
	err = invalidPortRule.Validate()
	require.Error(t, err)
	require.Equal(t, "ServerNames are not allowed with L7 rules without TLS termination", err.Error())

	// Rule is valid because ServerNames with L7 rules are allowed with TLS termination.
	validPortRule = Rule{
		EndpointSelector: WildcardEndpointSelector,
		Egress: []EgressRule{
			{
				EgressCommonRule: EgressCommonRule{
					ToEndpoints: []EndpointSelector{WildcardEndpointSelector},
				},
				ToPorts: []PortRule{{
					Ports: []PortProtocol{
						{Port: "443", Protocol: ProtoTCP},
					},
					TerminatingTLS: &TLSContext{
						Secret: &Secret{
							Name: "test-secret",
						},
					},
					ServerNames: []ServerName{"foo.bar.com", "bar.foo.com"},
					Rules: &L7Rules{
						HTTP: []PortRuleHTTP{
							{Method: "GET", Path: "/"},
						},
					},
				}},
			},
		},
	}
	err = validPortRule.Validate()
	require.NoError(t, err)

	// Rule is valid because Listener is allowed on egress, default Kind
	validPortRule = Rule{
		EndpointSelector: WildcardEndpointSelector,
		Egress: []EgressRule{
			{
				EgressCommonRule: EgressCommonRule{
					ToEndpoints: []EndpointSelector{WildcardEndpointSelector},
				},
				ToPorts: []PortRule{{
					Ports: []PortProtocol{
						{Port: "443", Protocol: ProtoTCP},
					},
					Listener: &Listener{
						EnvoyConfig: &EnvoyConfig{
							Name: "test-config",
						},
						Name: "myCustomListener",
					},
				}},
			},
		},
	}
	err = validPortRule.Validate()
	require.NoError(t, err)

	// Rule is valid because Listener is allowed on egress, Kind CiliumClusterwideEnvoyConfig
	validPortRule = Rule{
		EndpointSelector: WildcardEndpointSelector,
		Egress: []EgressRule{
			{
				EgressCommonRule: EgressCommonRule{
					ToEndpoints: []EndpointSelector{WildcardEndpointSelector},
				},
				ToPorts: []PortRule{{
					Ports: []PortProtocol{
						{Port: "443", Protocol: ProtoTCP},
					},
					Listener: &Listener{
						EnvoyConfig: &EnvoyConfig{
							Kind: "CiliumClusterwideEnvoyConfig",
							Name: "shared-config",
						},
						Name: "myCustomListener",
					},
				}},
			},
		},
	}
	err = validPortRule.Validate()
	require.NoError(t, err)

	// Rule is valid because Listener is allowed on egress, Kind CiliumEnvoyConfig
	validPortRule = Rule{
		EndpointSelector: WildcardEndpointSelector,
		Egress: []EgressRule{
			{
				EgressCommonRule: EgressCommonRule{
					ToEndpoints: []EndpointSelector{WildcardEndpointSelector},
				},
				ToPorts: []PortRule{{
					Ports: []PortProtocol{
						{Port: "443", Protocol: ProtoTCP},
					},
					Listener: &Listener{
						EnvoyConfig: &EnvoyConfig{
							Kind: "CiliumEnvoyConfig",
							Name: "shared-config",
						},
						Name: "myCustomListener",
					},
				}},
			},
		},
	}
	err = validPortRule.Validate()
	require.NoError(t, err)

	// Rule is invalid because Listener is not allowed on ingress (yet)
	invalidPortRule = Rule{
		EndpointSelector: WildcardEndpointSelector,
		Ingress: []IngressRule{
			{
				IngressCommonRule: IngressCommonRule{
					FromEndpoints: []EndpointSelector{WildcardEndpointSelector},
				},
				ToPorts: []PortRule{{
					Ports: []PortProtocol{
						{Port: "443", Protocol: ProtoTCP},
					},
					Listener: &Listener{
						EnvoyConfig: &EnvoyConfig{
							Name: "test-config",
						},
						Name: "myCustomListener",
					},
				}},
			},
		},
	}
	err = invalidPortRule.Validate()
	require.Error(t, err)
	require.Equal(t, "Listener is not allowed on ingress (myCustomListener)", err.Error())

	// Rule is invalid because Listener is not allowed with L7 rules
	invalidPortRule = Rule{
		EndpointSelector: WildcardEndpointSelector,
		Egress: []EgressRule{
			{
				EgressCommonRule: EgressCommonRule{
					ToEndpoints: []EndpointSelector{WildcardEndpointSelector},
				},
				ToPorts: []PortRule{{
					Ports: []PortProtocol{
						{Port: "443", Protocol: ProtoTCP},
					},
					Listener: &Listener{
						EnvoyConfig: &EnvoyConfig{
							Name: "test-config",
						},
						Name: "myCustomListener",
					},
					Rules: &L7Rules{
						HTTP: []PortRuleHTTP{
							{Method: "GET", Path: "/"},
						},
					},
				}},
			},
		},
	}
	err = invalidPortRule.Validate()
	require.Error(t, err)
	require.Equal(t, "Listener is not allowed with L7 rules (myCustomListener)", err.Error())
}

// This test ensures that L7 rules reject unspecified ports.
func TestL7RuleRejectsEmptyPort(t *testing.T) {
	invalidL7PortRule := Rule{
		EndpointSelector: WildcardEndpointSelector,
		Ingress: []IngressRule{
			{
				IngressCommonRule: IngressCommonRule{
					FromEndpoints: []EndpointSelector{WildcardEndpointSelector},
				},
				ToPorts: []PortRule{{
					Ports: []PortProtocol{
						{Port: "0", Protocol: ProtoTCP},
					},
					Rules: &L7Rules{
						HTTP: []PortRuleHTTP{
							{},
						},
					},
				}},
			},
		},
	}

	err := invalidL7PortRule.Validate()
	require.Error(t, err)
}

// This test ensures that PortRules using the HTTP protocol have valid regular
// expressions for the method and path fields.
func TestHTTPRuleRegexes(t *testing.T) {
	invalidHTTPRegexPathRule := Rule{
		EndpointSelector: WildcardEndpointSelector,
		Ingress: []IngressRule{
			{
				IngressCommonRule: IngressCommonRule{
					FromEndpoints: []EndpointSelector{WildcardEndpointSelector},
				},
				ToPorts: []PortRule{{
					Ports: []PortProtocol{
						{Port: "80", Protocol: ProtoTCP},
						{Port: "81", Protocol: ProtoTCP},
					},
					Rules: &L7Rules{
						HTTP: []PortRuleHTTP{
							{Method: "GET", Path: "*"},
						},
					},
				}},
			},
		},
	}

	err := invalidHTTPRegexPathRule.Validate()
	require.Error(t, err)

	invalidHTTPRegexMethodRule := Rule{
		EndpointSelector: WildcardEndpointSelector,
		Ingress: []IngressRule{
			{
				IngressCommonRule: IngressCommonRule{
					FromEndpoints: []EndpointSelector{WildcardEndpointSelector},
				},
				ToPorts: []PortRule{{
					Ports: []PortProtocol{
						{Port: "80", Protocol: ProtoTCP},
						{Port: "81", Protocol: ProtoTCP},
					},
					Rules: &L7Rules{
						HTTP: []PortRuleHTTP{
							{Method: "*", Path: "/"},
						},
					},
				}},
			},
		},
	}

	err = invalidHTTPRegexMethodRule.Validate()
	require.Error(t, err)
}

// Test the validation of CIDR rule prefix definitions
func TestCIDRValidation(t *testing.T) {
	sel := EndpointSelector{LabelSelector: &slim_metav1.LabelSelector{MatchLabels: map[string]string{"foo": "bar"}}}
	expectedSel := NewESFromK8sLabelSelector(labels.LabelSourceCIDRGroupKeyPrefix, sel.LabelSelector)

	cidr := CIDRRule{}
	err := cidr.Validate()
	require.Error(t, err)

	// IPv4
	cidr = CIDRRule{Cidr: "0.0.0.0/0"}
	err = cidr.Validate()
	require.NoError(t, err)

	cidr = CIDRRule{Cidr: "10.0.0.0/24"}
	err = cidr.Validate()
	require.NoError(t, err)

	cidr = CIDRRule{Cidr: "192.0.2.3/32"}
	err = cidr.Validate()
	require.NoError(t, err)

	// IPv6
	cidr = CIDRRule{Cidr: "::/0"}
	err = cidr.Validate()
	require.NoError(t, err)

	cidr = CIDRRule{Cidr: "ff02::/64"}
	err = cidr.Validate()
	require.NoError(t, err)

	cidr = CIDRRule{Cidr: "", CIDRGroupRef: "cidrgroup"}
	err = cidr.Validate()
	require.NoError(t, err)

	cidr = CIDRRule{Cidr: "", CIDRGroupSelector: sel}
	err = cidr.Validate()
	require.NoError(t, err)
	cidr.Sanitize()
	require.Equal(t, expectedSel, cidr.CIDRGroupSelector)

	cidr = CIDRRule{Cidr: "", CIDRGroupRef: "foo", CIDRGroupSelector: sel}
	err = cidr.Validate()
	require.Error(t, err)

	cidr = CIDRRule{Cidr: "2001:0db8:85a3:0000:0000:8a2e:0370:7334/128"}
	err = cidr.Validate()
	require.NoError(t, err)

	// Non-contiguous mask.
	cidr = CIDRRule{Cidr: "10.0.0.0/254.0.0.255"}
	err = cidr.Validate()
	require.Error(t, err)

	// Valid ExceptCIDRs
	cidr = CIDRRule{
		Cidr:        "10.0.0.0/24",
		ExceptCIDRs: []CIDR{"10.0.0.1/32", "10.0.0.128/25"},
	}
	err = cidr.Validate()
	require.NoError(t, err)

	// Invalid ExceptCIDRs: Broader than main CIDR
	cidr = CIDRRule{
		Cidr:        "10.0.0.0/24",
		ExceptCIDRs: []CIDR{"10.0.0.0/16"},
	}
	err = cidr.Validate()
	require.Error(t, err)

	// Invalid ExceptCIDRs: Outside main CIDR
	cidr = CIDRRule{
		Cidr:        "10.0.0.0/24",
		ExceptCIDRs: []CIDR{"10.1.0.0/24"},
	}
	err = cidr.Validate()
	require.Error(t, err)

	cidr = CIDRRule{
		CIDRGroupSelector: sel,
		ExceptCIDRs:       []CIDR{"10.1.0.0/24"},
	}
	require.NoError(t, cidr.Validate())

	cidr = CIDRRule{
		CIDRGroupRef: "cidrgroup",
		ExceptCIDRs:  []CIDR{"10.1.0.0/24"},
	}
	require.NoError(t, cidr.Validate())

	cidr = CIDRRule{
		CIDRGroupSelector: sel,
		ExceptCIDRs:       []CIDR{"10.1.0.0/08"},
	}
	require.ErrorContains(t, cidr.Validate(), "invalid except CIDR")

	cidr = CIDRRule{
		CIDRGroupRef: "cidrgroup",
		ExceptCIDRs:  []CIDR{"10.01.0.0/24"},
	}
	require.ErrorContains(t, cidr.Validate(), "invalid except CIDR")
}

func TestToServicesValidation(t *testing.T) {
	svcLabels := map[string]string{
		"app": "tested-service",
	}
	selector := ServiceSelector(NewESFromMatchRequirements(svcLabels, nil))

	toServicesL3L4 := Rule{
		EndpointSelector: WildcardEndpointSelector,
		Egress: []EgressRule{
			{
				EgressCommonRule: EgressCommonRule{
					ToServices: []Service{
						{
							K8sServiceSelector: &K8sServiceSelectorNamespace{
								Selector:  selector,
								Namespace: "",
							},
						},
					},
				},
				ToPorts: []PortRule{{
					Ports: []PortProtocol{
						{Port: "80", Protocol: ProtoTCP},
						{Port: "81", Protocol: ProtoTCP},
					},
				}},
			},
		},
	}

	require.NoError(t, toServicesL3L4.Validate())

	toServicesDenyL3L4 := Rule{
		EndpointSelector: WildcardEndpointSelector,
		EgressDeny: []EgressDenyRule{
			{
				EgressCommonRule: EgressCommonRule{
					ToServices: []Service{
						{
							K8sServiceSelector: &K8sServiceSelectorNamespace{
								Selector:  selector,
								Namespace: "",
							},
						},
					},
				},
				ToPorts: []PortDenyRule{{
					Ports: []PortProtocol{
						{Port: "80", Protocol: ProtoTCP},
						{Port: "81", Protocol: ProtoTCP},
					},
				}},
			},
		},
	}

	require.NoError(t, toServicesDenyL3L4.Validate())
}

// This test ensures that DNS rules do not accept port ranges
func TestPortRangesNotAllowedWithDNSRules(t *testing.T) {
	// Rule is invalid because DNS rules do not support port ranges.
	invalidPortRule := Rule{
		EndpointSelector: WildcardEndpointSelector,
		Egress: []EgressRule{
			{
				EgressCommonRule: EgressCommonRule{
					ToEndpoints: []EndpointSelector{WildcardEndpointSelector},
				},
				ToPorts: []PortRule{{
					Ports: []PortProtocol{
						{Port: "443", EndPort: 445, Protocol: ProtoTCP},
					},
					Rules: &L7Rules{
						DNS: []PortRuleDNS{
							{MatchName: "www.google.com"},
						},
					},
				}},
			},
		},
	}
	err := invalidPortRule.Validate()
	require.Error(t, err)
	require.Equal(t, "DNS rules do not support port ranges", err.Error())
}

func TestPortRanges(t *testing.T) {
	for _, tt := range []struct {
		name    string
		port    string
		endPort int32
		wantErr string
	}{
		{name: "named port", port: "http"},
		{name: "numeric port", port: "80"},
		{name: "numeric range", port: "80", endPort: 90},
		{name: "singular port range", port: "80", endPort: 80},
		{
			name:    "named port with end port",
			port:    "http",
			endPort: 90,
			wantErr: "endPort cannot be used with a named port",
		},
		{
			name:    "inverted numeric range",
			port:    "90",
			endPort: 80,
			wantErr: "endPort must be greater than or equal to port",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rule := Rule{
				EndpointSelector: WildcardEndpointSelector,
				Ingress: []IngressRule{{
					ToPorts: []PortRule{{
						Ports: []PortProtocol{{Port: tt.port, EndPort: tt.endPort, Protocol: ProtoTCP}},
					}},
				}},
			}
			err := rule.Validate()
			if tt.wantErr != "" {
				require.EqualError(t, err, tt.wantErr)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

// This test ensures that host policies with L7 rules (except for DNS egress) are rejected.
func TestL7RulesWithNodeSelector(t *testing.T) {
	toPortsHTTP := []PortRule{{
		Ports: []PortProtocol{
			{Port: "80", Protocol: ProtoTCP},
		},
		Rules: &L7Rules{
			HTTP: []PortRuleHTTP{
				{Method: "PUT", Path: "/"},
			},
		},
	}}

	invalidL7RuleIngress := Rule{
		NodeSelector: WildcardEndpointSelector,
		Ingress: []IngressRule{
			{
				IngressCommonRule: IngressCommonRule{
					FromEndpoints: []EndpointSelector{WildcardEndpointSelector},
				},
				ToPorts: toPortsHTTP,
			},
		},
	}
	err := invalidL7RuleIngress.Validate()
	require.Equal(t, "L7 policy is not supported on host ingress yet", err.Error())

	invalidL7RuleEgress := Rule{
		NodeSelector: WildcardEndpointSelector,
		Egress: []EgressRule{
			{
				EgressCommonRule: EgressCommonRule{
					ToEndpoints: []EndpointSelector{WildcardEndpointSelector},
				},
				ToPorts: toPortsHTTP,
			},
		},
	}

	err = invalidL7RuleEgress.Validate()
	require.Equal(t, "L7 protocol HTTP is not supported on host egress yet", err.Error())

	validL7RuleEgress := Rule{
		NodeSelector: WildcardEndpointSelector,
		Egress: []EgressRule{
			{
				EgressCommonRule: EgressCommonRule{
					ToEndpoints: []EndpointSelector{WildcardEndpointSelector},
				},
				ToPorts: []PortRule{{
					Ports: []PortProtocol{
						{Port: "53", Protocol: ProtoUDP},
					},
					Rules: &L7Rules{
						DNS: []PortRuleDNS{
							{MatchName: "domain.com"},
						},
					},
				}},
			},
		},
	}
	err = validL7RuleEgress.Validate()
	require.NoError(t, err)

	validNodeRuleIngress := Rule{
		NodeSelector: WildcardEndpointSelector,
		Ingress: []IngressRule{
			{
				IngressCommonRule: IngressCommonRule{
					FromEndpoints: []EndpointSelector{WildcardEndpointSelector},
				},
			},
		},
	}
	err = validNodeRuleIngress.Validate()
	require.NoError(t, err)

	validNodeRuleIngressDeny := Rule{
		NodeSelector: WildcardEndpointSelector,
		IngressDeny: []IngressDenyRule{
			{
				IngressCommonRule: IngressCommonRule{
					FromEndpoints: []EndpointSelector{WildcardEndpointSelector},
				},
			},
		},
	}
	err = validNodeRuleIngressDeny.Validate()
	require.NoError(t, err)
}

func TestInvalidEndpointSelectors(t *testing.T) {
	// Operator in MatchExpressions is invalid, so sanitization should fail.
	labelSel := &slim_metav1.LabelSelector{
		MatchLabels: map[string]string{
			"any.foo": "bar",
			"k8s.baz": "alice",
		},
		MatchExpressions: []slim_metav1.LabelSelectorRequirement{
			{
				Key:      "any.foo",
				Operator: "asdfasdfasdf",
				Values:   []string{"default"},
			},
		},
	}

	invalidSel := NewESFromK8sLabelSelector(labels.LabelSourceK8sKeyPrefix, labelSel)

	invalidEpSelectorRule := Rule{
		EndpointSelector: invalidSel,
	}

	err := invalidEpSelectorRule.Validate()
	require.Error(t, err)

	invalidEpSelectorIngress := Rule{
		EndpointSelector: WildcardEndpointSelector,
		Ingress: []IngressRule{
			{
				IngressCommonRule: IngressCommonRule{
					FromEndpoints: []EndpointSelector{invalidSel},
				},
			},
		},
	}

	err = invalidEpSelectorIngress.Validate()
	require.Error(t, err)

	invalidEpSelectorIngressDeny := Rule{
		EndpointSelector: WildcardEndpointSelector,
		IngressDeny: []IngressDenyRule{
			{
				IngressCommonRule: IngressCommonRule{
					FromEndpoints: []EndpointSelector{invalidSel},
				},
			},
		},
	}

	err = invalidEpSelectorIngressDeny.Validate()
	require.Error(t, err)

	invalidEpSelectorEgress := Rule{
		EndpointSelector: WildcardEndpointSelector,
		Egress: []EgressRule{
			{
				EgressCommonRule: EgressCommonRule{
					ToEndpoints: []EndpointSelector{invalidSel},
				},
			},
		},
	}

	err = invalidEpSelectorEgress.Validate()
	require.Error(t, err)

	invalidEpSelectorEgressDeny := Rule{
		EndpointSelector: WildcardEndpointSelector,
		EgressDeny: []EgressDenyRule{
			{
				EgressCommonRule: EgressCommonRule{
					ToEndpoints: []EndpointSelector{invalidSel},
				},
			},
		},
	}

	err = invalidEpSelectorEgressDeny.Validate()
	require.Error(t, err)
}

func TestPrivilegedNodeSelector(t *testing.T) {
	// Operator in MatchExpressions is invalid, so sanitization should fail.
	labelSel := &slim_metav1.LabelSelector{
		MatchLabels: map[string]string{
			"any.foo": "bar",
			"k8s.baz": "alice",
		},
		MatchExpressions: []slim_metav1.LabelSelectorRequirement{
			{
				Key:      "any.foo",
				Operator: "asdfasdfasdf",
				Values:   []string{"default"},
			},
		},
	}
	invalidSel := NewESFromK8sLabelSelector(labels.LabelSourceK8sKeyPrefix, labelSel)
	invalidNodeSelectorRule := Rule{
		NodeSelector: invalidSel,
		Egress:       []EgressRule{{}},
	}
	err := invalidNodeSelectorRule.Validate()
	require.EqualError(t, err, "invalid label selector: matchExpressions[0].operator: Invalid value: \"asdfasdfasdf\": not a valid selector operator")

	invalidRuleBothSelectors := Rule{
		EndpointSelector: WildcardEndpointSelector,
		NodeSelector:     WildcardEndpointSelector,
		Egress:           []EgressRule{{}},
	}
	err = invalidRuleBothSelectors.Validate()
	require.Equal(t, "rule cannot have both EndpointSelector and NodeSelector", err.Error())

	invalidRuleNoSelector := Rule{
		Egress: []EgressRule{{}},
	}
	err = invalidRuleNoSelector.Validate()
	require.Equal(t, "rule must have one of EndpointSelector or NodeSelector", err.Error())
}

func TestTooManyPortsRule(t *testing.T) {
	var portProtocols []PortProtocol

	for i := 80; i <= 80+maxPorts; i++ {
		portProtocols = append(portProtocols, PortProtocol{
			Port:     fmt.Sprintf("%d", i),
			Protocol: ProtoTCP,
		})
	}

	tooManyPortsRule := Rule{
		EndpointSelector: WildcardEndpointSelector,
		Ingress: []IngressRule{
			{
				IngressCommonRule: IngressCommonRule{
					FromEndpoints: []EndpointSelector{WildcardEndpointSelector},
				},
				ToPorts: []PortRule{{
					Ports: portProtocols,
				}},
			},
		},
	}
	err := tooManyPortsRule.Validate()
	require.Error(t, err)

	tooManyDenyPortsRule := Rule{
		EndpointSelector: WildcardEndpointSelector,
		IngressDeny: []IngressDenyRule{
			{
				IngressCommonRule: IngressCommonRule{
					FromEndpoints: []EndpointSelector{WildcardEndpointSelector},
				},
				ToPorts: []PortDenyRule{{
					Ports: portProtocols,
				}},
			},
		},
	}
	err = tooManyDenyPortsRule.Validate()
	require.Error(t, err)
}

func TestInvalidIPProtocolRules(t *testing.T) {
	nonZeroPortRule1 := Rule{
		EndpointSelector: WildcardEndpointSelector,
		Ingress: []IngressRule{
			{
				ToPorts: []PortRule{
					{
						Ports: []PortProtocol{
							{
								Port:     "1",
								Protocol: ProtoVRRP,
							},
						},
					},
				},
			},
		},
	}

	err := nonZeroPortRule1.Validate()
	require.Error(t, err)

	nonZeroPortRule2 := Rule{
		EndpointSelector: WildcardEndpointSelector,
		Egress: []EgressRule{
			{
				ToPorts: []PortRule{
					{
						Ports: []PortProtocol{
							{
								Port:     "1",
								Protocol: ProtoIGMP,
							},
						},
					},
				},
			},
		},
	}

	err = nonZeroPortRule2.Validate()
	require.Error(t, err)
}

func TestTooManyICMPFields(t *testing.T) {
	var fields []ICMPField

	for i := 1; i <= 1+maxICMPFields; i++ {
		icmpType := intstr.FromInt(i)
		fields = append(fields, ICMPField{
			Type: &icmpType,
		})
	}

	tooManyICMPRule := Rule{
		EndpointSelector: WildcardEndpointSelector,
		Ingress: []IngressRule{
			{
				IngressCommonRule: IngressCommonRule{
					FromEndpoints: []EndpointSelector{WildcardEndpointSelector},
				},
				ICMPs: ICMPRules{{
					Fields: fields,
				}},
			},
		},
	}
	err := tooManyICMPRule.Validate()
	require.Error(t, err)

	tooManyICMPDenyRule := Rule{
		EndpointSelector: WildcardEndpointSelector,
		IngressDeny: []IngressDenyRule{
			{
				IngressCommonRule: IngressCommonRule{
					FromEndpoints: []EndpointSelector{WildcardEndpointSelector},
				},
				ICMPs: ICMPRules{{
					Fields: fields,
				}},
			},
		},
	}
	err = tooManyICMPDenyRule.Validate()
	require.Error(t, err)
}

func TestWrongICMPFieldFamily(t *testing.T) {
	icmpType := intstr.FromInt(0)
	wrongFamilyICMPRule := Rule{
		EndpointSelector: WildcardEndpointSelector,
		Ingress: []IngressRule{
			{
				IngressCommonRule: IngressCommonRule{
					FromEndpoints: []EndpointSelector{WildcardEndpointSelector},
				},
				ICMPs: ICMPRules{{
					Fields: []ICMPField{{
						Family: "hoge",
						Type:   &icmpType,
					}},
				}},
			},
		},
	}
	err := wrongFamilyICMPRule.Validate()
	require.Error(t, err)

	wrongFamilyICMPDenyRule := Rule{
		EndpointSelector: WildcardEndpointSelector,
		IngressDeny: []IngressDenyRule{
			{
				IngressCommonRule: IngressCommonRule{
					FromEndpoints: []EndpointSelector{WildcardEndpointSelector},
				},
				ICMPs: ICMPRules{{
					Fields: []ICMPField{{
						Family: "hoge",
						Type:   &icmpType,
					}},
				}},
			},
		},
	}
	err = wrongFamilyICMPDenyRule.Validate()
	require.Error(t, err)
}

func TestICMPCodeValid(t *testing.T) {
	t.Parallel()
	i := func(i int) *intstr.IntOrString {
		v := intstr.FromInt(i)
		return &v
	}
	s := func(s string) *intstr.IntOrString {
		v := intstr.FromString(s)
		return &v
	}

	for i, tc := range []struct {
		d string
		f ICMPField
		e string
	}{
		{
			d: "missing field",
			f: ICMPField{
				Family: IPv4Family,
			},
			e: "ICMP type required",
		},
		{
			d: "invalid type v4",
			f: ICMPField{
				Family: IPv4Family,
				Type:   s("ICMPNodeInformationQuery"),
			},
			e: "not valid for family",
		},
		{
			d: "valid type v4",
			f: ICMPField{
				Family: IPv4Family,
				Type:   s("EchoRequest"),
			},
		},
		{
			d: "invalid type v6",
			f: ICMPField{
				Family: IPv6Family,
				Type:   s("Timestamp"),
			},
			e: "not valid for family",
		},
		{
			d: "valid type v6",
			f: ICMPField{
				Family: IPv6Family,
				Type:   s("EchoRequest"),
			},
		},
		{
			d: "invalid code <",
			f: ICMPField{
				Family: IPv4Family,
				Type:   i(-1),
			},
			e: "type code -1 not valid",
		},
		{
			d: "invalid code >",
			f: ICMPField{
				Family: IPv4Family,
				Type:   i(256),
			},
			e: "type code 256 not valid",
		},
		{
			d: "valid code",
			f: ICMPField{
				Family: IPv4Family,
				Type:   i(255),
			},
		},
	} {
		t.Run(fmt.Sprintf("%d-%s", i, tc.d), func(t *testing.T) {
			err := tc.f.Validate()
			if tc.e != "" {
				require.ErrorContains(t, err, tc.e)
			} else {
				require.NoError(t, err)
			}
		})
	}

}

func TestICMPRuleWithOtherRuleFailed(t *testing.T) {
	icmpType := intstr.FromInt(8)

	ingressICMPWithPort := Rule{
		EndpointSelector: WildcardEndpointSelector,
		Ingress: []IngressRule{
			{
				IngressCommonRule: IngressCommonRule{
					FromEndpoints: []EndpointSelector{WildcardEndpointSelector},
				},
				ToPorts: []PortRule{{
					Ports: []PortProtocol{
						{Port: "80", Protocol: ProtoTCP},
					},
				}},
				ICMPs: ICMPRules{{
					Fields: []ICMPField{{
						Type: &icmpType,
					}},
				}},
			},
		},
	}

	ingressICMPDenyWithPort := Rule{
		EndpointSelector: WildcardEndpointSelector,
		IngressDeny: []IngressDenyRule{
			{
				IngressCommonRule: IngressCommonRule{
					FromEndpoints: []EndpointSelector{WildcardEndpointSelector},
				},
				ToPorts: []PortDenyRule{{
					Ports: []PortProtocol{
						{Port: "80", Protocol: ProtoTCP},
					},
				}},
				ICMPs: ICMPRules{{
					Fields: []ICMPField{{
						Type: &icmpType,
					}},
				}},
			},
		},
	}

	egressICMPWithPort := Rule{
		EndpointSelector: WildcardEndpointSelector,
		Egress: []EgressRule{
			{
				EgressCommonRule: EgressCommonRule{
					ToEndpoints: []EndpointSelector{WildcardEndpointSelector},
				},
				ToPorts: []PortRule{{
					Ports: []PortProtocol{
						{Port: "80", Protocol: ProtoTCP},
					},
				}},
				ICMPs: ICMPRules{{
					Fields: []ICMPField{{
						Type: &icmpType,
					}},
				}},
			},
		},
	}

	egressICMPDenyWithPort := Rule{
		EndpointSelector: WildcardEndpointSelector,
		EgressDeny: []EgressDenyRule{
			{
				EgressCommonRule: EgressCommonRule{
					ToEndpoints: []EndpointSelector{WildcardEndpointSelector},
				},
				ToPorts: []PortDenyRule{{
					Ports: []PortProtocol{
						{Port: "80", Protocol: ProtoTCP},
					},
				}},
				ICMPs: ICMPRules{{
					Fields: []ICMPField{{
						Type: &icmpType,
					}},
				}},
			},
		},
	}

	option.Config.EnableICMPRules = true
	err := ingressICMPWithPort.Validate()
	require.ErrorIs(t, err, errUnsupportedICMPWithToPorts)
	err = egressICMPWithPort.Validate()
	require.ErrorIs(t, err, errUnsupportedICMPWithToPorts)
	err = ingressICMPDenyWithPort.Validate()
	require.ErrorIs(t, err, errUnsupportedICMPWithToPorts)
	err = egressICMPDenyWithPort.Validate()
	require.ErrorIs(t, err, errUnsupportedICMPWithToPorts)
}

func BenchmarkCIDRSanitize(b *testing.B) {
	cidr4 := CIDRRule{Cidr: "192.168.100.200/24"}
	cidr6 := CIDRRule{Cidr: "2001:0db8:85a3:0000:0000:8a2e:0370:7334/128"}

	b.ReportAllocs()

	for b.Loop() {
		err := cidr4.Validate()
		if err != nil {
			b.Fatal(err)
		}
		cidr4.Sanitize()

		err = cidr6.Validate()
		if err != nil {
			b.Fatal(err)
		}
		cidr6.Sanitize()
	}
}

func TestSanitizeDefaultDeny(t *testing.T) {
	for _, tc := range []struct {
		before      Rule
		wantError   bool
		wantIngress bool
		wantEgress  bool
	}{
		{
			before:    Rule{},
			wantError: true,
		},
		{
			before: Rule{
				Ingress: []IngressRule{{}},
			},
			wantIngress: true,
		},
		{
			before: Rule{
				IngressDeny: []IngressDenyRule{{}},
			},
			wantIngress: true,
		},
		{
			before: Rule{
				Ingress:     []IngressRule{{}},
				IngressDeny: []IngressDenyRule{{}},
			},
			wantIngress: true,
		},
		{
			before: Rule{
				Egress:     []EgressRule{{}},
				EgressDeny: []EgressDenyRule{{}},
			},
			wantEgress: true,
		}, {
			before: Rule{
				EgressDeny: []EgressDenyRule{{}},
			},
			wantEgress: true,
		},
		{
			before: Rule{
				Egress: []EgressRule{{}},
			},
			wantEgress: true,
		},
		{
			before: Rule{
				Egress:  []EgressRule{{}},
				Ingress: []IngressRule{{}},
			},
			wantEgress:  true,
			wantIngress: true,
		},
	} {
		b := tc.before
		b.EndpointSelector = EndpointSelector{LabelSelector: &slim_metav1.LabelSelector{}}

		err := b.ValidateAndSanitize()
		if tc.wantError {
			assert.Error(t, err)
			continue
		}

		assert.NoError(t, err)
		assert.NotNil(t, b.EnableDefaultDeny.Egress)
		assert.NotNil(t, b.EnableDefaultDeny.Ingress)

		assert.Equal(t, tc.wantEgress, *b.EnableDefaultDeny.Egress, "Rule.EnableDefaultDeny.Egress should match")
		assert.Equal(t, tc.wantIngress, *b.EnableDefaultDeny.Ingress, "Rule.EnableDefaultDeny.Ingress should match")
	}
}

func TestSanitizeServiceSelector(t *testing.T) {
	newServiceSelector := func(namespace string, labels map[string]string) Service {
		return Service{
			K8sServiceSelector: &K8sServiceSelectorNamespace{
				Namespace: namespace,
				Selector:  ServiceSelector(NewESFromMatchRequirements(labels, nil)),
			},
		}
	}

	for _, tc := range []struct {
		name     string
		svc      Service
		expected Service
		wantErr  bool
	}{
		{
			name: "service selector with dot in name",
			svc: Service{
				K8sServiceSelector: &K8sServiceSelectorNamespace{
					Selector: ServiceSelector{
						LabelSelector: &slim_metav1.LabelSelector{
							MatchLabels: map[string]slim_metav1.MatchLabelsValue{
								"app.kubernetes.io/name": "test-app",
							},
						},
					},
				},
			},
			expected: newServiceSelector("", map[string]string{
				"any:app.kubernetes.io/name": "test-app",
			}),
			wantErr: false,
		},
		{
			name: "service selector with source prefix",
			svc: Service{
				K8sServiceSelector: &K8sServiceSelectorNamespace{
					Selector: ServiceSelector{
						LabelSelector: &slim_metav1.LabelSelector{
							MatchLabels: map[string]slim_metav1.MatchLabelsValue{
								"any:app.kubernetes.io/name": "test-app",
								"k8s:app.environment":        "staging",
							},
						},
					},
				},
			},
			expected: newServiceSelector("", map[string]string{
				"any:app.kubernetes.io/name": "test-app",
				"k8s:app.environment":        "staging",
			}),
			wantErr: false,
		},
		{
			name: "invalid label key",
			svc: Service{
				K8sServiceSelector: &K8sServiceSelectorNamespace{
					Selector: ServiceSelector{
						LabelSelector: &slim_metav1.LabelSelector{
							MatchLabels: map[string]slim_metav1.MatchLabelsValue{
								"any:app.kubernetes:io/name": "test-app",
							},
						},
					},
				},
			},
			wantErr: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.svc.Validate()
			if tc.wantErr {
				require.Error(t, err)
				return
			}

			require.NoError(t, err)
			tc.svc.Sanitize()
			require.Equal(t, tc.expected, tc.svc)
		})
	}
}

func TestRuleValidateMultipleErrors(t *testing.T) {
	invalidPort := PortRule{
		Ports: []PortProtocol{{Port: "99999", Protocol: ProtoTCP}},
	}
	invalidDenyPort := PortDenyRule{
		Ports: []PortProtocol{{Port: "99999", Protocol: ProtoTCP}},
	}

	r := Rule{
		Labels: []Label{
			{Key: "", Value: "val"},
		},
		EndpointSelector: WildcardEndpointSelector,
		Ingress: []IngressRule{
			{ToPorts: []PortRule{invalidPort}},
		},
		IngressDeny: []IngressDenyRule{
			{ToPorts: PortDenyRules{invalidDenyPort}},
		},
		Egress: []EgressRule{
			{ToPorts: []PortRule{invalidPort}},
		},
		EgressDeny: []EgressDenyRule{
			{ToPorts: PortDenyRules{invalidDenyPort}},
		},
	}

	err := r.Validate()
	require.Error(t, err)
	require.ErrorContains(t, err, "label key is required")

	// All four rule sections should be validated instead of short-circuiting on the first.
	lines := strings.Split(strings.TrimSpace(err.Error()), "\n")
	require.Len(t, lines, 5)
}

func TestRuleValidateErrorLimit(t *testing.T) {
	var emptyLabels []Label
	for range maxRuleValidationErrors + 3 {
		emptyLabels = append(emptyLabels, Label{Key: "", Value: "val"})
	}

	r := Rule{
		Labels:           emptyLabels,
		EndpointSelector: WildcardEndpointSelector,
		Ingress: []IngressRule{
			{IngressCommonRule: IngressCommonRule{FromEndpoints: []EndpointSelector{WildcardEndpointSelector}}},
		},
	}

	err := r.Validate()
	require.Error(t, err)
	require.ErrorContains(t, err, "... and 3 more validation error(s)")

	lines := strings.Split(strings.TrimSpace(err.Error()), "\n")
	require.Len(t, lines, maxRuleValidationErrors+1)
}
