// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package api

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

func checkMarshalUnmarshal(t *testing.T, r *Rule) {
	jsonData, err := json.Marshal(r)
	require.NoError(t, err)

	newRule := Rule{}
	err = json.Unmarshal(jsonData, &newRule)
	require.NoError(t, err)

	require.Equal(t, newRule.EndpointSelector.LabelSelector == nil, r.EndpointSelector.LabelSelector == nil)
	require.Equal(t, newRule.NodeSelector.LabelSelector == nil, r.NodeSelector.LabelSelector == nil)
}

// This test ensures that the NodeSelector and EndpointSelector fields are kept
// empty when the rule is marshalled/unmarshalled.
func TestJSONMarshalling(t *testing.T) {
	validEndpointRule := Rule{
		EndpointSelector: WildcardEndpointSelector,
	}
	checkMarshalUnmarshal(t, &validEndpointRule)

	validNodeRule := Rule{
		NodeSelector: WildcardEndpointSelector,
	}
	checkMarshalUnmarshal(t, &validNodeRule)
}

func TestRuleTrustBundleValidation(t *testing.T) {
	tlsRule := func(ingress bool, secretNamespace string, trustBundle *Secret) *Rule {
		tls := &TLSContext{Secret: &Secret{Namespace: secretNamespace, Name: "identity"}, TrustBundle: trustBundle}
		port := PortRule{Ports: []PortProtocol{{Port: "443", Protocol: ProtoTCP}}}
		if ingress {
			port.TerminatingTLS = tls
			return &Rule{Ingress: []IngressRule{{ToPorts: PortRules{port}}}}
		}
		port.OriginatingTLS = tls
		return &Rule{Egress: []EgressRule{{ToPorts: PortRules{port}}}}
	}
	bundle := &Secret{Namespace: "ns", Name: "bundle"}

	for _, tc := range []struct {
		name              string
		secretNamespace   string
		trustBundle       *Secret
		wantNamespacedErr string
		wantClusterErr    string
	}{
		{name: "same namespace", secretNamespace: "ns", trustBundle: bundle},
		{
			name: "secret without namespace", trustBundle: bundle,
			wantNamespacedErr: "TLS secret identity must have a namespace when trustBundle is set",
			wantClusterErr:    "TLS secret identity must have a namespace when trustBundle is set",
		},
		{
			name: "other namespace", secretNamespace: "other", trustBundle: bundle,
			wantNamespacedErr: "TLS secret other/identity must be in the policy namespace ns when trustBundle is set",
		},
		{
			name: "trust bundle from other namespace", secretNamespace: "ns", trustBundle: &Secret{Namespace: "other", Name: "bundle"},
			wantNamespacedErr: "trustBundle other/bundle must be in the policy namespace ns",
		},
		{name: "other namespace without trust bundle", secretNamespace: "other"},
		{
			name: "trust bundle without namespace", secretNamespace: "ns", trustBundle: &Secret{Name: "bundle"},
			wantNamespacedErr: "trustBundle bundle must have a namespace",
			wantClusterErr:    "trustBundle bundle must have a namespace",
		},
		{
			name: "trust bundle same as secret", secretNamespace: "ns", trustBundle: &Secret{Namespace: "ns", Name: "identity"},
			wantNamespacedErr: "trustBundle ns/identity must not be the same Secret as the TLS secret",
			wantClusterErr:    "trustBundle ns/identity must not be the same Secret as the TLS secret",
		},
	} {
		for _, ingress := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/ingress=%t", tc.name, ingress), func(t *testing.T) {
				rule := tlsRule(ingress, tc.secretNamespace, tc.trustBundle)

				err := rule.ValidateTrustBundle("ns")
				if tc.wantNamespacedErr != "" {
					require.EqualError(t, err, tc.wantNamespacedErr)
				} else {
					require.NoError(t, err)
				}

				err = rule.ValidateTrustBundle("")
				if tc.wantClusterErr != "" {
					require.EqualError(t, err, tc.wantClusterErr)
				} else {
					require.NoError(t, err)
				}
			})
		}
	}

	t.Run("trust bundle without secret", func(t *testing.T) {
		rule := tlsRule(false, "ns", bundle)
		rule.Egress[0].ToPorts[0].OriginatingTLS.Secret = nil
		const wantErr = "trustBundle ns/bundle requires a TLS secret"
		require.EqualError(t, rule.ValidateTrustBundle("ns"), wantErr)
		require.EqualError(t, rule.ValidateTrustBundle(""), wantErr)
	})
}
