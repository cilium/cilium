// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package api

import (
	"fmt"
	"iter"

	"github.com/cilium/cilium/pkg/labels"
)

// AuthenticationMode is a string identifying a supported authentication type
type AuthenticationMode string

const (
	AuthenticationModeDisabled   AuthenticationMode = "disabled" // Always succeeds
	AuthenticationModeRequired   AuthenticationMode = "required" // Accepted for compatibility, currently unused
	AuthenticationModeAlwaysFail AuthenticationMode = "test-always-fail"
)

// Authentication specifies the kind of cryptographic authentication configured on policy.
//
// Deprecated: Authentication is accepted for compatibility but is currently unused.
type Authentication struct {
	// Mode is the configured authentication mode.
	//
	// Deprecated: Authentication is accepted for compatibility but is currently unused.
	//
	// +kubebuilder:validation:Enum=disabled;required;test-always-fail
	// +kubebuilder:validation:Required
	Mode AuthenticationMode `json:"mode"`
}

// DefaultDenyConfig expresses a policy's desired default mode for the subject
// endpoints.
type DefaultDenyConfig struct {
	// Whether or not the endpoint should have a default-deny rule applied
	// to ingress traffic.
	//
	// +kubebuilder:validation:Optional
	Ingress *bool `json:"ingress,omitempty"`

	// Whether or not the endpoint should have a default-deny rule applied
	// to egress traffic.
	//
	// +kubebuilder:validation:Optional
	Egress *bool `json:"egress,omitempty"`
}

// LogConfig specifies custom policy-specific Hubble logging configuration.
type LogConfig struct {
	// Value is a free-form string that is included in Hubble flows
	// that match this policy. The string is limited to 32 printable characters.
	//
	// +kubebuilder:validation:MaxLength=32
	// +kubebuilder:validation:Pattern=`^\PC*$`
	Value string `json:"value,omitempty"`
}

// Rule is a policy rule which must be applied to all endpoints which match the
// labels contained in the endpointSelector
//
// Each rule is split into an ingress section which contains all rules
// applicable at ingress, and an egress section applicable at egress. For rule
// types such as `L4Rule` and `CIDR` which can be applied at both ingress and
// egress, both ingress and egress side have to either specifically allow the
// connection or one side has to be omitted.
//
// Either ingress, egress, or both can be provided. If both ingress and egress
// are omitted, the rule has no effect.
//
// +deepequal-gen:private-method=true
type Rule struct {
	// EndpointSelector selects all endpoints which should be subject to
	// this rule. EndpointSelector and NodeSelector cannot be both empty and
	// are mutually exclusive.
	//
	// +kubebuilder:validation:OneOf
	EndpointSelector EndpointSelector `json:"endpointSelector,omitzero"`

	// NodeSelector selects all nodes which should be subject to this rule.
	// EndpointSelector and NodeSelector cannot be both empty and are mutually
	// exclusive. Can only be used in CiliumClusterwideNetworkPolicies.
	//
	// +kubebuilder:validation:OneOf
	NodeSelector EndpointSelector `json:"nodeSelector,omitzero"`

	// Ingress is a list of IngressRule which are enforced at ingress.
	// If omitted or empty, this rule does not apply at ingress.
	//
	// +kubebuilder:validation:AnyOf
	Ingress []IngressRule `json:"ingress,omitempty"`

	// IngressDeny is a list of IngressDenyRule which are enforced at ingress.
	// Any rule inserted here will be denied regardless of the allowed ingress
	// rules in the 'ingress' field.
	// If omitted or empty, this rule does not apply at ingress.
	//
	// +kubebuilder:validation:AnyOf
	IngressDeny []IngressDenyRule `json:"ingressDeny,omitempty"`

	// Egress is a list of EgressRule which are enforced at egress.
	// If omitted or empty, this rule does not apply at egress.
	//
	// +kubebuilder:validation:AnyOf
	Egress []EgressRule `json:"egress,omitempty"`

	// EgressDeny is a list of EgressDenyRule which are enforced at egress.
	// Any rule inserted here will be denied regardless of the allowed egress
	// rules in the 'egress' field.
	// If omitted or empty, this rule does not apply at egress.
	//
	// +kubebuilder:validation:AnyOf
	EgressDeny []EgressDenyRule `json:"egressDeny,omitempty"`

	// Labels is a list of optional strings which can be used to
	// re-identify the rule or to store metadata. It is possible to lookup
	// or delete strings based on labels. Labels are not required to be
	// unique, multiple rules can have overlapping or identical labels.
	//
	// +patchMergeKey=type
	// +patchStrategy=merge
	// +listType=map
	// +listMapKey=key
	// +kubebuilder:validation:Optional
	Labels []Label `json:"labels,omitempty"`

	// EnableDefaultDeny determines whether this policy configures the
	// subject endpoint(s) to have a default deny mode. If enabled,
	// this causes all traffic not explicitly allowed by a network policy
	// to be dropped.
	//
	// If not specified, the default is true for each traffic direction
	// that has rules, and false otherwise. For example, if a policy
	// only has Ingress or IngressDeny rules, then the default for
	// ingress is true and egress is false.
	//
	// If multiple policies apply to an endpoint, that endpoint's default deny
	// will be enabled if any policy requests it.
	//
	// This is useful for creating broad-based network policies that will not
	// cause endpoints to enter default-deny mode.
	//
	// +kubebuilder:validation:Optional
	EnableDefaultDeny DefaultDenyConfig `json:"enableDefaultDeny,omitzero"`

	// Description is a free form string, it can be used by the creator of
	// the rule to store human readable explanation of the purpose of this
	// rule. Rules cannot be identified by comment.
	//
	// +kubebuilder:validation:Optional
	Description string `json:"description,omitempty"`

	// Log specifies custom policy-specific Hubble logging configuration.
	//
	// +kubebuilder:validation:Optional
	Log LogConfig `json:"log,omitzero"`
}

func (r *Rule) DeepEqual(o *Rule) bool {
	switch {
	case (r == nil) != (o == nil):
		return false
	case (r == nil) && (o == nil):
		return true
	}
	return r.deepEqual(o)
}

// TLSContexts returns an iterator over each non-nil terminating and originating TLS
// context in the allow rules of r.
func (r *Rule) TLSContexts() iter.Seq[*TLSContext] {
	return func(yield func(*TLSContext) bool) {
		visit := func(portRules PortRules) bool {
			for i := range portRules {
				for _, tls := range []*TLSContext{portRules[i].TerminatingTLS, portRules[i].OriginatingTLS} {
					if tls != nil && !yield(tls) {
						return false
					}
				}
			}
			return true
		}
		for i := range r.Ingress {
			if !visit(r.Ingress[i].ToPorts) {
				return
			}
		}
		for i := range r.Egress {
			if !visit(r.Egress[i].ToPorts) {
				return
			}
		}
	}
}

// ValidateTrustBundle validates TLS contexts that set a trust bundle. namespace is the
// policy namespace, or empty for cluster-scoped policies.
//
// In namespaced policies, both Secrets must be in the policy namespace, as the TLS
// secret is used as the proxy's identity. The trust bundle must be a separate Secret,
// as a single Secret can not be used as both via SDS.
func (r *Rule) ValidateTrustBundle(namespace string) error {
	for tls := range r.TLSContexts() {
		if tls.TrustBundle == nil {
			continue
		}
		if tls.TrustBundle.Namespace == "" {
			return fmt.Errorf("trustBundle %s must have a namespace", tls.TrustBundle.Name)
		}
		if tls.Secret == nil {
			return fmt.Errorf("trustBundle %s/%s requires a TLS secret",
				tls.TrustBundle.Namespace, tls.TrustBundle.Name)
		}
		// Trust bundles require SDS, and policy secret sync does not resolve an
		// empty Secret namespace yet.
		if tls.Secret.Namespace == "" {
			return fmt.Errorf("TLS secret %s must have a namespace when trustBundle is set", tls.Secret.Name)
		}
		if namespace != "" && tls.Secret.Namespace != namespace {
			return fmt.Errorf("TLS secret %s/%s must be in the policy namespace %s when trustBundle is set",
				tls.Secret.Namespace, tls.Secret.Name, namespace)
		}
		if tls.Secret.Namespace == tls.TrustBundle.Namespace && tls.Secret.Name == tls.TrustBundle.Name {
			return fmt.Errorf("trustBundle %s/%s must not be the same Secret as the TLS secret",
				tls.TrustBundle.Namespace, tls.TrustBundle.Name)
		}
		if namespace != "" && tls.TrustBundle.Namespace != namespace {
			return fmt.Errorf("trustBundle %s/%s must be in the policy namespace %s",
				tls.TrustBundle.Namespace, tls.TrustBundle.Name, namespace)
		}
	}
	return nil
}

// NewRule builds a new rule with no selector and no policy.
func NewRule() *Rule {
	return &Rule{}
}

// WithEndpointSelector configures the Rule with the specified selector.
func (r *Rule) WithEndpointSelector(es EndpointSelector) *Rule {
	r.EndpointSelector = es
	return r
}

// WithIngressRules configures the Rule with the specified rules.
func (r *Rule) WithIngressRules(rules []IngressRule) *Rule {
	r.Ingress = rules
	return r
}

// WithIngressDenyRules configures the Rule with the specified rules.
func (r *Rule) WithIngressDenyRules(rules []IngressDenyRule) *Rule {
	r.IngressDeny = rules
	return r
}

// WithEgressRules configures the Rule with the specified rules.
func (r *Rule) WithEgressRules(rules []EgressRule) *Rule {
	r.Egress = rules
	return r
}

// WithEgressDenyRules configures the Rule with the specified rules.
func (r *Rule) WithEgressDenyRules(rules []EgressDenyRule) *Rule {
	r.EgressDeny = rules
	return r
}

// WithEnableDefaultDeny configures the Rule to enable default deny.
func (r *Rule) WithEnableDefaultDeny(ingress, egress bool) *Rule {
	r.EnableDefaultDeny = DefaultDenyConfig{&ingress, &egress}
	return r
}

// WithLabels configures the Rule with the specified labels metadata.
func (r *Rule) WithLabels(labels labels.LabelArray) *Rule {
	r.Labels = make([]Label, 0, len(labels))
	for _, l := range labels {
		r.Labels = append(r.Labels, Label{
			Key:    l.Key,
			Value:  l.Value,
			Source: l.Source,
		})
	}
	return r
}

// WithDescription configures the Rule with the specified description metadata.
func (r *Rule) WithDescription(desc string) *Rule {
	r.Description = desc
	return r
}

// Label is a copy of the labels.Label struct, but additional
// CRD validation and without a custom fallible UnmarshalJSON method.

type Label struct {
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MinLength=1
	Key string `json:"key"`

	// +kubebuilder:validation:Optional
	Value string `json:"value,omitempty"`

	// +kubebuilder:validation:Optional
	Source string `json:"source"`
}

func LabelsToLabelArray(lbls []Label) labels.LabelArray {
	out := make(labels.LabelArray, 0, len(lbls))
	for _, lbl := range lbls {
		if lbl.Key == "" {
			continue
		}
		out = append(out, labels.NewLabel(lbl.Key, lbl.Value, lbl.Source))
	}
	return out.Sort()
}

func LabelArrayToLabels(lbls labels.LabelArray) []Label {
	out := make([]Label, 0, len(lbls))
	for _, lbl := range lbls {
		out = append(out, Label{Key: lbl.Key, Value: lbl.Value, Source: lbl.Source})
	}
	return out
}
