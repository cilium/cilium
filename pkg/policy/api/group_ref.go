// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package api

import (
	"fmt"
	"regexp"
	"sync"

	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/utils/ptr"

	"github.com/cilium/cilium/pkg/labels"
)

// GroupRef identifies a resource by API group, kind, and name. The resource
// must be cluster-scoped.
type GroupRef struct {
	// group identifies the API group. If omitted or empty, it denotes the
	// core API group.
	//
	// +kubebuilder:validation:Optional
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^$|^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`
	Group *string `json:"group,omitempty"`

	// kind identifies the kind of the resource.
	//
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[a-zA-Z]([-a-zA-Z0-9]*[a-zA-Z0-9])?$`
	Kind string `json:"kind"`

	// name identifies the name of the resource.
	//
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`
	Name string `json:"name"`
}

var (
	groupRefGroupPattern = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`)
	groupRefKindPattern  = regexp.MustCompile(`^[a-zA-Z]([-a-zA-Z0-9]*[a-zA-Z0-9])?$`)
	groupRefNamePattern  = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`)
)

// Validate checks the validity of the GroupRef fields. It implements exactly
// the same validation rules as the CRD validation. We need this because the
// disk-based policy does not go through the API server.
func (r GroupRef) Validate() error {
	if err := validateGroupKind(r.GroupKind()); err != nil {
		return err
	}
	if r.Name != "" && !groupRefNamePattern.MatchString(r.Name) {
		return fmt.Errorf("invalid format for resource name %q", r.Name)
	}
	if n := len(r.Name); n == 0 || n > validation.DNS1123SubdomainMaxLength {
		return fmt.Errorf("name must contain between 1 and %d characters", validation.DNS1123SubdomainMaxLength)
	}
	return nil
}

func (r GroupRef) GroupKind() schema.GroupKind {
	return schema.GroupKind{
		Group: ptr.Deref(r.Group, ""),
		Kind:  r.Kind,
	}
}

func validateGroupKind(gk schema.GroupKind) error {
	if gk.Group != "" && !groupRefGroupPattern.MatchString(gk.Group) {
		return fmt.Errorf("invalid API group %q: must be a lowercase RFC 1123 subdomain", gk.Group)
	}
	if len(gk.Group) > validation.DNS1123SubdomainMaxLength {
		return fmt.Errorf("API group must contain at most %d characters", validation.DNS1123SubdomainMaxLength)
	}
	if gk.Kind != "" && !groupRefKindPattern.MatchString(gk.Kind) {
		return fmt.Errorf("invalid format for resource kind %q", gk.Kind)
	}
	if n := len(gk.Kind); n == 0 || n > 63 {
		return fmt.Errorf("resource kind must contain between 1 and 63 characters")
	}
	return nil
}

func (r GroupRef) getAsEndpointSelector() EndpointSelector {
	provider, ok := groupRefProviders[r.GroupKind()]
	if !ok {
		return EndpointSelectorNone
	}
	result := provider(r)
	if !validGroupRefSelector(result) {
		return EndpointSelectorNone
	}
	return result
}

// validGroupRefSelector validates an endpoint selector returned from the
// provider. It rejects both wildcard and invalid selector.
func validGroupRefSelector(selector EndpointSelector) bool {
	if selector.LabelSelector == nil || selector.IsWildcard() || selector.Validate() != nil {
		return false
	}
	return true
}

var groupRefProviders = map[schema.GroupKind]func(GroupRef) EndpointSelector{}

// RegisterGroupRefProvider installs a selector provider for the given group and
// kind. It must be called during initialization, before policy validation or
// conversion starts. For the same reference, fn must return the same selector
// on every call, without performing I/O.
//
// The provider should register itself to both agent and operator. Agent uses
// the provider to convert a GroupRef to an EndpointSelector when parsing policy
// and the operator uses the existense of the provider to validate the GroupRef
// can be handled by the agent.
func RegisterGroupRefProvider(gk schema.GroupKind, fn func(GroupRef) EndpointSelector) error {
	if err := validateGroupKind(gk); err != nil {
		return err
	}
	if fn == nil {
		return fmt.Errorf("nil groupRef provider for %s", gk)
	}
	if HasGroupRefProvider(gk) {
		return fmt.Errorf("duplicate groupRef provider for %s", gk)
	}
	groupRefProviders[gk] = fn
	return nil
}

// HasGroupRefProvider reports whether the given resource kind is supported.
func HasGroupRefProvider(gk schema.GroupKind) bool {
	_, found := groupRefProviders[gk]
	return found
}

// Since the below test provider is used for both agent and operator, we need to
// define them as an exported symbols.

var registerTestGroupRefProviderOnce sync.Once

const (
	TestGroupRefGroup    = "dummy.example.com"
	TestGroupRefKind     = "DummyGroup"
	TestGroupRefSource   = "dummygroup"
	TestGroupRefLabelKey = TestGroupRefGroup + "/group-name"
)

func TestGroupRefSelector(ref GroupRef) EndpointSelector {
	return NewESFromLabels(labels.NewLabel(TestGroupRefLabelKey, ref.Name, TestGroupRefSource))
}

// RegisterTestGroupRefProvider registers test-only provider. It's safe to call
// this function multiple times in parallel as it is protected with sync.Once.
func RegisterTestGroupRefProvider() error {
	var err error
	registerTestGroupRefProviderOnce.Do(func() {
		err = RegisterGroupRefProvider(
			schema.GroupKind{
				Group: TestGroupRefGroup,
				Kind:  TestGroupRefKind,
			},
			TestGroupRefSelector,
		)
	})
	return err
}
