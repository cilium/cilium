// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package api

import (
	"fmt"
	"regexp"

	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/utils/ptr"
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
// the same validation rules as the CRD validation (for disk-based policy) and
// an additional runtime-specific validation.
func (r GroupRef) Validate() error {
	if err := r.crdValidation(); err != nil {
		return err
	}
	return nil
}

// crdValidation checks the validity of the GroupRef fields according to the CRD
func (r GroupRef) crdValidation() error {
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
