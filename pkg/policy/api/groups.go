// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package api

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"

	"github.com/cilium/cilium/pkg/labels"
)

const (
	// A label prefix set on a CiliumCIDRGroup that contains
	// the IPs in this group.
	LabelGroupKeyPrefix = "extgrp.cilium.io/"
)

// Groups selects peers from an external integration or a referenced resource.
//
// +kubebuilder:validation:XValidation:rule="!(has(self.aws) && has(self.groupRef))",message="aws and groupRef are mutually exclusive"
type Groups struct {
	// aws selects CIDRs resolved from AWS. It is equivalent to to/fromCIDR
	// and selects only peers outside the cluster.
	//
	// Example:
	// toGroups:
	// - aws:
	//     securityGroupsIds:
	//     - 'sg-XXXXXXXXXXXXX'
	//
	// fromGroups:
	// - aws:
	//     securityGroupsIds:
	//     - 'sg-XXXXXXXXXXXXX'
	//
	// +kubebuilder:validation:Optional
	AWS *AWSGroup `json:"aws,omitempty"`

	// groupRef selects peers via arbitrary cluster-scoped Kubernetes
	// resource. The actual semantics of the resource reference depends on
	// the resource. The resource must be cluster-scoped.
	//
	// +kubebuilder:validation:Optional
	GroupRef *GroupRef `json:"groupRef,omitempty"`
}

// Validate checks that a Groups entry specifies at most one group source.
func (g Groups) Validate() error {
	if g.GroupRef == nil {
		// AWS doesn't have any runtime validation
		return nil
	}
	if g.AWS != nil {
		return fmt.Errorf("aws and groupRef are mutually exclusive")
	}
	return g.GroupRef.Validate()
}

// IsCIDRGroupMappedGroup reports whether the group is resolved into a
// CiliumCIDRGroup. GroupRef is not CIDRGroup mapped it was intentionally made
// out-of-scope as it was irrelevant for the initial use case.
func (g Groups) IsCIDRGroupMappedGroup() bool {
	return g.AWS != nil
}

// AWSGroup is an structure that can be used to whitelisting information from AWS integration
type AWSGroup struct {
	// Labels selects AWS ENIs by labels.
	// Multiple labels are AND-ed together.
	Labels map[string]string `json:"labels,omitempty"`

	// SecurityGroupsIds selects VPC SecurityGroups by IDs.
	// If multiple IDs are specified, they are OR-ed together.
	//
	// Note that this may be AND-ed with any Names specified. Specifying both
	// IDs and Names is not recommended.
	SecurityGroupsIds []string `json:"securityGroupsIds,omitempty"`

	// SecurityGroupsNames selects VPC SecurityGroups by name.
	// If multiple names are specified, they are OR-ed together.
	//
	// Note that this may be AND-ed with any IDs specified. Specifying both
	// IDs and Names is not recommended.
	SecurityGroupsNames []string `json:"securityGroupsNames,omitempty"`

	// Deprecated: Region is unused.
	Region string `json:"region,omitempty"`

	// ManagedPrefixList selects VPC managed prefix lists.
	ManagedPrefixList *AWSManagedPrefixList `json:"managedPrefixList,omitempty"`
}

// AWSManagedPrefixList is a structure that can be used to filter VPC managed prefix lists
type AWSManagedPrefixList struct {
	// IDs selects VPC managed prefix lists by IDs.
	// If multiple IDs are specified, they are OR-ed together.
	//
	// Note that this may be AND-ed with any Names or Owner IDs specified.
	// Specifying all three is generally not necessary.
	IDs []string `json:"ids,omitempty"`

	// Names selects VPC managed prefix lists by name.
	// If multiple names are specified, they are OR-ed together.
	//
	// Note that this may be AND-ed with any IDs or Owner IDs specified.
	// Specifying all three is generally not necessary.
	Names []string `json:"names,omitempty"`

	// OwnerIDs selects VPC managed prefix lists by owner IDs.
	// If multiple owner IDs are specified, they are OR-ed together.
	//
	// Note that this may be AND-ed with any IDs or Names specified.
	// Specifying all three is generally not necessary.
	OwnerIDs []string `json:"ownerIDs,omitempty"`
}

// Hash hashes this group to a standard key. This is used to reference the group
// when generating downstream resources.
func (g *Groups) Hash() string {
	if g == nil {
		return ""
	}

	b, err := json.Marshal(g)
	if err != nil {
		// unreachable; we already loaded this from JSON via the apiserver...
		return ""
	}
	sum := sha256.Sum224(b)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// LabelKey returns a unique label key for this group, in the format of
// extgrp.cilium.io/<sha224>.
// This can be used to reference the group in dependent resources.
//
// The hash is part of the label key, not the label value, to prevent collisions
// if the same IP is referenced by multiple groups.
func (g *Groups) LabelKey() string {
	return LabelGroupKeyPrefix + g.Hash()
}

// Implementation of APISelector type

// SelectorKey is a string representation of this selector.
func (g Groups) SelectorKey() string {
	if g.GroupRef != nil {
		return g.GetAsEndpointSelector().SelectorKey()
	}
	return labels.LabelSourceCIDRGroup + ":" + g.LabelKey()
}

// GetAsEndpointSelector converts this group into its underlying label selector.
func (g *Groups) GetAsEndpointSelector() EndpointSelector {
	if g == nil {
		return EndpointSelectorNone
	}
	if g.GroupRef != nil {
		selector, err := g.GroupRef.getAsEndpointSelector()
		if err != nil {
			// Here we don't propagate the error to the caller as
			// the error should be caught Validate() prior to this
			// call.
			return EndpointSelectorNone
		}
		return selector
	}
	return NewESFromLabels(labels.NewLabel(g.LabelKey(), "", labels.LabelSourceCIDRGroup))
}
