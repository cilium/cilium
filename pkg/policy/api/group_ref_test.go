// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package api

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"k8s.io/utils/ptr"

	slim_metav1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
	"github.com/cilium/cilium/pkg/labels"
)

func TestGroupRefCRDValidation(t *testing.T) {
	validGroup := ptr.To("example.com")
	validKind := "MyKind"
	validName := "123-abc"
	dnsLabel := strings.Repeat("a", 63)
	maxLengthGroup := strings.Repeat(dnsLabel+".", 3) + strings.Repeat("a", 61)

	tests := []struct {
		name     string
		groupRef GroupRef
		errStr   string
	}{
		{
			name: "valid",
			groupRef: GroupRef{
				Group: validGroup,
				Kind:  validKind,
				Name:  validName,
			},
			errStr: "",
		},
		{
			name: "valid: empty group (core API group)",
			groupRef: GroupRef{
				Kind: validKind,
				Name: "a",
			},
			errStr: "",
		},
		{
			name: "valid: maximum lengths",
			groupRef: GroupRef{
				Group: ptr.To(maxLengthGroup),
				Kind:  strings.Repeat("a", 63),
				Name:  strings.Repeat("a", 253),
			},
			errStr: "",
		},
		{
			name: "invalid: too long group",
			groupRef: GroupRef{
				Group: ptr.To(maxLengthGroup + "a"),
				Kind:  validKind,
				Name:  validName,
			},
			errStr: "API group must contain at most 253 characters",
		},
		{
			name: "invalid: empty kind",
			groupRef: GroupRef{
				Group: validGroup,
				Kind:  "",
				Name:  validName,
			},
			errStr: "resource kind must contain between 1 and 63 characters",
		},
		{
			name: "invalid: too long kind",
			groupRef: GroupRef{
				Group: validGroup,
				Kind:  strings.Repeat("a", 64),
				Name:  validName,
			},
			errStr: "resource kind must contain between 1 and 63 characters",
		},
		{
			name: "invalid: empty name",
			groupRef: GroupRef{
				Group: validGroup,
				Kind:  validKind,
				Name:  "",
			},
			errStr: "name must contain between 1 and 253 characters",
		},
		{
			name: "invalid: too long name",
			groupRef: GroupRef{
				Group: validGroup,
				Kind:  validKind,
				Name:  strings.Repeat("a", 254),
			},
			errStr: "name must contain between 1 and 253 characters",
		},
		{
			name: "invalid: name doesn't match regex",
			groupRef: GroupRef{
				Group: validGroup,
				Kind:  validKind,
				Name:  "my resource",
			},
			errStr: `invalid format for resource name "my resource"`,
		},
		{
			name: "invalid: non-subdomain group",
			groupRef: GroupRef{
				Group: ptr.To("invalid_group"),
				Kind:  validKind,
				Name:  validName,
			},
			errStr: `invalid API group "invalid_group": must be a lowercase RFC 1123 subdomain`,
		},
		{
			name: "invalid: kind doesn't match regex",
			groupRef: GroupRef{
				Group: validGroup,
				Kind:  "Invalid Kind",
				Name:  validName,
			},
			errStr: `invalid format for resource kind "Invalid Kind"`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.groupRef.crdValidation()
			if tt.errStr == "" {
				require.NoError(t, err)
			} else {
				require.EqualError(t, err, tt.errStr)
			}
		})
	}
}

func TestValidateGroupRefSelector(t *testing.T) {
	validES := NewESFromLabels(
		labels.NewLabel("foo.example.com/group-name", "foo", "test"),
	)

	invalidExpr := slim_metav1.LabelSelectorRequirement{
		Key:      "foo.example.com/group-name",
		Operator: "Equals", // Invalid operator
		Values:   []string{"foo"},
	}

	tests := []struct {
		name     string
		selector EndpointSelector
		errStr   string
	}{
		{
			name:     "valid",
			selector: validES,
			errStr:   "",
		},
		{
			name:     "empty",
			selector: EndpointSelector{},
			errStr:   "resolved to an empty selector",
		},
		{
			name:     "wildcard",
			selector: WildcardEndpointSelector,
			errStr:   "resolved to a wildcard selector",
		},
		{
			name:     "invalid expression",
			selector: NewESFromMatchRequirements(nil, []slim_metav1.LabelSelectorRequirement{invalidExpr}),
			errStr:   `resolved to an invalid selector: invalid label selector: matchExpressions[0].operator: Invalid value: "Equals": not a valid selector operator`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateGroupRefSelector(tt.selector)
			if tt.errStr == "" {
				require.NoError(t, err)
			} else {
				require.EqualError(t, validateGroupRefSelector(tt.selector), tt.errStr)
			}
		})
	}
}
