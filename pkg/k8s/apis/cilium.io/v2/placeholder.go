// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package v2

import (
	"encoding/json"
)

// UnusedPlaceholder is a wrapper around an "any" object
// so that data is round-trip preserved (e.g. when doing a sysdump)
// and that the apisever will accept existing objects.

// Unused
// +k8s:deepcopy-gen=false
// +deepequal-gen=false
// +kubebuilder:pruning:PreserveUnknownFields
// +kubebuilder:validation:Schemaless
type UnusedPlaceholder struct {
	Object map[string]any `json:"-"`
}

func (u *UnusedPlaceholder) MarshalJSON() ([]byte, error) {
	if u == nil || u.Object == nil {
		return []byte("null"), nil
	}
	return json.Marshal(u.Object)
}

func (u *UnusedPlaceholder) UnmarshalJSON(data []byte) error {
	if string(data) == "null" {
		return nil
	}

	m := make(map[string]any)
	if err := json.Unmarshal(data, &m); err != nil {
		return err
	}
	u.Object = m
	return nil
}

func (in *UnusedPlaceholder) DeepCopyInto(out *UnusedPlaceholder) {
	b, err := json.Marshal(in)
	if err != nil {
		// unreachable
		return
	}
	err = json.Unmarshal(b, out)
	if err != nil {
		// unreachable
		return
	}
}

func (in *UnusedPlaceholder) DeepCopy() *UnusedPlaceholder {
	o := &UnusedPlaceholder{}
	in.DeepCopyInto(o)
	return o
}

func (in *UnusedPlaceholder) DeepEqual(o *UnusedPlaceholder) bool {
	if in == nil || o == nil {
		return in == o
	}

	if in.Object == nil || o.Object == nil {
		return in.Object == nil && o.Object == nil
	}

	b1, err := json.Marshal(in.Object)
	if err != nil {
		return false
	}
	b2, err := json.Marshal(o.Object)
	if err != nil {
		return false
	}
	return string(b1) == string(b2)
}

// Unused
type UnusedString string
