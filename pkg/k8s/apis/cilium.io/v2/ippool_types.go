// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package v2

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	iputil "github.com/cilium/cilium/pkg/ip"
	slimv1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
)

// +genclient
// +genclient:nonNamespaced
// +k8s:deepcopy-gen:interfaces=k8s.io/apimachinery/pkg/runtime.Object
// +kubebuilder:resource:categories={cilium},singular="ciliumpodippool",path="ciliumpodippools",scope="Cluster",shortName={cpip}
// +kubebuilder:object:root=true
// +kubebuilder:storageversion

// CiliumPodIPPool defines an IP pool that can be used for pooled IPAM (i.e. the multi-pool IPAM
// mode).
type CiliumPodIPPool struct {
	// +deepequal-gen=false
	metav1.TypeMeta `json:",inline"`
	// +deepequal-gen=false
	// +kubebuilder:validation:Optional
	metav1.ObjectMeta `json:"metadata,omitempty"`

	// +kubebuilder:validation:Required
	Spec IPPoolSpec `json:"spec"`
}

type IPPoolSpec struct {
	// IPv4 specifies the IPv4 CIDRs and mask sizes of the pool
	//
	// +kubebuilder:validation:Optional
	IPv4 *IPv4PoolSpec `json:"ipv4,omitempty"`

	// IPv6 specifies the IPv6 CIDRs and mask sizes of the pool
	//
	// +kubebuilder:validation:Optional
	IPv6 *IPv6PoolSpec `json:"ipv6,omitempty"`

	// AllowFirstIP allows the first IP of each allocated CIDR to be used. If
	// unset or false, this IP is reserved. This field is ignored for /{31,32}
	// and /{127,128} CIDRs since reserving the first and last IPs would make
	// the CIDRs unusable. This field is immutable.
	//
	// +kubebuilder:validation:Optional
	// +kubebuilder:default=false
	// +kubebuilder:validation:XValidation:rule="self == oldSelf", message="allowFirstIP is immutable"
	AllowFirstIP bool `json:"allowFirstIP,omitempty"`

	// AllowLastIP allows the last IP of each allocated CIDR to be used. If
	// unset or false, this IP is reserved. This field is ignored for /{31,32}
	// and /{127,128} CIDRs since reserving the first and last IPs would make
	// the CIDRs unusable. This field is immutable.
	//
	// +kubebuilder:validation:Optional
	// +kubebuilder:default=false
	// +kubebuilder:validation:XValidation:rule="self == oldSelf", message="allowLastIP is immutable"
	AllowLastIP bool `json:"allowLastIP,omitempty"`

	// PodSelector selects the set of Pods that are eligible to receive IPs from
	// this pool when neither the Pod nor its Namespace specify an explicit
	// `ipam.cilium.io/*` annotation.
	//
	// The selector can match on regular Pod labels and on the following synthetic
	// labels that Cilium adds for convenience:
	//
	// io.kubernetes.pod.namespace – the Pod's namespace
	// io.kubernetes.pod.name      – the Pod's name
	//
	// A single Pod must not match more than one pool for the same IP family.
	// If multiple pools match, IP allocation fails for that Pod and a warning event
	// is emitted in the namespace of the Pod.
	//
	// +kubebuilder:validation:Optional
	PodSelector *slimv1.LabelSelector `json:"podSelector,omitempty"`

	// NamespaceSelector selects the set of Namespaces that are eligible to use
	// this pool. If both PodSelector and NamespaceSelector are specified, a Pod
	// must match both selectors to be eligible for IP allocation from this pool.
	//
	// If NamespaceSelector is empty, the pool can be used by Pods in any namespace
	// (subject to PodSelector constraints).
	//
	// +kubebuilder:validation:Optional
	NamespaceSelector *slimv1.LabelSelector `json:"namespaceSelector,omitempty"`
}

// +kubebuilder:validation:XValidation:rule="!has(self.pool) || self.pool.size() == 0 || self.pool.size() == self.cidrs.size()", message="If pool is set, it must have one entry per CIDR in cidrs"
// +kubebuilder:validation:XValidation:rule="!has(self.pool) || self.pool.size() == 0 || [self.pool.transformMapEntry(i, p, {p.cidr: true})].all(m, self.cidrs.all(c, c in m))", message="If pool is set, each CIDR in cidrs must have a pool entry"
// +kubebuilder:validation:XValidation:rule="!has(self.pool) || self.pool.all(p, string(cidr(p.cidr).masked()) == p.cidr)", message="pool CIDRs must not have host bits set"
// +kubebuilder:validation:XValidation:rule="self.cidrs.all(c, string(cidr(c).masked()) == c)", message="cidrs entries must not have host bits set"
type IPv4PoolSpec struct {
	// CIDRs is a list of IPv4 CIDRs that are part of the pool.
	//
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=4096
	// +listType=set
	CIDRs []iputil.Prefix `json:"cidrs"`

	// MaskSize is the mask size of the pool.
	//
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=32
	// +kubebuilder:validation:XValidation:rule="self == oldSelf", message="maskSize is immutable"
	MaskSize uint8 `json:"maskSize"`

	// Pool contains per-CIDR configuration for a subset of CIDRs listed in CIDRs.
	// Each entry must reference a CIDR in CIDRs.
	//
	// +kubebuilder:validation:Optional
	// +listType=map
	// +listMapKey=cidr
	// +kubebuilder:validation:MaxItems=4096
	Pool []PoolCIDRConfig `json:"pool,omitempty"`
}

// +kubebuilder:validation:XValidation:rule="!has(self.pool) || self.pool.size() == 0 || self.pool.size() == self.cidrs.size()", message="If pool is set, it must have one entry per CIDR in cidrs"
// +kubebuilder:validation:XValidation:rule="!has(self.pool) || self.pool.size() == 0 || [self.pool.transformMapEntry(i, p, {p.cidr: true})].all(m, self.cidrs.all(c, c in m))", message="If pool is set, each CIDR in cidrs must have a pool entry"
// +kubebuilder:validation:XValidation:rule="!has(self.pool) || self.pool.all(p, string(cidr(p.cidr).masked()) == p.cidr)", message="pool CIDRs must not have host bits set"
// +kubebuilder:validation:XValidation:rule="self.cidrs.all(c, string(cidr(c).masked()) == c)", message="cidrs entries must not have host bits set"
type IPv6PoolSpec struct {
	// CIDRs is a list of IPv6 CIDRs that are part of the pool.
	//
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=4096
	// +listType=set
	CIDRs []iputil.Prefix `json:"cidrs"`

	// MaskSize is the mask size of the pool.
	//
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=128
	// +kubebuilder:validation:XValidation:rule="self == oldSelf", message="maskSize is immutable"
	MaskSize uint8 `json:"maskSize"`

	// Pool contains per-CIDR configuration for a subset of CIDRs listed in CIDRs.
	// Each entry must reference a CIDR in CIDRs.
	//
	// +kubebuilder:validation:Optional
	// +listType=map
	// +listMapKey=cidr
	// +kubebuilder:validation:MaxItems=4096
	Pool []PoolCIDRConfig `json:"pool,omitempty"`
}

// +kubebuilder:validation:XValidation:rule="!has(self.reservedRanges) || self.reservedRanges.all(r, cidr(self.cidr).containsIP(r.start) && cidr(self.cidr).containsIP(r.end))",message="reserved ranges must be within cidr"
type PoolCIDRConfig struct {
	// CIDR references one of the CIDRs listed in the parent pool spec.
	//
	// +kubebuilder:validation:Required
	CIDR iputil.Prefix `json:"cidr"`

	// ReservedRanges is a list of IP ranges within CIDR that must not be allocated.
	//
	// +kubebuilder:validation:Optional
	// +kubebuilder:validation:MaxItems=16
	ReservedRanges []ReservedRange `json:"reservedRanges,omitempty"`
}

// +kubebuilder:validation:XValidation:rule="ip(self.start).family() == ip(self.end).family()",message="start and end must be of the same IP family"
type ReservedRange struct {
	// The first IP in the reserved range.
	//
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:Type=string
	// +kubebuilder:validation:MaxLength=39
	// +kubebuilder:validation:XValidation:rule="isIP(self)",message="start must be a valid IP address"
	Start iputil.Addr `json:"start"`

	// The last IP in the reserved range.
	//
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:Type=string
	// +kubebuilder:validation:MaxLength=39
	// +kubebuilder:validation:XValidation:rule="isIP(self)",message="end must be a valid IP address"
	End iputil.Addr `json:"end"`
}

// +k8s:deepcopy-gen:interfaces=k8s.io/apimachinery/pkg/runtime.Object
// +deepequal-gen=false

// CiliumPodIPPoolList is a list of CiliumPodIPPool objects.
type CiliumPodIPPoolList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`

	// Items is a list of CiliumPodIPPools.
	Items []CiliumPodIPPool `json:"items"`
}
