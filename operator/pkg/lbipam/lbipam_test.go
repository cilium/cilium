// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package lbipam

import (
	"bytes"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	meta_v1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	operator_k8s "github.com/cilium/cilium/operator/k8s"
	"github.com/cilium/cilium/pkg/annotation"
	"github.com/cilium/cilium/pkg/bgp/config"
	"github.com/cilium/cilium/pkg/hive"
	"github.com/cilium/cilium/pkg/k8s"

	cilium_api_v2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	k8sClient "github.com/cilium/cilium/pkg/k8s/client"
	k8sFakeClient "github.com/cilium/cilium/pkg/k8s/client/testutils"
	"github.com/cilium/cilium/pkg/k8s/resource"
	slim_core_v1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/api/core/v1"
	slim_meta_v1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
	"github.com/cilium/cilium/pkg/option"
)

// TestConflictResolution tests that, upon initialization, LB IPAM will detect conflicts between pools,
// internally disables one of the pools, and notifies the user via a status update.
// Next, we update the conflicting pool to remove the offending range, this should re-enable the pool.
func TestConflictResolution(t *testing.T) {
	fixture := mkTestFixture(t, true, false)

	poolA := mkPool(poolAUID, "pool-a", []string{"10.0.10.0/24"})
	fixture.UpsertPool(t, poolA)

	poolB := mkPool(poolBUID, "pool-b", []string{"10.0.10.0/24", "FF::0/48"})
	poolB.CreationTimestamp = meta_v1.Date(2022, 10, 16, 13, 30, 00, 0, time.UTC)
	fixture.UpsertPool(t, poolB)

	poolB = fixture.GetPool("pool-b")
	if !isPoolConflicting(poolB) {
		t.Fatal("Pool B should be conflicting")
	}

	// All ranges of a conflicting pool must be disabled
	for _, r := range fixture.lbipam.pools["pool-b"].ranges {
		if !r.internallyDisabled {
			t.Fatalf("Range '%s' from pool B hasn't been disabled", ipNetStr(r))
		}
	}

	if fixture.lbipam.metrics.ConflictingPools.Get() != 1 {
		t.Fatalf("cilium_operator_lbipam_conflicting_pools should report 1 but got %d", int(fixture.lbipam.metrics.ConflictingPools.Get()))
	}

	// Phase 2, resolving the conflict

	// Remove the conflicting range
	poolB.Spec.Blocks = []cilium_api_v2.CiliumLoadBalancerIPPoolIPBlock{
		{
			Cidr: cilium_api_v2.IPv4orIPv6CIDR("FF::0/48"),
		},
	}
	fixture.UpsertPool(t, poolB)

	poolB = fixture.GetPool("pool-b")
	if isPoolConflicting(poolB) {
		t.Fatal("Pool B should no longer be conflicting")
	}

	if fixture.lbipam.metrics.ConflictingPools.Get() != 0 {
		t.Fatalf("cilium_operator_lbipam_conflicting_pools should report 0 but got %d", int(fixture.lbipam.metrics.ConflictingPools.Get()))
	}
}

// TestPoolInternalConflict tests that LB-IPAM can detect when two ranges in the same pool have overlapping CIDRs,
// mark the pool as `conflicting` and disables all ranges. Then de-conflict the pool by removing one of the ranges
// after which the pool should be no longer be marked conflicting.
func TestPoolInternalConflict(t *testing.T) {
	poolA := mkPool(poolAUID, "pool-a", []string{"10.0.10.0/24", "10.0.10.64/28"})
	fixture := mkTestFixture(t, true, false)
	fixture.UpsertPool(t, poolA)
	poolA = fixture.GetPool("pool-a")

	if !isPoolConflicting(poolA) {
		t.Fatal("Pool A should be conflicting")
	}

	if fixture.lbipam.metrics.ConflictingPools.Get() != 1 {
		t.Fatalf("cilium_operator_lbipam_conflicting_pools should report 1 but got %d", int(fixture.lbipam.metrics.ConflictingPools.Get()))
	}

	poolA.Spec.Blocks = []cilium_api_v2.CiliumLoadBalancerIPPoolIPBlock{
		{
			Cidr: "10.0.10.0/24",
		},
	}
	fixture.UpsertPool(t, poolA)
	poolA = fixture.GetPool("pool-a")

	if isPoolConflicting(poolA) {
		t.Fatal("Expected pool to be un-marked conflicting")
	}

	if fixture.lbipam.metrics.ConflictingPools.Get() != 0 {
		t.Fatalf("cilium_operator_lbipam_conflicting_pools should report 0 but got %d", int(fixture.lbipam.metrics.ConflictingPools.Get()))
	}
}

// TestAllocHappyPath tests that an existing service will first get an IPv4 address assigned, then when they request
// an IPv6 instead, the IPv4 is freed and an IPv6 is allocated for them.
func TestAllocHappyPath(t *testing.T) {
	poolA := mkPool(poolAUID, "pool-a", []string{"10.0.10.0/24", "FF::0/48"})
	fixture := mkTestFixture(t, true, true)
	fixture.UpsertPool(t, poolA)

	// Initially request only an IPv4
	policy := slim_core_v1.IPFamilyPolicySingleStack
	svcA := &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:      "service-a",
			Namespace: "default",
			UID:       serviceAUID,
		},
		Spec: slim_core_v1.ServiceSpec{
			Type:           slim_core_v1.ServiceTypeLoadBalancer,
			IPFamilyPolicy: &policy,
			IPFamilies: []slim_core_v1.IPFamily{
				slim_core_v1.IPv4Protocol,
			},
		},
	}
	fixture.UpsertSvc(t, svcA)

	svcA = fixture.GetSvc("default", "service-a")
	if len(svcA.Status.LoadBalancer.Ingress) != 1 {
		t.Error("Expected service to receive exactly one ingress IP")
	}

	if net.ParseIP(svcA.Status.LoadBalancer.Ingress[0].IP).To4() == nil {
		t.Error("Expected service to receive a IPv4 address")
	}

	if len(svcA.Status.Conditions) != 1 {
		t.Error("Expected service to receive exactly one condition")
	}

	if svcA.Status.Conditions[0].Type != ciliumSvcRequestSatisfiedCondition {
		t.Error("Unexpected condition type assigned to service")
	}

	if svcA.Status.Conditions[0].Status != slim_meta_v1.ConditionTrue {
		t.Error("Unexpected condition status assigned to service")
	}

	// Switch to requesting an IPv6 address
	svcA.Spec.IPFamilies = []slim_core_v1.IPFamily{
		slim_core_v1.IPv6Protocol,
	}
	fixture.UpsertSvc(t, svcA)
	svcA = fixture.GetSvc("default", "service-a")

	// The second update allocates the new IPv6
	if len(svcA.Status.LoadBalancer.Ingress) != 1 {
		t.Error("Expected service to receive exactly one ingress IP")
	}

	if net.ParseIP(svcA.Status.LoadBalancer.Ingress[0].IP).To4() != nil {
		t.Error("Expected service to receive a IPv6 address")
	}

	// Switch back to requesting an IPv4 address
	svcA.Spec.IPFamilies = []slim_core_v1.IPFamily{
		slim_core_v1.IPv4Protocol,
	}
	fixture.UpsertSvc(t, svcA)

	svcA = fixture.GetSvc("default", "service-a")

	// The second update allocates the new IPv4
	if len(svcA.Status.LoadBalancer.Ingress) != 1 {
		t.Error("Expected service to receive exactly one ingress IP")
	}

	if net.ParseIP(svcA.Status.LoadBalancer.Ingress[0].IP).To4() == nil {
		t.Error("Expected service to receive a IPv4 address")
	}
}

// This test makes sure that two services with the same sharing key get assigned the same IP.
// And when the sharing key changes the IP is changed as well.
func TestSharedServiceUpdatedSharingKey(t *testing.T) {
	poolA := mkPool(poolAUID, "pool-a", []string{"10.0.10.0/24"})
	fixture := mkTestFixture(t, true, false)
	fixture.UpsertPool(t, poolA)

	svcA := &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:      "service-a",
			Namespace: "default",
			UID:       serviceAUID,
			Annotations: map[string]string{
				annotation.LBIPAMSharingKeyAlias: "key-1",
			},
		},
		Spec: slim_core_v1.ServiceSpec{
			Type: slim_core_v1.ServiceTypeLoadBalancer,
			IPFamilies: []slim_core_v1.IPFamily{
				slim_core_v1.IPv4Protocol,
			},
			Ports: []slim_core_v1.ServicePort{{
				Port: 80,
			}},
		},
	}
	fixture.UpsertSvc(t, svcA)

	svcB := &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:      "service-b",
			Namespace: "default",
			UID:       serviceAUID,
			Annotations: map[string]string{
				annotation.LBIPAMSharingKeyAlias: "key-1",
			},
		},
		Spec: slim_core_v1.ServiceSpec{
			Type: slim_core_v1.ServiceTypeLoadBalancer,
			IPFamilies: []slim_core_v1.IPFamily{
				slim_core_v1.IPv4Protocol,
			},
			Ports: []slim_core_v1.ServicePort{{
				Port: 81,
			}},
		},
	}
	fixture.UpsertSvc(t, svcB)

	svcA = fixture.GetSvc("default", "service-a")
	svcB = fixture.GetSvc("default", "service-b")

	if svcA.Status.LoadBalancer.Ingress[0].IP != svcB.Status.LoadBalancer.Ingress[0].IP {
		t.Fatal("IPs should be the same")
	}

	svcB.Annotations[annotation.LBIPAMSharingKeyAlias] = "key-2"
	fixture.UpsertSvc(t, svcB)
	svcB = fixture.GetSvc("default", "service-b")

	if len(svcB.Status.LoadBalancer.Ingress) != 1 {
		t.Error("Expected service to receive exactly one ingress IP")
	}

	if svcB.Status.LoadBalancer.Ingress[0].IP == svcA.Status.LoadBalancer.Ingress[0].IP {
		t.Error("Expected service to receive a different ingress IP")
	}
}

// This test makes sure that two services with the same sharing key get assigned the same IP.
// And when the ports change to overlap the IP is changed as well.
func TestSharedServiceUpdatedPorts(t *testing.T) {
	poolA := mkPool(poolAUID, "pool-a", []string{"10.0.10.0/24"})
	fixture := mkTestFixture(t, true, false)
	fixture.UpsertPool(t, poolA)

	svcA := &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:      "service-a",
			Namespace: "default",
			UID:       serviceAUID,
			Annotations: map[string]string{
				annotation.LBIPAMSharingKeyAlias: "key-1",
			},
		},
		Spec: slim_core_v1.ServiceSpec{
			Type: slim_core_v1.ServiceTypeLoadBalancer,
			IPFamilies: []slim_core_v1.IPFamily{
				slim_core_v1.IPv4Protocol,
			},
			Ports: []slim_core_v1.ServicePort{{
				Port: 80,
			}},
		},
	}
	fixture.UpsertSvc(t, svcA)

	svcB := &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:      "service-b",
			Namespace: "default",
			UID:       serviceAUID,
			Annotations: map[string]string{
				annotation.LBIPAMSharingKeyAlias: "key-1",
			},
		},
		Spec: slim_core_v1.ServiceSpec{
			Type: slim_core_v1.ServiceTypeLoadBalancer,
			IPFamilies: []slim_core_v1.IPFamily{
				slim_core_v1.IPv4Protocol,
			},
			Ports: []slim_core_v1.ServicePort{{
				Port: 81,
			}},
		},
	}
	fixture.UpsertSvc(t, svcB)

	svcA = fixture.GetSvc("default", "service-a")
	svcB = fixture.GetSvc("default", "service-b")

	if svcA.Status.LoadBalancer.Ingress[0].IP != svcB.Status.LoadBalancer.Ingress[0].IP {
		t.Fatal("IPs should be the same")
	}

	svcB.Spec.Ports[0].Port = 80
	fixture.UpsertSvc(t, svcB)
	svcB = fixture.GetSvc("default", "service-b")

	if len(svcB.Status.LoadBalancer.Ingress) != 1 {
		t.Error("Expected service to receive exactly one ingress IP")
	}

	if svcB.Status.LoadBalancer.Ingress[0].IP == svcA.Status.LoadBalancer.Ingress[0].IP {
		t.Error("Expected service to receive a different ingress IP")
	}
}

// This test ensures that two services using the same sharing key and the same port
// but with different protocols (TCP and UDP) get assigned the same IP.
func TestSharedServiceSamePortWithDifferentProtocols(t *testing.T) {
	poolA := mkPool(poolAUID, "pool-a", []string{"10.0.10.0/24"})
	fixture := mkTestFixture(t, true, false)

	fixture.UpsertPool(t, poolA)

	svcA := &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:      "service-a",
			Namespace: "default",
			UID:       serviceAUID,
			Annotations: map[string]string{
				annotation.LBIPAMSharingKeyAlias: "key-1",
			},
		},
		Spec: slim_core_v1.ServiceSpec{
			Type: slim_core_v1.ServiceTypeLoadBalancer,
			IPFamilies: []slim_core_v1.IPFamily{
				slim_core_v1.IPv4Protocol,
			},
			Ports: []slim_core_v1.ServicePort{{
				Port:     80,
				Protocol: slim_core_v1.ProtocolTCP,
			}},
		},
	}
	fixture.UpsertSvc(t, svcA)

	svcB := &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:      "service-b",
			Namespace: "default",
			UID:       serviceAUID,
			Annotations: map[string]string{
				annotation.LBIPAMSharingKeyAlias: "key-1",
			},
		},
		Spec: slim_core_v1.ServiceSpec{
			Type: slim_core_v1.ServiceTypeLoadBalancer,
			IPFamilies: []slim_core_v1.IPFamily{
				slim_core_v1.IPv4Protocol,
			},
			Ports: []slim_core_v1.ServicePort{{
				Port:     80,
				Protocol: slim_core_v1.ProtocolUDP,
			}},
		},
	}
	fixture.UpsertSvc(t, svcB)

	svcA = fixture.GetSvc("default", "service-a")
	svcB = fixture.GetSvc("default", "service-b")

	if svcA.Status.LoadBalancer.Ingress[0].IP != svcB.Status.LoadBalancer.Ingress[0].IP {
		t.Fatal("IPs should be the same")
	}
}

// TestSharingKey tests that the sharing key causes the LB IPAM to reuse the same IP for services with the same
// sharing key. This test also verifies that the ip is not reused if there is a conflict with another service.
func TestSharingKey(t *testing.T) {
	poolA := mkPool(poolAUID, "pool-a", []string{"10.0.10.0/24"})
	fixture := mkTestFixture(t, true, true)
	fixture.UpsertPool(t, poolA)

	svcA := &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:      "service-a",
			Namespace: "default",
			UID:       serviceAUID,
			Annotations: map[string]string{
				"io.cilium/lb-ipam-sharing-key": "key-a",
			},
		},
		Spec: slim_core_v1.ServiceSpec{
			Type: slim_core_v1.ServiceTypeLoadBalancer,
			IPFamilies: []slim_core_v1.IPFamily{
				slim_core_v1.IPv4Protocol,
			},
		},
	}
	fixture.UpsertSvc(t, svcA)

	svcA = fixture.GetSvc("default", "service-a")
	if len(svcA.Status.LoadBalancer.Ingress) != 1 {
		t.Error("Expected service to receive exactly one ingress IP")
	}

	if net.ParseIP(svcA.Status.LoadBalancer.Ingress[0].IP).To4() == nil {
		t.Error("Expected service to receive a IPv4 address")
	}

	svcIP := svcA.Status.LoadBalancer.Ingress[0].IP

	if _, has := fixture.lbipam.pools["pool-a"].ranges[0].alloc.Get(netip.MustParseAddr(svcIP)); !has {
		t.Fatal("Service IP hasn't been allocated")
	}

	svcB := &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:      "service-b",
			Namespace: "default",
			UID:       serviceBUID,
			Annotations: map[string]string{
				"io.cilium/lb-ipam-sharing-key": "key-a",
			},
		},
		Spec: slim_core_v1.ServiceSpec{
			Type: slim_core_v1.ServiceTypeLoadBalancer,
			IPFamilies: []slim_core_v1.IPFamily{
				slim_core_v1.IPv4Protocol,
			},
		},
	}
	fixture.UpsertSvc(t, svcB)

	svcB = fixture.GetSvc("default", "service-b")
	if len(svcB.Status.LoadBalancer.Ingress) != 1 {
		t.Error("Expected service to receive exactly one ingress IP")
	}

	if net.ParseIP(svcB.Status.LoadBalancer.Ingress[0].IP).To4() == nil {
		t.Error("Expected service to receive a IPv4 address")
	}

	if svcB.Status.LoadBalancer.Ingress[0].IP != svcIP {
		t.Error("Expected service to receive the same IP as service-a")
	}

	if _, has := fixture.lbipam.pools["pool-a"].ranges[0].alloc.Get(netip.MustParseAddr(svcIP)); !has {
		t.Fatal("Service IP hasn't been allocated")
	}

	svcC := &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:      "service-c",
			Namespace: "default",
			UID:       serviceCUID,
			Annotations: map[string]string{
				"io.cilium/lb-ipam-sharing-key": "key-b",
			},
		},
		Spec: slim_core_v1.ServiceSpec{
			Type: slim_core_v1.ServiceTypeLoadBalancer,
			IPFamilies: []slim_core_v1.IPFamily{
				slim_core_v1.IPv4Protocol,
			},
			Ports: []slim_core_v1.ServicePort{
				{
					Port: 80,
				},
			},
		},
	}
	fixture.UpsertSvc(t, svcC)
	svcC = fixture.GetSvc("default", "service-c")

	if len(svcC.Status.LoadBalancer.Ingress) != 1 {
		t.Error("Expected service to receive exactly one ingress IP")
	}

	if net.ParseIP(svcC.Status.LoadBalancer.Ingress[0].IP).To4() == nil {
		t.Error("Expected service to receive a IPv4 address")
	}

	if svcC.Status.LoadBalancer.Ingress[0].IP == svcIP {
		t.Error("Expected service to receive a different IP than service-a")
	}

	svcIP2 := svcC.Status.LoadBalancer.Ingress[0].IP

	err := fixture.svcClient.Services("default").Delete(t.Context(), "service-a", meta_v1.DeleteOptions{})
	if err != nil {
		t.Fatal(err)
	}

	fixture.DeleteSvc(t, svcA)
	fixture.DeleteSvc(t, svcB)

	// The IP is released because service-b is no longer using it
	if _, has := fixture.lbipam.pools["pool-a"].ranges[0].alloc.Get(netip.MustParseAddr(svcIP)); has {
		t.Fatal("Service IP hasn't been released")
	}

	svcA = &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:      "service-a",
			Namespace: "default",
			UID:       serviceAUID,
			Annotations: map[string]string{
				"io.cilium/lb-ipam-sharing-key": "key-b",
			},
		},
		Spec: slim_core_v1.ServiceSpec{
			Type: slim_core_v1.ServiceTypeLoadBalancer,
			IPFamilies: []slim_core_v1.IPFamily{
				slim_core_v1.IPv4Protocol,
			},
			Ports: []slim_core_v1.ServicePort{
				{
					Port: 80,
				},
			},
		},
	}
	fixture.UpsertSvc(t, svcA)
	svcA = fixture.GetSvc("default", "service-a")

	if len(svcA.Status.LoadBalancer.Ingress) != 1 {
		t.Error("Expected service to receive exactly one ingress IP")
	}

	if net.ParseIP(svcA.Status.LoadBalancer.Ingress[0].IP).To4() == nil {
		t.Error("Expected service to receive a IPv4 address")
	}

	if svcA.Status.LoadBalancer.Ingress[0].IP == svcIP2 {
		t.Error("Expected service to receive a different IP than service-c")
	}

	svcB = &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:      "service-b",
			Namespace: "default",
			UID:       serviceBUID,
			Annotations: map[string]string{
				"io.cilium/lb-ipam-sharing-key": "key-b",
			},
		},
		Spec: slim_core_v1.ServiceSpec{
			Type: slim_core_v1.ServiceTypeLoadBalancer,
			IPFamilies: []slim_core_v1.IPFamily{
				slim_core_v1.IPv4Protocol,
			},
			Ports: []slim_core_v1.ServicePort{
				{
					Port: 81,
				},
			},
		},
	}
	fixture.UpsertSvc(t, svcB)
	svcB = fixture.GetSvc("default", "service-b")

	if len(svcB.Status.LoadBalancer.Ingress) != 1 {
		t.Error("Expected service to receive exactly one ingress IP")
	}

	if net.ParseIP(svcB.Status.LoadBalancer.Ingress[0].IP).To4() == nil {
		t.Error("Expected service to receive a IPv4 address")
	}

	if svcB.Status.LoadBalancer.Ingress[0].IP != svcIP2 {
		t.Error("Expected service to receive the same IP as service-c")
	}

	fixture.DeleteSvc(t, svcC)

	// The IP is not released because service-b is still using it
	if _, has := fixture.lbipam.pools["pool-a"].ranges[0].alloc.Get(netip.MustParseAddr(svcIP2)); !has {
		t.Fatal("Service IP has been released")
	}

	fixture.DeleteSvc(t, svcB)

	// The IP is released because service-b is no longer using it
	if _, has := fixture.lbipam.pools["pool-a"].ranges[0].alloc.Get(netip.MustParseAddr(svcIP2)); has {
		t.Fatal("Service IP hasn't been released")
	}
}

// TestSharingKeyExistingServiceAddr tests that when an existing service has already been assigned an address, adding a
// sharing key does not change the underlying address, and allows the previously assigned address to be reused.
func TestSharingKeyExistingServiceAddr(t *testing.T) {
	pool := mkPool(poolAUID, "pool", []string{"10.0.10.0/24"})
	fixture := mkTestFixture(t, true, true)
	fixture.UpsertPool(t, pool)

	existingSvc := &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:      "service-a",
			Namespace: "default",
			UID:       serviceAUID,
		},
		Spec: slim_core_v1.ServiceSpec{
			Type: slim_core_v1.ServiceTypeLoadBalancer,
			IPFamilies: []slim_core_v1.IPFamily{
				slim_core_v1.IPv4Protocol,
			},
		},
	}
	fixture.UpsertSvc(t, existingSvc)

	existingSvc = fixture.GetSvc("default", "service-a")
	require.Len(t, existingSvc.Status.LoadBalancer.Ingress, 1)

	origIP, err := netip.ParseAddr(existingSvc.Status.LoadBalancer.Ingress[0].IP)
	require.NoError(t, err)
	assert.True(t, origIP.Is4(), "Expected service to receive a IPv4 address")

	_, inPool := fixture.lbipam.pools["pool"].ranges[0].alloc.Get(origIP)
	assert.True(t, inPool)

	// add sharing key to existing service
	annotations := map[string]string{"io.cilium/lb-ipam-sharing-key": "key-a"}
	existingSvc.Annotations = annotations

	fixture.UpsertSvc(t, existingSvc)

	existingSvc = fixture.GetSvc("default", "service-a")

	existingSvcIP, err := netip.ParseAddr(existingSvc.Status.LoadBalancer.Ingress[0].IP)
	require.NoError(t, err)

	assert.Equal(t, origIP, existingSvcIP)

	newSvc := &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:        "service-b",
			Namespace:   "default",
			UID:         serviceBUID,
			Annotations: annotations,
		},
		Spec: slim_core_v1.ServiceSpec{
			Type: slim_core_v1.ServiceTypeLoadBalancer,
			IPFamilies: []slim_core_v1.IPFamily{
				slim_core_v1.IPv4Protocol,
			},
		},
	}
	fixture.UpsertSvc(t, newSvc)

	newSvc = fixture.GetSvc("default", "service-b")
	require.Len(t, newSvc.Status.LoadBalancer.Ingress, 1)

	newSvcIP, err := netip.ParseAddr(newSvc.Status.LoadBalancer.Ingress[0].IP)
	require.NoError(t, err)

	assert.Equal(t, origIP, newSvcIP)
}

// TestSharingKeyIndexCleanup tests that after all services are removed from a sharing cluster, it's
// deleted from the index.
func TestSharingKeyIndexCleanup(t *testing.T) {
	pool := mkPool(poolAUID, "pool", []string{"10.0.10.0/24"})
	fixture := mkTestFixture(t, true, true)
	fixture.UpsertPool(t, pool)

	annotations := map[string]string{"io.cilium/lb-ipam-sharing-key": "key-a"}

	svcA := &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:        "service-a",
			Namespace:   "default",
			UID:         serviceAUID,
			Annotations: annotations,
		},
		Spec: slim_core_v1.ServiceSpec{
			Type: slim_core_v1.ServiceTypeLoadBalancer,
			IPFamilies: []slim_core_v1.IPFamily{
				slim_core_v1.IPv4Protocol,
			},
		},
	}
	fixture.UpsertSvc(t, svcA)

	svcB := &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:        "service-b",
			Namespace:   "default",
			UID:         serviceBUID,
			Annotations: annotations,
		},
		Spec: slim_core_v1.ServiceSpec{
			Type: slim_core_v1.ServiceTypeLoadBalancer,
			IPFamilies: []slim_core_v1.IPFamily{
				slim_core_v1.IPv4Protocol,
			},
		},
	}
	fixture.UpsertSvc(t, svcB)

	svcA = fixture.GetSvc("default", "service-a")
	require.Len(t, svcA.Status.LoadBalancer.Ingress, 1)

	svcAIP, err := netip.ParseAddr(svcA.Status.LoadBalancer.Ingress[0].IP)
	require.NoError(t, err)
	assert.True(t, svcAIP.Is4(), "Expected service to receive a IPv4 address")

	svcB = fixture.GetSvc("default", "service-b")
	require.Len(t, svcB.Status.LoadBalancer.Ingress, 1)

	svcBIP, err := netip.ParseAddr(svcB.Status.LoadBalancer.Ingress[0].IP)
	require.NoError(t, err)
	assert.Equal(t, svcAIP, svcBIP)

	sharingClusters := fixture.lbipam.sharingIndex.Get("key-a")
	require.Len(t, sharingClusters, 1)
	require.Len(t, sharingClusters[0].Services, 2)

	// delete sharing key on service-b
	delete(svcB.Annotations, "io.cilium/lb-ipam-sharing-key")
	fixture.UpsertSvc(t, svcB)

	sharingClusters = fixture.lbipam.sharingIndex.Get("key-a")
	require.Len(t, sharingClusters, 1)
	require.Len(t, sharingClusters[0].Services, 1)

	// delete sharing key on service-a
	delete(svcA.Annotations, "io.cilium/lb-ipam-sharing-key")
	fixture.UpsertSvc(t, svcA)

	assert.Empty(t, fixture.lbipam.sharingIndex.Get("key-a"), 0)
}

func TestRegressionSharedKeyReaddBug(t *testing.T) {
	poolA := mkPool(poolAUID, "pool-a", []string{"10.0.10.0/24"})
	fixture := mkTestFixture(t, true, true)
	fixture.UpsertPool(t, poolA)

	svcA := &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:      "service-a",
			Namespace: "default",
			UID:       serviceAUID,
			Annotations: map[string]string{
				"io.cilium/lb-ipam-sharing-key": "key-a",
			},
		},
		Spec: slim_core_v1.ServiceSpec{
			Type: slim_core_v1.ServiceTypeLoadBalancer,
			IPFamilies: []slim_core_v1.IPFamily{
				slim_core_v1.IPv4Protocol,
			},
		},
	}
	fixture.UpsertSvc(t, svcA)

	svcA = fixture.GetSvc("default", "service-a")
	if len(svcA.Status.LoadBalancer.Ingress) != 1 {
		t.Error("Expected service to receive exactly one ingress IP")
	}

	if net.ParseIP(svcA.Status.LoadBalancer.Ingress[0].IP).To4() == nil {
		t.Error("Expected service to receive a IPv4 address")
	}

	svcIP := svcA.Status.LoadBalancer.Ingress[0].IP

	if _, has := fixture.lbipam.pools["pool-a"].ranges[0].alloc.Get(netip.MustParseAddr(svcIP)); !has {
		t.Fatal("Service IP hasn't been allocated")
	}

	svcB := &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:      "service-b",
			Namespace: "default",
			UID:       serviceBUID,
			Annotations: map[string]string{
				"io.cilium/lb-ipam-sharing-key": "key-a",
			},
		},
		Spec: slim_core_v1.ServiceSpec{
			Type: slim_core_v1.ServiceTypeLoadBalancer,
			IPFamilies: []slim_core_v1.IPFamily{
				slim_core_v1.IPv4Protocol,
			},
		},
	}
	fixture.UpsertSvc(t, svcB)

	svcB = fixture.GetSvc("default", "service-b")
	if len(svcB.Status.LoadBalancer.Ingress) != 1 {
		t.Error("Expected service to receive exactly one ingress IP")
	}

	if net.ParseIP(svcB.Status.LoadBalancer.Ingress[0].IP).To4() == nil {
		t.Error("Expected service to receive a IPv4 address")
	}

	if svcB.Status.LoadBalancer.Ingress[0].IP != svcIP {
		t.Error("Expected service to receive the same IP as service-a")
	}

	if _, has := fixture.lbipam.pools["pool-a"].ranges[0].alloc.Get(netip.MustParseAddr(svcIP)); !has {
		t.Fatal("Service IP hasn't been allocated")
	}

	fixture.DeleteSvc(t, svcB)

	fixture.UpsertSvc(t, svcB)

	svcB = fixture.GetSvc("default", "service-b")
	if len(svcB.Status.LoadBalancer.Ingress) != 1 {
		t.Error("Expected service to receive exactly one ingress IP")
	}

	if net.ParseIP(svcB.Status.LoadBalancer.Ingress[0].IP).To4() == nil {
		t.Error("Expected service to receive a IPv4 address")
	}

	if svcB.Status.LoadBalancer.Ingress[0].IP != svcIP {
		t.Error("Expected service to receive the same IP as service-a")
	}

	if _, has := fixture.lbipam.pools["pool-a"].ranges[0].alloc.Get(netip.MustParseAddr(svcIP)); !has {
		t.Fatal("Service IP hasn't been allocated")
	}
}

// TestSharingCrossNamespace tests that the sharing of IPs is possible cross namespace when allowed.
func TestSharingCrossNamespace(t *testing.T) {
	poolA := mkPool(poolAUID, "pool-a", []string{"10.0.10.0/24"})
	fixture := mkTestFixture(t, true, true)
	fixture.UpsertPool(t, poolA)

	svcA := &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:      "service-a",
			Namespace: "ns-a",
			UID:       serviceAUID,
			Annotations: map[string]string{
				"io.cilium/lb-ipam-sharing-key":             "key-a",
				"io.cilium/lb-ipam-sharing-cross-namespace": "ns-b",
			},
		},
		Spec: slim_core_v1.ServiceSpec{
			Type: slim_core_v1.ServiceTypeLoadBalancer,
			IPFamilies: []slim_core_v1.IPFamily{
				slim_core_v1.IPv4Protocol,
			},
		},
	}
	fixture.UpsertSvc(t, svcA)

	svcA = fixture.GetSvc("ns-a", "service-a")
	if len(svcA.Status.LoadBalancer.Ingress) != 1 {
		t.Error("Expected service to receive exactly one ingress IP")
	}

	if net.ParseIP(svcA.Status.LoadBalancer.Ingress[0].IP).To4() == nil {
		t.Error("Expected service to receive a IPv4 address")
	}

	svcIP := svcA.Status.LoadBalancer.Ingress[0].IP

	if _, has := fixture.lbipam.pools["pool-a"].ranges[0].alloc.Get(netip.MustParseAddr(svcIP)); !has {
		t.Fatal("Service IP hasn't been allocated")
	}

	svcB := &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:      "service-b",
			Namespace: "ns-b",
			UID:       serviceBUID,
			Annotations: map[string]string{
				"io.cilium/lb-ipam-sharing-key":             "key-a",
				"io.cilium/lb-ipam-sharing-cross-namespace": "*",
			},
		},
		Spec: slim_core_v1.ServiceSpec{
			Type: slim_core_v1.ServiceTypeLoadBalancer,
			IPFamilies: []slim_core_v1.IPFamily{
				slim_core_v1.IPv4Protocol,
			},
		},
	}
	fixture.UpsertSvc(t, svcB)

	svcB = fixture.GetSvc("ns-b", "service-b")
	if len(svcB.Status.LoadBalancer.Ingress) != 1 {
		t.Error("Expected service to receive exactly one ingress IP")
	}

	if net.ParseIP(svcB.Status.LoadBalancer.Ingress[0].IP).To4() == nil {
		t.Error("Expected service to receive a IPv4 address")
	}

	if svcB.Status.LoadBalancer.Ingress[0].IP != svcIP {
		t.Error("Expected service to receive the same IP as service-a")
	}

	if _, has := fixture.lbipam.pools["pool-a"].ranges[0].alloc.Get(netip.MustParseAddr(svcIP)); !has {
		t.Fatal("Service IP hasn't been allocated")
	}

	svcC := &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:      "service-c",
			Namespace: "ns-c",
			UID:       serviceCUID,
			Annotations: map[string]string{
				"io.cilium/lb-ipam-sharing-key": "key-a",
			},
		},
		Spec: slim_core_v1.ServiceSpec{
			Type: slim_core_v1.ServiceTypeLoadBalancer,
			IPFamilies: []slim_core_v1.IPFamily{
				slim_core_v1.IPv4Protocol,
			},
			Ports: []slim_core_v1.ServicePort{
				{
					Port: 80,
				},
			},
		},
	}
	fixture.UpsertSvc(t, svcC)
	svcC = fixture.GetSvc("ns-c", "service-c")

	if len(svcC.Status.LoadBalancer.Ingress) != 1 {
		t.Error("Expected service to receive exactly one ingress IP")
	}

	if net.ParseIP(svcC.Status.LoadBalancer.Ingress[0].IP).To4() == nil {
		t.Error("Expected service to receive a IPv4 address")
	}

	if svcC.Status.LoadBalancer.Ingress[0].IP == svcIP {
		t.Error("Expected service to receive a different IP than service-a")
	}

	fixture.DeleteSvc(t, svcA)
	fixture.DeleteSvc(t, svcB)
	fixture.DeleteSvc(t, svcC)
}

// TestSharingCrossNamespaceWhitespace tests that whitespace around the entries of the
// sharing-cross-namespace annotation does not prevent sharing. The annotation takes a
// comma-separated list, so a value written as "ns-x, ns-y" must permit ns-y.
func TestSharingCrossNamespaceWhitespace(t *testing.T) {
	fixture := mkTestFixture(t, true, true)
	fixture.UpsertPool(t, mkPool(poolAUID, "pool-a", []string{"10.0.10.0/24"}))

	mkSvc := func(name, namespace string, uid types.UID, crossNamespace string) *slim_core_v1.Service {
		return &slim_core_v1.Service{
			ObjectMeta: slim_meta_v1.ObjectMeta{
				Name:      name,
				Namespace: namespace,
				UID:       uid,
				Annotations: map[string]string{
					annotation.LBIPAMSharingKey:             "key-a",
					annotation.LBIPAMSharingAcrossNamespace: crossNamespace,
				},
			},
			Spec: slim_core_v1.ServiceSpec{
				Type:       slim_core_v1.ServiceTypeLoadBalancer,
				IPFamilies: []slim_core_v1.IPFamily{slim_core_v1.IPv4Protocol},
			},
		}
	}

	// The services carry no ports and no externalTrafficPolicy, so the namespace is the only
	// thing isCompatible can reject them on.
	fixture.UpsertSvc(t, mkSvc("service-a", "ns-a", serviceAUID, "ns-c, ns-b"))
	svcA := fixture.GetSvc("ns-a", "service-a")
	require.Len(t, svcA.Status.LoadBalancer.Ingress, 1, "service-a must receive an ingress IP")

	fixture.UpsertSvc(t, mkSvc("service-b", "ns-b", serviceBUID, " ns-a , ns-c "))
	svcB := fixture.GetSvc("ns-b", "service-b")
	require.Len(t, svcB.Status.LoadBalancer.Ingress, 1, "service-b must receive an ingress IP")

	assert.Equal(t, svcA.Status.LoadBalancer.Ingress[0].IP, svcB.Status.LoadBalancer.Ingress[0].IP,
		"whitespace around the namespaces in the annotation list must be ignored")

	fixture.UpsertSvc(t, mkSvc("service-c", "ns-c", serviceCUID, " * "))
	svcC := fixture.GetSvc("ns-c", "service-c")
	require.Len(t, svcC.Status.LoadBalancer.Ingress, 1, "service-c must receive an ingress IP")

	assert.Equal(t, svcA.Status.LoadBalancer.Ingress[0].IP, svcC.Status.LoadBalancer.Ingress[0].IP,
		"whitespace around the wildcard must be ignored")
}

// mkCrossNamespaceSvc builds a service that shares the sharing key "key-a" with the other ones, and
// its IP with the services in the permitted namespaces.
func mkCrossNamespaceSvc(name, namespace string, uid types.UID, port int32,
	permitted string) *slim_core_v1.Service {
	return &slim_core_v1.Service{
		Name:      name,
		Namespace: namespace,
		UID:       uid,
		Annotations: map[string]string{
			annotation.LBIPAMSharingKey:             "key-a",
			annotation.LBIPAMSharingAcrossNamespace: permitted,
		},
		Spec: slim_core_v1.ServiceSpec{
			Type:       slim_core_v1.ServiceTypeLoadBalancer,
			IPFamilies: []slim_core_v1.IPFamily{slim_core_v1.IPv4Protocol},
			Ports:      []slim_core_v1.ServicePort{{Port: port}},
		},
	}
}

// mkCrossNamespaceFixture creates three services, each in its own namespace, that permit each other
// to share an IP. service-a is the first to get the IP, hence it owns it. The IP is returned.
func mkCrossNamespaceFixture(t *testing.T) (newFixture, string) {
	t.Helper()

	fixture := mkTestFixture(t, true, false)
	fixture.UpsertPool(t, mkPool(poolAUID, "pool-a", []string{"10.0.10.0/24"}))

	fixture.UpsertSvc(t, mkCrossNamespaceSvc("service-a", "ns-a", serviceAUID, 80, "ns-b,ns-c"))
	fixture.UpsertSvc(t, mkCrossNamespaceSvc("service-b", "ns-b", serviceBUID, 81, "ns-a,ns-c"))
	fixture.UpsertSvc(t, mkCrossNamespaceSvc("service-c", "ns-c", serviceCUID, 82, "ns-a,ns-b"))

	ip := ingressIP(t, getCrossNamespaceSvc(fixture, "service-a"))
	for _, name := range []string{"service-b", "service-c"} {
		require.Equal(t, ip, ingressIP(t, getCrossNamespaceSvc(fixture, name)),
			"%s must share the IP", name)
	}
	require.Equal(t, []string{"service-a", "service-b", "service-c"},
		sharingClusterMembers(t, fixture, ip))

	return fixture, ip
}

// getCrossNamespaceSvc returns service-<x>, which lives in the namespace ns-<x>.
func getCrossNamespaceSvc(fixture newFixture, name string) *slim_core_v1.Service {
	return fixture.GetSvc("ns-"+strings.TrimPrefix(name, "service-"), name)
}

func ingressIP(t *testing.T, svc *slim_core_v1.Service) string {
	t.Helper()
	require.Len(t, svc.Status.LoadBalancer.Ingress, 1,
		"%s must have exactly one ingress IP", svc.Name)
	return svc.Status.LoadBalancer.Ingress[0].IP
}

// patchedServices returns the names of the services LB IPAM has patched since the previous call.
// Services that don't move must not be patched at all, even if they would end up with the status
// they already have.
func patchedServices(fixture newFixture) []string {
	var names []string
	for _, key := range fixture.svcClient.patched {
		names = append(names, key.Name)
	}
	fixture.svcClient.patched = nil
	return names
}

func sharingClusterMembers(t *testing.T, fixture newFixture, ip string) []string {
	t.Helper()
	cluster, found := fixture.lbipam.pools["pool-a"].ranges[0].alloc.Get(netip.MustParseAddr(ip))
	require.True(t, found, "%s must be allocated", ip)

	var names []string
	for _, sv := range cluster.Services {
		names = append(names, sv.Key.Name)
	}
	return names
}

// TestSharingCrossNamespaceOwnerKeepsIP tests which services get a new IP when the namespaces
// permitted by one of the services sharing it change. The owner of the IP, the first service that
// got it, keeps it when it is the one that stops permitting other services, and only the services
// that it no longer permits move. In any other case the service that was updated is the one that
// moves.
func TestSharingCrossNamespaceOwnerKeepsIP(t *testing.T) {
	tests := []struct {
		name      string
		updated   string
		permitted string
		moved     []string
	}{
		{
			name:      "owner stops permitting a namespace",
			updated:   "service-a",
			permitted: "ns-b",
			moved:     []string{"service-c"},
		},
		{
			name:      "owner stops permitting every namespace",
			updated:   "service-a",
			permitted: "",
			moved:     []string{"service-b", "service-c"},
		},
		{
			name:      "guest stops permitting the namespace of the owner",
			updated:   "service-c",
			permitted: "ns-b",
			moved:     []string{"service-c"},
		},
		{
			name:      "guest stops permitting the namespace of another guest",
			updated:   "service-c",
			permitted: "ns-a",
			moved:     []string{"service-c"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fixture, ip := mkCrossNamespaceFixture(t)

			svc := getCrossNamespaceSvc(fixture, tc.updated)
			if tc.permitted == "" {
				delete(svc.Annotations, annotation.LBIPAMSharingAcrossNamespace)
			} else {
				svc.Annotations[annotation.LBIPAMSharingAcrossNamespace] = tc.permitted
			}
			patchedServices(fixture)
			fixture.UpsertSvc(t, svc)

			assert.ElementsMatch(t, tc.moved, patchedServices(fixture),
				"only the services that move must be patched")

			var kept []string
			movedIPs := map[string]struct{}{}
			for _, name := range []string{"service-a", "service-b", "service-c"} {
				got := ingressIP(t, getCrossNamespaceSvc(fixture, name))
				if slices.Contains(tc.moved, name) {
					assert.NotEqual(t, ip, got, "%s must get a new IP", name)
					movedIPs[got] = struct{}{}
				} else {
					assert.Equal(t, ip, got, "%s must keep its IP", name)
					kept = append(kept, name)
				}
			}

			assert.Len(t, movedIPs, 1,
				"the services that moved are compatible, they must share the new IP")
			assert.Equal(t, kept, sharingClusterMembers(t, fixture, ip))
		})
	}
}

// TestSharingOwnerMovesOnOtherIncompatibilities tests that the owner of an IP keeps it only when
// the namespaces it permits are the sole reason why it can't share it anymore. Otherwise, the owner
// is the one that broke the sharing, for example by using a port that another service already uses,
// so it is the one that moves, and the other services are left alone.
func TestSharingOwnerMovesOnOtherIncompatibilities(t *testing.T) {
	tests := []struct {
		name   string
		update func(svc *slim_core_v1.Service)
	}{
		{
			name:   "port used by another service",
			update: func(svc *slim_core_v1.Service) { svc.Spec.Ports[0].Port = 81 },
		},
		{
			name: "different sharing key and no permitted namespaces",
			update: func(svc *slim_core_v1.Service) {
				svc.Annotations[annotation.LBIPAMSharingKey] = "key-b"
				delete(svc.Annotations, annotation.LBIPAMSharingAcrossNamespace)
			},
		},
		{
			name: "port used by one service and namespace not permitted by another",
			update: func(svc *slim_core_v1.Service) {
				svc.Spec.Ports[0].Port = 82
				svc.Annotations[annotation.LBIPAMSharingAcrossNamespace] = "ns-c"
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fixture, ip := mkCrossNamespaceFixture(t)

			svc := getCrossNamespaceSvc(fixture, "service-a")
			tc.update(svc)
			patchedServices(fixture)
			fixture.UpsertSvc(t, svc)

			assert.Equal(t, []string{"service-a"}, patchedServices(fixture),
				"only the owner must be patched")
			assert.NotEqual(t, ip, ingressIP(t, getCrossNamespaceSvc(fixture, "service-a")),
				"the owner must move")
			assert.Equal(t, ip, ingressIP(t, getCrossNamespaceSvc(fixture, "service-b")))
			assert.Equal(t, ip, ingressIP(t, getCrossNamespaceSvc(fixture, "service-c")))
			assert.Equal(t, []string{"service-b", "service-c"},
				sharingClusterMembers(t, fixture, ip))
		})
	}
}

// TestSharingCrossNamespaceExplicitRequest tests that requesting an IP explicitly doesn't make a
// service its owner. The service that got the IP first keeps it, and the one that requested it is
// left without an IP, since it can't be given another one.
func TestSharingCrossNamespaceExplicitRequest(t *testing.T) {
	fixture := mkTestFixture(t, true, false)
	fixture.UpsertPool(t, mkPool(poolAUID, "pool-a", []string{"10.0.10.0/24"}))

	fixture.UpsertSvc(t, mkCrossNamespaceSvc("service-a", "ns-a", serviceAUID, 80, "ns-b"))
	ip := ingressIP(t, getCrossNamespaceSvc(fixture, "service-a"))

	svcB := mkCrossNamespaceSvc("service-b", "ns-b", serviceBUID, 81, "ns-a")
	svcB.Annotations[annotation.LBIPAMIPsKey] = ip
	fixture.UpsertSvc(t, svcB)
	require.Equal(t, ip, ingressIP(t, getCrossNamespaceSvc(fixture, "service-b")))

	svc := getCrossNamespaceSvc(fixture, "service-a")
	delete(svc.Annotations, annotation.LBIPAMSharingAcrossNamespace)
	patchedServices(fixture)
	fixture.UpsertSvc(t, svc)

	assert.Equal(t, []string{"service-b"}, patchedServices(fixture),
		"only the service that loses the IP must be patched")
	assert.Equal(t, ip, ingressIP(t, getCrossNamespaceSvc(fixture, "service-a")),
		"the service that got the IP first must keep it")
	assert.Equal(t, []string{"service-a"}, sharingClusterMembers(t, fixture, ip))

	svcB = getCrossNamespaceSvc(fixture, "service-b")
	assert.Empty(t, svcB.Status.LoadBalancer.Ingress,
		"the service that requested the IP must not be given another one")
	require.Len(t, svcB.Status.Conditions, 1)
	assert.Equal(t, slim_meta_v1.ConditionFalse, svcB.Status.Conditions[0].Status)
	assert.Equal(t, "already_allocated_incompatible_service", svcB.Status.Conditions[0].Reason)
	assert.Contains(t, fixture.lbipam.serviceStore.unsatisfied,
		resource.Key{Namespace: "ns-b", Name: "service-b"})
}

// TestSharingCrossNamespaceOwnerAfterOwnerDeleted tests that when the owner of an IP goes away, the
// service that has been holding the IP the longest becomes the new owner.
func TestSharingCrossNamespaceOwnerAfterOwnerDeleted(t *testing.T) {
	fixture, ip := mkCrossNamespaceFixture(t)
	fixture.DeleteSvc(t, getCrossNamespaceSvc(fixture, "service-a"))

	svcB := getCrossNamespaceSvc(fixture, "service-b")
	svcB.Annotations[annotation.LBIPAMSharingAcrossNamespace] = "ns-a"
	patchedServices(fixture)
	fixture.UpsertSvc(t, svcB)

	assert.Equal(t, []string{"service-c"}, patchedServices(fixture),
		"only the service that moves must be patched")
	assert.Equal(t, ip, ingressIP(t, getCrossNamespaceSvc(fixture, "service-b")))
	assert.NotEqual(t, ip, ingressIP(t, getCrossNamespaceSvc(fixture, "service-c")))
}

// TestSharingCrossNamespaceDisplacedServiceReconciledOnError tests that the services the owner of
// an IP stopped permitting get a new IP even if the handling of the owner's event fails afterward.
// Retrying the event would not find them in the sharing cluster anymore.
func TestSharingCrossNamespaceDisplacedServiceReconciledOnError(t *testing.T) {
	fixture, ip := mkCrossNamespaceFixture(t)

	// The status of service-a needs to be patched, because of the ingress that doesn't belong to
	// it, and the patch fails.
	svc := getCrossNamespaceSvc(fixture, "service-a")
	svc.Annotations[annotation.LBIPAMSharingAcrossNamespace] = "ns-b"
	svc.Status.LoadBalancer.Ingress = append(svc.Status.LoadBalancer.Ingress,
		slim_core_v1.LoadBalancerIngress{IP: "192.0.2.1"})
	fixture.svcClient.patchErrs = map[resource.Key]error{
		{Namespace: "ns-a", Name: "service-a"}: errors.New("injected"),
	}
	require.ErrorContains(t, fixture.lbipam.svcOnUpsert(t.Context(), svc, false), "injected")

	assert.NotEqual(t, ip, ingressIP(t, getCrossNamespaceSvc(fixture, "service-c")),
		"service-c must get a new IP even if the event of service-a failed")
}

// TestRevalidateAllServicesOwnerOrder tests that, when LB IPAM starts over, the services that have
// been satisfied for the longest are the first to get the IP they already have back, so that they
// own it as they did before. This must not depend on the order in which the services are visited,
// which is the one of a map.
func TestRevalidateAllServicesOwnerOrder(t *testing.T) {
	satisfiedAt := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	satisfiedAfter := map[string]time.Duration{
		"service-c": 0,
		"service-a": time.Minute,
		"service-b": 2 * time.Minute,
	}

	fixture := mkTestFixture(t, true, false)
	fixture.UpsertPool(t, mkPool(poolAUID, "pool-a", []string{"10.0.10.0/24"}))

	for _, svc := range []*slim_core_v1.Service{
		mkCrossNamespaceSvc("service-b", "ns-b", serviceBUID, 81, "ns-a,ns-c"),
		mkCrossNamespaceSvc("service-a", "ns-a", serviceAUID, 80, "ns-b,ns-c"),
		mkCrossNamespaceSvc("service-c", "ns-c", serviceCUID, 82, "ns-a,ns-b"),
	} {
		svc.Status = slim_core_v1.ServiceStatus{
			LoadBalancer: slim_core_v1.LoadBalancerStatus{
				Ingress: []slim_core_v1.LoadBalancerIngress{{IP: "10.0.10.5"}},
			},
			Conditions: []slim_meta_v1.Condition{{
				Type:               ciliumSvcRequestSatisfiedCondition,
				Status:             slim_meta_v1.ConditionTrue,
				Reason:             "satisfied",
				LastTransitionTime: slim_meta_v1.NewTime(satisfiedAt.Add(satisfiedAfter[svc.Name])),
			}},
		}
		require.NoError(t, fixture.lbipam.svcOnUpsert(t.Context(), svc, true))
	}
	require.NoError(t, fixture.lbipam.revalidateAllServices(t.Context()))

	require.Equal(t, []string{"service-c", "service-a", "service-b"},
		sharingClusterMembers(t, fixture, "10.0.10.5"))
}

// TestSharingPermitDifferentPods tests the sharing-permit-different-pods opt-in. With
// externalTrafficPolicy=Local, the default same-selector check rejects services that select
// different pods. The opt-in must be present on both services for them to share an IP. The
// opt-in only relaxes the same-selector requirement; it does not allow sharing for services
// that lack a selector (Endpoints-based), since LB IPAM cannot reason about endpoints.
func TestSharingPermitDifferentPods(t *testing.T) {
	mkSvc := func(name string, uid types.UID, selector map[string]string, annotations map[string]string) *slim_core_v1.Service {
		etp := slim_core_v1.ServiceExternalTrafficPolicyLocal
		return &slim_core_v1.Service{
			ObjectMeta: slim_meta_v1.ObjectMeta{
				Name:        name,
				Namespace:   "default",
				UID:         uid,
				Annotations: annotations,
			},
			Spec: slim_core_v1.ServiceSpec{
				Type:                  slim_core_v1.ServiceTypeLoadBalancer,
				ExternalTrafficPolicy: etp,
				Selector:              selector,
				IPFamilies:            []slim_core_v1.IPFamily{slim_core_v1.IPv4Protocol},
			},
		}
	}

	t.Run("rejects different selectors without opt-in", func(t *testing.T) {
		fixture := mkTestFixture(t, true, true)
		fixture.UpsertPool(t, mkPool(poolAUID, "pool-a", []string{"10.0.10.0/24"}))

		svcA := mkSvc("service-a", serviceAUID, map[string]string{"app": "a"}, map[string]string{
			annotation.LBIPAMSharingKey: "key-a",
		})
		fixture.UpsertSvc(t, svcA)
		svcA = fixture.GetSvc("default", "service-a")
		require.Len(t, svcA.Status.LoadBalancer.Ingress, 1)
		ipA := svcA.Status.LoadBalancer.Ingress[0].IP

		svcB := mkSvc("service-b", serviceBUID, map[string]string{"app": "b"}, map[string]string{
			annotation.LBIPAMSharingKey: "key-a",
		})
		fixture.UpsertSvc(t, svcB)
		svcB = fixture.GetSvc("default", "service-b")
		require.Len(t, svcB.Status.LoadBalancer.Ingress, 1)
		assert.NotEqual(t, ipA, svcB.Status.LoadBalancer.Ingress[0].IP, "without opt-in, services with different selectors must not share an IP")
	})

	t.Run("rejects when only one service opts in (A then B)", func(t *testing.T) {
		fixture := mkTestFixture(t, true, true)
		fixture.UpsertPool(t, mkPool(poolAUID, "pool-a", []string{"10.0.10.0/24"}))

		svcA := mkSvc("service-a", serviceAUID, map[string]string{"app": "a"}, map[string]string{
			annotation.LBIPAMSharingKey:                 "key-a",
			annotation.LBIPAMSharingPermitDifferentPods: "true",
		})
		fixture.UpsertSvc(t, svcA)
		svcA = fixture.GetSvc("default", "service-a")
		require.Len(t, svcA.Status.LoadBalancer.Ingress, 1)
		ipA := svcA.Status.LoadBalancer.Ingress[0].IP

		svcB := mkSvc("service-b", serviceBUID, map[string]string{"app": "b"}, map[string]string{
			annotation.LBIPAMSharingKey: "key-a",
		})
		fixture.UpsertSvc(t, svcB)
		svcB = fixture.GetSvc("default", "service-b")
		require.Len(t, svcB.Status.LoadBalancer.Ingress, 1)
		assert.NotEqual(t, ipA, svcB.Status.LoadBalancer.Ingress[0].IP, "opt-in must be symmetric; one-sided opt-in must not share an IP")
	})

	t.Run("rejects when only one service opts in (B then A)", func(t *testing.T) {
		fixture := mkTestFixture(t, true, true)
		fixture.UpsertPool(t, mkPool(poolAUID, "pool-a", []string{"10.0.10.0/24"}))

		svcB := mkSvc("service-b", serviceBUID, map[string]string{"app": "b"}, map[string]string{
			annotation.LBIPAMSharingKey:                 "key-a",
			annotation.LBIPAMSharingPermitDifferentPods: "true",
		})
		fixture.UpsertSvc(t, svcB)
		svcB = fixture.GetSvc("default", "service-b")
		require.Len(t, svcB.Status.LoadBalancer.Ingress, 1)
		ipB := svcB.Status.LoadBalancer.Ingress[0].IP

		svcA := mkSvc("service-a", serviceAUID, map[string]string{"app": "a"}, map[string]string{
			annotation.LBIPAMSharingKey: "key-a",
		})
		fixture.UpsertSvc(t, svcA)
		svcA = fixture.GetSvc("default", "service-a")
		require.Len(t, svcA.Status.LoadBalancer.Ingress, 1)
		assert.NotEqual(t, ipB, svcA.Status.LoadBalancer.Ingress[0].IP, "opt-in symmetry must hold regardless of upsert order")
	})

	t.Run("allows different selectors when both services opt in", func(t *testing.T) {
		fixture := mkTestFixture(t, true, true)
		fixture.UpsertPool(t, mkPool(poolAUID, "pool-a", []string{"10.0.10.0/24"}))

		svcA := mkSvc("service-a", serviceAUID, map[string]string{"app": "a"}, map[string]string{
			annotation.LBIPAMSharingKey:                 "key-a",
			annotation.LBIPAMSharingPermitDifferentPods: "true",
		})
		fixture.UpsertSvc(t, svcA)
		svcA = fixture.GetSvc("default", "service-a")
		require.Len(t, svcA.Status.LoadBalancer.Ingress, 1)
		ipA := svcA.Status.LoadBalancer.Ingress[0].IP

		svcB := mkSvc("service-b", serviceBUID, map[string]string{"app": "b"}, map[string]string{
			annotation.LBIPAMSharingKey:                 "key-a",
			annotation.LBIPAMSharingPermitDifferentPods: "true",
		})
		fixture.UpsertSvc(t, svcB)
		svcB = fixture.GetSvc("default", "service-b")
		require.Len(t, svcB.Status.LoadBalancer.Ingress, 1)
		assert.Equal(t, ipA, svcB.Status.LoadBalancer.Ingress[0].IP, "with both opt-ins, services must share an IP")
	})

	t.Run("rejects empty selectors even with opt-in (Endpoints-based services)", func(t *testing.T) {
		fixture := mkTestFixture(t, true, true)
		fixture.UpsertPool(t, mkPool(poolAUID, "pool-a", []string{"10.0.10.0/24"}))

		svcA := mkSvc("service-a", serviceAUID, nil, map[string]string{
			annotation.LBIPAMSharingKey:                 "key-a",
			annotation.LBIPAMSharingPermitDifferentPods: "true",
		})
		fixture.UpsertSvc(t, svcA)
		svcA = fixture.GetSvc("default", "service-a")
		require.Len(t, svcA.Status.LoadBalancer.Ingress, 1)
		ipA := svcA.Status.LoadBalancer.Ingress[0].IP

		svcB := mkSvc("service-b", serviceBUID, nil, map[string]string{
			annotation.LBIPAMSharingKey:                 "key-a",
			annotation.LBIPAMSharingPermitDifferentPods: "true",
		})
		fixture.UpsertSvc(t, svcB)
		svcB = fixture.GetSvc("default", "service-b")
		require.Len(t, svcB.Status.LoadBalancer.Ingress, 1)
		assert.NotEqual(t, ipA, svcB.Status.LoadBalancer.Ingress[0].IP, "opt-in must not enable sharing for services without a selector; LB IPAM cannot reason about endpoints")
	})

	// Each value is fed to strconv.ParseBool. Values it accepts as truthy enable the opt-in;
	// everything else (including empty, "yes", "no", "on", "off", garbage) leaves it disabled.
	parseBoolCases := []struct {
		name      string
		value     string
		shouldOpt bool
	}{
		{"true lower", "true", true},
		{"True mixed", "True", true},
		{"TRUE upper", "TRUE", true},
		{"1", "1", true},
		{"t", "t", true},
		{"false lower", "false", false},
		{"FALSE upper", "FALSE", false},
		{"0", "0", false},
		{"empty", "", false},
		{"yes (not parsed)", "yes", false},
		{"garbage", "definitely-not-a-bool", false},
	}
	for _, tc := range parseBoolCases {
		t.Run("ParseBool/"+tc.name, func(t *testing.T) {
			fixture := mkTestFixture(t, true, true)
			fixture.UpsertPool(t, mkPool(poolAUID, "pool-a", []string{"10.0.10.0/24"}))

			svcA := mkSvc("service-a", serviceAUID, map[string]string{"app": "a"}, map[string]string{
				annotation.LBIPAMSharingKey:                 "key-a",
				annotation.LBIPAMSharingPermitDifferentPods: tc.value,
			})
			fixture.UpsertSvc(t, svcA)
			svcA = fixture.GetSvc("default", "service-a")
			require.Len(t, svcA.Status.LoadBalancer.Ingress, 1)
			ipA := svcA.Status.LoadBalancer.Ingress[0].IP

			svcB := mkSvc("service-b", serviceBUID, map[string]string{"app": "b"}, map[string]string{
				annotation.LBIPAMSharingKey:                 "key-a",
				annotation.LBIPAMSharingPermitDifferentPods: tc.value,
			})
			fixture.UpsertSvc(t, svcB)
			svcB = fixture.GetSvc("default", "service-b")
			require.Len(t, svcB.Status.LoadBalancer.Ingress, 1)

			if tc.shouldOpt {
				assert.Equal(t, ipA, svcB.Status.LoadBalancer.Ingress[0].IP, "value %q must enable the opt-in", tc.value)
			} else {
				assert.NotEqual(t, ipA, svcB.Status.LoadBalancer.Ingress[0].IP, "value %q must not enable the opt-in", tc.value)
			}
		})
	}

	t.Run("invalid value logs a warning", func(t *testing.T) {
		var buf bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
		svc := &slim_core_v1.Service{
			ObjectMeta: slim_meta_v1.ObjectMeta{
				Annotations: map[string]string{
					annotation.LBIPAMSharingPermitDifferentPods: "yes",
				},
			},
		}
		assert.False(t, getSVCSharingPermitDifferentPods(logger, svc), "unparseable value must default to disabled")
		assert.Contains(t, buf.String(), "sharing-permit-different-pods", "an invalid value must surface in the log so users can debug typos")
	})

	t.Run("opt-in is a no-op when externalTrafficPolicy is Cluster", func(t *testing.T) {
		fixture := mkTestFixture(t, true, true)
		fixture.UpsertPool(t, mkPool(poolAUID, "pool-a", []string{"10.0.10.0/24"}))

		// Both services have ETP=Cluster and different selectors. The opt-in is irrelevant
		// because the same-selector check only applies to ETP=Local; both services must share
		// the IP regardless.
		mkClusterSvc := func(name string, uid types.UID, selector map[string]string) *slim_core_v1.Service {
			return &slim_core_v1.Service{
				ObjectMeta: slim_meta_v1.ObjectMeta{
					Name:      name,
					Namespace: "default",
					UID:       uid,
					Annotations: map[string]string{
						annotation.LBIPAMSharingKey: "key-a",
					},
				},
				Spec: slim_core_v1.ServiceSpec{
					Type:                  slim_core_v1.ServiceTypeLoadBalancer,
					ExternalTrafficPolicy: slim_core_v1.ServiceExternalTrafficPolicyCluster,
					Selector:              selector,
					IPFamilies:            []slim_core_v1.IPFamily{slim_core_v1.IPv4Protocol},
				},
			}
		}

		svcA := mkClusterSvc("service-a", serviceAUID, map[string]string{"app": "a"})
		fixture.UpsertSvc(t, svcA)
		svcA = fixture.GetSvc("default", "service-a")
		require.Len(t, svcA.Status.LoadBalancer.Ingress, 1)
		ipA := svcA.Status.LoadBalancer.Ingress[0].IP

		svcB := mkClusterSvc("service-b", serviceBUID, map[string]string{"app": "b"})
		fixture.UpsertSvc(t, svcB)
		svcB = fixture.GetSvc("default", "service-b")
		require.Len(t, svcB.Status.LoadBalancer.Ingress, 1)
		assert.Equal(t, ipA, svcB.Status.LoadBalancer.Ingress[0].IP, "ETP=Cluster services with the same sharing key must share an IP regardless of selector or opt-in")
	})

	t.Run("removing opt-in releases the shared IP", func(t *testing.T) {
		fixture := mkTestFixture(t, true, true)
		fixture.UpsertPool(t, mkPool(poolAUID, "pool-a", []string{"10.0.10.0/24"}))

		svcA := mkSvc("service-a", serviceAUID, map[string]string{"app": "a"}, map[string]string{
			annotation.LBIPAMSharingKey:                 "key-a",
			annotation.LBIPAMSharingPermitDifferentPods: "true",
		})
		fixture.UpsertSvc(t, svcA)
		svcA = fixture.GetSvc("default", "service-a")
		require.Len(t, svcA.Status.LoadBalancer.Ingress, 1)
		ipA := svcA.Status.LoadBalancer.Ingress[0].IP

		svcB := mkSvc("service-b", serviceBUID, map[string]string{"app": "b"}, map[string]string{
			annotation.LBIPAMSharingKey:                 "key-a",
			annotation.LBIPAMSharingPermitDifferentPods: "true",
		})
		fixture.UpsertSvc(t, svcB)
		svcB = fixture.GetSvc("default", "service-b")
		require.Len(t, svcB.Status.LoadBalancer.Ingress, 1)
		require.Equal(t, ipA, svcB.Status.LoadBalancer.Ingress[0].IP, "precondition: services share an IP")

		// Remove the opt-in from service-b. The same-selector check now rejects sharing,
		// so service-b must be re-allocated a different IP and the shared IP must be released
		// from service-b's allocation.
		svcB.Annotations = map[string]string{
			annotation.LBIPAMSharingKey: "key-a",
		}
		fixture.UpsertSvc(t, svcB)
		svcB = fixture.GetSvc("default", "service-b")
		require.Len(t, svcB.Status.LoadBalancer.Ingress, 1)
		assert.NotEqual(t, ipA, svcB.Status.LoadBalancer.Ingress[0].IP, "removing the opt-in must release the shared IP from service-b")

		// service-a keeps its IP (it is still satisfied; only the no-longer-compatible peer is moved).
		svcA = fixture.GetSvc("default", "service-a")
		require.Len(t, svcA.Status.LoadBalancer.Ingress, 1)
		assert.Equal(t, ipA, svcA.Status.LoadBalancer.Ingress[0].IP, "service-a must keep its IP")
	})
}

// TestServiceDelete tests the service deletion logic. It makes sure that the IP that was assigned to the service is
// released after the service is deleted so it can be re-assigned.
func TestServiceDelete(t *testing.T) {
	poolA := mkPool(poolAUID, "pool-a", []string{"10.0.10.0/24"})
	fixture := mkTestFixture(t, true, true)
	fixture.UpsertPool(t, poolA)

	svcA := &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:      "service-a",
			Namespace: "default",
			UID:       serviceAUID,
		},
		Spec: slim_core_v1.ServiceSpec{
			Type: slim_core_v1.ServiceTypeLoadBalancer,
			IPFamilies: []slim_core_v1.IPFamily{
				slim_core_v1.IPv4Protocol,
			},
		},
	}
	ipsUsed := getPoolStatusCount(fixture.GetPool("pool-a"), ciliumPoolIPsUsedCondition)
	require.Equal(t, "0", ipsUsed)

	fixture.UpsertSvc(t, svcA)
	svcA = fixture.GetSvc("default", "service-a")

	if len(svcA.Status.LoadBalancer.Ingress) != 1 {
		t.Error("Expected service to receive exactly one ingress IP")
	}

	if net.ParseIP(svcA.Status.LoadBalancer.Ingress[0].IP).To4() == nil {
		t.Error("Expected service to receive a IPv4 address")
	}
	ipsUsed = getPoolStatusCount(fixture.GetPool("pool-a"), ciliumPoolIPsUsedCondition)
	require.Equal(t, "1", ipsUsed)

	svcIP := svcA.Status.LoadBalancer.Ingress[0].IP

	if _, has := fixture.lbipam.pools["pool-a"].ranges[0].alloc.Get(netip.MustParseAddr(svcIP)); !has {
		t.Fatal("Service IP hasn't been allocated")
	}

	fixture.DeleteSvc(t, svcA)

	if _, has := fixture.lbipam.pools["pool-a"].ranges[0].alloc.Get(netip.MustParseAddr(svcIP)); has {
		t.Fatal("Service IP hasn't been released")
	}
	ipsUsed = getPoolStatusCount(fixture.GetPool("pool-a"), ciliumPoolIPsUsedCondition)
	require.Equal(t, "0", ipsUsed)
}

// TestReallocOnInit tests the edge case where an existing service has an IP assigned for which there is no IP Pool.
// LB IPAM should take the unknown IP away and allocate a new and valid IP. This scenario can happen when a service
// passes ownership from on controller to another or when a pool is deleted while the operator is down.
func TestReallocOnInit(t *testing.T) {
	poolA := mkPool(poolAUID, "pool-a", []string{"10.0.10.0/24"})
	fixture := mkTestFixture(t, true, true)
	fixture.UpsertPool(t, poolA)

	// Initially request only an IPv4
	policy := slim_core_v1.IPFamilyPolicySingleStack
	svcA := &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:      "service-a",
			Namespace: "default",
			UID:       serviceAUID,
		},
		Spec: slim_core_v1.ServiceSpec{
			Type:           slim_core_v1.ServiceTypeLoadBalancer,
			IPFamilyPolicy: &policy,
			IPFamilies: []slim_core_v1.IPFamily{
				slim_core_v1.IPv4Protocol,
			},
		},
		Status: slim_core_v1.ServiceStatus{
			LoadBalancer: slim_core_v1.LoadBalancerStatus{
				Ingress: []slim_core_v1.LoadBalancerIngress{
					{
						IP: "192.168.1.12",
					},
				},
			},
		},
	}
	fixture.UpsertSvc(t, svcA)
	svcA = fixture.GetSvc("default", "service-a")

	if len(svcA.Status.LoadBalancer.Ingress) != 1 {
		t.Error("Expected service to receive exactly one ingress IP")
	}

	if net.ParseIP(svcA.Status.LoadBalancer.Ingress[0].IP).To4() == nil {
		t.Error("Expected service to receive a IPv4 address")
	}

	if svcA.Status.LoadBalancer.Ingress[0].IP == "192.168.1.12" {
		t.Error("Expected ingress IP to not be the initial, bad IP")
	}

	if len(svcA.Status.Conditions) != 1 {
		t.Error("Expected service to receive exactly one condition")
	}

	if svcA.Status.Conditions[0].Type != ciliumSvcRequestSatisfiedCondition {
		t.Error("Expected second condition to be svc-satisfied:true")
	}

	if svcA.Status.Conditions[0].Status != slim_meta_v1.ConditionTrue {
		t.Error("Expected second condition to be svc-satisfied:true")
	}
}

// TestAllocOnInit tests that on init, ingress IPs on services which match configured pools are imported
// and marked as allocated. This is crucial when restarting the operator in a running cluster.
func TestAllocOnInit(t *testing.T) {
	poolA := mkPool(poolAUID, "pool-a", []string{"10.0.10.0/24"})
	fixture := mkTestFixture(t, true, true)
	fixture.UpsertPool(t, poolA)

	policy := slim_core_v1.IPFamilyPolicySingleStack
	svcA := &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:      "service-a",
			Namespace: "default",
			UID:       serviceAUID,
		},
		Spec: slim_core_v1.ServiceSpec{
			Type:           slim_core_v1.ServiceTypeLoadBalancer,
			IPFamilyPolicy: &policy,
			IPFamilies: []slim_core_v1.IPFamily{
				slim_core_v1.IPv4Protocol,
			},
		},
		Status: slim_core_v1.ServiceStatus{
			LoadBalancer: slim_core_v1.LoadBalancerStatus{
				Ingress: []slim_core_v1.LoadBalancerIngress{
					{
						IP: "10.0.10.123",
					},
				},
			},
		},
	}
	fixture.UpsertSvc(t, svcA)
	svcA = fixture.GetSvc("default", "service-a")

	svcB := &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:      "service-b",
			Namespace: "default",
			UID:       serviceBUID,
		},
		Spec: slim_core_v1.ServiceSpec{
			Type:           slim_core_v1.ServiceTypeLoadBalancer,
			LoadBalancerIP: "10.0.10.124",
		},
		Status: slim_core_v1.ServiceStatus{
			LoadBalancer: slim_core_v1.LoadBalancerStatus{
				Ingress: []slim_core_v1.LoadBalancerIngress{
					{
						IP: "10.0.10.124",
					},
				},
			},
		},
	}
	fixture.UpsertSvc(t, svcB)

	if svcA.Status.LoadBalancer.Ingress[0].IP != "10.0.10.123" {
		t.Error("Expected service to receive exactly one ingress IP")
	}

	if svcB.Status.LoadBalancer.Ingress[0].IP != "10.0.10.124" {
		t.Error("Expected service to receive exactly one ingress IP")
	}

	if _, has := fixture.lbipam.pools["pool-a"].ranges[0].alloc.Get(netip.MustParseAddr("10.0.10.123")); !has {
		t.Fatal("Expected the imported IP to be allocated")
	}

	if _, has := fixture.lbipam.pools["pool-a"].ranges[0].alloc.Get(netip.MustParseAddr("10.0.10.124")); !has {
		t.Fatal("Expected the imported IP to be allocated")
	}
}

// TestAllocSharedOnInit tests that on init, ingress IPs on services which match configured pools are imported
// and marked as allocated, and that services sharing IPs are allocated the same IP.
func TestAllocSharedOnInit(t *testing.T) {
	poolA := mkPool(poolAUID, "pool-a", []string{"10.0.10.0/24"})
	fixture := mkTestFixture(t, true, true)
	fixture.UpsertPool(t, poolA)

	policy := slim_core_v1.IPFamilyPolicySingleStack
	svcA := &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:      "service-a",
			Namespace: "default",
			UID:       serviceAUID,
			Annotations: map[string]string{
				annotation.LBIPAMSharingKey: "key-1",
			},
		},
		Spec: slim_core_v1.ServiceSpec{
			Type:           slim_core_v1.ServiceTypeLoadBalancer,
			IPFamilyPolicy: &policy,
			IPFamilies: []slim_core_v1.IPFamily{
				slim_core_v1.IPv4Protocol,
			},
		},
		Status: slim_core_v1.ServiceStatus{
			LoadBalancer: slim_core_v1.LoadBalancerStatus{
				Ingress: []slim_core_v1.LoadBalancerIngress{
					{
						IP: "10.0.10.123",
					},
				},
			},
		},
	}
	fixture.UpsertSvc(t, svcA)
	svcA = fixture.GetSvc("default", "service-a")

	svcB := &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:      "service-b",
			Namespace: "default",
			UID:       serviceBUID,
			Annotations: map[string]string{
				annotation.LBIPAMSharingKey: "key-1",
			},
		},
		Spec: slim_core_v1.ServiceSpec{
			Type:           slim_core_v1.ServiceTypeLoadBalancer,
			IPFamilyPolicy: &policy,
			IPFamilies: []slim_core_v1.IPFamily{
				slim_core_v1.IPv4Protocol,
			},
		},
		Status: slim_core_v1.ServiceStatus{
			LoadBalancer: slim_core_v1.LoadBalancerStatus{
				Ingress: []slim_core_v1.LoadBalancerIngress{
					{
						IP: "10.0.10.123",
					},
				},
			},
		},
	}
	fixture.UpsertSvc(t, svcB)
	svcB = fixture.GetSvc("default", "service-b")

	if svcA.Status.LoadBalancer.Ingress[0].IP != "10.0.10.123" {
		t.Error("Expected service A to receive ingress IP 10.0.10.123 got ", svcA.Status.LoadBalancer.Ingress[0].IP)
	}

	if svcB.Status.LoadBalancer.Ingress[0].IP != "10.0.10.123" {
		t.Error("Expected service B to receive ingress IP 10.0.10.123, got ", svcB.Status.LoadBalancer.Ingress[0].IP)
	}
}

func TestAllocSharedOnInitPreservesExistingSharedIP(t *testing.T) {
	poolA := mkPool(poolAUID, "pool-a", []string{"10.0.10.0/24"})
	fixture := mkTestFixture(t, true, true)
	fixture.UpsertPool(t, poolA)

	policy := slim_core_v1.IPFamilyPolicySingleStack
	sharedSvc := func(name string, uid types.UID, ip string, ports ...int32) *slim_core_v1.Service {
		svcPorts := make([]slim_core_v1.ServicePort, 0, len(ports))
		for _, port := range ports {
			svcPorts = append(svcPorts, slim_core_v1.ServicePort{
				Port:     port,
				Protocol: slim_core_v1.ProtocolTCP,
			})
		}

		return &slim_core_v1.Service{
			ObjectMeta: slim_meta_v1.ObjectMeta{
				Name:      name,
				Namespace: "default",
				UID:       uid,
				Annotations: map[string]string{
					annotation.LBIPAMSharingKey: "key-1",
				},
			},
			Spec: slim_core_v1.ServiceSpec{
				Type:           slim_core_v1.ServiceTypeLoadBalancer,
				IPFamilyPolicy: &policy,
				IPFamilies: []slim_core_v1.IPFamily{
					slim_core_v1.IPv4Protocol,
				},
				Ports: svcPorts,
			},
			Status: slim_core_v1.ServiceStatus{
				LoadBalancer: slim_core_v1.LoadBalancerStatus{
					Ingress: []slim_core_v1.LoadBalancerIngress{{
						IP: ip,
					}},
				},
			},
		}
	}

	fixture.UpsertSvc(t, sharedSvc("service-a", serviceAUID, "10.0.10.123", 80))
	fixture.UpsertSvc(t, sharedSvc("service-b", serviceBUID, "10.0.10.124", 80))

	svcC := sharedSvc("service-c", serviceCUID, "10.0.10.124", 81, 82)
	fixture.UpsertSvc(t, svcC)
	svcC = fixture.GetSvc("default", "service-c")

	require.Len(t, svcC.Status.LoadBalancer.Ingress, 1)
	require.Equal(t, "10.0.10.124", svcC.Status.LoadBalancer.Ingress[0].IP)

	sharingCluster, has := fixture.lbipam.pools["pool-a"].ranges[0].alloc.Get(netip.MustParseAddr("10.0.10.124"))
	require.True(t, has)
	require.Len(t, sharingCluster.Services, 2)
}

// TestPoolSelector tests that an IP Pool will only allocate IPs to services which match its service selector.
// The selector in this case is a very simple label.
func TestPoolSelectorBasic(t *testing.T) {
	poolA := mkPool(poolAUID, "pool-a", []string{"10.0.10.0/24"})
	selector := slim_meta_v1.LabelSelector{
		MatchLabels: map[string]string{
			"color": "red",
		},
	}
	poolA.Spec.ServiceSelector = &selector

	fixture := mkTestFixture(t, true, true)
	fixture.UpsertPool(t, poolA)

	policy := slim_core_v1.IPFamilyPolicySingleStack
	matchingService := &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:      "red-service",
			Namespace: "default",
			UID:       serviceAUID,
			Labels: map[string]string{
				"color": "red",
			},
		},
		Spec: slim_core_v1.ServiceSpec{
			Type:           slim_core_v1.ServiceTypeLoadBalancer,
			IPFamilyPolicy: &policy,
		},
	}
	fixture.UpsertSvc(t, matchingService)
	matchingService = fixture.GetSvc("default", "red-service")

	if len(matchingService.Status.LoadBalancer.Ingress) != 1 {
		t.Error("Expected service to receive exactly one ingress IP")
	}

	if net.ParseIP(matchingService.Status.LoadBalancer.Ingress[0].IP).To4() == nil {
		t.Error("Expected service to receive a IPv4 address")
	}

	if len(matchingService.Status.Conditions) != 1 {
		t.Error("Expected service to receive exactly one condition")
	}

	if matchingService.Status.Conditions[0].Type != ciliumSvcRequestSatisfiedCondition {
		t.Error("Expected condition to be svc-satisfied:true")
	}

	if matchingService.Status.Conditions[0].Status != slim_meta_v1.ConditionTrue {
		t.Error("Expected condition to be svc-satisfied:true")
	}

	nonMatchingService := &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:      "blue-service",
			Namespace: "default",
			UID:       serviceBUID,
			Labels: map[string]string{
				"color": "blue",
			},
		},
		Spec: slim_core_v1.ServiceSpec{
			Type:           slim_core_v1.ServiceTypeLoadBalancer,
			IPFamilyPolicy: &policy,
		},
	}
	fixture.UpsertSvc(t, nonMatchingService)
	nonMatchingService = fixture.GetSvc("default", "blue-service")

	if len(nonMatchingService.Status.LoadBalancer.Ingress) != 0 {
		t.Error("Expected service to not receive any ingress IPs")
	}

	if len(nonMatchingService.Status.Conditions) != 1 {
		t.Error("Expected service to receive exactly one condition")
	}

	if nonMatchingService.Status.Conditions[0].Type != ciliumSvcRequestSatisfiedCondition {
		t.Error("Expected condition to be svc-satisfied:false")
	}

	if nonMatchingService.Status.Conditions[0].Status != slim_meta_v1.ConditionFalse {
		t.Error("Expected condition to be svc-satisfied:false")
	}
}

// TestPoolSelectorNamespace tests that an IP Pool with a 'io.kubernetes.service.namespace' selector will only
// assign IPs to services in the given namespace.
func TestPoolSelectorNamespace(t *testing.T) {
	poolA := mkPool(poolAUID, "pool-a", []string{"10.0.10.0/24"})
	selector := slim_meta_v1.LabelSelector{
		MatchLabels: map[string]string{
			"io.kubernetes.service.namespace": "tenant-one",
		},
	}
	poolA.Spec.ServiceSelector = &selector

	fixture := mkTestFixture(t, true, true)
	fixture.UpsertPool(t, poolA)

	policy := slim_core_v1.IPFamilyPolicySingleStack
	matchingService := &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:      "red-service",
			Namespace: "tenant-one",
			UID:       serviceAUID,
		},
		Spec: slim_core_v1.ServiceSpec{
			Type:           slim_core_v1.ServiceTypeLoadBalancer,
			IPFamilyPolicy: &policy,
		},
	}
	fixture.UpsertSvc(t, matchingService)
	matchingService = fixture.GetSvc("tenant-one", "red-service")

	if len(matchingService.Status.LoadBalancer.Ingress) != 1 {
		t.Error("Expected service to receive exactly one ingress IP")
	}

	if net.ParseIP(matchingService.Status.LoadBalancer.Ingress[0].IP).To4() == nil {
		t.Error("Expected service to receive a IPv4 address")
	}

	if len(matchingService.Status.Conditions) != 1 {
		t.Error("Expected service to receive exactly one condition")
	}

	if matchingService.Status.Conditions[0].Type != ciliumSvcRequestSatisfiedCondition {
		t.Error("Expected condition to be svc-satisfied:true")
	}

	if matchingService.Status.Conditions[0].Status != slim_meta_v1.ConditionTrue {
		t.Error("Expected condition to be svc-satisfied:true")
	}

	nonMatchingService := &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:      "blue-service",
			Namespace: "tenant-two",
			UID:       serviceBUID,
			Labels: map[string]string{
				// Setting the same label in an attempt to escalate privileges doesn't work
				"io.kubernetes.service.namespace": "tenant-one",
			},
		},
		Spec: slim_core_v1.ServiceSpec{
			Type:           slim_core_v1.ServiceTypeLoadBalancer,
			IPFamilyPolicy: &policy,
		},
	}
	fixture.UpsertSvc(t, nonMatchingService)
	nonMatchingService = fixture.GetSvc("tenant-two", "blue-service")

	if len(nonMatchingService.Status.LoadBalancer.Ingress) != 0 {
		t.Error("Expected service to not receive any ingress IPs")
	}

	if len(nonMatchingService.Status.Conditions) != 1 {
		t.Error("Expected service to receive exactly one condition")
	}

	if nonMatchingService.Status.Conditions[0].Type != ciliumSvcRequestSatisfiedCondition {
		t.Error("Expected condition to be svc-satisfied:false")
	}

	if nonMatchingService.Status.Conditions[0].Status != slim_meta_v1.ConditionFalse {
		t.Error("Expected condition to be svc-satisfied:false")
	}
}

// TestChangeServiceType tests that we don't handle non-LB services, then we update the type and check that we start
// handling the service, then switch the type again and verify that we release the allocated IP.
func TestChangeServiceType(t *testing.T) {
	poolA := mkPool(poolAUID, "pool-a", []string{"10.0.10.0/24"})
	fixture := mkTestFixture(t, true, true)
	fixture.UpsertPool(t, poolA)

	// This ClusterIP service should be ignored
	clusterIPService := &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:      "service-a",
			Namespace: "default",
			UID:       serviceAUID,
		},
		Spec: slim_core_v1.ServiceSpec{
			Type: slim_core_v1.ServiceTypeClusterIP,
		},
	}
	fixture.UpsertSvc(t, clusterIPService)
	clusterIPService = fixture.GetSvc("default", "service-a")

	if len(clusterIPService.Status.LoadBalancer.Ingress) != 0 {
		t.Error("Expected service to not receive any ingress IPs")
	}

	updatedService := &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:      "service-a",
			Namespace: "default",
			UID:       serviceAUID,
		},
		Spec: slim_core_v1.ServiceSpec{
			Type: slim_core_v1.ServiceTypeLoadBalancer,
		},
	}
	fixture.UpsertSvc(t, updatedService)
	updatedService = fixture.GetSvc("default", "service-a")

	if len(updatedService.Status.LoadBalancer.Ingress) != 1 {
		t.Error("Expected service to receive exactly one ingress IP")
	}

	if net.ParseIP(updatedService.Status.LoadBalancer.Ingress[0].IP).To4() == nil {
		t.Error("Expected service to receive a IPv4 address")
	}

	assignedIP := updatedService.Status.LoadBalancer.Ingress[0].IP

	if len(updatedService.Status.Conditions) != 1 {
		t.Error("Expected service to receive exactly one condition")
	}

	if updatedService.Status.Conditions[0].Type != ciliumSvcRequestSatisfiedCondition {
		t.Error("Expected condition to be svc-satisfied:true")
	}

	if updatedService.Status.Conditions[0].Status != slim_meta_v1.ConditionTrue {
		t.Error("Expected condition to be svc-satisfied:true")
	}

	updatedService = &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:      "service-a",
			Namespace: "default",
			UID:       serviceAUID,
		},
		Spec: slim_core_v1.ServiceSpec{
			Type: slim_core_v1.ServiceTypeNodePort,
		},
	}
	fixture.UpsertSvc(t, updatedService)
	updatedService = fixture.GetSvc("default", "service-a")

	if len(updatedService.Status.LoadBalancer.Ingress) != 0 {
		t.Error("Expected service to have no ingress IPs")
	}

	if len(updatedService.Status.Conditions) != 0 {
		t.Error("Expected service to have no conditions")
	}

	if _, has := fixture.lbipam.pools["pool-a"].ranges[0].alloc.Get(netip.MustParseAddr(assignedIP)); has {
		t.Fatal("Expected assigned IP to be released")
	}
}

// TestAllowFirstLastIPs tests that first and last IPs are assigned when we set .spec.allowFirstLastIPs to yes.
func TestAllowFirstLastIPs(t *testing.T) {
	pool := mkPool(poolAUID, "pool-a", []string{"10.0.10.16/30"})
	pool.Spec.AllowFirstLastIPs = cilium_api_v2.AllowFirstLastIPYes
	fixture := mkTestFixture(t, true, true)
	fixture.UpsertPool(t, pool)

	policy := slim_core_v1.IPFamilyPolicySingleStack
	svcA := &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:      "service-a",
			Namespace: "default",
			UID:       serviceAUID,
		},
		Spec: slim_core_v1.ServiceSpec{
			Type:           slim_core_v1.ServiceTypeLoadBalancer,
			IPFamilyPolicy: &policy,
			IPFamilies: []slim_core_v1.IPFamily{
				slim_core_v1.IPv4Protocol,
			},
			LoadBalancerIP: "10.0.10.16",
		},
	}
	fixture.UpsertSvc(t, svcA)
	svcA = fixture.GetSvc("default", "service-a")

	if len(svcA.Status.LoadBalancer.Ingress) != 1 {
		t.Error("Expected service to have one ingress IPs")
	}

	if len(svcA.Status.Conditions) != 1 {
		t.Error("Expected service to have one conditions")
	}

	if svcA.Status.Conditions[0].Type != ciliumSvcRequestSatisfiedCondition {
		t.Error("Expected condition to be svc-satisfied:true")
	}

	if svcA.Status.Conditions[0].Status != slim_meta_v1.ConditionTrue {
		t.Error("Expected condition to be svc-satisfied:true")
	}
}

// TestUpdateAllowFirstAndLastIPs tests that first and last IPs are assigned when we update the
// .spec.allowFirstLastIPs field.
func TestUpdateAllowFirstAndLastIPs(t *testing.T) {
	// Add pool which does not allow first and last IPs
	poolA := mkPool(poolAUID, "pool-a", []string{"10.0.10.16/30"})
	poolA.Spec.AllowFirstLastIPs = cilium_api_v2.AllowFirstLastIPNo
	fixture := mkTestFixture(t, true, true)
	fixture.UpsertPool(t, poolA)

	policy := slim_core_v1.IPFamilyPolicySingleStack
	svcA := &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:      "service-a",
			Namespace: "default",
			UID:       serviceAUID,
		},
		Spec: slim_core_v1.ServiceSpec{
			Type:           slim_core_v1.ServiceTypeLoadBalancer,
			IPFamilyPolicy: &policy,
			IPFamilies: []slim_core_v1.IPFamily{
				slim_core_v1.IPv4Protocol,
			},
			LoadBalancerIP: "10.0.10.16",
		},
	}
	fixture.UpsertSvc(t, svcA)
	svcA = fixture.GetSvc("default", "service-a")

	// First confirm that by default, first and last IPs are not allowed and thus the first and last IPs of the CIDR
	// are reserved.

	if len(svcA.Status.LoadBalancer.Ingress) != 0 {
		t.Error("Expected service to have zero ingress IPs")
	}

	if len(svcA.Status.Conditions) != 1 {
		t.Error("Expected service to have one conditions")
	}

	if svcA.Status.Conditions[0].Type != ciliumSvcRequestSatisfiedCondition {
		t.Error("Expected condition to be svc-satisfied:false")
	}

	if svcA.Status.Conditions[0].Status != slim_meta_v1.ConditionFalse {
		t.Error("Expected condition to be svc-satisfied:false")
	}

	// Then update the pool and confirm that the service got the first IP.

	poolA = fixture.GetPool("pool-a")
	poolA.Spec.AllowFirstLastIPs = cilium_api_v2.AllowFirstLastIPYes
	fixture.UpsertPool(t, poolA)

	svcA = fixture.GetSvc("default", "service-a")

	if len(svcA.Status.LoadBalancer.Ingress) != 1 {
		t.Error("Expected service to have one ingress IPs")
	}

	if len(svcA.Status.Conditions) != 1 {
		t.Error("Expected service to have one conditions")
	}

	if svcA.Status.Conditions[0].Type != ciliumSvcRequestSatisfiedCondition {
		t.Error("Expected condition 0 to be svc-satisfied:true")
	}

	if svcA.Status.Conditions[0].Status != slim_meta_v1.ConditionTrue {
		t.Error("Expected condition 0 to be svc-satisfied:true")
	}
}

// TestRequestIPs tests that we can request specific IPs
func TestRequestIPs(t *testing.T) {
	poolA := mkPool(poolAUID, "pool-a", []string{"10.0.10.0/24"})
	fixture := mkTestFixture(t, true, true)
	fixture.UpsertPool(t, poolA)

	svcA := &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:      "service-a",
			Namespace: "default",
			UID:       serviceAUID,
		},
		Spec: slim_core_v1.ServiceSpec{
			Type:           slim_core_v1.ServiceTypeLoadBalancer,
			LoadBalancerIP: "10.0.10.20",
		},
	}
	fixture.UpsertSvc(t, svcA)
	svcA = fixture.GetSvc("default", "service-a")

	if len(svcA.Status.LoadBalancer.Ingress) != 1 {
		t.Error("Expected service to receive exactly one ingress IP")
	}

	if svcA.Status.LoadBalancer.Ingress[0].IP != "10.0.10.20" {
		t.Error("Expected service to receive IP '10.0.10.20'")
	}

	svcB := &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:      "service-b",
			Namespace: "default",
			UID:       serviceBUID,
			Annotations: map[string]string{
				annotation.LBIPAMIPKeyAlias: "10.0.10.22,10.0.10.23",
			},
		},
		Spec: slim_core_v1.ServiceSpec{
			Type:           slim_core_v1.ServiceTypeLoadBalancer,
			LoadBalancerIP: "10.0.10.21",
		},
	}
	fixture.UpsertSvc(t, svcB)
	svcB = fixture.GetSvc("default", "service-b")

	if len(svcB.Status.LoadBalancer.Ingress) != 3 {
		t.Error("Expected service to receive exactly three ingress IPs")
	}

	first := false
	second := false
	third := false

	for _, ingress := range svcB.Status.LoadBalancer.Ingress {
		switch ingress.IP {
		case "10.0.10.21":
			first = true
		case "10.0.10.22":
			second = true
		case "10.0.10.23":
			third = true
		default:
			t.Error("Unexpected ingress IP")
		}
	}

	if !first {
		t.Error("Expected service to receive IP '10.0.10.21'")
	}

	if !second {
		t.Error("Expected service to receive IP '10.0.10.22'")
	}

	if !third {
		t.Error("Expected service to receive IP '10.0.10.23'")
	}

	// request an already allocated IP
	svcC := &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:      "service-c",
			Namespace: "default",
			UID:       serviceCUID,
		},
		Spec: slim_core_v1.ServiceSpec{
			Type:           slim_core_v1.ServiceTypeLoadBalancer,
			LoadBalancerIP: "10.0.10.21",
		},
	}
	fixture.UpsertSvc(t, svcC)
	svcC = fixture.GetSvc("default", "service-c")

	if len(svcC.Status.LoadBalancer.Ingress) != 0 {
		t.Error("Expected service to receive no ingress IPs")
	}

	if len(svcC.Status.Conditions) != 1 {
		t.Error("Expected service to have one conditions")
	}

	if svcC.Status.Conditions[0].Type != ciliumSvcRequestSatisfiedCondition {
		t.Error("Expected condition to be request-valid:false")
	}

	if svcC.Status.Conditions[0].Status != slim_meta_v1.ConditionFalse {
		t.Error("Expected condition to be request-valid:false")
	}

	if svcC.Status.Conditions[0].Reason != "already_allocated" {
		t.Error("Expected condition reason to be 'already_allocated'")
	}
}

func TestSharedServicesUpdateSharingKeyAndRequestedIP(t *testing.T) {
	poolA := mkPool(poolAUID, "pool-a", []string{"10.0.10.0/24"})
	fixture := mkTestFixture(t, true, false)
	fixture.UpsertPool(t, poolA)

	svcA := &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:      "service-a",
			Namespace: "default",
			UID:       serviceAUID,
			Annotations: map[string]string{
				annotation.LBIPAMIPsKey:     "10.0.10.22",
				annotation.LBIPAMSharingKey: "key-1",
			},
		},
		Spec: slim_core_v1.ServiceSpec{
			Type: slim_core_v1.ServiceTypeLoadBalancer,
			IPFamilies: []slim_core_v1.IPFamily{
				slim_core_v1.IPv4Protocol,
			},
			Ports: []slim_core_v1.ServicePort{{
				Port: 80,
			}},
		},
	}
	fixture.UpsertSvc(t, svcA)

	svcB := &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:      "service-b",
			Namespace: "default",
			UID:       serviceAUID,
			Annotations: map[string]string{
				annotation.LBIPAMIPsKey:     "10.0.10.33",
				annotation.LBIPAMSharingKey: "key-2",
			},
		},
		Spec: slim_core_v1.ServiceSpec{
			Type: slim_core_v1.ServiceTypeLoadBalancer,
			IPFamilies: []slim_core_v1.IPFamily{
				slim_core_v1.IPv4Protocol,
			},
			Ports: []slim_core_v1.ServicePort{{
				Port: 81,
			}},
		},
	}
	fixture.UpsertSvc(t, svcB)

	svcC := &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:      "service-c",
			Namespace: "default",
			UID:       serviceAUID,
			Annotations: map[string]string{
				annotation.LBIPAMIPsKey:     "10.0.10.33",
				annotation.LBIPAMSharingKey: "key-2",
			},
		},
		Spec: slim_core_v1.ServiceSpec{
			Type: slim_core_v1.ServiceTypeLoadBalancer,
			IPFamilies: []slim_core_v1.IPFamily{
				slim_core_v1.IPv4Protocol,
			},
			Ports: []slim_core_v1.ServicePort{{
				Port: 82,
			}},
		},
	}
	fixture.UpsertSvc(t, svcC)

	svcA = fixture.GetSvc("default", "service-a")
	svcB = fixture.GetSvc("default", "service-b")
	svcC = fixture.GetSvc("default", "service-c")

	if svcB.Status.LoadBalancer.Ingress[0].IP != svcC.Status.LoadBalancer.Ingress[0].IP {
		t.Fatal("IPs of service B & C should be the same")
	}

	svcC.Annotations[annotation.LBIPAMIPsKey] = "10.0.10.22"
	svcC.Annotations[annotation.LBIPAMSharingKey] = "key-1"

	fixture.UpsertSvc(t, svcC)

	svcC = fixture.GetSvc("default", "service-c")

	if svcA.Status.LoadBalancer.Ingress[0].IP != svcC.Status.LoadBalancer.Ingress[0].IP {
		t.Fatal("IPs of service A & C should be the same")
	}

	if svcB.Status.LoadBalancer.Ingress[0].IP == svcC.Status.LoadBalancer.Ingress[0].IP {
		t.Error("Expected service B & C to receive a different ingress IP")
	}
}

func TestSharedSpecificIPThenGenericService(t *testing.T) {
	poolA := mkPool(poolAUID, "pool-a", []string{"10.0.10.0/24"})
	fixture := mkTestFixture(t, true, false)
	fixture.UpsertPool(t, poolA)

	svcA := &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:      "service-a",
			Namespace: "default",
			UID:       serviceAUID,
			Annotations: map[string]string{
				annotation.LBIPAMIPsKey:     "10.0.10.22",
				annotation.LBIPAMSharingKey: "key-1",
			},
		},
		Spec: slim_core_v1.ServiceSpec{
			Type: slim_core_v1.ServiceTypeLoadBalancer,
			IPFamilies: []slim_core_v1.IPFamily{
				slim_core_v1.IPv4Protocol,
			},
		},
	}
	fixture.UpsertSvc(t, svcA)

	svcB := &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:      "service-b",
			Namespace: "default",
			UID:       serviceBUID,
			Annotations: map[string]string{
				annotation.LBIPAMSharingKey: "key-1",
			},
		},
		Spec: slim_core_v1.ServiceSpec{
			Type: slim_core_v1.ServiceTypeLoadBalancer,
			IPFamilies: []slim_core_v1.IPFamily{
				slim_core_v1.IPv4Protocol,
			},
		},
	}
	fixture.UpsertSvc(t, svcB)

	svcA = fixture.GetSvc("default", "service-a")
	svcB = fixture.GetSvc("default", "service-b")

	require.Len(t, svcA.Status.LoadBalancer.Ingress, 1)
	require.Len(t, svcB.Status.LoadBalancer.Ingress, 1)
	require.Equal(t, "10.0.10.22", svcA.Status.LoadBalancer.Ingress[0].IP)
	require.Equal(t, svcA.Status.LoadBalancer.Ingress[0].IP, svcB.Status.LoadBalancer.Ingress[0].IP)
}

// TestSharingClusters tests that when there are 4 services with the same sharing key (A, B, C and D) where A and B
// are compatible and C and D are compatible but not with A and B, we end up with 2 IPs assigned.
func TestSharingClusters(t *testing.T) {
	poolA := mkPool(poolAUID, "pool-a", []string{"10.0.10.0/24"})
	fixture := mkTestFixture(t, true, false)
	fixture.UpsertPool(t, poolA)

	svcA := &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:      "service-a",
			Namespace: "default",
			UID:       serviceAUID,
			Annotations: map[string]string{
				annotation.LBIPAMSharingKeyAlias: "key-1",
			},
		},
		Spec: slim_core_v1.ServiceSpec{
			Type: slim_core_v1.ServiceTypeLoadBalancer,
			IPFamilies: []slim_core_v1.IPFamily{
				slim_core_v1.IPv4Protocol,
			},
			Ports: []slim_core_v1.ServicePort{{
				Port: 80,
			}},
		},
	}
	fixture.UpsertSvc(t, svcA)

	svcB := &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:      "service-b",
			Namespace: "default",
			UID:       serviceBUID,
			Annotations: map[string]string{
				annotation.LBIPAMSharingKeyAlias: "key-1",
			},
		},
		Spec: slim_core_v1.ServiceSpec{
			Type: slim_core_v1.ServiceTypeLoadBalancer,
			IPFamilies: []slim_core_v1.IPFamily{
				slim_core_v1.IPv4Protocol,
			},
			Ports: []slim_core_v1.ServicePort{{
				Port: 81,
			}},
		},
	}
	fixture.UpsertSvc(t, svcB)

	svcC := &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:      "service-c",
			Namespace: "default",
			UID:       serviceCUID,
			Annotations: map[string]string{
				annotation.LBIPAMSharingKeyAlias: "key-1",
			},
		},
		Spec: slim_core_v1.ServiceSpec{
			Type: slim_core_v1.ServiceTypeLoadBalancer,
			IPFamilies: []slim_core_v1.IPFamily{
				slim_core_v1.IPv4Protocol,
			},
			Ports: []slim_core_v1.ServicePort{{
				Port: 80,
			}},
		},
	}
	fixture.UpsertSvc(t, svcC)

	svcD := &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:      "service-d",
			Namespace: "default",
			UID:       serviceDUID,
			Annotations: map[string]string{
				annotation.LBIPAMSharingKeyAlias: "key-1",
			},
		},
		Spec: slim_core_v1.ServiceSpec{
			Type: slim_core_v1.ServiceTypeLoadBalancer,
			IPFamilies: []slim_core_v1.IPFamily{
				slim_core_v1.IPv4Protocol,
			},
			Ports: []slim_core_v1.ServicePort{{
				Port: 81,
			}},
		},
	}
	fixture.UpsertSvc(t, svcD)

	svcA = fixture.GetSvc("default", "service-a")
	svcB = fixture.GetSvc("default", "service-b")
	svcC = fixture.GetSvc("default", "service-c")
	svcD = fixture.GetSvc("default", "service-d")

	require.Len(t, svcA.Status.LoadBalancer.Ingress, 1)
	require.Len(t, svcB.Status.LoadBalancer.Ingress, 1)
	require.Len(t, svcC.Status.LoadBalancer.Ingress, 1)
	require.Len(t, svcD.Status.LoadBalancer.Ingress, 1)

	ipAB := svcA.Status.LoadBalancer.Ingress[0].IP
	ipCD := svcC.Status.LoadBalancer.Ingress[0].IP

	require.Equal(t, ipAB, svcB.Status.LoadBalancer.Ingress[0].IP)
	require.Equal(t, ipCD, svcD.Status.LoadBalancer.Ingress[0].IP)
	require.NotEqual(t, ipAB, ipCD)

	require.NotNil(t, net.ParseIP(ipAB).To4())
	require.NotNil(t, net.ParseIP(ipCD).To4())

	ipsUsed := getPoolStatusCount(fixture.GetPool("pool-a"), ciliumPoolIPsUsedCondition)
	require.Equal(t, "2", ipsUsed)

	fixture.DeleteSvc(t, svcA)
	fixture.DeleteSvc(t, svcB)
	fixture.DeleteSvc(t, svcC)
	fixture.DeleteSvc(t, svcD)
}

// TestAddPool tests that adding a new pool will satisfy services.
func TestAddPool(t *testing.T) {
	poolA := mkPool(poolAUID, "pool-a", []string{"10.0.10.0/24"})
	fixture := mkTestFixture(t, true, true)
	fixture.UpsertPool(t, poolA)

	svcA := &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:      "service-a",
			Namespace: "default",
			UID:       serviceAUID,
		},
		Spec: slim_core_v1.ServiceSpec{
			Type:           slim_core_v1.ServiceTypeLoadBalancer,
			LoadBalancerIP: "10.0.20.10",
		},
	}
	fixture.UpsertSvc(t, svcA)
	svcA = fixture.GetSvc("default", "service-a")

	if len(svcA.Status.LoadBalancer.Ingress) != 0 {
		t.Error("Expected service to receive no ingress IPs")
	}

	twentyPool := mkPool(poolBUID, "pool-b", []string{"10.0.20.0/24"})
	fixture.UpsertPool(t, twentyPool)

	svcA = fixture.GetSvc("default", "service-a")

	if len(svcA.Status.LoadBalancer.Ingress) != 1 {
		t.Error("Expected service to receive exactly one ingress IP")
	}

	if svcA.Status.LoadBalancer.Ingress[0].IP != "10.0.20.10" {
		t.Error("Expected service to receive IP '10.0.20.10'")
	}
}

// TestAddRange tests adding a range to a pool will satisfy services which have not been able to get an IP
func TestAddRange(t *testing.T) {
	poolA := mkPool(poolAUID, "pool-a", []string{"10.0.10.0/24"})
	fixture := mkTestFixture(t, true, true)
	fixture.UpsertPool(t, poolA)

	svcA := &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:      "service-a",
			Namespace: "default",
			UID:       serviceAUID,
		},
		Spec: slim_core_v1.ServiceSpec{
			Type:           slim_core_v1.ServiceTypeLoadBalancer,
			LoadBalancerIP: "10.0.20.10",
		},
	}
	fixture.UpsertSvc(t, svcA)
	svcA = fixture.GetSvc("default", "service-a")

	if len(svcA.Status.LoadBalancer.Ingress) != 0 {
		t.Error("Expected service to receive no ingress IPs")
	}

	poolA = fixture.GetPool("pool-a")
	poolA.Spec.Blocks = append(poolA.Spec.Blocks, cilium_api_v2.CiliumLoadBalancerIPPoolIPBlock{
		Cidr: "10.0.20.0/24",
	})
	fixture.UpsertPool(t, poolA)

	svcA = fixture.GetSvc("default", "service-a")

	if len(svcA.Status.LoadBalancer.Ingress) != 1 {
		t.Error("Expected service to receive exactly one ingress IP")
	}

	if svcA.Status.LoadBalancer.Ingress[0].IP != "10.0.20.10" {
		t.Error("Expected service to receive IP '10.0.20.10'")
	}
}

// TestDisablePool tests that disabling a pool will not remove existing allocations but will stop new allocations.
// Then re-enable the pool and see that the pool resumes allocating IPs
func TestDisablePool(t *testing.T) {
	poolA := mkPool(poolAUID, "pool-a", []string{"10.0.10.0/24"})
	fixture := mkTestFixture(t, true, true)
	fixture.UpsertPool(t, poolA)

	svcA := &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:      "service-a",
			Namespace: "default",
			UID:       serviceAUID,
		},
		Spec: slim_core_v1.ServiceSpec{
			Type: slim_core_v1.ServiceTypeLoadBalancer,
		},
	}
	fixture.UpsertSvc(t, svcA)
	svcA = fixture.GetSvc("default", "service-a")

	if len(svcA.Status.LoadBalancer.Ingress) != 1 {
		t.Error("Expected service to receive exactly one ingress IP")
	}

	poolA = fixture.GetPool("pool-a")
	poolA.Spec.Disabled = true
	fixture.UpsertPool(t, poolA)

	if !fixture.lbipam.pools["pool-a"].ranges[0].externallyDisabled {
		t.Fatal("The range has not been externally disabled")
	}

	svcB := &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:      "service-b",
			Namespace: "default",
			UID:       serviceBUID,
		},
		Spec: slim_core_v1.ServiceSpec{
			Type: slim_core_v1.ServiceTypeLoadBalancer,
		},
	}
	fixture.UpsertSvc(t, svcB)
	svcB = fixture.GetSvc("default", "service-b")

	if len(svcB.Status.LoadBalancer.Ingress) != 0 {
		t.Error("Expected service to receive no ingress IPs")
	}

	poolA = fixture.GetPool("pool-a")
	poolA.Spec.Disabled = false
	fixture.UpsertPool(t, poolA)

	svcB = fixture.GetSvc("default", "service-b")

	if len(svcB.Status.LoadBalancer.Ingress) != 1 {
		t.Error("Expected service to receive exactly one ingress IP")
	}
}

// TestPoolDelete tests that when a pool is deleted, all of the IPs from that pool are released and that any effected
// services get a new IP from another pool.
func TestPoolDelete(t *testing.T) {
	poolA := mkPool(poolAUID, "pool-a", []string{"10.0.10.0/24", "10.1.10.0/24"})
	poolB := mkPool(poolBUID, "pool-b", []string{"10.0.20.0/24", "10.1.20.0/24"})

	fixture := mkTestFixture(t, true, true)
	fixture.UpsertPool(t, poolA)
	fixture.UpsertPool(t, poolB)

	svcA := &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:      "service-a",
			Namespace: "default",
			UID:       serviceAUID,
		},
		Spec: slim_core_v1.ServiceSpec{
			Type: slim_core_v1.ServiceTypeLoadBalancer,
		},
	}
	fixture.UpsertSvc(t, svcA)
	svcA = fixture.GetSvc("default", "service-a")

	if len(svcA.Status.LoadBalancer.Ingress) != 1 {
		t.Error("Expected service to receive exactly one ingress IP")
	}

	svcAddr := svcA.Status.LoadBalancer.Ingress[0].IP

	var allocPool string
	if strings.HasPrefix(svcAddr, "10.0.10") || strings.HasPrefix(svcAddr, "10.1.10") {
		allocPool = "pool-a"
	} else {
		allocPool = "pool-b"
	}

	if allocPool == "pool-a" {
		poolA = fixture.GetPool("pool-a")
		fixture.DeletePool(t, poolA)
	} else {
		poolB = fixture.GetPool("pool-b")
		fixture.DeletePool(t, poolB)
	}

	svcA = fixture.GetSvc("default", "service-a")

	if len(svcA.Status.LoadBalancer.Ingress) != 1 {
		t.Error("Expected service to receive exactly one ingress IP")
	}

	if strings.HasPrefix(svcA.Status.LoadBalancer.Ingress[0].IP, "10.0.10") {
		if allocPool == "pool-a" {
			t.Error("New IP was allocated from deleted pool")
		}
	} else {
		if allocPool == "pool-b" {
			t.Error("New IP was allocated from deleted pool")
		}
	}
}

// TestRangeDelete tests that when a range is deleted from a pool, all of the IPs from that range are released and
// that any effected services get a new IP from another range.
func TestRangeDelete(t *testing.T) {
	poolA := mkPool(poolAUID, "pool-a", []string{"10.0.10.0/24"})
	fixture := mkTestFixture(t, true, true)
	fixture.UpsertPool(t, poolA)

	svcA := &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:      "service-a",
			Namespace: "default",
			UID:       serviceAUID,
		},
		Spec: slim_core_v1.ServiceSpec{
			Type: slim_core_v1.ServiceTypeLoadBalancer,
		},
	}
	fixture.UpsertSvc(t, svcA)
	svcA = fixture.GetSvc("default", "service-a")

	if len(svcA.Status.LoadBalancer.Ingress) != 1 {
		t.Error("Expected service to receive exactly one ingress IP")
	}
	assignedIP := svcA.Status.LoadBalancer.Ingress[0].IP

	poolA = fixture.GetPool("pool-a")
	// Add a new CIDR, this should not have any effect on the existing service.
	poolA.Spec.Blocks = append(poolA.Spec.Blocks, cilium_api_v2.CiliumLoadBalancerIPPoolIPBlock{
		Cidr: "10.0.20.0/24",
	})
	fixture.UpsertPool(t, poolA)

	svcA = fixture.GetSvc("default", "service-a")

	if len(svcA.Status.LoadBalancer.Ingress) != 1 {
		t.Error("Expected service to receive exactly one ingress IP")
	}

	if svcA.Status.LoadBalancer.Ingress[0].IP != assignedIP {
		t.Error("Expected service to keep the same IP")
	}

	poolA = fixture.GetPool("pool-a")
	// Remove the existing range, this should trigger the re-allocation of the existing service
	poolA.Spec.Blocks = []cilium_api_v2.CiliumLoadBalancerIPPoolIPBlock{
		{
			Cidr: "10.0.20.0/24",
		},
	}
	fixture.UpsertPool(t, poolA)

	svcA = fixture.GetSvc("default", "service-a")

	if len(svcA.Status.LoadBalancer.Ingress) != 1 {
		t.Error("Expected service to receive exactly one ingress IP")
	}

	if !strings.HasPrefix(svcA.Status.LoadBalancer.Ingress[0].IP, "10.0.20") {
		t.Error("Expected new ingress to be in the 10.0.20.0/24 range")
	}
}

// TestPoolUpdate tests that updating a pool with widened CIDRs and selector will not reallocate
// existing services, but will allow new services to be allocated from the new CIDRs.
func TestPoolUpdate(t *testing.T) {
	poolA := mkPool(poolAUID, "pool-a", []string{"10.0.10.0/24"})
	fixture := mkTestFixture(t, true, true)
	poolA.Spec.ServiceSelector = &slim_meta_v1.LabelSelector{
		MatchLabels: map[string]string{
			"color": "blue",
		},
	}
	fixture.UpsertPool(t, poolA)

	svcBlue := &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:      "service-a",
			Namespace: "default",
			UID:       serviceAUID,
			Labels: map[string]string{
				"color": "blue",
			},
		},
		Spec: slim_core_v1.ServiceSpec{
			Type: slim_core_v1.ServiceTypeLoadBalancer,
		},
	}
	svcRed := &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:      "service-b",
			Namespace: "default",
			UID:       serviceBUID,
			Labels: map[string]string{
				"color": "red",
			},
		},
		Spec: slim_core_v1.ServiceSpec{
			Type: slim_core_v1.ServiceTypeLoadBalancer,
		},
	}
	fixture.UpsertSvc(t, svcBlue)
	fixture.UpsertSvc(t, svcRed)
	svcBlue = fixture.GetSvc("default", "service-a")
	svcRed = fixture.GetSvc("default", "service-b")

	if len(svcBlue.Status.LoadBalancer.Ingress) != 1 {
		t.Fatal("Expected service to receive exactly one ingress IP")
	}
	assignedBlueIP := svcBlue.Status.LoadBalancer.Ingress[0].IP

	if len(svcRed.Status.LoadBalancer.Ingress) != 0 {
		t.Error("Expected service to not receive ingress IP")
	}

	poolA = fixture.GetPool("pool-a")
	// Extend the CIDR, this should not have any effect on the existing service.
	if len(poolA.Spec.Blocks) == 0 {
		t.Error("Expected pool to have at least one block")
	}
	poolA.Spec.Blocks[0].Cidr = "10.0.10.0/23"
	fixture.UpsertPool(t, poolA)

	svcBlue = fixture.GetSvc("default", "service-a")
	svcRed = fixture.GetSvc("default", "service-b")

	if len(svcBlue.Status.LoadBalancer.Ingress) != 1 {
		t.Fatal("Expected service to receive exactly one ingress IP")
	}
	if svcBlue.Status.LoadBalancer.Ingress[0].IP != assignedBlueIP {
		t.Error("Expected service to keep the same IP")
	}
	if len(svcRed.Status.LoadBalancer.Ingress) != 0 {
		t.Error("Expected service to not receive ingress IP")
	}

	poolA = fixture.GetPool("pool-a")
	// Move back poolA to have previous CIDR, but extend the Selector
	// to match both blue and red services.
	poolA.Spec.Blocks[0].Cidr = "10.0.10.0/24"
	poolA.Spec.ServiceSelector = &slim_meta_v1.LabelSelector{
		MatchExpressions: []slim_meta_v1.LabelSelectorRequirement{
			{
				Key:      "color",
				Operator: slim_meta_v1.LabelSelectorOpIn,
				Values:   []string{"red", "blue"},
			},
		},
	}
	fixture.UpsertPool(t, poolA)
	svcBlue = fixture.GetSvc("default", "service-a")
	svcRed = fixture.GetSvc("default", "service-b")

	if len(svcBlue.Status.LoadBalancer.Ingress) != 1 {
		t.Fatal("Expected service to receive exactly one ingress IP")
	}
	if svcBlue.Status.LoadBalancer.Ingress[0].IP != assignedBlueIP {
		t.Error("Expected service to keep the same IP")
	}
	if len(svcRed.Status.LoadBalancer.Ingress) != 1 {
		t.Error("Expected service to receive exactly one ingress IP")
	}
}

// TestPoolExtendWithPendingServices tests that extending a pool by lowering the low end or range.
// with pending services will not cause existing service to be reallocated, but will allow
// new services to be allocated from the new range.
func TestPoolExtendWithPendingServices(t *testing.T) {
	poolA := mkPool(poolAUID, "pool-a", []string{"10.0.10.0/31"})
	fixture := mkTestFixture(t, true, true)
	fixture.UpsertPool(t, poolA)
	// This CIDR should allow for 2 IPs, so let's create 3 services and extend it.
	createAndValidateService := func(name string, uid types.UID, validateAssigned bool) *slim_core_v1.Service {
		svc := &slim_core_v1.Service{
			ObjectMeta: slim_meta_v1.ObjectMeta{
				Name:      name,
				Namespace: "default",
				UID:       uid,
			},
			Spec: slim_core_v1.ServiceSpec{
				Type: slim_core_v1.ServiceTypeLoadBalancer,
			},
		}
		fixture.UpsertSvc(t, svc)
		svc = fixture.GetSvc("default", name)
		if validateAssigned {
			if len(svc.Status.LoadBalancer.Ingress) != 1 {
				t.Fatalf("Expected service %s to receive exactly one ingress IP", name)
			}
		} else {
			if len(svc.Status.LoadBalancer.Ingress) != 0 {
				t.Fatalf("Expected service %s to not receive ingress IP", name)
			}
		}
		return svc
	}
	svcAAssignedIP := createAndValidateService("service-a", serviceAUID, true).Status.LoadBalancer.Ingress[0].IP
	svcBAssignedIP := createAndValidateService("service-b", serviceBUID, true).Status.LoadBalancer.Ingress[0].IP
	createAndValidateService("service-c", serviceCUID, false)
	createAndValidateService("service-d", serviceDUID, false)

	poolA = fixture.GetPool("pool-a")
	// Extend the CIDR, this should allow for 2 more IPs,
	if len(poolA.Spec.Blocks) == 0 {
		t.Error("Expected pool to have at least one block")
	}
	poolA.Spec.Blocks[0].Cidr = "10.0.10.0/29"
	fixture.UpsertPool(t, poolA)
	svcAUpdated := fixture.GetSvc("default", "service-a")
	svcBUpdated := fixture.GetSvc("default", "service-b")
	svcCUpdated := fixture.GetSvc("default", "service-c")
	svcDUpdated := fixture.GetSvc("default", "service-d")
	if len(svcAUpdated.Status.LoadBalancer.Ingress) != 1 {
		t.Fatal("Expected service A to still have one ingress IP")
	}
	if svcAUpdated.Status.LoadBalancer.Ingress[0].IP != svcAAssignedIP {
		t.Error("Expected service A to keep the same IP")
	}
	if len(svcBUpdated.Status.LoadBalancer.Ingress) != 1 {
		t.Fatal("Expected service B to still have one ingress IP")
	}
	if svcBUpdated.Status.LoadBalancer.Ingress[0].IP != svcBAssignedIP {
		t.Error("Expected service B to keep the same IP")
	}
	if len(svcCUpdated.Status.LoadBalancer.Ingress) != 1 {
		t.Error("Expected service C to receive exactly one ingress IP")
	}
	if len(svcDUpdated.Status.LoadBalancer.Ingress) != 1 {
		t.Error("Expected service D to receive exactly one ingress IP")
	}
}

// TestPoolShrinkWithPendingServices tests that shrinking a pool does not reassign an IP
// that is still valid for a service with pending requests.
func TestPoolShrinkWithPendingServices(t *testing.T) {
	poolA := &cilium_api_v2.CiliumLoadBalancerIPPool{
		ObjectMeta: meta_v1.ObjectMeta{
			Name:              "pool-a",
			UID:               poolAUID,
			CreationTimestamp: meta_v1.Date(2022, 10, 16, 12, 00, 00, 0, time.UTC),
		},
		Spec: cilium_api_v2.CiliumLoadBalancerIPPoolSpec{
			Blocks: []cilium_api_v2.CiliumLoadBalancerIPPoolIPBlock{
				{
					Start: "10.0.10.10",
					Stop:  "10.0.10.11",
				},
			},
		},
	}
	fixture := mkTestFixture(t, true, true)
	fixture.UpsertPool(t, poolA)

	svcA := &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:      "service-a",
			Namespace: "default",
			UID:       serviceAUID,
		},
		Spec: slim_core_v1.ServiceSpec{
			Type: slim_core_v1.ServiceTypeLoadBalancer,
		},
	}
	fixture.UpsertSvc(t, svcA)
	svcA = fixture.GetSvc("default", "service-a")
	if len(svcA.Status.LoadBalancer.Ingress) != 1 {
		t.Fatal("Expected service A to receive exactly one ingress IP")
	}

	preferDualStack := slim_core_v1.IPFamilyPolicyPreferDualStack
	svcB := &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:      "service-b",
			Namespace: "default",
			UID:       serviceBUID,
		},
		Spec: slim_core_v1.ServiceSpec{
			Type:           slim_core_v1.ServiceTypeLoadBalancer,
			IPFamilyPolicy: &preferDualStack,
			IPFamilies: []slim_core_v1.IPFamily{
				slim_core_v1.IPv4Protocol,
				slim_core_v1.IPv6Protocol,
			},
		},
	}
	fixture.UpsertSvc(t, svcB)
	svcB = fixture.GetSvc("default", "service-b")
	if len(svcB.Status.LoadBalancer.Ingress) != 1 {
		t.Fatal("Expected service B to receive exactly one ingress IP")
	}

	serviceBIP := svcB.Status.LoadBalancer.Ingress[0].IP

	poolA = fixture.GetPool("pool-a")
	poolA.Spec.Blocks = []cilium_api_v2.CiliumLoadBalancerIPPoolIPBlock{
		{
			Start: serviceBIP,
			Stop:  serviceBIP,
		},
	}
	fixture.UpsertPool(t, poolA)

	svcA = fixture.GetSvc("default", "service-a")
	svcB = fixture.GetSvc("default", "service-b")

	if len(svcA.Status.LoadBalancer.Ingress) != 0 {
		t.Fatal("Expected service A to lose its ingress after its IP was removed from the pool")
	}

	if len(svcB.Status.LoadBalancer.Ingress) != 1 {
		t.Fatal("Expected service B to keep exactly one ingress IP")
	}

	if svcB.Status.LoadBalancer.Ingress[0].IP != serviceBIP {
		t.Fatalf("Expected service B to keep ingress IP %q, got %q", serviceBIP, svcB.Status.LoadBalancer.Ingress[0].IP)
	}
}

// TestLBIPAM_serviceIPFamilyRequest tests that the correct IP address families are requested in the different
// combinations of service spec fields and enabled families in the cluster.
func TestLBIPAM_serviceIPFamilyRequest(t *testing.T) {
	type test struct {
		name              string
		IPv4Enabled       bool
		IPv6Enabled       bool
		svc               *slim_core_v1.Service
		wantIPv4Requested bool
		wantIPv6Requested bool
	}

	singleStack := slim_core_v1.IPFamilyPolicySingleStack
	preferDual := slim_core_v1.IPFamilyPolicyPreferDualStack
	requireDual := slim_core_v1.IPFamilyPolicyRequireDualStack

	tests := []test{
		{
			// If no policy is set, fall back to single stack. Only IPv4 enabled
			name: "No policy, No families, IPv4",
			svc: &slim_core_v1.Service{
				Spec: slim_core_v1.ServiceSpec{},
			},
			IPv4Enabled:       true,
			wantIPv4Requested: true,
		},
		{
			// If no policy is set, fall back to single stack. Only IPv6 enabled
			name: "No policy, No families, IPv6",
			svc: &slim_core_v1.Service{
				Spec: slim_core_v1.ServiceSpec{},
			},
			IPv6Enabled:       true,
			wantIPv6Requested: true,
		},
		{
			// If no policy is set, fall back to single stack. Prefer IPv4 over IPv6 in single stack
			name: "No policy, No families, IPv4/IPv6",
			svc: &slim_core_v1.Service{
				Spec: slim_core_v1.ServiceSpec{},
			},
			IPv4Enabled:       true,
			IPv6Enabled:       true,
			wantIPv4Requested: true,
			wantIPv6Requested: false,
		},
		{
			// If no policy is set, fall back to single stack. Request IPv6, even if it is disabled.
			name: "No policy, IPv6 family, IPv4",
			svc: &slim_core_v1.Service{
				Spec: slim_core_v1.ServiceSpec{
					IPFamilies: []slim_core_v1.IPFamily{
						slim_core_v1.IPv6Protocol,
					},
				},
			},
			IPv4Enabled:       true,
			wantIPv6Requested: true,
		},
		{
			// If no policy is set, fall back to single stack. Request IPv4, even if it is disabled.
			name: "No policy, IPv4 family, IPv6",
			svc: &slim_core_v1.Service{
				Spec: slim_core_v1.ServiceSpec{
					IPFamilies: []slim_core_v1.IPFamily{
						slim_core_v1.IPv4Protocol,
					},
				},
			},
			IPv6Enabled:       true,
			wantIPv4Requested: true,
		},
		{
			// If no policy is set, fall back to single stack. Request the first family
			name: "No policy, IPv4/IPv6 family, No enabled",
			svc: &slim_core_v1.Service{
				Spec: slim_core_v1.ServiceSpec{
					IPFamilies: []slim_core_v1.IPFamily{
						slim_core_v1.IPv4Protocol,
						slim_core_v1.IPv6Protocol,
					},
				},
			},
			wantIPv4Requested: true,
		},
		{
			// If no policy is set, fall back to single stack. Request the first family
			name: "No policy, IPv4/IPv6 family, No enabled",
			svc: &slim_core_v1.Service{
				Spec: slim_core_v1.ServiceSpec{
					IPFamilies: []slim_core_v1.IPFamily{
						slim_core_v1.IPv6Protocol,
						slim_core_v1.IPv4Protocol,
					},
				},
			},
			wantIPv6Requested: true,
		},
		{
			// If single stack is explicitly set, and both are available, prefer IPv4
			name: "Single stack, No families, IPv6/IPv4",
			svc: &slim_core_v1.Service{
				Spec: slim_core_v1.ServiceSpec{
					IPFamilyPolicy: &singleStack,
				},
			},
			IPv4Enabled:       true,
			IPv6Enabled:       true,
			wantIPv4Requested: true,
		},
		{
			// If dual stack is requested, and available, request both
			name: "PreferDual, No families, IPv6/IPv4",
			svc: &slim_core_v1.Service{
				Spec: slim_core_v1.ServiceSpec{
					IPFamilyPolicy: &preferDual,
				},
			},
			IPv4Enabled:       true,
			IPv6Enabled:       true,
			wantIPv4Requested: true,
			wantIPv6Requested: true,
		},
		{
			// If dual stack is requested, and available, request family
			name: "PreferDual, IPv4 family, IPv6",
			svc: &slim_core_v1.Service{
				Spec: slim_core_v1.ServiceSpec{
					IPFamilyPolicy: &preferDual,
					IPFamilies: []slim_core_v1.IPFamily{
						slim_core_v1.IPv4Protocol,
					},
				},
			},
			IPv4Enabled:       false,
			IPv6Enabled:       true,
			wantIPv4Requested: false,
			wantIPv6Requested: false,
		},
		{
			// If dual stack is required, and available, request both
			name: "RequireDual, IPv4 family, IPv6",
			svc: &slim_core_v1.Service{
				Spec: slim_core_v1.ServiceSpec{
					IPFamilyPolicy: &requireDual,
					IPFamilies: []slim_core_v1.IPFamily{
						slim_core_v1.IPv4Protocol,
					},
				},
			},
			IPv4Enabled:       false,
			IPv6Enabled:       true,
			wantIPv4Requested: false,
			wantIPv6Requested: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ipam := &LBIPAM{
				lbIPAMParams: lbIPAMParams{
					ipv4Enabled: tt.IPv4Enabled,
					ipv6Enabled: tt.IPv6Enabled,
				},
			}
			gotIPv4Requested, gotIPv6Requested := ipam.serviceIPFamilyRequest(tt.svc)
			if gotIPv4Requested != tt.wantIPv4Requested {
				t.Errorf("LBIPAM.serviceIPFamilyRequest() gotIPv4Requested = %v, want %v", gotIPv4Requested, tt.wantIPv4Requested)
			}
			if gotIPv6Requested != tt.wantIPv6Requested {
				t.Errorf("LBIPAM.serviceIPFamilyRequest() gotIPv6Requested = %v, want %v", gotIPv6Requested, tt.wantIPv6Requested)
			}
		})
	}
}

// TestRemoveServiceLabel tests that changing/removing labels from a service that cause it to no longer match a pool
// will cause the allocated IPs from that pool to be released and removed from the service.
func TestRemoveServiceLabel(t *testing.T) {
	poolA := mkPool(poolAUID, "pool-a", []string{"10.0.10.0/24"})
	poolA.Spec.ServiceSelector = &slim_meta_v1.LabelSelector{
		MatchLabels: map[string]string{
			"color": "blue",
		},
	}
	fixture := mkTestFixture(t, true, true)
	fixture.UpsertPool(t, poolA)

	svc1 := &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:      "service-a",
			Namespace: "default",
			UID:       serviceAUID,
			Labels: map[string]string{
				"color": "blue",
			},
		},
		Spec: slim_core_v1.ServiceSpec{
			Type: slim_core_v1.ServiceTypeLoadBalancer,
		},
	}
	fixture.UpsertSvc(t, svc1)
	svc1 = fixture.GetSvc("default", "service-a")

	if len(svc1.Status.LoadBalancer.Ingress) != 1 {
		t.Error("Expected service to receive exactly one ingress IP")
	}

	svc1 = svc1.DeepCopy()
	svc1.Labels = map[string]string{
		"color": "green",
	}
	fixture.UpsertSvc(t, svc1)

	svc1 = fixture.GetSvc("default", "service-a")

	if len(svc1.Status.LoadBalancer.Ingress) != 0 {
		t.Error("Expected service to receive exactly zero ingress IPs")
	}
}

// TestRequestIPWithMismatchedLabel tests that Requested IPs will not be allocated/assigned from a pool if the service
// doesn't match the selector on the pool.
func TestRequestIPWithMismatchedLabel(t *testing.T) {
	poolA := mkPool(poolAUID, "pool-a", []string{"10.0.10.0/24"})
	poolA.Spec.ServiceSelector = &slim_meta_v1.LabelSelector{
		MatchLabels: map[string]string{
			"color": "blue",
		},
	}
	fixture := mkTestFixture(t, true, true)
	fixture.UpsertPool(t, poolA)

	svcA := &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:      "service-a",
			Namespace: "default",
			UID:       serviceAUID,
			Labels: map[string]string{
				"color": "red",
			},
		},
		Spec: slim_core_v1.ServiceSpec{
			Type:           slim_core_v1.ServiceTypeLoadBalancer,
			LoadBalancerIP: "10.0.10.123",
		},
	}
	fixture.UpsertSvc(t, svcA)
	svcA = fixture.GetSvc("default", "service-a")

	if svcA.Status.Conditions[0].Reason != "pool_selector_mismatch" {
		t.Error("Expected service to receive 'pool_selector_mismatch' condition")
	}
}

// TestRemoveRequestedIP tests that removing a requested IP from the spec will free the IP from the pool and remove
// it from the ingress list.
func TestRemoveRequestedIP(t *testing.T) {
	poolA := mkPool(poolAUID, "pool-a", []string{"10.0.10.0/24"})
	fixture := mkTestFixture(t, true, true)
	fixture.UpsertPool(t, poolA)

	svc1 := &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:      "service-a",
			Namespace: "default",
			UID:       serviceAUID,
			Annotations: map[string]string{
				"io.cilium/lb-ipam-ips": "10.0.10.124,10.0.10.125",
			},
		},
		Spec: slim_core_v1.ServiceSpec{
			Type:           slim_core_v1.ServiceTypeLoadBalancer,
			LoadBalancerIP: "10.0.10.123",
		},
	}
	fixture.UpsertSvc(t, svc1)
	svc1 = fixture.GetSvc("default", "service-a")

	if len(svc1.Status.LoadBalancer.Ingress) != 3 {
		t.Error("Expected service to receive exactly three ingress IP")
	}

	svc1 = svc1.DeepCopy()
	svc1.Annotations = map[string]string{
		"io.cilium/lb-ipam-ips": "10.0.10.124",
	}

	fixture.UpsertSvc(t, svc1)
	svc1 = fixture.GetSvc("default", "service-a")

	if len(svc1.Status.LoadBalancer.Ingress) != 2 {
		t.Error("Expected service to receive exactly two ingress IPs")
	}

	if _, has := fixture.lbipam.pools["pool-a"].ranges[0].alloc.Get(netip.MustParseAddr("10.0.10.123")); !has {
		t.Fatal("Expected IP '10.0.10.123' to be allocated")
	}

	if _, has := fixture.lbipam.pools["pool-a"].ranges[0].alloc.Get(netip.MustParseAddr("10.0.10.124")); !has {
		t.Fatal("Expected IP '10.0.10.124' to be allocated")
	}

	if _, has := fixture.lbipam.pools["pool-a"].ranges[0].alloc.Get(netip.MustParseAddr("10.0.10.125")); has {
		t.Fatal("Expected IP '10.0.10.125' to be released")
	}
}

// TestNonMatchingLBClass tests that services, which explicitly set a LBClass which doesn't match any of the classes
// LBIPAM looks for, are ignored by LBIPAM.
func TestNonMatchingLBClass(t *testing.T) {
	poolA := mkPool(poolAUID, "pool-a", []string{"10.0.10.0/24"})
	fixture := mkTestFixture(t, true, true)
	fixture.UpsertPool(t, poolA)

	lbClass := "net.example/some-other-class"
	svcA := &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:      "service-a",
			Namespace: "default",
			UID:       serviceAUID,
		},
		Spec: slim_core_v1.ServiceSpec{
			Type:              slim_core_v1.ServiceTypeLoadBalancer,
			LoadBalancerClass: &lbClass,
		},
	}
	fixture.UpsertSvc(t, svcA)
	svcA = fixture.GetSvc("default", "service-a")

	if len(svcA.Status.LoadBalancer.Ingress) != 0 {
		t.Error("Expected service to receive no ingress IPs")
	}
}

// TestRequiredLBClass tests that when LBIPAM is configured to only allocate IPs for services with a specific
// LoadBalancerClass, we leave services without a LoadBalancerClass alone.
func TestRequiredLBClass(t *testing.T) {
	poolA := mkPool(poolAUID, "pool-a", []string{"10.0.10.0/24"})
	fixture := mkTestFixture(t, true, true)

	// Enable the requirement for a specific LBClass and set a class to look for
	fixture.lbipam.defaultIPAM = false
	fixture.lbipam.lbClasses = []string{cilium_api_v2.BGPLoadBalancerClass}

	fixture.UpsertPool(t, poolA)

	svcA := &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:      "service-a",
			Namespace: "default",
			UID:       serviceAUID,
		},
		Spec: slim_core_v1.ServiceSpec{
			Type: slim_core_v1.ServiceTypeLoadBalancer,
		},
	}
	fixture.UpsertSvc(t, svcA)
	svcA = fixture.GetSvc("default", "service-a")

	if len(svcA.Status.LoadBalancer.Ingress) != 0 {
		t.Error("Expected service to receive no ingress IPs")
	}

	lbClass := cilium_api_v2.BGPLoadBalancerClass
	svcA.Spec.LoadBalancerClass = &lbClass

	fixture.UpsertSvc(t, svcA)

	svcA = fixture.GetSvc("default", "service-a")

	if len(svcA.Status.LoadBalancer.Ingress) == 0 {
		t.Error("Expected service to receive ingress IPs")
	}
}

// TestChangePoolSelector tests that when the selector of a pool changes, all services which no longer match are
// stripped of their allocations and assignments
func TestChangePoolSelector(t *testing.T) {
	poolA := mkPool(poolAUID, "pool-a", []string{"10.0.10.0/24"})
	poolA.Spec.ServiceSelector = &slim_meta_v1.LabelSelector{
		MatchLabels: map[string]string{"color": "red"},
	}
	fixture := mkTestFixture(t, true, true)
	fixture.UpsertPool(t, poolA)

	svcA := &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:      "service-a",
			Namespace: "default",
			UID:       serviceAUID,
			Labels: map[string]string{
				"color": "red",
			},
		},
		Spec: slim_core_v1.ServiceSpec{
			Type: slim_core_v1.ServiceTypeLoadBalancer,
		},
	}
	fixture.UpsertSvc(t, svcA)
	svcA = fixture.GetSvc("default", "service-a")

	if len(svcA.Status.LoadBalancer.Ingress) != 1 {
		t.Error("Expected service to receive exactly one ingress IP")
	}

	poolA = fixture.GetPool("pool-a")
	poolA.Spec.ServiceSelector.MatchLabels = map[string]string{"color": "green"}
	fixture.UpsertPool(t, poolA)

	svcA = fixture.GetSvc("default", "service-a")
	if len(svcA.Status.LoadBalancer.Ingress) != 0 {
		t.Error("Expected service to receive exactly zero ingress IPs")
	}
}

func TestRangeFromPrefix(t *testing.T) {
	type test struct {
		name   string
		prefix string
		from   string
		to     string
	}

	tests := []test{
		{
			name:   "/24",
			prefix: "10.0.0.0/24",
			from:   "10.0.0.0",
			to:     "10.0.0.255",
		},
		{
			name:   "/25",
			prefix: "10.0.0.0/25",
			from:   "10.0.0.0",
			to:     "10.0.0.127",
		},
		{
			name:   "offset prefix",
			prefix: "10.0.0.12/24",
			from:   "10.0.0.0",
			to:     "10.0.0.255",
		},
		{
			name:   "ipv6",
			prefix: "::0000/112",
			from:   "::0000",
			to:     "::FFFF",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(tt *testing.T) {
			prefix, err := netip.ParsePrefix(test.prefix)
			if err != nil {
				t.Fatal(err)
			}

			expectedTo, err := netip.ParseAddr(test.to)
			if err != nil {
				tt.Fatal(err)
			}

			expectedFrom, err := netip.ParseAddr(test.from)
			if err != nil {
				tt.Fatal(err)
			}

			from, to := RangeFromPrefix(prefix)
			if to.Compare(expectedTo) != 0 {
				tt.Fatalf("expected '%s', got '%s'", expectedTo, to)
			}
			if from.Compare(expectedFrom) != 0 {
				tt.Fatalf("expected '%s', got '%s'", expectedFrom, from)
			}
		})
	}
}

// This test starts LBIPAM as part of a minimal hive to exercise the lifecycle logic.
// LBIPAM starts in a "dormant" state, and only wakes up when at least one pool exists.
// It can go back to sleep when that pool goes away and re-awaken.
// We want to test that this works correctly, and that we properly shutdown in any
// state.
func TestLBIPAMStartupRestartShutdown(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping test in short mode")
	}

	synctest.Test(t, func(t *testing.T) {
		var (
			fakeClientset *k8sFakeClient.FakeClientset
			counters      *testCounters
		)
		testHive := hive.New(
			// Cell under test
			Cell,

			// Dependencies
			k8sFakeClient.FakeClientCell(),
			cell.Provide(func() *option.DaemonConfig {
				return &option.DaemonConfig{}
			}),
			cell.Provide(func() config.BGPConfig {
				return config.BGPConfig{
					Enable: true,
				}
			}),
			cell.Provide(k8s.DefaultServiceWatchConfig),
			cell.Config(k8s.DefaultConfig),
			cell.Provide(
				k8s.ServiceResource,
				operator_k8s.LBIPPoolsResource,
			),

			// Expose cells for testing
			cell.Provide(func() *testCounters {
				return &testCounters{}
			}),
			cell.Invoke(func(
				tc *testCounters,
				cf *k8sFakeClient.FakeClientset,
			) {
				counters = tc
				fakeClientset = cf
			}),
		)

		tlog := hivetest.Logger(t)
		err := testHive.Start(tlog, t.Context())
		require.NoError(t, err)

		// Create a service which shouldn't be processed
		fakeK8s := fakeClientset.SlimFakeClientset.CoreV1()
		fakePools := fakeClientset.CiliumFakeClientset.CiliumV2().CiliumLoadBalancerIPPools()
		_, err = fakeK8s.Services("default").Create(t.Context(), &slim_core_v1.Service{
			ObjectMeta: slim_meta_v1.ObjectMeta{
				Name: "service-a",
			},
			Spec: slim_core_v1.ServiceSpec{
				Type: slim_core_v1.ServiceTypeLoadBalancer,
			},
		}, meta_v1.CreateOptions{})
		require.NoError(t, err)

		// We should be initializing
		require.EventuallyWithT(t, func(collect *assert.CollectT) {
			assert.Equal(collect, int64(1), counters.initializing.Load())
		}, 5*time.Second, 100*time.Millisecond)
		// But never finish initializing or processing any service events
		require.Never(t, func() bool {
			return counters.initialized.Load() != 0 || counters.serviceEvents.Load() != 0
		}, 3*time.Second, 100*time.Millisecond)

		// Create a pool, this should wake up LBIPAM
		_, err = fakePools.Create(t.Context(), &cilium_api_v2.CiliumLoadBalancerIPPool{
			ObjectMeta: meta_v1.ObjectMeta{
				Name: "pool-a",
			},
			Spec: cilium_api_v2.CiliumLoadBalancerIPPoolSpec{
				Blocks: []cilium_api_v2.CiliumLoadBalancerIPPoolIPBlock{
					{
						Cidr: "10.0.0.0/24",
					},
				},
			},
		}, meta_v1.CreateOptions{})
		require.NoError(t, err)

		require.EventuallyWithT(t, func(collect *assert.CollectT) {
			// We should now finish initializing
			assert.Equal(collect, int64(1), counters.initialized.Load())
			// Processed the pool event
			assert.GreaterOrEqual(collect, counters.poolEvents.Load(), int64(1))
			// And the service event
			assert.GreaterOrEqual(collect, counters.serviceEvents.Load(), int64(1))
		}, 5*time.Second, 100*time.Millisecond)

		svc1, err := fakeK8s.Services("default").Get(t.Context(), "service-a", meta_v1.GetOptions{})
		require.NoError(t, err)

		require.Len(t, svc1.Status.LoadBalancer.Ingress, 1)

		require.Equal(t, int64(0), counters.restarted.Load())

		// Now delete the pool, this should cause LBIPAM to go dormant
		err = fakePools.Delete(t.Context(), "pool-a", meta_v1.DeleteOptions{})
		require.NoError(t, err)

		require.EventuallyWithT(t, func(collect *assert.CollectT) {
			// Assert the IP has been removed from service-a
			svc1, err := fakeK8s.Services("default").Get(t.Context(), "service-a", meta_v1.GetOptions{})
			assert.NoError(collect, err)
			assert.Empty(collect, svc1.Status.LoadBalancer.Ingress)
			// Assert we restarted
			assert.Equal(collect, int64(1), counters.restarted.Load())
			// And are initialing again
			assert.Equal(collect, int64(2), counters.initializing.Load())
		}, 5*time.Second, 100*time.Millisecond)

		// But we do not initialize for a second time
		require.Never(t, func() bool {
			return counters.initialized.Load() > 1
		}, 3*time.Second, 100*time.Millisecond)

		curServiceEvents := counters.serviceEvents.Load()

		// Create a second service
		_, err = fakeK8s.Services("default").Create(t.Context(), &slim_core_v1.Service{
			ObjectMeta: slim_meta_v1.ObjectMeta{
				Name: "service-b",
			},
		}, meta_v1.CreateOptions{})
		require.NoError(t, err)

		// We should not process the new service
		require.Never(t, func() bool {
			return counters.serviceEvents.Load() > curServiceEvents
		}, 3*time.Second, 100*time.Millisecond)

		err = testHive.Stop(tlog, t.Context())
		require.NoError(t, err)

		// Assert we did not process any services during shutdown
		require.Never(t, func() bool {
			return counters.serviceEvents.Load() > curServiceEvents
		}, 3*time.Second, 100*time.Millisecond)
	})
}

func TestLBIPAMRestartOnFullPool(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping test in short mode")
	}

	var (
		fakeClientset *k8sFakeClient.FakeClientset
		counters      *testCounters
	)
	testHive := hive.New(
		// Cell under test
		Cell,

		// Dependencies
		k8sFakeClient.FakeClientCell(),
		cell.Provide(func() *option.DaemonConfig {
			return &option.DaemonConfig{}
		}),
		cell.Provide(func() config.BGPConfig {
			return config.BGPConfig{}
		}),
		cell.Config(k8s.DefaultConfig),
		cell.Provide(k8s.DefaultServiceWatchConfig),
		cell.Provide(
			k8s.ServiceResource,
			operator_k8s.LBIPPoolsResource,
		),

		// Expose cells for testing
		cell.Provide(func() *testCounters {
			return &testCounters{}
		}),
		cell.Invoke(func(
			tc *testCounters,
			cf *k8sFakeClient.FakeClientset,
			lb *LBIPAM,
		) {
			counters = tc
			fakeClientset = cf
		}),
	)

	tlog := hivetest.Logger(t)
	err := testHive.Start(tlog, t.Context())
	require.NoError(t, err)

	fakeK8s := fakeClientset.SlimFakeClientset.CoreV1()
	fakePools := fakeClientset.CiliumFakeClientset.CiliumV2().CiliumLoadBalancerIPPools()
	_, err = fakePools.Create(t.Context(), &cilium_api_v2.CiliumLoadBalancerIPPool{
		ObjectMeta: meta_v1.ObjectMeta{
			Name: "pool-a",
		},
		Spec: cilium_api_v2.CiliumLoadBalancerIPPoolSpec{
			Blocks: []cilium_api_v2.CiliumLoadBalancerIPPoolIPBlock{
				{
					Cidr: "10.0.0.0/29",
				},
			},
		},
	}, meta_v1.CreateOptions{})
	require.NoError(t, err)

	require.EventuallyWithT(t, func(collect *assert.CollectT) {
		// We should now finish initializing
		assert.Equal(collect, int64(1), counters.initialized.Load())
	}, 5*time.Second, 100*time.Millisecond)

	// Create N services
	N := 16
	for i := range N {
		_, err = fakeK8s.Services("default").Create(t.Context(), &slim_core_v1.Service{
			ObjectMeta: slim_meta_v1.ObjectMeta{
				Name: "service" + strconv.Itoa(i),
			},
			Spec: slim_core_v1.ServiceSpec{
				Type: slim_core_v1.ServiceTypeLoadBalancer,
			},
		}, meta_v1.CreateOptions{})
		require.NoError(t, err)
	}

	require.EventuallyWithT(t, func(collect *assert.CollectT) {
		// We should now finish initializing
		assert.Equal(collect, int64(1), counters.initialized.Load())
		// Processed the pool event
		assert.LessOrEqual(collect, int64(1), counters.poolEvents.Load())
		// And the service events (each service is process twice)
		assert.Equal(collect, int64(N*2), counters.serviceEvents.Load())
	}, 5*time.Second, 100*time.Millisecond)

	previousIPs := []string{}
	for i := range N {
		svc, err := fakeK8s.Services("default").Get(t.Context(), "service"+strconv.Itoa(i), meta_v1.GetOptions{})
		require.NoError(t, err)
		t.Log("service", i, "ingress", svc.Status.LoadBalancer.Ingress)
		if i < N/2 {
			// First N/2 services should get an IP
			require.Len(t, svc.Status.LoadBalancer.Ingress, 1)
			previousIPs = append(previousIPs, svc.Status.LoadBalancer.Ingress[0].IP)
		} else {
			// Last N/2 services should not get an IP, as the pool is full
			require.Empty(t, svc.Status.LoadBalancer.Ingress)
		}
	}
	require.Equal(t, int64(0), counters.restarted.Load())

	err = testHive.Stop(tlog, t.Context())
	require.NoError(t, err)
	// We only reuse the same clientset to retain state.
	testRestartedHive := hive.New(
		Cell,

		// Dependencies
		cell.Provide(func() k8sClient.Clientset {
			// We are reusing previous clientset!
			return fakeClientset
		}),
		cell.Provide(func() *option.DaemonConfig {
			return &option.DaemonConfig{}
		}),
		cell.Provide(func() config.BGPConfig {
			return config.BGPConfig{}
		}),
		cell.Config(k8s.DefaultConfig),
		cell.Provide(k8s.DefaultServiceWatchConfig),
		cell.Provide(
			k8s.ServiceResource,
			operator_k8s.LBIPPoolsResource,
		),

		// Expose cells for testing
		cell.Provide(func() *testCounters {
			return &testCounters{}
		}),
		cell.Invoke(func(
			tc *testCounters,
		) {
			counters = tc
		}),
	)
	err = testRestartedHive.Start(tlog, t.Context())
	require.NoError(t, err)

	require.EventuallyWithT(t, func(collect *assert.CollectT) {
		// We should now finish initializing
		assert.Equal(collect, int64(1), counters.initialized.Load())
		// And the service events
		assert.Equal(collect, int64(N), counters.serviceEvents.Load())
	}, 5*time.Second, 100*time.Millisecond)

	for i := range N {
		svc, err := fakeK8s.Services("default").Get(t.Context(), "service"+strconv.Itoa(i), meta_v1.GetOptions{})
		require.NoError(t, err)
		t.Log("service", i, "ingress", svc.Status.LoadBalancer.Ingress)
	}

	// The same services should still have IPs
	for i := range N {
		svc, err := fakeK8s.Services("default").Get(t.Context(), "service"+strconv.Itoa(i), meta_v1.GetOptions{})
		require.NoError(t, err)
		if i < N/2 {
			// First N/2 services should get an IP
			require.Len(t, svc.Status.LoadBalancer.Ingress, 1)
			require.Equal(t, previousIPs[i], svc.Status.LoadBalancer.Ingress[0].IP)
		} else {
			// Last N/2 services should not get an IP, as the pool is full
			require.Empty(t, svc.Status.LoadBalancer.Ingress)
		}
	}
}

func TestPoolShrink(t *testing.T) {
	// Pool with two blocks
	poolA := mkPool(poolAUID, "pool-a", []string{"10.0.10.0/24", "10.0.11.0/24"})
	fixture := mkTestFixture(t, true, true)
	fixture.UpsertPool(t, poolA)

	// Check initial state
	p := fixture.GetPool("pool-a")
	totalCount := getPoolStatusCount(p, ciliumPoolIPsTotalCondition)
	require.Equal(t, "512", totalCount, "IPsTotal should be 512 initially")
	availableCount := getPoolStatusCount(p, ciliumPoolIPsAvailableCondition)
	require.Equal(t, "512", availableCount, "IPsAvailable should be 512 initially")
	usedCount := getPoolStatusCount(p, ciliumPoolIPsUsedCondition)
	require.Equal(t, "0", usedCount, "IPsUsed should be 0 initially")

	// Create service to allocate one IP
	svcA := &slim_core_v1.Service{
		ObjectMeta: slim_meta_v1.ObjectMeta{
			Name:      "service-a",
			Namespace: "default",
			UID:       serviceAUID,
		},
		Spec: slim_core_v1.ServiceSpec{
			Type: slim_core_v1.ServiceTypeLoadBalancer,
			IPFamilies: []slim_core_v1.IPFamily{
				slim_core_v1.IPv4Protocol,
			},
		},
	}
	fixture.UpsertSvc(t, svcA)
	svcA = fixture.GetSvc("default", "service-a")
	require.Len(t, svcA.Status.LoadBalancer.Ingress, 1, "Expected service to receive exactly one ingress IP")

	p = fixture.GetPool("pool-a")
	require.Equal(t, "512", getPoolStatusCount(p, ciliumPoolIPsTotalCondition), "IPsTotal should be 512")
	require.Equal(t, "511", getPoolStatusCount(p, ciliumPoolIPsAvailableCondition), "IPsAvailable should be 511")
	require.Equal(t, "1", getPoolStatusCount(p, ciliumPoolIPsUsedCondition), "IPsUsed should be 1")

	svcIP, err := netip.ParseAddr(svcA.Status.LoadBalancer.Ingress[0].IP)
	require.NoError(t, err)
	blockToKeep := "10.0.10.0/24"
	if !netip.MustParsePrefix(blockToKeep).Contains(svcIP) {
		blockToKeep = "10.0.11.0/24"
	}

	poolA = fixture.GetPool("pool-a")
	poolA.Spec.Blocks = []cilium_api_v2.CiliumLoadBalancerIPPoolIPBlock{
		{Cidr: cilium_api_v2.IPv4orIPv6CIDR(blockToKeep)},
	}
	fixture.UpsertPool(t, poolA)

	p = fixture.GetPool("pool-a")
	require.Equal(t, "256", getPoolStatusCount(p, ciliumPoolIPsTotalCondition), "IPsTotal should be 256")
	require.Equal(t, "255", getPoolStatusCount(p, ciliumPoolIPsAvailableCondition), "IPsAvailable should be 255")
	require.Equal(t, "1", getPoolStatusCount(p, ciliumPoolIPsUsedCondition), "IPsUsed should be 1")
}

func getPoolStatusCount(pool *cilium_api_v2.CiliumLoadBalancerIPPool, condType string) string {
	for _, cond := range pool.Status.Conditions {
		if cond.Type == condType {
			return cond.Message
		}
	}
	return ""
}

func TestIntersects(t *testing.T) {
	type test struct {
		name       string
		from1, to1 string
		from2, to2 string
		expected   bool
	}
	tests := []test{
		{
			name:  "no overlap right",
			from1: "10.0.0.0", to1: "10.0.0.10",
			from2: "10.0.0.11", to2: "10.0.0.20",
			expected: false,
		},
		{
			name:  "right edge overlap",
			from1: "10.0.0.0", to1: "10.0.0.10",
			from2: "10.0.0.10", to2: "10.0.0.20",
			expected: true,
		},
		{
			name:  "right overlap",
			from1: "10.0.0.0", to1: "10.0.0.10",
			from2: "10.0.0.5", to2: "10.0.0.20",
			expected: true,
		},
		{
			name:  "full overlap",
			from1: "10.0.0.0", to1: "10.0.0.10",
			from2: "10.0.0.0", to2: "10.0.0.10",
			expected: true,
		},
		{
			name:  "left overlap",
			from1: "10.0.0.5", to1: "10.0.0.20",
			from2: "10.0.0.0", to2: "10.0.0.10",
			expected: true,
		},
		{
			name:  "left edge overlap",
			from1: "10.0.0.10", to1: "10.0.0.20",
			from2: "10.0.0.0", to2: "10.0.0.10",
			expected: true,
		},
		{
			name:  "no overlap left",
			from1: "10.0.0.11", to1: "10.0.0.20",
			from2: "10.0.0.0", to2: "10.0.0.10",
			expected: false,
		},
	}

	for _, subT := range tests {
		t.Run(subT.name, func(tt *testing.T) {
			from1 := netip.MustParseAddr(subT.from1)
			from2 := netip.MustParseAddr(subT.from2)
			to1 := netip.MustParseAddr(subT.to1)
			to2 := netip.MustParseAddr(subT.to2)

			got := intersect(from1, to1, from2, to2)
			if got != subT.expected {
				tt.Fatalf("%s, %s-%s / %s-%s, got: %v, expected %v", subT.name, from1, to1, from2, to2, got, subT.expected)
			}
		})
	}
}
