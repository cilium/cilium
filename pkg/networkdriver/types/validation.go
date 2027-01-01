// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package types

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"k8s.io/apimachinery/pkg/util/validation"

	"github.com/cilium/cilium/pkg/datapath/linux/sysctl"
)

var (
	errInvalidSysctlLeaf = errors.New("invalid sysctl leaf parameter")
	errEmptySysctlValue  = errors.New("sysctl value must not be empty")
)

func (d *DeviceConfig) Validate() error {
	if d == nil {
		return fmt.Errorf("device config is nil")
	}

	if err := ValidateInterfaceName(d.PodIfName); err != nil {
		return fmt.Errorf("invalid podIfName: %w", err)
	}

	if err := d.validateInterfaceSysctl(); err != nil {
		return fmt.Errorf("invalid sysctl config: %w", err)
	}

	if err := d.validateAddressAllocation(); err != nil {
		return fmt.Errorf("invalid address allocation: %w", err)
	}

	// An RX queue is leased to an interface that already exists in the pod, so there is no address
	// or route to configure for it.
	if d.RXQueue != nil && d.HasNetworkConfig() {
		return fmt.Errorf("networkConfig is not allowed with rxQueue")
	}

	// Empty pool name is allowed, otherwise validate as DNS1123 subdomain.
	if d.HasPool() {
		if errs := validation.IsDNS1123Subdomain(d.IPPool); len(errs) > 0 {
			return fmt.Errorf("invalid pool name: %v", strings.Join(errs, "; "))
		}
	}

	// Empty network config is allowed, otherwise validate as DNS1123 subdomain.
	if d.HasNetworkConfig() {
		if errs := validation.IsDNS1123Subdomain(d.NetworkConfig); len(errs) > 0 {
			return fmt.Errorf("invalid network config name: %v", strings.Join(errs, "; "))
		}
	}

	return nil
}

func (d *DeviceConfig) validateAddressAllocation() error {
	if d.HasPool() && (d.IPv4Addr.IsValid() || d.IPv6Addr.IsValid()) {
		// If we have the pool name we are in dynamic allocation mode so we mustn't have static IPs.
		return fmt.Errorf("static IPs are not allowed in dynamic allocation mode")
	}

	// If no pool is configured, we don't enforce constraints on IP addresses.
	// They could also be empty if the user intends to configure them manually,
	// but if they are present they should be valid.
	if d.IPv4Addr != (netip.Prefix{}) && !d.IPv4Addr.IsValid() {
		return fmt.Errorf("static IPv4 address is not valid")
	}

	if d.IPv6Addr != (netip.Prefix{}) && !d.IPv6Addr.IsValid() {
		return fmt.Errorf("static IPv6 address is not valid")
	}
	return nil
}

// validateInterfaceSysctl validates a device config's interface-scoped
// sysctl leaves at claim preparation time: pure, no I/O. Only the leaf
// (e.g. "arp_filter") is user-controlled; the net.<family>.conf.<interface>.
// prefix is added later, in buildSysctlSettings, once the allocated
// interface's final name is known.
func (cfg *DeviceConfig) validateInterfaceSysctl() error {
	if err := validateSysctlLeaves(cfg.InterfaceSysctlIPv4); err != nil {
		return fmt.Errorf("ipv4: %w", err)
	}
	if err := validateSysctlLeaves(cfg.InterfaceSysctlIPv6); err != nil {
		return fmt.Errorf("ipv6: %w", err)
	}
	return nil
}

func validateSysctlLeaves(leaves map[string]string) error {
	for leaf, val := range leaves {
		if err := sysctl.ValidateParameter(strings.Split(leaf, ".")); err != nil {
			return fmt.Errorf("%w: %q: %w", errInvalidSysctlLeaf, leaf, err)
		}
		if val == "" {
			return fmt.Errorf("%w: %q", errEmptySysctlValue, leaf)
		}
	}
	return nil
}

// ValidateInterfaceName validates an interface name according to Linux rules
func ValidateInterfaceName(name string) error {
	// Empty name is valid (means no custom rename)
	if name == "" {
		return nil
	}

	// Check length limit (Linux IFNAMSIZ - 1)
	if len(name) > MaxInterfaceNameLength {
		return fmt.Errorf(
			"interface name too long: %q (%d chars, max %d)",
			name, len(name), MaxInterfaceNameLength)
	}

	// Check for valid characters
	if !validIfNameRegex.MatchString(name) {
		return fmt.Errorf(
			"interface name contains invalid characters: %q (allowed: a-z A-Z 0-9 . _ -)",
			name)
	}

	// Check for reserved names
	if name == "lo" {
		return fmt.Errorf("interface name %q is reserved (loopback)", name)
	}

	if name == "." || name == ".." {
		return fmt.Errorf("interface name %q is reserved (relative path)", name)
	}

	if len(name) >= 7 && name[:7] == "cilium_" {
		return fmt.Errorf("interface name %q is reserved (cilium_ prefix)", name)
	}

	// do not clash with canonical sr-iov names
	if sriovCanonicalIfNameFormat.MatchString(name) {
		return fmt.Errorf(
			"possible name collision detected: interface name format of %q matches sr-iov device manager's", name,
		)
	}

	return nil
}
