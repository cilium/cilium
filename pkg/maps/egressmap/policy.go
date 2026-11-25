// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package egressmap

import (
	"fmt"
	"log/slog"
	"net/netip"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/hive/cell"
	"github.com/spf13/pflag"
	"golang.org/x/sys/unix"

	"github.com/cilium/cilium/pkg/bpf"
	mapregistry "github.com/cilium/cilium/pkg/maps/registry"
	"github.com/cilium/cilium/pkg/metrics"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/types"
)

const (
	PolicyMapName4V2 = "cilium_egress_gw_policy_v4_v2"
	PolicyMapName6   = "cilium_egress_gw_policy_v6"
	// PolicyStaticPrefixBits4 represents the size in bits of the static
	// prefix part of an egress policy key (i.e. the source IP).
	PolicyStaticPrefixBits4 = uint32(unsafe.Sizeof(types.IPv4{}) * 8)
	PolicyStaticPrefixBits6 = uint32(unsafe.Sizeof(types.IPv6{}) * 8)
)

// EgressPolicyKey4 is the key of an egress policy map.
type EgressPolicyKey4 struct {
	// PrefixLen is full 32 bits of SourceIP + DestCIDR's mask bits
	PrefixLen uint32 `align:"lpm_key"`

	SourceIP types.IPv4 `align:"saddr"`
	DestCIDR types.IPv4 `align:"daddr"`
}

// EgressPolicyFlags represents flags attached to an egress policy map entry.
type EgressPolicyFlags uint32

const (
	// FlagIPv6Gateway is set when GatewayIP holds an IPv6 address.
	FlagIPv6Gateway EgressPolicyFlags = 1 << iota
)

type EgressPolicyVal4V2 struct {
	EgressIP types.IPv4 `align:"egress_ip"`
	// Represents both IPv6 and IPv4 (in the first four bytes)
	GatewayIP     types.IPv6        `align:"gateway_ip"`
	EgressIfindex uint32            `align:"egress_ifindex"`
	Flags         EgressPolicyFlags `align:"flags"`
}

// EgressPolicyKey6 is the key of an egress policy map.
type EgressPolicyKey6 struct {
	// PrefixLen is full 32 bits of SourceIP + DestCIDR's mask bits
	PrefixLen uint32 `align:"lpm_key"`

	SourceIP types.IPv6 `align:"saddr"`
	DestCIDR types.IPv6 `align:"daddr"`
}

// EgressPolicyVal6 is the value of an egress policy map.
type EgressPolicyVal6 struct {
	EgressIP types.IPv6 `align:"egress_ip"`
	// Represents both IPv6 and IPv4 (in the first four bytes)
	GatewayIP     types.IPv6        `align:"gateway_ip"`
	EgressIfindex uint32            `align:"egress_ifindex"`
	Flags         EgressPolicyFlags `align:"flags"`
}

type PolicyKey interface {
	GetSourceIP() netip.Addr
	GetDestCIDR() netip.Prefix
}

type PolicyMap interface {
	Update(sourceIP netip.Addr, destCIDR netip.Prefix, egressIP netip.Addr, gatewayIP netip.Addr, egressIfindex uint32) error
	Delete(sourceIP netip.Addr, destCIDR netip.Prefix) error
}

type PolicyConfig struct {
	// EgressGatewayPolicyMapMax is the maximum number of entries
	// allowed in the BPF egress gateway policy map.
	EgressGatewayPolicyMapMax int
}

var DefaultPolicyConfig = PolicyConfig{
	EgressGatewayPolicyMapMax: 1 << 14,
}

func (def PolicyConfig) Flags(flags *pflag.FlagSet) {
	flags.Int("egress-gateway-policy-map-max", def.EgressGatewayPolicyMapMax, "Maximum number of entries in egress gateway policy map")
}

// PolicyMap4V2 is used to communicate ipv4 EGW policies to the datapath.
type PolicyMap4V2 interface {
	Lookup(sourceIP netip.Addr, destCIDR netip.Prefix) (*EgressPolicyVal4V2, error)
	Update(sourceIP netip.Addr, destCIDR netip.Prefix, egressIP netip.Addr, gatewayIP netip.Addr, egressIfindex uint32) error
	Delete(sourceIP netip.Addr, destCIDR netip.Prefix) error
	IterateWithCallback(EgressPolicyIterateCallbackV2) error
}

// PolicyMap6 is used to communicate ipv6 EGW policies to the datapath.
type PolicyMap6 interface {
	Lookup(sourceIP netip.Addr, destCIDR netip.Prefix) (*EgressPolicyVal6, error)
	Update(sourceIP netip.Addr, destCIDR netip.Prefix, egressIP netip.Addr, gatewayIP netip.Addr, egressIfindex uint32) error
	Delete(sourceIP netip.Addr, destCIDR netip.Prefix) error
	IterateWithCallback(EgressPolicyIterateCallback6) error
}

// policyMap is the internal representation of an egress policy map.
type policyMap4V2 struct {
	m *bpf.Map
}

type policyMap6 struct {
	m *bpf.Map
}

type createPolicyMapsParams struct {
	cell.In

	Lifecycle cell.Lifecycle
	*option.DaemonConfig
	PolicyConfig
	MapRegistry     *mapregistry.MapRegistry
	MetricsRegistry *metrics.Registry
}

func createPolicyMaps(in createPolicyMapsParams) (out struct {
	cell.Out

	IPv4MapV2 bpf.MapOut[PolicyMap4V2]
	IPv6Map   bpf.MapOut[PolicyMap6]
}) {
	if !in.EnableEgressGateway {
		return
	}

	if in.EnableIPv4 {
		m := createPolicyMap4V2(in.Lifecycle, in.MapRegistry, in.MetricsRegistry, ebpf.PinByName)
		out.IPv4MapV2 = bpf.NewMapOut(PolicyMap4V2(m))
	}

	if in.EnableIPv6 {
		m := createPolicyMap6(in.Lifecycle, in.MapRegistry, in.MetricsRegistry, ebpf.PinByName)
		out.IPv6Map = bpf.NewMapOut(PolicyMap6(m))
	}

	return
}

func configurePolicyMaps(reg *mapregistry.MapRegistry, cfg PolicyConfig) error {
	flags := bpf.GetMapMemoryFlags(ebpf.LPMTrie) | unix.BPF_F_RDONLY_PROG
	maxEntries := uint32(cfg.EgressGatewayPolicyMapMax)
	if err := configurePolicyMap(reg, PolicyMapName4V2, flags, maxEntries); err != nil {
		return err
	}
	if err := configurePolicyMap(reg, PolicyMapName6, flags, maxEntries); err != nil {
		return err
	}
	return nil
}

func configurePolicyMap(reg *mapregistry.MapRegistry, mapName string, flags,
	maxEntries uint32) error {
	if err := reg.Modify(mapName, func(patch *mapregistry.MapSpecPatch) {
		patch.Flags = flags
		patch.MaxEntries = maxEntries
	}); err != nil {
		return fmt.Errorf("error setting %s map flags and max entries: %w", mapName, err)
	}
	return nil
}

// CreatePrivatePolicyMap4V2 creates an unpinned IPv4 policy map.
//
// Useful for testing.
func CreatePrivatePolicyMap4V2(lc cell.Lifecycle, mapRegistry *mapregistry.MapRegistry,
	metricsRegistry *metrics.Registry) PolicyMap4V2 {
	return createPolicyMap4V2(lc, mapRegistry, metricsRegistry, ebpf.PinNone)
}

// CreatePrivatePolicyMap6 creates an unpinned IPv6 policy map.
//
// Useful for testing.
func CreatePrivatePolicyMap6(lc cell.Lifecycle, mapRegistry *mapregistry.MapRegistry,
	metricsRegistry *metrics.Registry) PolicyMap6 {
	return createPolicyMap6(lc, mapRegistry, metricsRegistry, ebpf.PinNone)
}

func createPolicyMap4V2(lc cell.Lifecycle, mapRegistry *mapregistry.MapRegistry,
	metricsRegistry *metrics.Registry, pinning ebpf.PinType) *policyMap4V2 {
	ipv4PolicyMap := &policyMap4V2{}

	lc.Append(cell.Hook{
		OnStart: func(cell.HookContext) error {
			var err error
			if ipv4PolicyMap.m, err = bpf.NewMapFromRegistry(mapRegistry, PolicyMapName4V2,
				&EgressPolicyKey4{}, &EgressPolicyVal4V2{}); err != nil {
				return fmt.Errorf("pull %s map from registry: %w", PolicyMapName4V2, err)
			}
			ipv4PolicyMap.m.WithPressureMetric(metricsRegistry)
			switch pinning {
			case ebpf.PinNone:
				return ipv4PolicyMap.m.CreateUnpinned()
			case ebpf.PinByName:
				return ipv4PolicyMap.m.OpenOrCreate()
			}
			return fmt.Errorf("received unexpected pin type: %d", pinning)
		},
		OnStop: func(cell.HookContext) error {
			if err := ipv4PolicyMap.m.Close(); err != nil {
				return fmt.Errorf("close %s map: %w", PolicyMapName4V2, err)
			}
			return nil
		},
	})

	return ipv4PolicyMap
}

func createPolicyMap6(lc cell.Lifecycle, mapRegistry *mapregistry.MapRegistry,
	registry *metrics.Registry, pinning ebpf.PinType) *policyMap6 {
	ipv6PolicyMap := &policyMap6{}

	lc.Append(cell.Hook{
		OnStart: func(cell.HookContext) error {
			var err error
			if ipv6PolicyMap.m, err = bpf.NewMapFromRegistry(mapRegistry, PolicyMapName6,
				&EgressPolicyKey6{}, &EgressPolicyVal6{}); err != nil {
				return fmt.Errorf("pull %s map from registry: %w", PolicyMapName6, err)
			}
			ipv6PolicyMap.m.WithPressureMetric(registry)
			switch pinning {
			case ebpf.PinNone:
				return ipv6PolicyMap.m.CreateUnpinned()
			case ebpf.PinByName:
				return ipv6PolicyMap.m.OpenOrCreate()
			}
			return fmt.Errorf("received unexpected pin type: %d", pinning)
		},
		OnStop: func(cell.HookContext) error {
			if err := ipv6PolicyMap.m.Close(); err != nil {
				return fmt.Errorf("close %s map: %w", PolicyMapName6, err)
			}
			return nil
		},
	})

	return ipv6PolicyMap
}

// OpenPinnedPolicyMap4V2 opens an existing pinned IPv4 policy map.
func OpenPinnedPolicyMap4V2(logger *slog.Logger) (PolicyMap4V2, error) {
	m, err := bpf.OpenMap(bpf.MapPath(logger, PolicyMapName4V2), &EgressPolicyKey4{}, &EgressPolicyVal4V2{})
	if err != nil {
		return nil, err
	}

	return &policyMap4V2{m}, nil
}

// OpenPinnedPolicyMap6 opens an existing pinned IPv6 policy map.
func OpenPinnedPolicyMap6(logger *slog.Logger) (PolicyMap6, error) {
	m, err := bpf.OpenMap(bpf.MapPath(logger, PolicyMapName6), &EgressPolicyKey6{}, &EgressPolicyVal6{})
	if err != nil {
		return nil, err
	}

	return &policyMap6{m}, nil
}

// NewEgressPolicyKey4 returns a new EgressPolicyKey4 object representing the
// (source IP, destination CIDR) tuple.
func NewEgressPolicyKey4(sourceIP netip.Addr, destPrefix netip.Prefix) EgressPolicyKey4 {
	key := EgressPolicyKey4{}

	ones := destPrefix.Bits()
	key.SourceIP.FromAddr(sourceIP)
	key.DestCIDR.FromAddr(destPrefix.Addr())
	key.PrefixLen = PolicyStaticPrefixBits4 + uint32(ones)

	return key
}

func setGatewayAddr(dst *types.IPv6, flags *EgressPolicyFlags, gatewayIP netip.Addr) {
	gatewayIP = gatewayIP.Unmap()
	if !gatewayIP.IsValid() {
		return
	}
	copy(dst[:], gatewayIP.AsSlice())
	if gatewayIP.Is6() {
		*flags |= FlagIPv6Gateway
	}
}

func getGatewayAddr(src types.IPv6, flags EgressPolicyFlags) netip.Addr {
	if flags&FlagIPv6Gateway == 0 {
		return netip.AddrFrom4([4]byte(src[:4]))
	}
	return netip.AddrFrom16(src)
}

// NewEgressPolicyVal4V2 returns a new EgressPolicyVal4 object representing for the given egress IP
// and gateway IPs
func NewEgressPolicyVal4V2(egressIP, gatewayIP netip.Addr, egressIfindex uint32) EgressPolicyVal4V2 {
	val := EgressPolicyVal4V2{}

	val.EgressIP.FromAddr(egressIP)
	setGatewayAddr(&val.GatewayIP, &val.Flags, gatewayIP)
	val.EgressIfindex = egressIfindex

	return val
}

// String returns the string representation of an egress policy key.
func (k *EgressPolicyKey4) String() string {
	return fmt.Sprintf("%s %s/%d", k.SourceIP, k.DestCIDR, k.PrefixLen-PolicyStaticPrefixBits4)
}

// New returns an egress policy key
func (k *EgressPolicyKey4) New() bpf.MapKey { return &EgressPolicyKey4{} }

// Match returns true if the sourceIP and destCIDR parameters match the egress
// policy key.
func (k *EgressPolicyKey4) Match(sourceIP netip.Addr, destCIDR netip.Prefix) bool {
	return k.GetSourceIP() == sourceIP &&
		k.GetDestCIDR() == destCIDR
}

// GetSourceIP returns the egress policy key's source IP.
func (k *EgressPolicyKey4) GetSourceIP() netip.Addr {
	return k.SourceIP.Addr()
}

// GetDestCIDR returns the egress policy key's destination CIDR.
func (k *EgressPolicyKey4) GetDestCIDR() netip.Prefix {
	return netip.PrefixFrom(k.DestCIDR.Addr(), int(k.PrefixLen-PolicyStaticPrefixBits4))
}

// New returns an egress policy value
func (v *EgressPolicyVal4V2) New() bpf.MapValue { return &EgressPolicyVal4V2{} }

// Match returns true if the egressIP and gatewayIP parameters match the egress
// policy value.
func (v *EgressPolicyVal4V2) Match(egressIP, gatewayIP netip.Addr, egressIfindex uint32) bool {
	return v.GetEgressAddr() == egressIP &&
		v.GetGatewayAddr() == gatewayIP &&
		v.EgressIfindex == egressIfindex
}

// GetEgressAddr returns the egress policy value's egress IP.
func (v *EgressPolicyVal4V2) GetEgressAddr() netip.Addr {
	return v.EgressIP.Addr()
}

// GetGatewayAddr returns the egress policy value's gateway IP.
func (v *EgressPolicyVal4V2) GetGatewayAddr() netip.Addr {
	return getGatewayAddr(v.GatewayIP, v.Flags)
}

// String returns the string representation of an egress policy value.
func (v *EgressPolicyVal4V2) String() string {
	return fmt.Sprintf("%s %s %d", v.GetGatewayAddr(), v.GetEgressAddr(), v.EgressIfindex)
}

// Lookup returns the egress policy object associated with the provided (source
// IP, destination CIDR) tuple.
func (m *policyMap4V2) Lookup(sourceIP netip.Addr, destCIDR netip.Prefix) (*EgressPolicyVal4V2, error) {
	key := NewEgressPolicyKey4(sourceIP, destCIDR)
	val, err := m.m.Lookup(&key)
	if err != nil {
		return nil, err
	}

	return val.(*EgressPolicyVal4V2), err
}

// Update updates the (sourceIP, destCIDR) egress policy entry with the provided
// egress and gateway IPs.
func (m *policyMap4V2) Update(sourceIP netip.Addr, destCIDR netip.Prefix, egressIP, gatewayIP netip.Addr, egressIfindex uint32) error {
	key := NewEgressPolicyKey4(sourceIP, destCIDR)
	val := NewEgressPolicyVal4V2(egressIP, gatewayIP, egressIfindex)

	return m.m.Update(&key, &val)
}

// Delete deletes the (sourceIP, destCIDR) egress policy entry.
func (m *policyMap4V2) Delete(sourceIP netip.Addr, destCIDR netip.Prefix) error {
	key := NewEgressPolicyKey4(sourceIP, destCIDR)

	return m.m.Delete(&key)
}

// EgressPolicyIterateCallbackV2 represents the signature of the callback function expected by the
// IterateWithCallback method, which in turn is used to iterate all the keys/values of an egress
// policy map.
type EgressPolicyIterateCallbackV2 func(*EgressPolicyKey4, *EgressPolicyVal4V2)

// IterateWithCallback iterates through all the keys/values of an egress policy
// map, passing each key/value pair to the cb callback.
func (m *policyMap4V2) IterateWithCallback(cb EgressPolicyIterateCallbackV2) error {
	return m.m.DumpWithCallback(func(k bpf.MapKey, v bpf.MapValue) {
		key := k.(*EgressPolicyKey4)
		value := v.(*EgressPolicyVal4V2)

		cb(key, value)
	})
}

// NewEgressPolicyKey6 returns a new EgressPolicyKey6 object representing the
// (source IP, destination CIDR) tuple.
func NewEgressPolicyKey6(sourceIP netip.Addr, destPrefix netip.Prefix) EgressPolicyKey6 {
	key := EgressPolicyKey6{}

	ones := destPrefix.Bits()
	key.SourceIP.FromAddr(sourceIP)
	key.DestCIDR.FromAddr(destPrefix.Addr())
	key.PrefixLen = PolicyStaticPrefixBits6 + uint32(ones)

	return key
}

// NewEgressPolicyVal6 returns a new EgressPolicyVal6 object representing for
// the given egress IP and gateway IPs
func NewEgressPolicyVal6(egressIP, gatewayIP netip.Addr, egressIfindex uint32) EgressPolicyVal6 {
	val := EgressPolicyVal6{}

	val.EgressIP.FromAddr(egressIP)
	setGatewayAddr(&val.GatewayIP, &val.Flags, gatewayIP)
	val.EgressIfindex = egressIfindex

	return val
}

// String returns the string representation of an egress policy key.
func (k *EgressPolicyKey6) String() string {
	return fmt.Sprintf("%s %s/%d", k.SourceIP, k.DestCIDR, k.PrefixLen-PolicyStaticPrefixBits6)
}

// New returns an egress policy key
func (k *EgressPolicyKey6) New() bpf.MapKey { return &EgressPolicyKey6{} }

// Match returns true if the sourceIP and destCIDR parameters match the egress
// policy key.
func (k *EgressPolicyKey6) Match(sourceIP netip.Addr, destCIDR netip.Prefix) bool {
	return k.GetSourceIP() == sourceIP &&
		k.GetDestCIDR() == destCIDR
}

// GetSourceIP returns the egress policy key's source IP.
func (k *EgressPolicyKey6) GetSourceIP() netip.Addr {
	return k.SourceIP.Addr()
}

// GetDestCIDR returns the egress policy key's destination CIDR.
func (k *EgressPolicyKey6) GetDestCIDR() netip.Prefix {
	return netip.PrefixFrom(k.DestCIDR.Addr(), int(k.PrefixLen-PolicyStaticPrefixBits6))
}

// New returns an egress policy value
func (v *EgressPolicyVal6) New() bpf.MapValue { return &EgressPolicyVal6{} }

// Match returns true if the egressIP and gatewayIP parameters match the egress
// policy value.
func (v *EgressPolicyVal6) Match(egressIP, gatewayIP netip.Addr, egressIfindex uint32) bool {
	return v.GetEgressAddr() == egressIP &&
		v.GetGatewayAddr() == gatewayIP &&
		v.EgressIfindex == egressIfindex
}

// GetEgressAddr returns the egress policy value's egress IP.
func (v *EgressPolicyVal6) GetEgressAddr() netip.Addr {
	return v.EgressIP.Addr()
}

// GetGatewayAddr returns the egress policy value's gateway IP.
func (v *EgressPolicyVal6) GetGatewayAddr() netip.Addr {
	return getGatewayAddr(v.GatewayIP, v.Flags)
}

// String returns the string representation of an egress policy value.
func (v *EgressPolicyVal6) String() string {
	return fmt.Sprintf("%s %s %d", v.GetGatewayAddr(), v.GetEgressAddr(), v.EgressIfindex)
}

// Lookup returns the egress policy object associated with the provided (source
// IP, destination CIDR) tuple.
func (m *policyMap6) Lookup(sourceIP netip.Addr, destCIDR netip.Prefix) (*EgressPolicyVal6, error) {
	key := NewEgressPolicyKey6(sourceIP, destCIDR)
	val, err := m.m.Lookup(&key)
	if err != nil {
		return nil, err
	}

	return val.(*EgressPolicyVal6), err
}

// Update updates the (sourceIP, destCIDR) egress policy entry with the provided
// egress and gateway IPs.
func (m *policyMap6) Update(sourceIP netip.Addr, destCIDR netip.Prefix, egressIP, gatewayIP netip.Addr, egressIfindex uint32) error {
	key := NewEgressPolicyKey6(sourceIP, destCIDR)
	val := NewEgressPolicyVal6(egressIP, gatewayIP, egressIfindex)

	return m.m.Update(&key, &val)
}

// Delete deletes the (sourceIP, destCIDR) egress policy entry.
func (m *policyMap6) Delete(sourceIP netip.Addr, destCIDR netip.Prefix) error {
	key := NewEgressPolicyKey6(sourceIP, destCIDR)

	return m.m.Delete(&key)
}

// EgressPolicyIterateCallback6 represents the signature of the callback function
// expected by the IterateWithCallback method, which in turn is used to iterate
// all the keys/values of an egress policy map.
type EgressPolicyIterateCallback6 func(*EgressPolicyKey6, *EgressPolicyVal6)

// IterateWithCallback iterates through all the keys/values of an egress policy
// map, passing each key/value pair to the cb callback.
func (m *policyMap6) IterateWithCallback(cb EgressPolicyIterateCallback6) error {
	return m.m.DumpWithCallback(func(k bpf.MapKey, v bpf.MapValue) {
		key := k.(*EgressPolicyKey6)
		value := v.(*EgressPolicyVal6)

		cb(key, value)
	})
}
