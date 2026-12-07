// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package option

import (
	"bytes"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/hive/hivetest"
	"github.com/google/go-cmp/cmp"
	flag "github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cilium/cilium/pkg/defaults"
	ipamOption "github.com/cilium/cilium/pkg/ipam/option"
	"github.com/cilium/cilium/pkg/util"
)

func TestValidateIPv6ClusterAllocCIDR(t *testing.T) {
	valid1 := &DaemonConfig{
		IPv6ClusterAllocCIDR: "fdfd::/64",
	}

	require.NoError(t, valid1.validateIPv6ClusterAllocCIDR())
	require.Equal(t, "fdfd::", valid1.IPv6ClusterAllocCIDRBase)

	valid2 := &DaemonConfig{
		IPv6ClusterAllocCIDR: "fdfd:fdfd:fdfd:fdfd:aaaa::/64",
	}
	require.NoError(t, valid2.validateIPv6ClusterAllocCIDR())
	require.Equal(t, "fdfd:fdfd:fdfd:fdfd::", valid2.IPv6ClusterAllocCIDRBase)

	invalid1 := &DaemonConfig{
		IPv6ClusterAllocCIDR: "foo",
	}
	require.Error(t, invalid1.validateIPv6ClusterAllocCIDR())

	invalid2 := &DaemonConfig{
		IPv6ClusterAllocCIDR: "fdfd",
	}
	require.Error(t, invalid2.validateIPv6ClusterAllocCIDR())

	invalid3 := &DaemonConfig{
		IPv6ClusterAllocCIDR: "fdfd::/32",
	}
	require.Error(t, invalid3.validateIPv6ClusterAllocCIDR())

	invalid4 := &DaemonConfig{}
	require.Error(t, invalid4.validateIPv6ClusterAllocCIDR())
}

func TestValidateVTEP(t *testing.T) {
	tests := []struct {
		name       string
		mask       string
		wantErr    bool
		wantErrMsg string
	}{
		{
			name: "valid IPv4 mask",
			mask: "255.255.255.0",
		},
		{
			name:       "IPv6 mask",
			mask:       "fd00::1",
			wantErr:    true,
			wantErrMsg: "must be an IPv4 address",
		},
		{
			name:       "4-in-6 mapped mask",
			mask:       "::ffff:192.0.2.1",
			wantErr:    true,
			wantErrMsg: "must be an IPv4 address",
		},
		{
			name:    "invalid mask",
			mask:    "foo",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &DaemonConfig{}
			vp := viper.New()
			vp.Set(VtepMask, tt.mask)

			err := c.validateVTEP(vp)
			if tt.wantErr {
				require.Error(t, err)
				if tt.wantErrMsg != "" {
					require.ErrorContains(t, err, tt.wantErrMsg)
				}
				return
			}
			require.NoError(t, err)
			require.Equal(t, netip.MustParseAddr(tt.mask), c.VtepCidrMask)
		})
	}
}

func TestGetEnvName(t *testing.T) {
	type args struct {
		option string
	}
	tests := []struct {
		name string
		args args
		want string
	}{
		{
			name: "Normal option",
			args: args{
				option: "foo",
			},
			want: "CILIUM_FOO",
		},
		{
			name: "Capital option",
			args: args{
				option: "FOO",
			},
			want: "CILIUM_FOO",
		},
		{
			name: "with numbers",
			args: args{
				option: "2222",
			},
			want: "CILIUM_2222",
		},
		{
			name: "mix numbers small letters",
			args: args{
				option: "22ada22",
			},
			want: "CILIUM_22ADA22",
		},
		{
			name: "mix numbers small letters and dashes",
			args: args{
				option: "22ada2------2",
			},
			want: "CILIUM_22ADA2______2",
		},
		{
			name: "normal option",
			args: args{
				option: "conntrack-garbage-collector-interval",
			},
			want: "CILIUM_CONNTRACK_GARBAGE_COLLECTOR_INTERVAL",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := getEnvName(tt.args.option); got != tt.want {
				t.Errorf("getEnvName() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestReadDirConfig(t *testing.T) {
	vp := viper.New()
	var dirName string
	type args struct {
		dirName string
	}
	type want struct {
		allSettings map[string]any
		err         error
	}
	tests := []struct {
		name        string
		setupArgs   func() args
		setupWant   func() want
		preTestRun  func()
		postTestRun func()
	}{
		{
			name: "empty configuration",
			preTestRun: func() {
				dirName = t.TempDir()

				fs := flag.NewFlagSet("empty configuration", flag.ContinueOnError)
				vp.BindPFlags(fs)
			},
			setupArgs: func() args {
				return args{
					dirName: dirName,
				}
			},
			setupWant: func() want {
				return want{
					allSettings: map[string]any{},
					err:         nil,
				}
			},
			postTestRun: func() {
				os.RemoveAll(dirName)
			},
		},
		{
			name: "single file configuration",
			preTestRun: func() {
				dirName = t.TempDir()

				fullPath := filepath.Join(dirName, "test")
				err := os.WriteFile(fullPath, []byte(`"1"
`), os.FileMode(0644))
				require.NoError(t, err)
				fs := flag.NewFlagSet("single file configuration", flag.ContinueOnError)
				fs.String("test", "", "")
				BindEnv(vp, "test")
				vp.BindPFlags(fs)

				fmt.Println(fullPath)
			},
			setupArgs: func() args {
				return args{
					dirName: dirName,
				}
			},
			setupWant: func() want {
				return want{
					allSettings: map[string]any{"test": `"1"`},
					err:         nil,
				}
			},
			postTestRun: func() {
				os.RemoveAll(dirName)
			},
		},
	}
	for _, tt := range tests {
		logger := hivetest.Logger(t)
		tt.preTestRun()
		args := tt.setupArgs()
		want := tt.setupWant()
		m, err := ReadDirConfig(logger, args.dirName)
		require.Equal(t, want.err, err, "Test Name: %s", tt.name)
		err = MergeConfig(vp, m)
		require.NoError(t, err)
		assert.Equal(t, want.allSettings, vp.AllSettings(), "Test Name: %s", tt.name)
		tt.postTestRun()
	}
}

func TestBindEnv(t *testing.T) {
	vp := viper.New()
	optName1 := "foo-bar"
	os.Setenv("LEGACY_FOO_BAR", "legacy")
	os.Setenv(getEnvName(optName1), "new")
	BindEnvWithLegacyEnvFallback(vp, optName1, "LEGACY_FOO_BAR")
	require.Equal(t, "new", vp.GetString(optName1))

	optName2 := "bar-foo"
	BindEnvWithLegacyEnvFallback(vp, optName2, "LEGACY_FOO_BAR")
	require.Equal(t, "legacy", vp.GetString(optName2))
}

func TestEnabledFunctions(t *testing.T) {
	d := &DaemonConfig{}
	assert.False(t, d.IPv4Enabled())
	assert.False(t, d.IPv6Enabled())
	assert.False(t, d.SCTPEnabled())
	d = &DaemonConfig{
		EnableIPv4: true,
	}
	assert.True(t, d.IPv4Enabled())
	assert.False(t, d.IPv6Enabled())
	assert.False(t, d.SCTPEnabled())
	d = &DaemonConfig{
		EnableIPv6: true,
	}
	assert.False(t, d.IPv4Enabled())
	assert.True(t, d.IPv6Enabled())
	assert.False(t, d.SCTPEnabled())
	d = &DaemonConfig{
		EnableSCTP: true,
	}
	assert.False(t, d.IPv4Enabled())
	assert.False(t, d.IPv6Enabled())
	assert.True(t, d.SCTPEnabled())
	d = &DaemonConfig{}
	require.Empty(t, d.IPAMMode())
	d = &DaemonConfig{
		IPAM: ipamOption.IPAMENI,
	}
	require.Equal(t, ipamOption.IPAMENI, d.IPAMMode())
}

func TestPopulateEncryptionStrictEgressConfig(t *testing.T) {
	pfx := netip.MustParsePrefix
	tests := []struct {
		name         string
		enabled      bool
		ipv4Disabled bool
		ipv6Disabled bool
		cidrs        any
		legacyCIDR   string
		want         []netip.Prefix
		wantErr      string
		// Address families warned about for lacking a CIDR.
		wantWarn []string
	}{
		{
			name:  "disabled ignores CIDRs",
			cidrs: []string{"not-a-prefix"},
		},
		{
			name:       "legacy flag only",
			enabled:    true,
			legacyCIDR: "10.0.0.0/24",
			want:       []netip.Prefix{pfx("10.0.0.0/24")},
			wantWarn:   []string{"IPv6"},
		},
		{
			name:       "masked, merged with legacy flag and deduplicated",
			enabled:    true,
			cidrs:      []string{"10.0.0.42/24", "10.0.1.0/24"},
			legacyCIDR: "10.0.1.1/24",
			want:       []netip.Prefix{pfx("10.0.0.0/24"), pfx("10.0.1.0/24")},
			wantWarn:   []string{"IPv6"},
		},
		{
			name:     "comma-separated ConfigMap value",
			enabled:  true,
			cidrs:    "10.0.0.0/24, 10.0.1.0/24",
			want:     []netip.Prefix{pfx("10.0.0.0/24"), pfx("10.0.1.0/24")},
			wantWarn: []string{"IPv6"},
		},
		{
			name:    "invalid prefix",
			enabled: true,
			cidrs:   []string{"not-a-prefix"},
			wantErr: "cannot parse CIDR",
		},
		{
			name:    "both address families",
			enabled: true,
			cidrs:   []string{"10.0.0.0/24", "2001:db8::1/64"},
			want:    []netip.Prefix{pfx("10.0.0.0/24"), pfx("2001:db8::/64")},
		},
		{
			name:     "IPv6 CIDR only",
			enabled:  true,
			cidrs:    []string{"2001:db8::/64"},
			want:     []netip.Prefix{pfx("2001:db8::/64")},
			wantWarn: []string{"IPv4"},
		},
		{
			name:         "IPv6-only cluster",
			enabled:      true,
			ipv4Disabled: true,
			cidrs:        []string{"2001:db8::/64"},
			want:         []netip.Prefix{pfx("2001:db8::/64")},
		},
		{
			name:         "IPv4 CIDR with IPv4 disabled",
			enabled:      true,
			ipv4Disabled: true,
			cidrs:        []string{"10.0.0.0/24", "2001:db8::/64"},
			wantErr:      "requires --" + EnableIPv4Name,
		},
		{
			name:         "IPv6 CIDR with IPv6 disabled",
			enabled:      true,
			ipv6Disabled: true,
			cidrs:        []string{"10.0.0.0/24", "2001:db8::/64"},
			wantErr:      "requires --" + EnableIPv6Name,
		},
		{
			name:    "enabled without CIDRs",
			enabled: true,
			wantErr: "requires at least one CIDR",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			vp := viper.New()
			vp.Set(EnableEncryptionStrictModeEgress, tt.enabled)
			if tt.cidrs != nil {
				vp.Set(EncryptionStrictEgressCIDRs, tt.cidrs)
			}
			if tt.legacyCIDR != "" {
				vp.Set(EncryptionStrictEgressCIDR, tt.legacyCIDR)
			}

			var logs bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logs, nil))
			cfg := &DaemonConfig{EnableIPv4: !tt.ipv4Disabled, EnableIPv6: !tt.ipv6Disabled}
			err := cfg.populateEncryptionStrictEgressConfig(logger, vp)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}

			require.NoError(t, err)
			assert.Equal(t, tt.enabled, cfg.EnableEncryptionStrictModeEgress)
			assert.Equal(t, tt.want, cfg.EncryptionStrictEgressCIDRs)
			for _, family := range []string{"IPv4", "IPv6"} {
				assert.Equal(t, slices.Contains(tt.wantWarn, family),
					strings.Contains(logs.String(), "no "+family+" CIDR"),
					"warning about missing %s CIDR, logs: %s", family, logs.String())
			}
		})
	}
}

func TestRoutingModeHelpers(t *testing.T) {
	tests := []struct {
		name           string
		routingMode    string
		expectedTunnel bool
		expectedNative bool
	}{
		{
			name:           "native mode - tunneling disabled and native routing required",
			routingMode:    RoutingModeNative,
			expectedTunnel: false,
			expectedNative: true,
		},
		{
			name:           "tunnel mode - tunneling enabled and native routing not required",
			routingMode:    RoutingModeTunnel,
			expectedTunnel: true,
			expectedNative: false,
		},
		{
			name:           "hybrid mode - tunneling enabled and native routing required",
			routingMode:    RoutingModeHybrid,
			expectedTunnel: true,
			expectedNative: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := &DaemonConfig{RoutingMode: tt.routingMode}
			assert.Equal(t, tt.expectedTunnel, d.TunnelingEnabled())
			assert.Equal(t, tt.expectedNative, d.RequiresNativeRouting())
		})
	}
}

func TestLocalAddressExclusion(t *testing.T) {
	d := &DaemonConfig{}
	err := d.parseExcludedLocalAddresses([]string{"1.1.1.1/32", "3.3.3.0/24", "f00d::1/128"})
	require.NoError(t, err)

	require.True(t, d.IsExcludedLocalAddress(netip.MustParseAddr("1.1.1.1")))
	require.False(t, d.IsExcludedLocalAddress(netip.MustParseAddr("1.1.1.2")))
	require.True(t, d.IsExcludedLocalAddress(netip.MustParseAddr("3.3.3.1")))
	require.True(t, d.IsExcludedLocalAddress(netip.MustParseAddr("f00d::1")))
	require.False(t, d.IsExcludedLocalAddress(netip.MustParseAddr("f00d::2")))
}

func TestCheckMapSizeLimits(t *testing.T) {
	type sizes struct {
		CTMapEntriesGlobalTCP int
		CTMapEntriesGlobalAny int
		NATMapEntriesGlobal   int
		FragmentsMapEntries   int
		NeighMapEntriesGlobal int
		WantErr               bool
	}
	tests := []struct {
		name string
		d    *DaemonConfig
		want sizes
	}{
		{
			name: "default map sizes",
			d: &DaemonConfig{
				CTMapEntriesGlobalTCP: CTMapEntriesGlobalTCPDefault,
				CTMapEntriesGlobalAny: CTMapEntriesGlobalAnyDefault,
				NATMapEntriesGlobal:   NATMapEntriesGlobalDefault,
				FragmentsMapEntries:   defaults.FragmentsMapEntries,
				NeighMapEntriesGlobal: NATMapEntriesGlobalDefault,
			},
			want: sizes{
				CTMapEntriesGlobalTCP: CTMapEntriesGlobalTCPDefault,
				CTMapEntriesGlobalAny: CTMapEntriesGlobalAnyDefault,
				NATMapEntriesGlobal:   NATMapEntriesGlobalDefault,
				FragmentsMapEntries:   defaults.FragmentsMapEntries,
				NeighMapEntriesGlobal: NATMapEntriesGlobalDefault,
				WantErr:               false,
			},
		},
		{
			name: "arbitrary map sizes within range",
			d: &DaemonConfig{
				CTMapEntriesGlobalTCP: 20000,
				CTMapEntriesGlobalAny: 18000,
				NATMapEntriesGlobal:   2048,
				FragmentsMapEntries:   2 << 14,
			},
			want: sizes{
				CTMapEntriesGlobalTCP: 20000,
				CTMapEntriesGlobalAny: 18000,
				NATMapEntriesGlobal:   2048,
				FragmentsMapEntries:   2 << 14,
				WantErr:               false,
			},
		},
		{
			name: "CT TCP map size below range",
			d: &DaemonConfig{
				CTMapEntriesGlobalTCP: LimitTableMin - 1,
			},
			want: sizes{
				CTMapEntriesGlobalTCP: LimitTableMin - 1,
				WantErr:               true,
			},
		},
		{
			name: "CT TCP map size above range",
			d: &DaemonConfig{
				CTMapEntriesGlobalTCP: LimitTableMax + 1,
			},
			want: sizes{
				CTMapEntriesGlobalTCP: LimitTableMax + 1,
				WantErr:               true,
			},
		},
		{
			name: "CT Any map size below range",
			d: &DaemonConfig{
				CTMapEntriesGlobalAny: LimitTableMin - 1,
			},
			want: sizes{
				CTMapEntriesGlobalAny: LimitTableMin - 1,
				WantErr:               true,
			},
		},
		{
			name: "CT Any map size above range",
			d: &DaemonConfig{
				CTMapEntriesGlobalAny: LimitTableMax + 1,
			},
			want: sizes{
				CTMapEntriesGlobalAny: LimitTableMax + 1,
				WantErr:               true,
			},
		},
		{
			name: "NAT map size below range",
			d: &DaemonConfig{
				NATMapEntriesGlobal: LimitTableMin - 1,
			},
			want: sizes{
				NATMapEntriesGlobal: LimitTableMin - 1,
				WantErr:             true,
			},
		},
		{
			name: "NAT map size above range",
			d: &DaemonConfig{
				NATMapEntriesGlobal: LimitTableMax + 1,
			},
			want: sizes{
				NATMapEntriesGlobal: LimitTableMax + 1,
				WantErr:             true,
			},
		},
		{
			name: "NAT map auto sizing with default size",
			d: &DaemonConfig{
				CTMapEntriesGlobalTCP: 2048,
				CTMapEntriesGlobalAny: 4096,
				NATMapEntriesGlobal:   NATMapEntriesGlobalDefault,
				FragmentsMapEntries:   defaults.FragmentsMapEntries,
			},
			want: sizes{
				CTMapEntriesGlobalTCP: 2048,
				CTMapEntriesGlobalAny: 4096,
				NATMapEntriesGlobal:   (2048 + 4096) * 2 / 3,
				FragmentsMapEntries:   defaults.FragmentsMapEntries,
				WantErr:               false,
			},
		},
		{
			name: "NAT map auto sizing outside of range",
			d: &DaemonConfig{
				CTMapEntriesGlobalTCP: 2048,
				CTMapEntriesGlobalAny: 4096,
				NATMapEntriesGlobal:   8192,
			},
			want: sizes{
				CTMapEntriesGlobalTCP: 2048,
				CTMapEntriesGlobalAny: 4096,
				NATMapEntriesGlobal:   8192,
				WantErr:               true,
			},
		},
		{
			name: "Fragments map size below range",
			d: &DaemonConfig{
				FragmentsMapEntries: FragmentsMapMin - 1,
			},
			want: sizes{
				FragmentsMapEntries: FragmentsMapMin - 1,
				WantErr:             true,
			},
		},
		{
			name: "Fragments map size above range",
			d: &DaemonConfig{
				FragmentsMapEntries: FragmentsMapMax + 1,
			},
			want: sizes{
				FragmentsMapEntries: FragmentsMapMax + 1,
				WantErr:             true,
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.d.checkMapSizeLimits()

			got := sizes{
				CTMapEntriesGlobalTCP: tt.d.CTMapEntriesGlobalTCP,
				CTMapEntriesGlobalAny: tt.d.CTMapEntriesGlobalAny,
				NATMapEntriesGlobal:   tt.d.NATMapEntriesGlobal,
				FragmentsMapEntries:   tt.d.FragmentsMapEntries,
				NeighMapEntriesGlobal: tt.d.NeighMapEntriesGlobal,
				WantErr:               err != nil,
			}

			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("DaemonConfig.checkMapSizeLimits mismatch for '%s' (-want +got):\n%s", tt.name, diff)

				if err != nil {
					t.Error(err)
				}
			}
		})
	}
}

func TestCheckIPv4NativeRoutingCIDR(t *testing.T) {
	tests := []struct {
		name    string
		d       *DaemonConfig
		wantErr bool
	}{
		{
			name: "with native routing cidr",
			d: &DaemonConfig{
				EnableIPv4Masquerade:  true,
				EnableIPv6Masquerade:  true,
				RoutingMode:           RoutingModeNative,
				IPAM:                  ipamOption.IPAMAzure,
				IPv4NativeRoutingCIDR: netip.MustParsePrefix("10.127.64.0/18"),
				EnableIPv4:            true,
			},
			wantErr: false,
		},
		{
			name: "without native routing cidr and no masquerade",
			d: &DaemonConfig{
				EnableIPv4Masquerade: false,
				EnableIPv6Masquerade: false,
				RoutingMode:          RoutingModeNative,
				IPAM:                 ipamOption.IPAMAzure,
				EnableIPv4:           true,
			},
			wantErr: false,
		},
		{
			name: "without native routing cidr and tunnel enabled",
			d: &DaemonConfig{
				EnableIPv4Masquerade: true,
				EnableIPv6Masquerade: true,
				RoutingMode:          RoutingModeTunnel,
				IPAM:                 ipamOption.IPAMAzure,
				EnableIPv4:           true,
			},
			wantErr: false,
		},
		{
			name: "without native routing cidr and tunnel disabled",
			d: &DaemonConfig{
				EnableIPv4Masquerade: true,
				EnableIPv6Masquerade: true,
				RoutingMode:          RoutingModeNative,
				IPAM:                 ipamOption.IPAMENI,
				EnableIPv4:           true,
			},
			wantErr: false,
		},
		{
			name: "without native routing cidr and with masquerade and tunnel disabled and ipam not eni",
			d: &DaemonConfig{
				EnableIPv4Masquerade: true,
				EnableIPv6Masquerade: true,
				RoutingMode:          RoutingModeNative,
				IPAM:                 ipamOption.IPAMAzure,
				EnableIPv4:           true,
			},
			wantErr: true,
		},
		{
			name: "without native routing cidr and tunnel disabled, but ipmasq-agent",
			d: &DaemonConfig{
				EnableIPv4Masquerade: true,
				EnableIPv6Masquerade: true,
				RoutingMode:          RoutingModeNative,
				IPAM:                 ipamOption.IPAMKubernetes,
				EnableIPv4:           true,
				EnableIPMasqAgent:    true,
			},
			wantErr: false,
		},
		{
			name: "hybrid mode with native routing cidr",
			d: &DaemonConfig{
				EnableIPv4Masquerade:  true,
				EnableIPv6Masquerade:  true,
				RoutingMode:           RoutingModeHybrid,
				IPAM:                  ipamOption.IPAMAzure,
				IPv4NativeRoutingCIDR: netip.MustParsePrefix("10.127.64.0/18"),
				EnableIPv4:            true,
			},
			wantErr: false,
		},
		{
			name: "hybrid mode without native routing cidr requires cidr",
			d: &DaemonConfig{
				EnableIPv4Masquerade: true,
				EnableIPv6Masquerade: true,
				RoutingMode:          RoutingModeHybrid,
				IPAM:                 ipamOption.IPAMAzure,
				EnableIPv4:           true,
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.d.checkIPv4NativeRoutingCIDR()
			if tt.wantErr && err == nil {
				t.Error("expected error, but got nil")
			} else if !tt.wantErr && err != nil {
				t.Errorf("expected no error, but got %q", err)
			}
		})
	}

}

func TestCheckIPv6NativeRoutingCIDR(t *testing.T) {
	tests := []struct {
		name    string
		d       *DaemonConfig
		wantErr bool
	}{
		{
			name: "with native routing cidr",
			d: &DaemonConfig{
				EnableIPv4Masquerade:  true,
				EnableIPv6Masquerade:  true,
				RoutingMode:           RoutingModeNative,
				IPv6NativeRoutingCIDR: netip.MustParsePrefix("fd00::/120"),
				EnableIPv6:            true,
			},
			wantErr: false,
		},
		{
			name: "without native routing cidr and no masquerade",
			d: &DaemonConfig{
				EnableIPv4Masquerade: false,
				EnableIPv6Masquerade: false,
				RoutingMode:          RoutingModeNative,
				EnableIPv6:           true,
			},
			wantErr: false,
		},
		{
			name: "without native routing cidr and tunnel enabled",
			d: &DaemonConfig{
				EnableIPv4Masquerade: true,
				EnableIPv6Masquerade: true,
				RoutingMode:          RoutingModeTunnel,
				EnableIPv6:           true,
			},
			wantErr: false,
		},
		{
			name: "without native routing cidr and tunnel disabled",
			d: &DaemonConfig{
				EnableIPv4Masquerade: true,
				EnableIPv6Masquerade: true,
				RoutingMode:          RoutingModeNative,
				EnableIPv6:           true,
			},
			wantErr: true,
		},
		{
			name: "without native routing cidr and tunnel disabled, but ipmasq-agent",
			d: &DaemonConfig{
				EnableIPv4Masquerade: true,
				EnableIPv6Masquerade: true,
				RoutingMode:          RoutingModeNative,
				EnableIPv6:           true,
				EnableIPMasqAgent:    true,
			},
			wantErr: false,
		},
		{
			name: "hybrid mode with native routing cidr",
			d: &DaemonConfig{
				EnableIPv4Masquerade:  true,
				EnableIPv6Masquerade:  true,
				RoutingMode:           RoutingModeHybrid,
				IPv6NativeRoutingCIDR: netip.MustParsePrefix("fd00::/120"),
				EnableIPv6:            true,
			},
			wantErr: false,
		},
		{
			name: "hybrid mode without native routing cidr requires cidr",
			d: &DaemonConfig{
				EnableIPv4Masquerade: true,
				EnableIPv6Masquerade: true,
				RoutingMode:          RoutingModeHybrid,
				EnableIPv6:           true,
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.d.checkIPv6NativeRoutingCIDR()
			if tt.wantErr && err == nil {
				t.Error("expected error, but got nil")
			} else if !tt.wantErr && err != nil {
				t.Errorf("expected no error, but got %q", err)
			}
		})
	}

}

func TestCheckIPAMDelegatedPlugin(t *testing.T) {
	tests := []struct {
		name      string
		d         *DaemonConfig
		expectErr error
	}{
		{
			name: "IPAMDelegatedPlugin with local router IPv4 set and endpoint health checking disabled",
			d: &DaemonConfig{
				IPAM:            ipamOption.IPAMDelegatedPlugin,
				EnableIPv4:      true,
				LocalRouterIPv4: "169.254.0.0",
			},
			expectErr: nil,
		},
		{
			name: "IPAMDelegatedPlugin with local router IPv6 set and endpoint health checking disabled",
			d: &DaemonConfig{
				IPAM:            ipamOption.IPAMDelegatedPlugin,
				EnableIPv6:      true,
				LocalRouterIPv6: "fe80::1",
			},
			expectErr: nil,
		},
		{
			name: "IPAMDelegatedPlugin with health checking enabled",
			d: &DaemonConfig{
				IPAM:                         ipamOption.IPAMDelegatedPlugin,
				EnableHealthChecking:         true,
				EnableEndpointHealthChecking: true,
			},
			expectErr: fmt.Errorf("--enable-endpoint-health-checking must be disabled with --ipam=delegated-plugin"),
		},
		{
			name: "IPAMDelegatedPlugin without local router IPv4 leases it from the plugin",
			d: &DaemonConfig{
				IPAM:       ipamOption.IPAMDelegatedPlugin,
				EnableIPv4: true,
			},
		},
		{
			name: "IPAMDelegatedPlugin without local router IPv6 leases it from the plugin",
			d: &DaemonConfig{
				IPAM:       ipamOption.IPAMDelegatedPlugin,
				EnableIPv6: true,
			},
		},
		{
			name: "IPAMDelegatedPlugin with envoy config enabled",
			d: &DaemonConfig{
				IPAM:              ipamOption.IPAMDelegatedPlugin,
				EnableEnvoyConfig: true,
			},
			expectErr: fmt.Errorf("--enable-envoy-config must be disabled with --ipam=delegated-plugin"),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.d.checkIPAMDelegatedPlugin()
			if tt.expectErr != nil && err == nil {
				t.Errorf("expected error but got none")
			} else if tt.expectErr == nil && err != nil {
				t.Errorf("expected no error but got %q", err)
			} else if tt.expectErr != nil && tt.expectErr.Error() != err.Error() {
				t.Errorf("expected error %q but got %q", tt.expectErr, err)
			}
		})
	}
}

func Test_populateNodePortRange(t *testing.T) {
}

func TestAlignDistributedLRUSize(t *testing.T) {
	// Use a fixed CPU count for deterministic testing
	const possibleCPUs = 36

	t.Run("rounds up to possible CPUs", func(t *testing.T) {
		// 131072 is not divisible by 36, should round up to 131076
		got := alignDistributedLRUSize(131072, possibleCPUs)
		require.Equal(t, 131076, got)
		require.Equal(t, 0, got%possibleCPUs, "result should be multiple of possibleCPUs")
	})

	t.Run("already aligned stays same", func(t *testing.T) {
		// 131076 is already divisible by 36
		got := alignDistributedLRUSize(131076, possibleCPUs)
		require.Equal(t, 131076, got)
	})

	t.Run("caps at limit table max and rounds down", func(t *testing.T) {
		// LimitTableMax (16777216) + 1000 should cap at 16777188 (highest multiple of 36 <= LimitTableMax)
		got := alignDistributedLRUSize(LimitTableMax+1000, possibleCPUs)
		require.Equal(t, 16777188, got)
		require.LessOrEqual(t, got, LimitTableMax)
		require.Equal(t, 0, got%possibleCPUs, "result should be multiple of possibleCPUs")
	})

	t.Run("returns zero for zero value", func(t *testing.T) {
		got := alignDistributedLRUSize(0, possibleCPUs)
		require.Equal(t, 0, got)
	})

	t.Run("returns negative for negative value", func(t *testing.T) {
		got := alignDistributedLRUSize(-1, possibleCPUs)
		require.Equal(t, -1, got)
	})

	t.Run("works with different CPU counts", func(t *testing.T) {
		// Test with 12 CPUs (common for smaller instances)
		got := alignDistributedLRUSize(131072, 12)
		require.Equal(t, 131076, got) // rounds up to next multiple of 12

		// Test with 72 CPUs (common for larger instances)
		got = alignDistributedLRUSize(131072, 72)
		require.Equal(t, 131112, got) // rounds up to next multiple of 72
	})
}

const (
	_   = iota
	KiB = 1 << (10 * iota)
	MiB
	GiB
)

func TestBPFMapSizeCalculation(t *testing.T) {
	type sizes struct {
		CTMapSizeTCP int
		CTMapSizeAny int
		NATMapSize   int
		NeighMapSize int
	}
	cpus, _ := ebpf.PossibleCPU()
	tests := []struct {
		name        string
		totalMemory uint64
		ratio       float64
		want        sizes
		preTestRun  func(*viper.Viper)
	}{
		{
			name: "static default sizes",
			// zero memory and ratio: skip calculateDynamicBPFMapSizes
			want: sizes{
				CTMapSizeTCP: CTMapEntriesGlobalTCPDefault,
				CTMapSizeAny: CTMapEntriesGlobalAnyDefault,
				NATMapSize:   NATMapEntriesGlobalDefault,
				NeighMapSize: NATMapEntriesGlobalDefault,
			},
			preTestRun: func(vp *viper.Viper) {
				vp.Set(CTMapEntriesGlobalTCPName, CTMapEntriesGlobalTCPDefault)
				vp.Set(CTMapEntriesGlobalAnyName, CTMapEntriesGlobalAnyDefault)
				vp.Set(NATMapEntriesGlobalName, NATMapEntriesGlobalDefault)
				// Neigh table has the same number of entries as NAT Map has.
				vp.Set(NeighMapEntriesGlobalName, NATMapEntriesGlobalDefault)
			},
		},
		{
			name: "static, non-default sizes inside range",
			// zero memory and ratio: skip calculateDynamicBPFMapSizes
			want: sizes{
				CTMapSizeTCP: CTMapEntriesGlobalTCPDefault + 128,
				CTMapSizeAny: CTMapEntriesGlobalAnyDefault - 64,
				NATMapSize:   NATMapEntriesGlobalDefault + 256,
				NeighMapSize: NATMapEntriesGlobalDefault + 256,
			},
			preTestRun: func(vp *viper.Viper) {
				vp.Set(CTMapEntriesGlobalTCPName, CTMapEntriesGlobalTCPDefault+128)
				vp.Set(CTMapEntriesGlobalAnyName, CTMapEntriesGlobalAnyDefault-64)
				vp.Set(NATMapEntriesGlobalName, NATMapEntriesGlobalDefault+256)
				// Neigh table has the same number of entries as NAT Map has.
				vp.Set(NeighMapEntriesGlobalName, NATMapEntriesGlobalDefault+256)
			},
		},
		{
			name:        "dynamic size without any static sizes (512MB, 0.25%)",
			totalMemory: 512 * MiB,
			ratio:       0.0025,
			want: sizes{
				CTMapSizeTCP: LimitTableAutoGlobalTCPMin,
				CTMapSizeAny: LimitTableAutoGlobalAnyMin,
				NATMapSize:   LimitTableAutoNatGlobalMin,
				NeighMapSize: LimitTableAutoNatGlobalMin,
			},
		},
		{
			name:        "dynamic size without any static sizes (1GiB, 0.25%)",
			totalMemory: 1 * GiB,
			ratio:       0.0025,
			want: sizes{
				CTMapSizeTCP: LimitTableAutoGlobalTCPMin,
				CTMapSizeAny: LimitTableAutoGlobalAnyMin,
				NATMapSize:   LimitTableAutoNatGlobalMin,
				NeighMapSize: LimitTableAutoNatGlobalMin,
			},
		},
		{
			name:        "dynamic size without any static sizes (2GiB, 0.25%)",
			totalMemory: 2 * GiB,
			ratio:       0.0025,
			want: sizes{
				CTMapSizeTCP: LimitTableAutoGlobalTCPMin,
				CTMapSizeAny: LimitTableAutoGlobalAnyMin,
				NATMapSize:   LimitTableAutoNatGlobalMin,
				NeighMapSize: LimitTableAutoNatGlobalMin,
			},
		},
		{
			name:        "dynamic size without any static sizes (7.5GiB, 0.25%)",
			totalMemory: 7.5 * GiB,
			ratio:       0.0025,
			want: sizes{
				CTMapSizeTCP: LimitTableAutoGlobalTCPMin,
				CTMapSizeAny: LimitTableAutoGlobalAnyMin,
				NATMapSize:   LimitTableAutoNatGlobalMin,
				NeighMapSize: LimitTableAutoNatGlobalMin,
			},
		},
		{
			name:        "dynamic size without any static sizes (16GiB, 0.25%)",
			totalMemory: 16 * GiB,
			ratio:       0.0025,
			want: sizes{
				CTMapSizeTCP: 151765,
				CTMapSizeAny: 75882,
				NATMapSize:   151765,
				NeighMapSize: 151765,
			},
		},
		{
			name:        "dynamic size without any static sizes (120GiB, 0.25%)",
			totalMemory: 30 * GiB,
			ratio:       0.0025,
			want: sizes{
				CTMapSizeTCP: 284560,
				CTMapSizeAny: 142280,
				NATMapSize:   284560,
				NeighMapSize: 284560,
			},
		},
		{
			name:        "dynamic size without any static sizes (240GiB, 0.25%)",
			totalMemory: 240 * GiB,
			ratio:       0.0025,
			want: sizes{
				CTMapSizeTCP: 2276484,
				CTMapSizeAny: 1138242,
				NATMapSize:   2276484,
				NeighMapSize: 2276484,
			},
		},
		{
			name:        "dynamic size without any static sizes (360GiB, 0.25%)",
			totalMemory: 360 * GiB,
			ratio:       0.0025,
			want: sizes{
				CTMapSizeTCP: 3414726,
				CTMapSizeAny: 1707363,
				NATMapSize:   3414726,
				NeighMapSize: 3414726,
			},
		},
		{
			name:        "dynamic size with static CT TCP size (4GiB, 0.25%)",
			totalMemory: 4 * GiB,
			ratio:       0.0025,
			want: sizes{
				CTMapSizeTCP: CTMapEntriesGlobalTCPDefault + 1024,
				CTMapSizeAny: 65536,
				NATMapSize:   131072,
				NeighMapSize: 131072,
			},
			preTestRun: func(vp *viper.Viper) {
				vp.Set(CTMapEntriesGlobalTCPName, CTMapEntriesGlobalTCPDefault+1024)
			},
		},
		{
			name:        "huge dynamic size ratio gets clamped (8GiB, 98%)",
			totalMemory: 16 * GiB,
			ratio:       0.98,
			want: sizes{
				CTMapSizeTCP: LimitTableMax,
				CTMapSizeAny: LimitTableMax,
				NATMapSize:   LimitTableMax,
				NeighMapSize: LimitTableMax,
			},
		},
		{
			name:        "dynamic size NAT size above limit with static CT sizes (issue #13843)",
			totalMemory: 128 * GiB,
			ratio:       0.0025,
			want: sizes{
				CTMapSizeTCP: 524288,
				CTMapSizeAny: 262144,
				NATMapSize:   (524288 + 262144) * 2 / 3,
				NeighMapSize: 524288,
			},
			preTestRun: func(vp *viper.Viper) {
				vp.Set(CTMapEntriesGlobalTCPName, 524288)
				vp.Set(CTMapEntriesGlobalAnyName, 262144)
			},
		},
		{
			name:        "dynamic size NAT size with distributed LRU",
			totalMemory: 3 * GiB,
			ratio:       0.051,
			want: sizes{
				CTMapSizeTCP: util.RoundUp(580503, cpus),
				CTMapSizeAny: util.RoundUp(290251, cpus),
				NATMapSize:   util.RoundUp(580503, cpus),
				NeighMapSize: util.RoundUp(580503, cpus),
			},
			preTestRun: func(vp *viper.Viper) {
				vp.Set(BPFDistributedLRU, true)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			vp := viper.New()
			logger := hivetest.Logger(t)
			if tt.preTestRun != nil {
				tt.preTestRun(vp)
			}

			d := &DaemonConfig{
				CTMapEntriesGlobalTCP: vp.GetInt(CTMapEntriesGlobalTCPName),
				CTMapEntriesGlobalAny: vp.GetInt(CTMapEntriesGlobalAnyName),
				NATMapEntriesGlobal:   vp.GetInt(NATMapEntriesGlobalName),
				NeighMapEntriesGlobal: vp.GetInt(NeighMapEntriesGlobalName),
				BPFDistributedLRU:     vp.GetBool(BPFDistributedLRU),
			}

			// cannot set these from the Sizeof* consts from
			// pkg/maps/* due to circular dependencies.
			d.SetMapElementSizes(
				94, // ctmap.SizeofCTKey + policymap.SizeofCTEntry
				94, // nat.SizeofNATKey + nat.SizeofNATEntry
				24, // neighborsmap.SizeofNeighKey6 + neighborsmap.SizeOfNeighValue
				48, // lbmap.SizeofSockRevNat6Key+lbmap.SizeofSockRevNat6Value
			)

			if tt.totalMemory > 0 && tt.ratio > 0.0 {
				d.calculateDynamicBPFMapSizes(logger, vp, tt.totalMemory, tt.ratio)
			}

			d.normalizeLRUBackedMapSizes(logger)

			got := sizes{
				d.CTMapEntriesGlobalTCP,
				d.CTMapEntriesGlobalAny,
				d.NATMapEntriesGlobal,
				d.NeighMapEntriesGlobal,
			}

			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("DaemonConfig.calculateDynamicBPFMapSize (-want +got):\n%s", diff)
			}
		})
	}
}

func Test_backupFiles(t *testing.T) {
	tempDir := t.TempDir()
	logger := hivetest.Logger(t)
	fileNames := []string{"test.json", "test-1.json", "test-2.json"}

	backupFiles(logger, tempDir, fileNames)
	files, err := os.ReadDir(tempDir)
	require.NoError(t, err)
	// No files should have been created
	require.Empty(t, files)

	_, err = os.Create(filepath.Join(tempDir, "test.json"))
	require.NoError(t, err)

	backupFiles(logger, tempDir, fileNames)
	files, err = os.ReadDir(tempDir)
	require.NoError(t, err)
	require.Len(t, files, 1)
	require.Equal(t, "test-1.json", files[0].Name())

	backupFiles(logger, tempDir, fileNames)
	files, err = os.ReadDir(tempDir)
	require.NoError(t, err)
	require.Len(t, files, 1)
	require.Equal(t, "test-2.json", files[0].Name())

	_, err = os.Create(filepath.Join(tempDir, "test.json"))
	require.NoError(t, err)

	backupFiles(logger, tempDir, fileNames)
	files, err = os.ReadDir(tempDir)
	require.NoError(t, err)
	require.Len(t, files, 2)
	require.Equal(t, "test-1.json", files[0].Name())
	require.Equal(t, "test-2.json", files[1].Name())
}

func Test_parseEventBufferTupleString(t *testing.T) {
	assert := assert.New(t)
	c, err := ParseEventBufferTupleString("enabled_123_1h")
	assert.NoError(err)
	assert.True(c.Enabled)
	assert.Equal(123, c.MaxSize)
	assert.Equal(time.Hour, c.TTL)

	c, err = ParseEventBufferTupleString("disabled_123_1h")
	assert.NoError(err)
	assert.False(c.Enabled)
	assert.Equal(123, c.MaxSize)
	assert.Equal(time.Hour, c.TTL)

	c, err = ParseEventBufferTupleString("cat_123_1h")
	assert.Error(err)

	c, err = ParseEventBufferTupleString("enabled_xxx_1h")
	assert.Error(err)

	c, err = ParseEventBufferTupleString("enabled_123_x")
	assert.Error(err)
}

func TestDaemonConfig_validateContainerIPLocalReservedPorts(t *testing.T) {
	tests := []struct {
		name    string
		value   string
		wantErr assert.ErrorAssertionFunc
	}{
		{
			name:    "default",
			value:   "auto",
			wantErr: assert.NoError,
		},
		{
			name:    "empty",
			value:   "",
			wantErr: assert.NoError,
		},
		{
			name:    "single port",
			value:   "1000",
			wantErr: assert.NoError,
		},
		{
			name:    "single range",
			value:   "1000-2000",
			wantErr: assert.NoError,
		},
		{
			name:    "port list",
			value:   "1000,2000",
			wantErr: assert.NoError,
		},
		{
			name:    "port range list",
			value:   "1000-1001,2000-2002",
			wantErr: assert.NoError,
		},
		{
			name:    "mixed",
			value:   "1000,2000-2002,3000,4000-4004",
			wantErr: assert.NoError,
		},
		{
			name:    "trailing comma",
			value:   "1,2,3,",
			wantErr: assert.Error,
		},
		{
			name:    "leading comma",
			value:   ",1,2,3",
			wantErr: assert.Error,
		},
		{
			name:    "invalid range",
			value:   "-",
			wantErr: assert.Error,
		},
		{
			name:    "invalid range end",
			value:   "1000-",
			wantErr: assert.Error,
		},
		{
			name:    "invalid range start",
			value:   "-1000",
			wantErr: assert.Error,
		},
		{
			name:    "invalid port",
			value:   "foo",
			wantErr: assert.Error,
		},
		{
			name:    "too many commas",
			value:   "1000,,2000",
			wantErr: assert.Error,
		},
		{
			name:    "invalid second value",
			value:   "1000,-",
			wantErr: assert.Error,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &DaemonConfig{ContainerIPLocalReservedPorts: tt.value}
			tt.wantErr(t, c.validateContainerIPLocalReservedPorts(), "validateContainerIPLocalReservedPorts()")
		})
	}
}

func TestDaemonConfig_StoreInFile(t *testing.T) {
	logger := hivetest.Logger(t)
	// Set an IntOption so that they are also stored in file
	assert.False(t, Config.Opts.IsEnabled("unit-test-key-only")) // make sure not used
	Config.Opts.SetBool("unit-test-key-only", true)

	err := Config.StoreInFile(logger, ".")
	assert.NoError(t, err)

	err = Config.ValidateUnchanged()
	assert.NoError(t, err)

	// minor change
	Config.DryMode = true
	err = Config.ValidateUnchanged()
	assert.Error(t, err)
	assert.ErrorContains(t, err, "Config differs:", "Should return a validation error")
	Config.DryMode = false

	// IntOptions changes are ignored
	Config.Opts.SetBool("unit-test-key-only", false)
	err = Config.ValidateUnchanged()
	assert.NoError(t, err)
	Config.Opts.Delete("unit-test-key-only")
}

func stringToStringFlag(t *testing.T, name string) *flag.Flag {
	var value map[string]string
	fs := flag.NewFlagSet("cilium-agent", flag.PanicOnError)
	fs.StringToString(name, value, "")
	flag := fs.Lookup(name)
	assert.NotNil(t, flag)
	assert.Equal(t, "stringToString", flag.Value.Type())
	return flag
}

func TestApiRateLimitValidation(t *testing.T) {
	const name = "api-rate-limit"
	apiRateLimit := stringToStringFlag(t, name)
	// This negative test checks that validateConfigMapFlag effectively works and rejects invalid values.
	assert.Error(t, validateConfigMapFlag(apiRateLimit, name, 99), "must reject invalid values")
	// These positive tests are regression tests, making sure validateConfigMapFlag accepts valid input.
	assert.NoError(t, validateConfigMapFlag(apiRateLimit, name, "endpoint-create=rate-limit:100/s,rate-burst:300,max-wait-duration:60s,parallel-requests:300,log:true"), "must accept comma separated key value pairs")
	assert.NoError(t, validateConfigMapFlag(apiRateLimit, name, "{}"), "must accept empty JSON object")
	assert.NoError(t, validateConfigMapFlag(apiRateLimit, name, `{                                 
		"endpoint-create": "auto-adjust:true,estimated-processing-duration:200ms,rate-limit:16/s,rate-burst:32,min-parallel-requests:16,max-parallel-requests:128,log:false", 
		"endpoint-delete": "auto-adjust:true,estimated-processing-duration:200ms,rate-limit:16/s,rate-burst:32,min-parallel-requests:16,max-parallel-requests:128,log:false", 
		"endpoint-get": "auto-adjust:true,estimated-processing-duration:100ms,rate-limit:16/s,rate-burst:32,min-parallel-requests:8,max-parallel-requests:16,log:false", 
		"endpoint-list": "auto-adjust:true,estimated-processing-duration:300ms,rate-limit:16/s,rate-burst:32,min-parallel-requests:8,max-parallel-requests:16,log:false", 
		"endpoint-patch": "auto-adjust:true,estimated-processing-duration:200ms,rate-limit:16/s,rate-burst:32,min-parallel-requests:16,max-parallel-requests:128,log:false"
		}`), "must accept JSON object")
}
