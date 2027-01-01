// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package ipmasq

import (
	"fmt"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/util/sets"

	"github.com/cilium/cilium/pkg/lock"
)

type ipMasqMapMock struct {
	lock.RWMutex
	ipv4Enabled bool
	ipv6Enabled bool
	cidrsIPv4   sets.Set[netip.Prefix]
	cidrsIPv6   sets.Set[netip.Prefix]
}

func (m *ipMasqMapMock) Update(cidr netip.Prefix) error {
	m.Lock()
	defer m.Unlock()

	if cidr.Addr().Is4() {
		if m.ipv4Enabled {
			if m.cidrsIPv4.Has(cidr) {
				return fmt.Errorf("CIDR already exists: %s", cidr)
			}
			m.cidrsIPv4.Insert(cidr)
		} else {
			return fmt.Errorf("IPv4 disabled, but required for this CIDR: %s", cidr)
		}
	} else {
		if m.ipv6Enabled {
			if m.cidrsIPv6.Has(cidr) {
				return fmt.Errorf("CIDR already exists: %s", cidr)
			}
			m.cidrsIPv6.Insert(cidr)
		} else {
			return fmt.Errorf("IPv6 disabled, but required for this CIDR: %s", cidr)
		}
	}

	return nil
}

func (m *ipMasqMapMock) Delete(cidr netip.Prefix) error {
	m.Lock()
	defer m.Unlock()

	if cidr.Addr().Is4() {
		if m.ipv4Enabled {
			if !m.cidrsIPv4.Has(cidr) {
				return fmt.Errorf("CIDR not found: %s", cidr)
			}
			m.cidrsIPv4.Delete(cidr)
		} else {
			return fmt.Errorf("IPv4 disabled, but required for this CIDR: %s", cidr)
		}
	} else {
		if m.ipv6Enabled {
			if !m.cidrsIPv6.Has(cidr) {
				return fmt.Errorf("CIDR not found: %s", cidr)
			}
			m.cidrsIPv6.Delete(cidr)
		} else {
			return fmt.Errorf("IPv6 disabled, but required for this CIDR: %s", cidr)
		}
	}

	return nil
}

func (m *ipMasqMapMock) Dump() ([]netip.Prefix, error) {
	m.RLock()
	defer m.RUnlock()

	cidrs := make([]netip.Prefix, 0, len(m.cidrsIPv4)+len(m.cidrsIPv6))
	if m.ipv4Enabled {
		for cidr := range m.cidrsIPv4 {
			cidrs = append(cidrs, cidr)
		}
	}
	if m.ipv6Enabled {
		for cidr := range m.cidrsIPv6 {
			cidrs = append(cidrs, cidr)
		}
	}

	return cidrs, nil
}

func (m *ipMasqMapMock) dumpToSet() sets.Set[netip.Prefix] {
	m.RLock()
	defer m.RUnlock()

	cidrs := sets.New[netip.Prefix]()
	if m.ipv4Enabled {
		cidrs = cidrs.Union(m.cidrsIPv4)
	}
	if m.ipv6Enabled {
		cidrs = cidrs.Union(m.cidrsIPv6)
	}

	return cidrs
}

type IPMasqTestSuite struct {
	ipMasqMap      *ipMasqMapMock
	ipMasqAgent    *IPMasqAgent
	configFilePath string
}

func setUpTest(tb testing.TB) *IPMasqTestSuite {
	logger := hivetest.Logger(tb)
	i := &IPMasqTestSuite{}
	i.ipMasqMap = &ipMasqMapMock{
		cidrsIPv4: sets.New[netip.Prefix](),
		cidrsIPv6: sets.New[netip.Prefix](),
	}

	configFile, err := os.CreateTemp("", "ipmasq-test")
	require.NoError(tb, err)
	i.configFilePath = configFile.Name()

	i.ipMasqAgent = NewIPMasqAgent(logger, i.configFilePath, i.ipMasqMap)

	tb.Cleanup(func() {
		i.ipMasqAgent.Stop()
		os.Remove(i.configFilePath)
	})

	return i
}

func (i *IPMasqTestSuite) writeConfig(t *testing.T, cfg string) {
	err := os.WriteFile(i.configFilePath, []byte(cfg), 0644)
	require.NoError(t, err)
}

func TestUpdateIPv4(t *testing.T) {
	i := setUpTest(t)

	i.ipMasqMap.ipv4Enabled = true
	i.ipMasqMap.ipv6Enabled = false
	err := i.ipMasqAgent.Start()
	require.NoError(t, err)
	i.writeConfig(t, "nonMasqueradeCIDRs:\n- 1.1.1.1/32\n- 2.2.2.2/16")
	time.Sleep(300 * time.Millisecond)

	cidrs := i.ipMasqMap.dumpToSet()
	require.Len(t, cidrs, 3)

	require.True(t, cidrs.Has(netip.MustParsePrefix("1.1.1.1/32")))
	require.True(t, cidrs.Has(netip.MustParsePrefix("2.2.0.0/16")))

	require.True(t, cidrs.Has(linkLocalCIDRIPv4))

	// Write new config
	i.writeConfig(t, "nonMasqueradeCIDRs:\n- 8.8.0.0/16\n- 2.2.2.2/16")
	time.Sleep(300 * time.Millisecond)

	cidrs = i.ipMasqMap.dumpToSet()
	require.Len(t, cidrs, 3)
	require.True(t, cidrs.Has(netip.MustParsePrefix("8.8.0.0/16")))
	require.True(t, cidrs.Has(netip.MustParsePrefix("2.2.0.0/16")))
	require.True(t, cidrs.Has(linkLocalCIDRIPv4))

	// Write config with no CIDRs
	i.writeConfig(t, "nonMasqueradeCIDRs:\n")
	time.Sleep(300 * time.Millisecond)

	cidrs = i.ipMasqMap.dumpToSet()
	require.Len(t, cidrs, 1)
	require.True(t, cidrs.Has(linkLocalCIDRIPv4))

	// Write new config in JSON
	i.writeConfig(t, `{"nonMasqueradeCIDRs": ["8.8.0.0/16", "1.1.2.3/16"], "masqLinkLocal": true}`)
	time.Sleep(300 * time.Millisecond)

	cidrs = i.ipMasqMap.dumpToSet()
	require.Len(t, cidrs, 2)
	require.True(t, cidrs.Has(netip.MustParsePrefix("8.8.0.0/16")))
	require.True(t, cidrs.Has(netip.MustParsePrefix("1.1.0.0/16")))

	// Delete file, should remove the CIDRs and add default nonMasq CIDRs
	err = os.Remove(i.configFilePath)
	require.NoError(t, err)
	time.Sleep(300 * time.Millisecond)
	cidrs = i.ipMasqMap.dumpToSet()
	require.Len(t, cidrs, len(defaultNonMasqCIDRs)+1)
	for _, cidr := range defaultNonMasqCIDRs {
		require.True(t, cidrs.Has(cidr))
	}
	require.True(t, cidrs.Has(linkLocalCIDRIPv4))
}

func TestUpdateIPv6(t *testing.T) {
	i := setUpTest(t)

	i.ipMasqMap.ipv4Enabled = false
	i.ipMasqMap.ipv6Enabled = true
	err := i.ipMasqAgent.Start()
	require.NoError(t, err)
	i.writeConfig(t, "nonMasqueradeCIDRs:\n- 1:1:1:1::/64\n- 2:2::/32")
	time.Sleep(300 * time.Millisecond)

	cidrs := i.ipMasqMap.dumpToSet()
	require.Len(t, cidrs, 3)
	require.True(t, cidrs.Has(netip.MustParsePrefix("1:1:1:1::/64")))
	require.True(t, cidrs.Has(netip.MustParsePrefix("2:2::/32")))
	require.True(t, cidrs.Has(linkLocalCIDRIPv6))

	// Write new config
	i.writeConfig(t, "nonMasqueradeCIDRs:\n- 8:8:8:8::/64\n- 2:2::/32")
	time.Sleep(300 * time.Millisecond)

	cidrs = i.ipMasqMap.dumpToSet()
	require.Len(t, cidrs, 3)
	require.True(t, cidrs.Has(netip.MustParsePrefix("8:8:8:8::/64")))
	require.True(t, cidrs.Has(netip.MustParsePrefix("2:2::/32")))
	require.True(t, cidrs.Has(linkLocalCIDRIPv6))

	// Write config with no CIDRs
	i.writeConfig(t, "nonMasqueradeCIDRs:\n")
	time.Sleep(300 * time.Millisecond)

	cidrs = i.ipMasqMap.dumpToSet()
	require.Len(t, cidrs, 1)
	require.True(t, cidrs.Has(linkLocalCIDRIPv6))

	// Write new config in JSON
	i.writeConfig(t, `{"nonMasqueradeCIDRs": ["8:8:8:8::/64", "1:2:3:4::/64"], "masqLinkLocalIPv6": true}`)
	time.Sleep(300 * time.Millisecond)

	cidrs = i.ipMasqMap.dumpToSet()
	require.Len(t, cidrs, 2)
	require.True(t, cidrs.Has(netip.MustParsePrefix("8:8:8:8::/64")))
	require.True(t, cidrs.Has(netip.MustParsePrefix("1:2:3:4::/64")))

	// Delete file, should remove the CIDRs and add default nonMasq CIDRs
	err = os.Remove(i.configFilePath)
	require.NoError(t, err)
	time.Sleep(300 * time.Millisecond)
	cidrs = i.ipMasqMap.dumpToSet()
	require.Len(t, cidrs, 1)
	require.True(t, cidrs.Has(linkLocalCIDRIPv6))
}

func TestUpdate(t *testing.T) {
	i := setUpTest(t)
	i.ipMasqMap.ipv4Enabled = true
	i.ipMasqMap.ipv6Enabled = true
	err := i.ipMasqAgent.Start()
	require.NoError(t, err)
	i.writeConfig(t, "nonMasqueradeCIDRs:\n- 1.1.1.1/32\n- 2:2::/32")
	time.Sleep(300 * time.Millisecond)

	cidrs := i.ipMasqMap.dumpToSet()
	require.Len(t, cidrs, 4)
	require.True(t, cidrs.Has(netip.MustParsePrefix("1.1.1.1/32")))
	require.True(t, cidrs.Has(netip.MustParsePrefix("2:2::/32")))
	require.True(t, cidrs.Has(linkLocalCIDRIPv4))
	require.True(t, cidrs.Has(linkLocalCIDRIPv6))

	// Write new config
	i.writeConfig(t, "nonMasqueradeCIDRs:\n- 8:8:8:8::/64\n- 2.2.0.0/16")
	time.Sleep(300 * time.Millisecond)

	cidrs = i.ipMasqMap.dumpToSet()
	require.Len(t, cidrs, 4)
	require.True(t, cidrs.Has(netip.MustParsePrefix("8:8:8:8::/64")))
	require.True(t, cidrs.Has(netip.MustParsePrefix("2.2.0.0/16")))
	require.True(t, cidrs.Has(linkLocalCIDRIPv4))
	require.True(t, cidrs.Has(linkLocalCIDRIPv6))

	// Write config with no CIDRs
	i.writeConfig(t, "nonMasqueradeCIDRs:\n")
	time.Sleep(300 * time.Millisecond)

	cidrs = i.ipMasqMap.dumpToSet()
	require.Len(t, cidrs, 2)
	require.True(t, cidrs.Has(linkLocalCIDRIPv4))
	require.True(t, cidrs.Has(linkLocalCIDRIPv6))

	// Write new config in JSON
	i.writeConfig(t, `{"nonMasqueradeCIDRs": ["1.2.3.4/32", "1:2:3:4::/64"], "masqLinkLocalIPv6": true}`)
	time.Sleep(300 * time.Millisecond)

	cidrs = i.ipMasqMap.dumpToSet()
	require.Len(t, cidrs, 3)
	require.True(t, cidrs.Has(netip.MustParsePrefix("1.2.3.4/32")))
	require.True(t, cidrs.Has(netip.MustParsePrefix("1:2:3:4::/64")))
	require.True(t, cidrs.Has(linkLocalCIDRIPv4))

	// Delete file, should remove the CIDRs and add default nonMasq CIDRs
	err = os.Remove(i.configFilePath)
	require.NoError(t, err)
	time.Sleep(300 * time.Millisecond)
	cidrs = i.ipMasqMap.dumpToSet()
	require.Len(t, cidrs, len(defaultNonMasqCIDRs)+1+1)
	require.True(t, cidrs.Has(linkLocalCIDRIPv4))
	require.True(t, cidrs.Has(linkLocalCIDRIPv6))
}

func TestRestoreIPv4(t *testing.T) {
	logger := hivetest.Logger(t)
	var err error

	i := setUpTest(t)
	i.ipMasqMap.ipv4Enabled = true
	i.ipMasqMap.ipv6Enabled = false
	err = i.ipMasqAgent.Start()
	require.NoError(t, err)
	// Check that stale entry is removed from the map after restore
	i.ipMasqAgent.Stop()

	cidr := netip.MustParsePrefix("3.3.3.0/24")
	i.ipMasqMap.cidrsIPv4.Insert(cidr)
	cidr = netip.MustParsePrefix("4.4.0.0/16")
	i.ipMasqMap.cidrsIPv4.Insert(cidr)
	i.writeConfig(t, "nonMasqueradeCIDRs:\n- 4.4.0.0/16")

	i.ipMasqAgent = NewIPMasqAgent(logger, i.configFilePath, i.ipMasqMap)
	err = i.ipMasqAgent.Start()
	require.NoError(t, err)
	time.Sleep(300 * time.Millisecond)

	cidrs := i.ipMasqMap.dumpToSet()
	require.Len(t, cidrs, 2)
	require.True(t, cidrs.Has(netip.MustParsePrefix("4.4.0.0/16")))
	require.True(t, cidrs.Has(linkLocalCIDRIPv4))

	// Now stop the goroutine, and also remove the maps. It should bootstrap from
	// the config
	i.ipMasqAgent.Stop()
	i.ipMasqMap = &ipMasqMapMock{
		cidrsIPv4:   sets.New[netip.Prefix](),
		ipv4Enabled: true,
		ipv6Enabled: false,
	}
	i.ipMasqAgent.ipMasqMap = i.ipMasqMap
	i.writeConfig(t, "nonMasqueradeCIDRs:\n- 3.3.0.0/16\nmasqLinkLocal: true")
	i.ipMasqAgent = NewIPMasqAgent(logger, i.configFilePath, i.ipMasqMap)
	err = i.ipMasqAgent.Start()
	require.NoError(t, err)

	cidrs = i.ipMasqMap.dumpToSet()
	require.Len(t, cidrs, 1)
	require.True(t, cidrs.Has(netip.MustParsePrefix("3.3.0.0/16")))
}

func TestRestoreIPv6(t *testing.T) {
	logger := hivetest.Logger(t)
	var err error

	i := setUpTest(t)
	i.ipMasqMap.ipv4Enabled = false
	i.ipMasqMap.ipv6Enabled = true
	err = i.ipMasqAgent.Start()
	require.NoError(t, err)
	// Check that stale entry is removed from the map after restore
	i.ipMasqAgent.Stop()

	cidr := netip.MustParsePrefix("3:3:3:3::/64")
	i.ipMasqMap.cidrsIPv6.Insert(cidr)
	cidr = netip.MustParsePrefix("4:4::/32")
	i.ipMasqMap.cidrsIPv6.Insert(cidr)
	i.writeConfig(t, "nonMasqueradeCIDRs:\n- 4:4::/32")

	i.ipMasqAgent = NewIPMasqAgent(logger, i.configFilePath, i.ipMasqMap)
	err = i.ipMasqAgent.Start()
	require.NoError(t, err)
	time.Sleep(300 * time.Millisecond)

	cidrs := i.ipMasqMap.dumpToSet()
	require.Len(t, cidrs, 2)
	require.True(t, cidrs.Has(netip.MustParsePrefix("4:4::/32")))
	require.True(t, cidrs.Has(linkLocalCIDRIPv6))

	// Now stop the goroutine, and also remove the maps. It should bootstrap from
	// the config
	i.ipMasqAgent.Stop()
	i.ipMasqMap = &ipMasqMapMock{
		cidrsIPv6:   sets.New[netip.Prefix](),
		ipv4Enabled: false,
		ipv6Enabled: true,
	}
	i.ipMasqAgent.ipMasqMap = i.ipMasqMap
	i.writeConfig(t, "nonMasqueradeCIDRs:\n- 3:3::/96\nmasqLinkLocalIPv6: true")
	i.ipMasqAgent = NewIPMasqAgent(logger, i.configFilePath, i.ipMasqMap)
	err = i.ipMasqAgent.Start()
	require.NoError(t, err)

	cidrs = i.ipMasqMap.dumpToSet()
	require.Len(t, cidrs, 1)
	require.True(t, cidrs.Has(netip.MustParsePrefix("3:3::/96")))
}

func TestRestore(t *testing.T) {
	logger := hivetest.Logger(t)
	var err error

	i := setUpTest(t)
	i.ipMasqMap.ipv4Enabled = true
	i.ipMasqMap.ipv6Enabled = true
	err = i.ipMasqAgent.Start()
	require.NoError(t, err)
	// Check that stale entry is removed from the map after restore
	i.ipMasqAgent.Stop()

	cidr := netip.MustParsePrefix("3:3:3:3::/64")
	i.ipMasqMap.cidrsIPv6.Insert(cidr)
	cidr = netip.MustParsePrefix("4:4::/32")
	i.ipMasqMap.cidrsIPv6.Insert(cidr)
	cidr = netip.MustParsePrefix("3.3.3.0/24")
	i.ipMasqMap.cidrsIPv4.Insert(cidr)
	cidr = netip.MustParsePrefix("4.4.0.0/16")
	i.ipMasqMap.cidrsIPv4.Insert(cidr)
	i.writeConfig(t, "nonMasqueradeCIDRs:\n- 4.4.0.0/16\n- 4:4::/32")

	i.ipMasqAgent = NewIPMasqAgent(logger, i.configFilePath, i.ipMasqMap)
	err = i.ipMasqAgent.Start()
	require.NoError(t, err)
	time.Sleep(300 * time.Millisecond)

	cidrs := i.ipMasqMap.dumpToSet()
	require.Len(t, cidrs, 4)
	require.True(t, cidrs.Has(netip.MustParsePrefix("4.4.0.0/16")))
	require.True(t, cidrs.Has(netip.MustParsePrefix("4:4::/32")))
	require.True(t, cidrs.Has(linkLocalCIDRIPv4))
	require.True(t, cidrs.Has(linkLocalCIDRIPv6))

	// Now stop the goroutine, and also remove the maps. It should bootstrap from
	// the config
	i.ipMasqAgent.Stop()
	i.ipMasqMap = &ipMasqMapMock{
		cidrsIPv4:   sets.New[netip.Prefix](),
		cidrsIPv6:   sets.New[netip.Prefix](),
		ipv4Enabled: true,
		ipv6Enabled: true,
	}
	i.ipMasqAgent.ipMasqMap = i.ipMasqMap
	i.writeConfig(t, "nonMasqueradeCIDRs:\n- 3.3.0.0/16\n- 3:3:3:3::/96\nmasqLinkLocal: true\nmasqLinkLocalIPv6: true")
	i.ipMasqAgent = NewIPMasqAgent(logger, i.configFilePath, i.ipMasqMap)
	err = i.ipMasqAgent.Start()
	require.NoError(t, err)

	cidrs = i.ipMasqMap.dumpToSet()
	require.Len(t, cidrs, 2)
	require.True(t, cidrs.Has(netip.MustParsePrefix("3.3.0.0/16")))
	require.True(t, cidrs.Has(netip.MustParsePrefix("3:3:3:3::/96")))
}

func TestParseCIDR(t *testing.T) {
	for _, tc := range []struct {
		name    string
		in      string
		want    netip.Prefix
		wantErr bool
	}{
		{
			name:    "invalid input",
			in:      "invalid-prefix",
			wantErr: true,
		},
		{
			name: "valid prefix 4",
			in:   "3.3.0.0/16",
			want: netip.MustParsePrefix("3.3.0.0/16"),
		},
		{
			name: "valid prefix 6",
			in:   "1:2:3::/96",
			want: netip.MustParsePrefix("1:2:3::/96"),
		},
		{
			name: "always set mask bits to zero (canonicalize)",
			in:   "64.255.255.255/8",
			want: netip.MustParsePrefix("64.0.0.0/8"),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseCIDR(tc.in)
			assert.Equal(t, tc.wantErr, err != nil)
			if err != nil {
				return
			}
			assert.Equal(t, tc.want, got)
		})
	}
}
