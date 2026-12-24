// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package subnet

import (
	"fmt"
	"strings"
	"testing"

	"github.com/cilium/statedb"
	"github.com/stretchr/testify/require"

	"github.com/cilium/cilium/pkg/dynamicconfig"
	subnetmap "github.com/cilium/cilium/pkg/maps/subnet"
)

func TestSubnetTopologyCapacity(t *testing.T) {
	for _, ipv6 := range []bool{false, true} {
		for _, count := range []int{subnetmap.MaxEntries - 1, subnetmap.MaxEntries, subnetmap.MaxEntries + 1} {
			t.Run(fmt.Sprintf("ipv6=%t/count=%d", ipv6, count), func(t *testing.T) {
				db := statedb.New()
				table, err := statedb.NewTable(db, subnetmap.TableName, subnetmap.SubnetPrimaryIndex, subnetmap.SubnetLPMIndex)
				require.NoError(t, err)
				watcher := &SubnetWatcher{db: db, subnetTable: table}
				apply := func(value string) error {
					return watcher.processSubnetConfigEntry(t.Context(), dynamicconfig.DynamicConfig{Value: value})
				}
				require.NoError(t, apply("192.0.2.0/24"))
				before := table.Revision(db.ReadTxn())
				prefixes := make([]string, count)
				for i := range prefixes {
					if ipv6 {
						prefixes[i] = fmt.Sprintf("fd00:%x::/32", i)
					} else {
						prefixes[i] = fmt.Sprintf("10.%d.%d.0/24", i/256, i%256)
					}
				}
				err = apply(strings.Join(prefixes, ","))
				if count > subnetmap.MaxEntries {
					require.ErrorContains(t, err, "1024")
					require.Equal(t, before, table.Revision(db.ReadTxn()), "rejected topology must not replace the active table")
					require.Equal(t, 1, table.NumObjects(db.ReadTxn()))
				} else {
					require.NoError(t, err)
					require.Equal(t, count, table.NumObjects(db.ReadTxn()))
				}
				// A valid configuration must still work after rejection or a full table.
				require.NoError(t, apply("198.51.100.0/24"))
				require.Equal(t, 1, table.NumObjects(db.ReadTxn()))
				require.NoError(t, apply(""))
				require.Zero(t, table.NumObjects(db.ReadTxn()))
			})
		}
	}
}

func TestSubnetTopologyCapacityCountsDistinctPrefixes(t *testing.T) {
	db := statedb.New()
	table, err := statedb.NewTable(db, subnetmap.TableName, subnetmap.SubnetPrimaryIndex, subnetmap.SubnetLPMIndex)
	require.NoError(t, err)
	watcher := &SubnetWatcher{db: db, subnetTable: table}
	// Host bits do not distinguish keys in either the StateDB index or the BPF trie.
	value := strings.Repeat("10.0.0.1/24,10.0.0.2/24,", subnetmap.MaxEntries)
	require.NoError(t, watcher.processSubnetConfigEntry(t.Context(), dynamicconfig.DynamicConfig{Value: value}))
	require.Equal(t, 1, table.NumObjects(db.ReadTxn()))
}
