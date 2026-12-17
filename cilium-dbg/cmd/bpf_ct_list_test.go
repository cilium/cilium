// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package cmd

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/cilium/cilium/pkg/byteorder"
	"github.com/cilium/cilium/pkg/command"
	"github.com/cilium/cilium/pkg/maps/ctmap"
	"github.com/cilium/cilium/pkg/testutils/mockmaps"
	"github.com/cilium/cilium/pkg/tuple"
	"github.com/cilium/cilium/pkg/types"
)

var (
	ctKey4 = ctmap.CtKey4Global{
		TupleKey4Global: tuple.TupleKey4Global{
			TupleKey4: tuple.TupleKey4{
				DestAddr:   types.IPv4{10, 10, 10, 1},
				SourceAddr: types.IPv4{10, 10, 10, 2},
				DestPort:   byteorder.HostToNetwork16(80),
				SourcePort: byteorder.HostToNetwork16(13579),
				NextHeader: 6,
				Flags:      123,
			},
		},
	}
	ctKey6 = ctmap.CtKey6Global{
		TupleKey6Global: tuple.TupleKey6Global{
			TupleKey6: tuple.TupleKey6{
				DestAddr:   types.IPv6{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
				SourceAddr: types.IPv6{1, 2, 3, 5, 8, 13, 21, 34, 55, 89, 144, 233, 121, 98, 219, 61},
				DestPort:   byteorder.HostToNetwork16(443),
				SourcePort: byteorder.HostToNetwork16(7878),
				NextHeader: 17,
				Flags:      31,
			},
		},
	}
	ctValue = ctmap.CtEntry{
		Packets:          4 + 1,
		Bytes:            2048 + 512,
		Lifetime:         12345,
		Flags:            3,
		RevNAT:           byteorder.HostToNetwork16(27),
		TxFlagsSeen:      88,
		RxFlagsSeen:      99,
		SourceSecurityID: 6789,
		LastTxReport:     0,
		LastRxReport:     7777,
	}
)

type ctRecord4 struct {
	Key   tuple.TupleKey4
	Value ctmap.CtEntry
	Stats *ctmap.CtStats
}

type ctRecord6 struct {
	Key   tuple.TupleKey6
	Value ctmap.CtEntry
}

func dumpAndRead[T any](t *testing.T, maps []T, dump func([]T, ...any), args ...any) string {
	// dumpCt() prints to standard output. Let's redirect it to a pipe, and
	// read the dump from there.
	stdout := os.Stdout
	readEnd, writeEnd, err := os.Pipe()
	require.NoError(t, err, "failed to create pipe: '%s'", err)
	os.Stdout = writeEnd
	defer func() { os.Stdout = stdout }()

	command.ForceJSON()
	dump(maps, args...)

	channel := make(chan string)
	go func() {
		var buf bytes.Buffer
		_, err = io.Copy(&buf, readEnd)
		channel <- buf.String()
	}()

	writeEnd.Close()
	// Even though we have a defer, restore os.Stdout already if we can
	// (for the assert)
	os.Stdout = stdout
	rawDump := <-channel
	require.NoError(t, err, "failed to read data: '%s'", err)

	return rawDump
}

func TestDumpCt4(t *testing.T) {
	ctMaps := []ctmap.CtMap{
		mockmaps.NewCtMockMap(
			[]ctmap.CtMapRecord{
				{
					Key:   &ctKey4,
					Value: ctValue,
				},
				{
					Key:   &ctKey4,
					Value: ctValue,
				},
			},
		),
		mockmaps.NewCtMockMap(
			[]ctmap.CtMapRecord{
				{
					Key:   &ctKey4,
					Value: ctValue,
				},
			},
		),
	}

	rawDump := dumpAndRead(t, ctMaps, dumpCt, "")

	var ctDump []ctRecord4
	err := json.Unmarshal([]byte(rawDump), &ctDump)
	require.NoError(t, err, "invalid JSON output: '%s', '%s'", err, rawDump)

	// JSON output may reorder the entries, but in our case they are all
	// the same.
	ctRecordDump := ctmap.CtMapRecord{
		Key:   &ctmap.CtKey4Global{TupleKey4Global: tuple.TupleKey4Global{TupleKey4: ctDump[0].Key}},
		Value: ctDump[0].Value,
	}
	require.Equal(t, ctRecordDump, ctMaps[0].(*mockmaps.CtMockMap).Entries[0])
}

func TestDumpCt4WithStats(t *testing.T) {
	ctKey4Other := ctKey4
	ctKey4Other.DestPort = byteorder.HostToNetwork16(8080)
	stats := ctmap.CtStats{RxPackets: 1, RxBytes: 512, TxPackets: 4, TxBytes: 2048}

	m := mockmaps.NewCtMockMap(
		[]ctmap.CtMapRecord{
			{Key: &ctKey4, Value: ctValue, Stats: &stats},
			// No stats (e.g. old entry).
			{Key: &ctKey4Other, Value: ctValue},
		},
	)

	rawDump := dumpAndRead(t, []ctmap.CtMap{m}, dumpCt, "")

	var ctDump []ctRecord4
	require.NoError(t, json.Unmarshal([]byte(rawDump), &ctDump), "invalid JSON output: '%s'", rawDump)
	require.Len(t, ctDump, 2)
	require.Equal(t, &stats, ctDump[0].Stats)
	require.Nil(t, ctDump[1].Stats)
	// Entries with no stats don't carry the field at all.
	require.Equal(t, 1, strings.Count(rawDump, `"Stats"`), rawDump)

	out, err := m.DumpEntriesWithTimeDiff(nil)
	require.NoError(t, err)
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	require.Len(t, lines, 2)
	require.True(t, strings.HasSuffix(lines[0], " RxPackets=1 RxBytes=512 TxPackets=4 TxBytes=2048"), lines[0])
	require.NotContains(t, lines[1], "RxPackets=")
}

func TestDumpCtStats(t *testing.T) {
	stats := ctmap.CtStats{RxPackets: 1, RxBytes: 512, TxPackets: 4, TxBytes: 2048}
	m := mockmaps.NewCtMockMap(
		[]ctmap.CtMapRecord{
			{Key: &ctKey4, Value: ctValue, Stats: &stats},
			// No stats entry, hence not part of the dump.
			{Key: &ctKey4, Value: ctValue},
		},
	)

	rawDump := dumpAndRead(t, []ctmap.CtMap{m}, func(maps []ctmap.CtMap, _ ...any) { dumpCtStats(maps) })

	var records []struct {
		Key   tuple.TupleKey4
		Value ctmap.CtStats
	}
	require.NoError(t, json.Unmarshal([]byte(rawDump), &records), "invalid JSON output: '%s'", rawDump)
	require.Len(t, records, 1)
	require.Equal(t, ctKey4.TupleKey4, records[0].Key)
	require.Equal(t, stats, records[0].Value)

	// Line printed by the plain output.
	var sb strings.Builder
	require.True(t, ctmap.StatsRecord{Key: &ctKey4, Value: &stats}.Dump(&sb))
	require.Contains(t, sb.String(), "10.10.10.1:13579 -> 10.10.10.2:80")
	require.Contains(t, sb.String(), "RxPackets=1 RxBytes=512 TxPackets=4 TxBytes=2048")
}

func TestFlushCtStats(t *testing.T) {
	stats := ctmap.CtStats{RxPackets: 1, RxBytes: 512}
	m := mockmaps.NewCtMockMap(
		[]ctmap.CtMapRecord{{Key: &ctKey4, Value: ctValue, Stats: &stats}},
	)

	flushCtStats([]ctmap.CtMap{m})

	require.Nil(t, m.Entries[0].Stats)
	// The CT entries are left untouched.
	require.Len(t, m.Entries, 1)
}

func TestDumpCt6(t *testing.T) {
	ctMaps := []ctmap.CtMap{
		mockmaps.NewCtMockMap(
			[]ctmap.CtMapRecord{
				{
					Key:   &ctKey6,
					Value: ctValue,
				},
				{
					Key:   &ctKey6,
					Value: ctValue,
				},
			},
		),
		mockmaps.NewCtMockMap(
			[]ctmap.CtMapRecord{
				{
					Key:   &ctKey6,
					Value: ctValue,
				},
			},
		),
	}

	rawDump := dumpAndRead(t, ctMaps, dumpCt, "")

	var ctDump []ctRecord6
	err := json.Unmarshal([]byte(rawDump), &ctDump)
	require.NoError(t, err, "invalid JSON output: '%s', '%s'", err, rawDump)

	// JSON output may reorder the entries, but in our case they are all
	// the same.
	ctRecordDump := ctmap.CtMapRecord{
		Key:   &ctmap.CtKey6Global{TupleKey6Global: tuple.TupleKey6Global{TupleKey6: ctDump[0].Key}},
		Value: ctDump[0].Value,
	}
	require.Equal(t, ctRecordDump, ctMaps[0].(*mockmaps.CtMockMap).Entries[0])
}
