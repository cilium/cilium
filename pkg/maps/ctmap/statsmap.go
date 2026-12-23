// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package ctmap

import (
	"github.com/cilium/cilium/pkg/bpf"
	"github.com/cilium/cilium/pkg/ebpf"
)

// StatsMap is a CT stats side map to hold per-direction statistic, using the
// same key as the CT map it is paired with.
type StatsMap interface {
	Name() string
	LookupInto(key bpf.MapKey, value bpf.MapValue) error
	DumpWithCallback(bpf.DumpCallback) error
	DeleteAll() error
}

type statsMap struct {
	*bpf.Map

	mapType statsMapType
}

func newStatsMap(mapName string, m statsMapType) *statsMap {
	return &statsMap{
		Map: bpf.NewMap(
			mapName,
			ebpf.LRUHash,
			m.key(),
			m.value(),
			m.maxEntries(),
			bpf.GetMapMemoryFlags(ebpf.LRUHash),
		),
		mapType: m,
	}
}
