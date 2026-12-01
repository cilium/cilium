// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package mockmaps

import (
	"context"

	"github.com/cilium/cilium/api/v1/models"
	"github.com/cilium/cilium/pkg/bpf"
	"github.com/cilium/cilium/pkg/maps/ctmap"
)

// CtMockMap implements the CtMap interface and can be used for unit tests.
type CtMockMap struct {
	Entries []ctmap.CtMapRecord
}

// NewCtMockMap is a constructor for a CtMockMap.
func NewCtMockMap(records []ctmap.CtMapRecord) *CtMockMap {
	m := &CtMockMap{}
	m.Entries = records
	return m
}

// Open does nothing, mock maps need not be opened.
func (m *CtMockMap) Open() error {
	return nil
}

// Close does nothing, mock maps need not be closed either.
func (m *CtMockMap) Close() error {
	return nil
}

// StatsMap does nothing, mock stats map associated.
func (m *CtMockMap) StatsMap() ctmap.StatsMap {
	return nil
}

// Path returns a mock path for the mock map.
func (m *CtMockMap) Path() (string, error) {
	return "/this/is/a/mock/map", nil
}

// DumpEntriesWithTimeDiff iterates through Map m and writes the values of the ct entries
// in m to a string.
func (m *CtMockMap) DumpEntriesWithTimeDiff(clockSource *models.ClockSource) (string, error) {
	return ctmap.DumpEntriesWithTimeDiff(m, clockSource)
}

// DumpWithCallback runs the callback on each entry of the mock map.
func (m *CtMockMap) DumpWithCallback(cb bpf.DumpCallback) error {
	if cb == nil {
		return nil
	}
	for _, e := range m.Entries {
		cb(e.Key, &e.Value)
	}
	return nil
}

// Count returns the length of the map entries.
func (m *CtMockMap) Count(_ context.Context) (int, error) {
	return len(m.Entries), nil
}

func (m *CtMockMap) Update(key bpf.MapKey, value bpf.MapValue) error {
	return nil
}
