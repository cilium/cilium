// SPDX-FileCopyrightText: Copyright 2025 go-swagger maintainers
// SPDX-License-Identifier: Apache-2.0

package codec

import "github.com/go-openapi/go-yaml/codec/internal/codecutils"

// orderedBuilder builds a [MapSlice] one entry at a time.
//
// It indexes the keys of a large mapping, where [MapSlice.Set] scans the entries at every call.
type orderedBuilder struct {
	items []MapItem
	index codecutils.KeyIndex
}

// value returns the mapping built so far.
func (b *orderedBuilder) value() MapSlice { return MapSlice{items: b.items} }

// find returns the position of key, or -1.
func (b *orderedBuilder) find(key any) int {
	return b.index.Find(len(b.items), func(i int) any { return b.items[i].Key }, key)
}

// holds reports whether the mapping has an entry under key.
func (b *orderedBuilder) holds(key any) bool { return b.find(key) >= 0 }

// set stores value under key, as [MapSlice.Set] does.
func (b *orderedBuilder) set(key, value any) error {
	if !codecutils.HashableKey(key) {
		return codecutils.UnusableKey(key)
	}
	if i := b.find(key); i >= 0 {
		b.items[i].Value = value

		return nil
	}
	b.items = append(b.items, MapItem{Key: key, Value: value})

	return nil
}
