// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package ciliumendpointslice

import "slices"

// cesCapacityIndex indexes CESs with 1 to maxCEPsInCES-1 CEPs by namespace and
// CEP count. Lookups take constant time. Updates take constant time unless the
// top bucket empties, which walks top down at most maxCEPsInCES steps. The
// owner serializes access; this index has no lock.
type cesCapacityIndex struct {
	maxCEPsInCES int
	namespaces   map[string]*namespaceCapacity
}

// namespaceCapacity lives until its last CES is deleted, so CESs moving
// between full and non-full do not rebuild it.
type namespaceCapacity struct {
	// buckets[n] holds CESs with n CEPs in any order; CESData.pos is the slot.
	buckets [][]*CESData
	// top is the highest non-empty bucket index, or 0 if none.
	top int
	// cesCount counts all CESs in the namespace, tracked or not.
	cesCount int
}

func newCESCapacityIndex(maxCEPsInCES int) cesCapacityIndex {
	return cesCapacityIndex{
		maxCEPsInCES: maxCEPsInCES,
		namespaces:   make(map[string]*namespaceCapacity),
	}
}

func (x *cesCapacityIndex) addCES(d *CESData) {
	nc, ok := x.namespaces[d.ns]
	if !ok {
		nc = &namespaceCapacity{}
		x.namespaces[d.ns] = nc
	}
	nc.cesCount++
	x.place(nc, d, d.ceps.Len())
}

// removeCES requires d.ns and d.ceps.Len() to match what the index last saw.
func (x *cesCapacityIndex) removeCES(d *CESData) {
	nc := x.namespaces[d.ns]
	x.unplace(nc, d, d.ceps.Len(), d.pos)
	nc.cesCount--
	if nc.cesCount == 0 {
		delete(x.namespaces, d.ns)
	}
}

func (x *cesCapacityIndex) countChanged(d *CESData, oldCount int) {
	newCount := d.ceps.Len()
	if newCount == oldCount {
		return
	}
	nc := x.namespaces[d.ns]
	// Place first so a growing CES that empties the top bucket raises top
	// instead of walking it down.
	oldPos := d.pos
	x.place(nc, d, newCount)
	x.unplace(nc, d, oldCount, oldPos)
}

func (x *cesCapacityIndex) largestAvailable(ns string) CESName {
	nc, ok := x.namespaces[ns]
	if !ok || nc.top == 0 {
		return ""
	}
	b := nc.buckets[nc.top]
	return b[len(b)-1].name
}

func (x *cesCapacityIndex) tracked(count int) bool {
	return count > 0 && count < x.maxCEPsInCES
}

func (x *cesCapacityIndex) place(nc *namespaceCapacity, d *CESData, count int) {
	if !x.tracked(count) {
		return
	}
	if count >= len(nc.buckets) {
		// buckets never shrinks, so newly exposed slots are nil.
		nc.buckets = slices.Grow(nc.buckets, count+1-len(nc.buckets))[:count+1]
	}
	d.pos = len(nc.buckets[count])
	nc.buckets[count] = append(nc.buckets[count], d)
	nc.top = max(nc.top, count)
}

func (x *cesCapacityIndex) unplace(nc *namespaceCapacity, d *CESData, count, pos int) {
	if !x.tracked(count) {
		return
	}
	b := nc.buckets[count]
	last := len(b) - 1
	if moved := b[last]; moved != d {
		b[pos] = moved
		moved.pos = pos
	}
	b[last] = nil
	nc.buckets[count] = b[:last]
	if count == nc.top {
		for nc.top > 0 && len(nc.buckets[nc.top]) == 0 {
			nc.top--
		}
	}
}
