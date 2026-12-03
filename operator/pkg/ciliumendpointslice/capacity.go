// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package ciliumendpointslice

import "slices"

// heapThreshold is the bucket length above which a lookup converts a bucket
// from an unordered slice into a min-heap by CESName.
const heapThreshold = 14

// cesCapacityIndex indexes CESs with 0 to maxCEPsInCES-1 CEPs by namespace and
// CEP count, breaking ties by smallest CESName. The owner serializes access this
// index has no lock.
type cesCapacityIndex struct {
	maxCEPsInCES int
	namespaces   map[string]*namespaceCapacity
}

type capacityBucket struct {
	items  []*CESData
	isHeap bool
}

// namespaceCapacity lives until its last CES is deleted, so CESs moving
// between full and non-full do not rebuild it.
type namespaceCapacity struct {
	buckets []capacityBucket
	// top is the highest non-empty bucket index, or -1 if none.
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
		nc = &namespaceCapacity{top: -1}
		x.namespaces[d.ns] = nc
	}
	nc.cesCount++
	x.place(nc, d, d.ceps.Len())
}

// removeCES requires d.ns and d.ceps.Len() to match what the index last saw.
func (x *cesCapacityIndex) removeCES(d *CESData) {
	nc := x.namespaces[d.ns]
	x.unplace(nc, d.ceps.Len(), d.pos)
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
	x.unplace(nc, oldCount, oldPos)
}

func (x *cesCapacityIndex) largestAvailable(ns string) CESName {
	nc, ok := x.namespaces[ns]
	if !ok || nc.top < 0 {
		return ""
	}
	return nc.buckets[nc.top].min()
}

func (x *cesCapacityIndex) tracked(count int) bool {
	return count >= 0 && count < x.maxCEPsInCES
}

func (x *cesCapacityIndex) place(nc *namespaceCapacity, d *CESData, count int) {
	if !x.tracked(count) {
		return
	}
	if count >= len(nc.buckets) {
		// buckets never shrinks, so newly exposed slots are zero capacityBuckets.
		nc.buckets = slices.Grow(nc.buckets, count+1-len(nc.buckets))[:count+1]
	}
	nc.buckets[count].add(d)
	nc.top = max(nc.top, count)
}

func (x *cesCapacityIndex) unplace(nc *namespaceCapacity, count, pos int) {
	if !x.tracked(count) {
		return
	}
	nc.buckets[count].remove(pos)
	if count == nc.top {
		for nc.top >= 0 && len(nc.buckets[nc.top].items) == 0 {
			nc.top--
		}
	}
}

func (b *capacityBucket) add(d *CESData) {
	i := len(b.items)
	b.items = append(b.items, d)
	if b.isHeap {
		b.siftUp(i, d)
		return
	}
	d.pos = i
}

func (b *capacityBucket) remove(pos int) {
	last := len(b.items) - 1
	moved := b.items[last]
	b.items[last] = nil
	b.items = b.items[:last]
	if pos == last {
		if len(b.items) <= 1 {
			b.isHeap = false
		}
		return
	}
	if !b.isHeap {
		b.items[pos] = moved
		moved.pos = pos
		return
	}
	if len(b.items) <= 1 {
		b.items[0] = moved
		moved.pos = 0
		b.isHeap = false
		return
	}
	if pos > 0 && moved.name < b.items[(pos-1)/2].name {
		b.siftUp(pos, moved)
	} else {
		b.siftDown(pos, moved)
	}
}

func (b *capacityBucket) min() CESName {
	if b.isHeap || len(b.items) == 1 {
		return b.items[0].name
	}
	if len(b.items) > heapThreshold {
		b.heapify()
		return b.items[0].name
	}
	best := b.items[0].name
	for _, d := range b.items[1:] {
		if d.name < best {
			best = d.name
		}
	}
	return best
}

func (b *capacityBucket) heapify() {
	for i := len(b.items)/2 - 1; i >= 0; i-- {
		b.siftDown(i, b.items[i])
	}
	b.isHeap = true
}

func (b *capacityBucket) siftUp(i int, d *CESData) {
	items := b.items
	for i > 0 {
		p := (i - 1) / 2
		parent := items[p]
		if d.name >= parent.name {
			break
		}
		items[i] = parent
		parent.pos = i
		i = p
	}
	items[i] = d
	d.pos = i
}

func (b *capacityBucket) siftDown(i int, d *CESData) {
	items := b.items
	n := len(items)
	for {
		c := 2*i + 1
		if c >= n {
			break
		}
		if r := c + 1; r < n && items[r].name < items[c].name {
			c = r
		}
		child := items[c]
		if d.name <= child.name {
			break
		}
		items[i] = child
		child.pos = i
		i = c
	}
	items[i] = d
	d.pos = i
}
