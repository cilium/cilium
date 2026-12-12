// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package ciliumendpointslice

import (
	"time"

	"github.com/cilium/cilium/pkg/lock"
)

// queueState tracks the CESs in the queue and hands out their queue
// priorities. Its zero value is ready to use.
type queueState struct {
	lock    lock.Mutex
	pending map[CESKey]pendingCES
	// virtualTime is the tag of the last dequeued CES. A class that was idle
	// restarts from here, so it cannot save up credit and burst later.
	virtualTime int
	// lastPriorityTag and lastStandardTag are the tags given to the last
	// enqueued CES of each class.
	lastPriorityTag int
	lastStandardTag int
}

// pendingCES is a CES that was enqueued and not yet processed.
type pendingCES struct {
	enqueuedAt time.Time
	priority   int
}

// enqueue returns the queue priority for ces from a virtual finish tag, as in
// self-clocked fair queuing (S. J. Golestani, "A Self-Clocked Fair Queueing
// Scheme for Broadband Applications", INFOCOM 1994). Each CES advances the tag
// of its class by 1 for priority namespaces and by priorityShare otherwise, and
// the queue serves the lowest tag first. A pending CES keeps the priority of
// its first enqueue. Updating it again doesn't advance the tag of its class,
// so a busy CES can't push back the others, and a namespace changing class
// can't move it ahead without paying for it. A retry reports no queueing
// delay, so the backoff doesn't count as time spent waiting.
func (s *queueState) enqueue(ces CESKey, isPriority, isRetry bool) int {
	s.lock.Lock()
	defer s.lock.Unlock()
	if p, ok := s.pending[ces]; ok {
		return p.priority
	}
	if s.pending == nil {
		s.pending = make(map[CESKey]pendingCES)
	}
	last, stride := &s.lastStandardTag, priorityShare
	if isPriority {
		last, stride = &s.lastPriorityTag, 1
	}
	*last = max(s.virtualTime, *last) + stride
	p := pendingCES{priority: queuePriority(*last, isPriority)}
	if !isRetry {
		p.enqueuedAt = time.Now()
	}
	s.pending[ces] = p
	return p.priority
}

// dequeue advances virtualTime to the tag of ces and forgets ces. It returns
// how long ces waited in the queue and whether it is from a priority namespace.
func (s *queueState) dequeue(ces CESKey, priority int) (wait time.Duration, isPriority bool) {
	tag, isPriority := parseQueuePriority(priority)
	s.lock.Lock()
	defer s.lock.Unlock()
	s.virtualTime = max(s.virtualTime, tag)
	p := s.pending[ces]
	delete(s.pending, ces)
	if p.enqueuedAt.IsZero() {
		return 0, isPriority
	}
	return time.Since(p.enqueuedAt), isPriority
}

// queuePriority converts a tag into a queue priority. Lower tags get higher
// priorities and priority namespaces win ties.
func queuePriority(tag int, isPriority bool) int {
	if isPriority {
		return -2 * tag
	}
	return -2*tag - 1
}

func parseQueuePriority(priority int) (tag int, isPriority bool) {
	return -priority / 2, priority%2 == 0
}
