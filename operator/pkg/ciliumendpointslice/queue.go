// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package ciliumendpointslice

import (
	"time"

	"github.com/cilium/cilium/pkg/lock"
)

// queueState tracks the CESs in the queue. Its zero value is ready to use.
type queueState struct {
	lock       lock.Mutex
	enqueuedAt map[CESKey]time.Time
}

// enqueue records when ces was enqueued, unless it is already in the queue.
func (s *queueState) enqueue(ces CESKey) {
	s.lock.Lock()
	defer s.lock.Unlock()
	if s.enqueuedAt == nil {
		s.enqueuedAt = make(map[CESKey]time.Time)
	}
	if _, exists := s.enqueuedAt[ces]; !exists {
		s.enqueuedAt[ces] = time.Now()
	}
}

// dequeue forgets ces and returns how long it waited in the queue.
func (s *queueState) dequeue(ces CESKey) float64 {
	s.lock.Lock()
	defer s.lock.Unlock()
	enqueued, exists := s.enqueuedAt[ces]
	if !exists {
		return 0
	}
	delete(s.enqueuedAt, ces)
	return time.Since(enqueued).Seconds()
}
