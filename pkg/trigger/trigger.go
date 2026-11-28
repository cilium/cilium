// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package trigger

import (
	"fmt"

	"github.com/cilium/cilium/pkg/lock"
	"github.com/cilium/cilium/pkg/time"
)

// MetricsObserver is the interface a metrics collector has to implement in
// order to collect trigger metrics
type MetricsObserver interface {
	// PostRun is called after a trigger run with the call duration, the
	// latency between 1st queue request and the call run and the number of
	// queued events folded into the last run
	PostRun(callDuration, latency time.Duration, folds int)

	// QueueEvent is called when Trigger() is called to schedule a trigger
	// run
	QueueEvent(reason string)
}

// Parameters are the user specified parameters
type Parameters struct {
	// MinInterval is the minimum required interval between invocations of
	// TriggerFunc
	MinInterval time.Duration

	// TriggerFunc is the function to be called when Trigger() is called
	// while respecting MinInterval and serialization
	TriggerFunc func(reasons []string)

	// ShutdownFunc is called when the trigger is shut down
	ShutdownFunc func()

	MetricsObserver MetricsObserver

	// Name is the unique name of the trigger. It must be provided in a
	// format compatible to be used as prometheus name string.
	Name string
}

type reasonStack map[string]struct{}

func newReasonStack() reasonStack {
	return map[string]struct{}{}
}

func (r reasonStack) add(reason string) {
	r[reason] = struct{}{}
}

func (r reasonStack) slice() []string {
	result := make([]string, len(r))
	i := 0
	for reason := range r {
		result[i] = reason
		i++
	}
	return result
}

// Trigger represents an active trigger logic. Use NewTrigger() to create a
// trigger
type Trigger struct {
	// mutex protects the pending trigger state (numFolds, foldedReasons,
	// waitStart) between TriggerWithReason() and waiter()
	mutex lock.Mutex

	// params are the user specified parameters
	params Parameters

	// lastTrigger is the timestamp of the last invoked trigger
	lastTrigger time.Time

	// wakeupChan is used to wake up the background trigger routine
	wakeupChan chan struct{}

	// closeChan is used to stop the background trigger routine
	closeChan chan struct{}

	// numFolds is the current count of folds that happened into the
	// currently scheduled trigger. A run is pending if it is non-zero.
	numFolds int

	// foldedReasons is the sum of all unique reasons folded together.
	foldedReasons reasonStack

	waitStart time.Time
}

// NewTrigger returns a new trigger based on the provided parameters
func NewTrigger(p Parameters) (*Trigger, error) {
	if p.TriggerFunc == nil {
		return nil, fmt.Errorf("trigger function is nil")
	}

	t := &Trigger{
		params:        p,
		wakeupChan:    make(chan struct{}, 1),
		closeChan:     make(chan struct{}, 1),
		foldedReasons: newReasonStack(),
	}

	// Guarantee that initial trigger has no delay
	if p.MinInterval > time.Duration(0) {
		t.lastTrigger = time.Now().Add(-1 * p.MinInterval)
	}

	go t.waiter()

	return t, nil
}

// needsDelay returns whether and how long of a delay is required to fullfil
// MinInterval
func (t *Trigger) needsDelay() (bool, time.Duration) {
	if t.params.MinInterval == time.Duration(0) {
		return false, 0
	}

	sleepTime := time.Since(t.lastTrigger.Add(t.params.MinInterval))
	return sleepTime < 0, sleepTime * -1
}

// Trigger triggers the call to TriggerFunc as specified in the parameters
// provided to NewTrigger(). It respects MinInterval and ensures that calls to
// TriggerFunc are serialized. This function is non-blocking and will return
// immediately before TriggerFunc is potentially triggered and has completed.
func (t *Trigger) TriggerWithReason(reason string) {
	t.mutex.Lock()
	if t.numFolds == 0 {
		t.waitStart = time.Now()
	}
	t.numFolds++
	t.foldedReasons.add(reason)
	t.mutex.Unlock()

	if t.params.MetricsObserver != nil {
		t.params.MetricsObserver.QueueEvent(reason)
	}

	// Wake the waiter up. This must come after incrementing t.numFolds, as
	// nothing else wakes the waiter up. A dropped send is fine: a token is
	// already buffered and the waiter checks t.numFolds after receiving it.
	select {
	case t.wakeupChan <- struct{}{}:
	default:
	}
}

// Trigger triggers the call to TriggerFunc as specified in the parameters
// provided to NewTrigger(). It respects MinInterval and ensures that calls to
// TriggerFunc are serialized. This function is non-blocking and will return
// immediately before TriggerFunc is potentially triggered and has completed.
func (t *Trigger) Trigger() {
	t.TriggerWithReason("")
}

// Shutdown stops the trigger mechanism
func (t *Trigger) Shutdown() {
	close(t.closeChan)
}

// waiter runs TriggerFunc whenever a run is pending. It only wakes up on a
// token from wakeupChan or on shutdown, and checks for a pending run after
// every wakeup. See TriggerWithReason for why no trigger can be missed.
func (t *Trigger) waiter() {
	// timer implements the MinInterval delay. It is only allocated on the
	// first delay and reused afterwards, as delays may happen on every run.
	var timer *time.Timer
	for {
		t.mutex.Lock()
		pending := t.numFolds > 0
		t.mutex.Unlock()

		if pending {
			// The pending state is only taken after the delay, so that
			// triggers arriving during the delay are folded into this
			// run instead of scheduling another one.
			if delayNeeded, delay := t.needsDelay(); delayNeeded {
				if timer == nil {
					timer = time.NewTimer(delay)
				} else {
					timer.Reset(delay)
				}
				select {
				case <-timer.C:
				case <-t.closeChan:
					// Do not hold up the shutdown for the rest of
					// the delay only to run TriggerFunc once more.
					timer.Stop()
					t.shutdown()
					return
				}
			}

			t.mutex.Lock()
			t.lastTrigger = time.Now()
			numFolds := t.numFolds
			t.numFolds = 0
			reasons := t.foldedReasons.slice()
			t.foldedReasons = newReasonStack()
			callLatency := time.Since(t.waitStart)
			t.mutex.Unlock()

			beforeTrigger := time.Now()
			t.params.TriggerFunc(reasons)

			if t.params.MetricsObserver != nil {
				callDuration := time.Since(beforeTrigger)
				t.params.MetricsObserver.PostRun(callDuration, callLatency, numFolds)
			}
		}

		select {
		case <-t.wakeupChan:
		case <-t.closeChan:
			t.shutdown()
			return
		}
	}
}

// shutdown runs ShutdownFunc, if any. It is called by waiter right before it
// returns.
func (t *Trigger) shutdown() {
	if t.params.ShutdownFunc != nil {
		t.params.ShutdownFunc()
	}
}
