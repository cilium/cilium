// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package trigger

import (
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/cilium/cilium/pkg/lock"
)

func TestNeedsDelay(t *testing.T) {
	tr := &Trigger{params: Parameters{}}

	needsDelay, _ := tr.needsDelay()
	require.False(t, needsDelay)

	tr.params.MinInterval = time.Second

	tr.lastTrigger = time.Now().Add(time.Second * -2)
	needsDelay, _ = tr.needsDelay()
	require.False(t, needsDelay)

	tr.lastTrigger = time.Now().Add(time.Millisecond * -900)
	needsDelay, _ = tr.needsDelay()
	require.True(t, needsDelay)
	time.Sleep(time.Millisecond * 200)
	needsDelay, _ = tr.needsDelay()
	require.False(t, needsDelay)
}

func TestMinInterval(t *testing.T) {
	var (
		mutex     lock.Mutex
		triggered int
	)

	tr, err := NewTrigger(Parameters{
		TriggerFunc: func(reasons []string) {
			mutex.Lock()
			triggered++
			mutex.Unlock()
		},
		MinInterval: time.Millisecond * 500,
	})
	require.NoError(t, err)
	require.NotNil(t, tr)

	for range 5 {
		tr.Trigger()
		time.Sleep(time.Millisecond * 20)
	}

	mutex.Lock()
	triggeredCopy := triggered
	mutex.Unlock()
	require.Equal(t, 1, triggeredCopy)

	tr.Shutdown()
}

func TestLongTrigger(t *testing.T) {
	var (
		mutex     lock.Mutex
		triggered int
	)

	tr, err := NewTrigger(Parameters{
		TriggerFunc: func(reasons []string) {
			mutex.Lock()
			triggered++
			mutex.Unlock()
			time.Sleep(time.Second)
		},
	})
	require.NoError(t, err)
	require.NotNil(t, tr)

	for range 5 {
		tr.Trigger()
		time.Sleep(time.Millisecond * 20)
	}

	mutex.Lock()
	triggeredCopy := triggered
	mutex.Unlock()
	require.Equal(t, 1, triggeredCopy)

	tr.Shutdown()
}

// TestTriggerDuringMinInterval checks that triggers arriving while the waiter
// sleeps to respect MinInterval are folded into the delayed run, and do not
// schedule another run once it completes.
func TestTriggerDuringMinInterval(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const minInterval = time.Second

		var (
			mutex lock.Mutex
			runs  [][]string
		)
		tr, err := NewTrigger(Parameters{
			TriggerFunc: func(reasons []string) {
				slices.Sort(reasons)
				mutex.Lock()
				runs = append(runs, reasons)
				mutex.Unlock()
			},
			MinInterval: minInterval,
		})
		require.NoError(t, err)
		defer tr.Shutdown()

		// The first trigger runs right away.
		tr.TriggerWithReason("a")
		synctest.Wait()

		// The second one makes the waiter sleep for MinInterval, and the
		// third one arrives during that sleep.
		tr.TriggerWithReason("b")
		synctest.Wait()
		tr.TriggerWithReason("c")

		// Leave enough time for the delayed run, and for another one after
		// a further MinInterval if the third trigger scheduled it.
		time.Sleep(3 * minInterval)
		synctest.Wait()

		mutex.Lock()
		defer mutex.Unlock()
		require.Equal(t, [][]string{{"a"}, {"b", "c"}}, runs)
	})
}

func TestShutdownFunc(t *testing.T) {
	done := make(chan struct{})
	tr, err := NewTrigger(Parameters{
		TriggerFunc: func(reasons []string) {},
		ShutdownFunc: func() {
			close(done)
		},
	})
	require.NoError(t, err)

	tr.Trigger()
	select {
	case <-done:
		t.Errorf("shutdown func called unexpectedly")
	default:
	}

	tr.Shutdown()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Errorf("timed out while waiting for shutdown func")
	}
}

// TestShutdownDuringMinInterval checks that a shutdown while the waiter sleeps
// to respect MinInterval completes right away, without running TriggerFunc for
// the pending trigger.
func TestShutdownDuringMinInterval(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var (
			mutex      lock.Mutex
			runs       [][]string
			shutdownAt time.Time
		)
		tr, err := NewTrigger(Parameters{
			TriggerFunc: func(reasons []string) {
				mutex.Lock()
				runs = append(runs, reasons)
				mutex.Unlock()
			},
			ShutdownFunc: func() {
				mutex.Lock()
				shutdownAt = time.Now()
				mutex.Unlock()
			},
			MinInterval: time.Minute,
		})
		require.NoError(t, err)

		// The first trigger runs right away.
		tr.TriggerWithReason("a")
		synctest.Wait()

		// The second one makes the waiter sleep for MinInterval.
		tr.TriggerWithReason("b")
		synctest.Wait()

		start := time.Now()
		tr.Shutdown()
		synctest.Wait()

		mutex.Lock()
		defer mutex.Unlock()
		require.Equal(t, [][]string{{"a"}}, runs)
		require.False(t, shutdownAt.IsZero(), "shutdown func not called")
		require.Equal(t, start, shutdownAt, "shutdown waited for MinInterval")
	})
}
