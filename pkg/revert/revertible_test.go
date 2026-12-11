// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package revert

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

type testRevertible struct {
	revert   func() error
	finalize func()
}

func (r testRevertible) Revert() error {
	return r.revert()
}

func (r testRevertible) Finalize() {
	r.finalize()
}

func TestRevertiblesFinalizeInForwardOrder(t *testing.T) {
	var completed []string
	var revertibles Revertibles
	revertibles.AddFinalize(func() { completed = append(completed, "finalize-only") })
	revertibles.Add(testRevertible{
		revert:   func() error { return nil },
		finalize: func() { completed = append(completed, "revertible") },
	})
	revertibles.AddRevert(func() error {
		completed = append(completed, "revert-only")
		return nil
	})

	revertibles.Finalize()
	require.Equal(t, []string{"finalize-only", "revertible"}, completed)
}

func TestRevertiblesRevertInReverseOrder(t *testing.T) {
	var completed []string
	var revertibles Revertibles
	revertibles.AddRevert(func() error {
		completed = append(completed, "revert-only")
		return nil
	})
	revertibles.Add(testRevertible{
		revert: func() error {
			completed = append(completed, "revertible")
			return nil
		},
		finalize: func() {},
	})
	revertibles.AddFinalize(func() { completed = append(completed, "finalize-only") })

	require.NoError(t, revertibles.Revert())
	require.Equal(t, []string{"revertible", "revert-only"}, completed)
}

func TestRevertiblesContinueAfterErrors(t *testing.T) {
	oldestErr := errors.New("oldest revert failed")
	newestErr := errors.New("newest revert failed")
	var completed []string
	var revertibles Revertibles
	for _, step := range []struct {
		name string
		err  error
	}{
		{name: "oldest", err: oldestErr},
		{name: "middle"},
		{name: "newest", err: newestErr},
	} {
		revertibles.AddRevert(func() error {
			completed = append(completed, step.name)
			return step.err
		})
	}

	err := revertibles.Revert()
	require.Equal(t, []string{"newest", "middle", "oldest"}, completed)
	require.ErrorIs(t, err, newestErr)
	require.ErrorIs(t, err, oldestErr)
}
