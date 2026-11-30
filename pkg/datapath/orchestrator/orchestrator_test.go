// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium
// This file was not reviewed by a human before submission

package orchestrator

import (
	"context"
	"sync"
	"testing"

	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/hivetest"
	"github.com/cilium/hive/job"
	"github.com/stretchr/testify/require"

	"github.com/cilium/cilium/daemon/cmd/cni"
	"github.com/cilium/cilium/pkg/hive"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/promise"
	"github.com/cilium/cilium/pkg/time"
)

func startReadinessOrchestrator(t *testing.T) (*orchestrator, promise.Promise[cni.DatapathReady], func()) {
	t.Helper()

	resolver, ready := promise.New[cni.DatapathReady]()
	_, configReady := promise.New[*option.DaemonConfig]()
	logger := hivetest.Logger(t)
	var o *orchestrator
	h := hive.New(cell.Invoke(func(group job.Group) {
		o = newOrchestrator(orchestratorParams{
			Log:           logger,
			JobGroup:      group,
			ConfigPromise: configReady,
			DatapathReady: resolver,
		})
	}))
	require.NoError(t, h.Start(logger, t.Context()))
	stop := sync.OnceFunc(func() {
		require.NoError(t, h.Stop(logger, context.Background()))
	})
	t.Cleanup(stop)
	return o, ready, stop
}

func TestDatapathReadinessOnShutdown(t *testing.T) {
	o, ready, stop := startReadinessOrchestrator(t)
	stop()
	close(o.dpInitialized)

	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	_, err := ready.Await(ctx)
	require.ErrorIs(t, err, context.DeadlineExceeded)
}
