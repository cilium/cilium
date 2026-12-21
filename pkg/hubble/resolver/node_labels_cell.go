// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Hubble

package resolver

import (
	"context"

	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/job"
	"github.com/cilium/statedb"

	"github.com/cilium/cilium/pkg/hubble/resolver/types"
	"github.com/cilium/cilium/pkg/node"
)

type nodeLabelsGetterParams struct {
	cell.In

	JobGroup job.Group
	DB       *statedb.DB
	Nodes    statedb.Table[*node.Node]
	IPGetter types.IPGetter
	Config   *types.NodeLabelsConfig `optional:"true"`
}

// NewNodeLabelsGetter returns a NodeLabelsGetter kept up to date with the
// StateDB node table by a job.OneShot. When Config disables node labels
// lookups, no background watcher is started and nil is returned.
func NewNodeLabelsGetter(params nodeLabelsGetterParams) types.NodeLabelsGetter {
	if params.Config != nil && !params.Config.Enabled {
		return nil
	}

	watcher := NewNodeLabelsWatcher(params.IPGetter)

	params.JobGroup.Add(job.OneShot(
		"hubble-node-labels-watcher",
		func(ctx context.Context, _ cell.Health) error {
			return watcher.Run(ctx, params.DB, params.Nodes)
		},
	))

	return watcher
}
