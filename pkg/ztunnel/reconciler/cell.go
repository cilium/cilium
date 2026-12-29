// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package reconciler

import (
	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/job"
	"github.com/cilium/statedb"
	"github.com/cilium/statedb/reconciler"

	"github.com/cilium/cilium/pkg/k8s/client"
	"github.com/cilium/cilium/pkg/ztunnel/config"
	"github.com/cilium/cilium/pkg/ztunnel/table"
)

type registerParams struct {
	cell.In

	Table            statedb.RWTable[*table.EnrolledNamespace]
	Config           config.Config
	ReconcilerParams reconciler.Params
}

var Cell = cell.Module(
	"enrollment-reconciler",
	"Reconciler for namespace enrollment for ztunnel mTLS",

	cell.Provide(
		table.NewEnrolledNamespacesTable,
		func(jg job.Group, db *statedb.DB, cs client.Clientset, cfg config.Config) (statedb.Table[table.EnrolledPod], error) {
			return table.NewEnrolledPodsTable(jg, db, cs, cfg.EnableZTunnel)
		},
		NewEnrollmentReconciler,
	),

	cell.Invoke(statedb.Derive("derive-desired-mtls-namespace-enrollments", table.K8sNamespaceToEnrolledNamespace)),
	cell.Invoke(statedb.Derive("derive-desired-mtls-pod-enrollments", table.PodToEnrollment)),

	cell.Invoke(registerEnrollmentReconciler),
)

func registerEnrollmentReconciler(
	params registerParams,
	ops reconciler.Operations[*table.EnrolledNamespace],
) error {
	if !params.Config.EnableZTunnel {
		return nil
	}

	_, err := reconciler.Register(
		params.ReconcilerParams,
		params.Table,
		(*table.EnrolledNamespace).Clone,
		(*table.EnrolledNamespace).SetStatus,
		(*table.EnrolledNamespace).GetStatus,
		ops,
		nil, // no batch operations support
		reconciler.WithoutPruning(),
	)
	if err != nil {
		return err
	}
	return nil
}
