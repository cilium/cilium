// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package ztunnel

import (
	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/job"
	"github.com/cilium/statedb"
	"github.com/cilium/statedb/reconciler"

	"github.com/cilium/cilium/operator/pkg/ztunnel/config"
	ztunnelReconciler "github.com/cilium/cilium/operator/pkg/ztunnel/reconciler"
	"github.com/cilium/cilium/operator/pkg/ztunnel/spire"
	"github.com/cilium/cilium/pkg/k8s/client"
	k8sTables "github.com/cilium/cilium/pkg/k8s/tables"
	"github.com/cilium/cilium/pkg/metrics"
	"github.com/cilium/cilium/pkg/ztunnel/table"
)

// Cell manages SPIRE enrollment for namespaces when ztunnel encryption is enabled.
var Cell = cell.Module(
	"ztunnel",
	"ZTunnel SPIRE Enrollment",

	cell.Config(config.DefaultConfig),
	spire.Cell,
	metrics.Metric(ztunnelReconciler.NewMetrics),
	cell.Provide(
		k8sTables.NewNamespaceTableAndReflector,
		table.NewEnrolledNamespacesTable,
		func(jg job.Group, db *statedb.DB, cs client.Clientset, cfg config.Config) (statedb.Table[table.EnrolledPod], error) {
			return table.NewEnrolledPodsTable(jg, db, cs, cfg.UseSpireCA())
		},
		ztunnelReconciler.NewServiceAccountTable,
		ztunnelReconciler.NewEnrollmentReconciler,
	),
	cell.Invoke(statedb.Derive("derive-desired-mtls-namespace-enrollments", table.K8sNamespaceToEnrolledNamespace)),
	cell.Invoke(statedb.Derive("derive-desired-mtls-pod-enrollments", table.PodToEnrollment)),
	cell.Invoke(registerEnrollmentReconciler),
	cell.Invoke(enableMetrics),
)

func enableMetrics(cfg config.Config, m *ztunnelReconciler.Metrics) {
	if cfg.EnableZTunnel {
		m.EnrollmentOps.SetEnabled(true)
	}
}

func registerEnrollmentReconciler(
	cfg config.Config,
	params reconciler.Params,
	ops reconciler.Operations[*table.EnrolledNamespace],
	tbl statedb.RWTable[*table.EnrolledNamespace],
) error {
	// The reconciler manages SPIRE entries for enrolled namespaces, so it only
	// runs when ztunnel is configured to use an external SPIRE CA. With the
	// internal CA there is no SPIRE server to enroll against.
	if !cfg.UseSpireCA() {
		return nil
	}
	_, err := reconciler.Register(
		params,
		tbl,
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
