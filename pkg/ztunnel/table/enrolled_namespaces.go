// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package table

import (
	"github.com/cilium/statedb"
	"github.com/cilium/statedb/index"
	"github.com/cilium/statedb/reconciler"

	k8sTables "github.com/cilium/cilium/pkg/k8s/tables"
)

type EnrolledNamespace struct {
	// Name is the namespace. PodUID is set for an individual pod enrollment.
	Name, PodName, PodUID, ServiceAccount string
	Status                                reconciler.Status
}

// TableHeader implements statedb.TableWritable.
func (ns *EnrolledNamespace) TableHeader() []string {
	return []string{"Namespace", "Pod", "Status"}
}

// TableRow implements statedb.TableWritable.
func (ns *EnrolledNamespace) TableRow() []string {
	return []string{ns.Name, ns.PodName, ns.Status.String()}
}

var _ statedb.TableWritable = &EnrolledNamespace{}

// GetStatus returns the reconciliation status. Used to provide the
// reconciler access to it.
func (ns EnrolledNamespace) GetStatus() reconciler.Status {
	return ns.Status
}

// SetStatus sets the reconciliation status.
// Used by the reconciler to update the reconciliation status of the EnrolledNamespace.
func (ns *EnrolledNamespace) SetStatus(status reconciler.Status) *EnrolledNamespace {
	ns.Status = status
	return ns
}

// Clone returns a shallow copy of the EnrolledNamespace.
func (ns *EnrolledNamespace) Clone() *EnrolledNamespace {
	e := *ns
	return &e
}

var (
	enrolledNamespacesNameIndex = statedb.Index[*EnrolledNamespace, string]{
		Name: "name",
		FromObject: func(ns *EnrolledNamespace) index.KeySet {
			if ns.PodUID != "" {
				return index.NewKeySet(index.String(ns.Name + "/" + ns.PodUID))
			}
			return index.NewKeySet(index.String(ns.Name))
		},
		FromKey: index.String,
		Unique:  true,
	}

	serviceAccountIndex = statedb.Index[*EnrolledNamespace, string]{
		Name: "service-account",
		FromObject: func(ns *EnrolledNamespace) index.KeySet {
			if ns.PodUID == "" {
				return index.KeySet{}
			}
			return index.NewKeySet(index.String(ns.Name + "/" + ns.ServiceAccount))
		},
		FromKey: index.String,
	}

	PodEnrollmentsByServiceAccount = serviceAccountIndex.Query

	// EnrolledNamespaceByName queries the enrolled namespaces table by name.
	EnrolledNamespaceByName = enrolledNamespacesNameIndex.Query
)

func NewEnrolledNamespacesTable(db *statedb.DB) (statedb.RWTable[*EnrolledNamespace], error) {
	return statedb.NewTable(
		db,
		"mtls-enrolled-namespaces",
		enrolledNamespacesNameIndex,
		serviceAccountIndex,
	)
}

func K8sNamespaceToEnrolledNamespace(ns k8sTables.Namespace, deleted bool) (*EnrolledNamespace, statedb.DeriveResult) {
	enrolled := true
	if mtlsValue, exists := ns.Labels[EnrollmentLabel]; !exists || mtlsValue != "true" {
		enrolled = false
	}
	if deleted || !enrolled {
		return &EnrolledNamespace{
			Name:   ns.Name,
			Status: reconciler.StatusPending(),
		}, statedb.DeriveDelete
	}
	return &EnrolledNamespace{
		Name:   ns.Name,
		Status: reconciler.StatusPending(),
	}, statedb.DeriveInsert
}
