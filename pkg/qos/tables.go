// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package qos

import (
	"strconv"
	"strings"

	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/job"
	"github.com/cilium/statedb"
	"github.com/cilium/statedb/index"

	"github.com/cilium/cilium/pkg/k8s"
	"github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2alpha1"
	"github.com/cilium/cilium/pkg/k8s/client"
	"github.com/cilium/cilium/pkg/k8s/synced"
	"github.com/cilium/cilium/pkg/k8s/utils"
	"github.com/cilium/cilium/pkg/promise"
	"github.com/cilium/cilium/pkg/qos/config"
)

const (
	MechanismsTableName = "qos-mechanisms"
	ClassesTableName    = "qos-classes"
	PoliciesTableName   = "qos-policies"
)

type k8sObject interface {
	GetNamespace() string
	GetName() string
}

func nameIndex[Obj k8sObject]() statedb.Index[Obj, string] {
	return statedb.Index[Obj, string]{
		Name: "name",
		FromObject: func(obj Obj) index.KeySet {
			if ns := obj.GetNamespace(); ns != "" {
				return index.NewKeySet(index.String(ns + "/" + obj.GetName()))
			}
			return index.NewKeySet(index.String(obj.GetName()))
		},
		FromKey:    index.String,
		FromString: index.FromString,
		Unique:     true,
	}
}

// Mechanism is a CiliumQoSMechanism as stored in the qos-mechanisms table.
type Mechanism struct {
	*v2alpha1.CiliumQoSMechanism
}

func (Mechanism) TableHeader() []string { return []string{"Name", "Type"} }

func (m Mechanism) TableRow() []string {
	return []string{m.Name, string(m.Spec.Type)}
}

// QoSClass is a CiliumQoSClass as stored in the qos-classes table.
type QoSClass struct {
	*v2alpha1.CiliumQoSClass
}

func (QoSClass) TableHeader() []string { return []string{"Name", "Mechanism", "Priority"} }

func (c QoSClass) TableRow() []string {
	return []string{c.Name, c.Spec.MechanismRef.Name, strconv.FormatInt(int64(c.Spec.Priority), 10)}
}

// Policy is a CiliumQoSPolicy as stored in the qos-policies table.
type Policy struct {
	*v2alpha1.CiliumQoSPolicy
}

func (Policy) TableHeader() []string { return []string{"Name", "Classes"} }

func (p Policy) TableRow() []string {
	var classes []string
	for _, rule := range p.Spec.Egress {
		for _, ref := range rule.QoSClassRefs {
			classes = append(classes, ref.Name)
		}
	}
	return []string{p.Namespace + "/" + p.Name, strings.Join(classes, ", ")}
}

var (
	mechanismNameIndex = nameIndex[Mechanism]()
	classNameIndex     = nameIndex[QoSClass]()
	policyNameIndex    = nameIndex[Policy]()
)

type tablesParams struct {
	cell.In

	Config    config.Config
	DB        *statedb.DB
	JobGroup  job.Group
	Clientset client.Clientset
	CRDSync   promise.Promise[synced.CRDSync]
}

type tablesOut struct {
	cell.Out

	Mechanisms statedb.Table[Mechanism]
	Classes    statedb.Table[QoSClass]
	Policies   statedb.Table[Policy]
}

// newTables creates the tables of QoS resources, and reflects the resources
// into them when QoS is enabled.
func newTables(p tablesParams) (tablesOut, error) {
	mechanisms, err := statedb.NewTable(p.DB, MechanismsTableName, mechanismNameIndex)
	if err != nil {
		return tablesOut{}, err
	}
	classes, err := statedb.NewTable(p.DB, ClassesTableName, classNameIndex)
	if err != nil {
		return tablesOut{}, err
	}
	policies, err := statedb.NewTable(p.DB, PoliciesTableName, policyNameIndex)
	if err != nil {
		return tablesOut{}, err
	}

	if p.Config.EnableQoS && p.Clientset.IsEnabled() {
		cs := p.Clientset.CiliumV2alpha1()
		if err := k8s.RegisterReflector(p.JobGroup, p.DB, k8s.ReflectorConfig[Mechanism]{
			Name:          "qos-mechanisms",
			Table:         mechanisms,
			ListerWatcher: utils.ListerWatcherFromTyped(cs.CiliumQoSMechanisms()),
			CRDSync:       p.CRDSync,
			MetricScope:   "CiliumQoSMechanism",
			Transform: func(_ statedb.ReadTxn, obj any) (Mechanism, bool) {
				o, ok := obj.(*v2alpha1.CiliumQoSMechanism)
				return Mechanism{o}, ok
			},
		}); err != nil {
			return tablesOut{}, err
		}
		if err := k8s.RegisterReflector(p.JobGroup, p.DB, k8s.ReflectorConfig[QoSClass]{
			Name:          "qos-classes",
			Table:         classes,
			ListerWatcher: utils.ListerWatcherFromTyped(cs.CiliumQoSClasses()),
			CRDSync:       p.CRDSync,
			MetricScope:   "CiliumQoSClass",
			Transform: func(_ statedb.ReadTxn, obj any) (QoSClass, bool) {
				o, ok := obj.(*v2alpha1.CiliumQoSClass)
				return QoSClass{o}, ok
			},
		}); err != nil {
			return tablesOut{}, err
		}
		if err := k8s.RegisterReflector(p.JobGroup, p.DB, k8s.ReflectorConfig[Policy]{
			Name:          "qos-policies",
			Table:         policies,
			ListerWatcher: utils.ListerWatcherFromTyped(cs.CiliumQoSPolicies("")),
			CRDSync:       p.CRDSync,
			MetricScope:   "CiliumQoSPolicy",
			Transform: func(_ statedb.ReadTxn, obj any) (Policy, bool) {
				o, ok := obj.(*v2alpha1.CiliumQoSPolicy)
				return Policy{o}, ok
			},
		}); err != nil {
			return tablesOut{}, err
		}
	}

	return tablesOut{
		Mechanisms: mechanisms,
		Classes:    classes,
		Policies:   policies,
	}, nil
}
