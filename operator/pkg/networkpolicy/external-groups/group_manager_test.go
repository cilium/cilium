// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package externalgroups

import (
	"testing"

	"github.com/cilium/hive/hivetest"
	"github.com/cilium/statedb"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/sets"

	"github.com/cilium/cilium/pkg/policy/api"
)

// some test variables
var (
	owner1 = Owner{
		Group:     "example.com",
		Kind:      "policy",
		Namespace: "testns",
		Name:      "owner1",
	}
	owner2 = Owner{
		Group:     "example.com",
		Kind:      "policy",
		Namespace: "testns",
		Name:      "owner2",
	}
	gk = schema.GroupKind{Group: owner1.Group, Kind: owner1.Kind}

	group1   = &api.Groups{AWS: &api.AWSGroup{SecurityGroupsNames: []string{"dummy1"}}}
	groups1  = []*api.Groups{group1}
	group1id = group1.Hash()

	group2   = &api.Groups{AWS: &api.AWSGroup{SecurityGroupsNames: []string{"dummy2"}}}
	groups2  = []*api.Groups{group2}
	group2id = group2.Hash()
	groups12 = []*api.Groups{group1, group2}
)

func newEGM(t *testing.T) *externalGroupManager {
	params := ExternalGroupManagerParams{
		Cfg: defaultExtGroupConfig,
		Log: hivetest.Logger(t),
		DB:  statedb.New(),
	}
	var err error
	params.EGTable, err = NewExternalGroupTable(params.DB)
	if err != nil {
		t.Error(err)
	}

	return newGroupManager(params)
}

func TestSetResourceGroups(t *testing.T) {
	egm := newEGM(t)

	checkGroups := func(owner Owner, groups []*api.Groups) {
		t.Helper()

		wantIDs := sets.Set[string]{}
		for _, group := range groups {
			wantIDs.Insert(group.Hash())
		}

		haveIDs := sets.Set[string]{}

		rtx := egm.db.ReadTxn()
		for group := range egm.tbl.All(rtx) {
			if group.Owners.Has(owner) {
				haveIDs.Insert(group.ID)
			}
		}

		require.Equal(t, wantIDs, haveIDs, "Owner %s did not have the correct set of groups", owner)
	}

	var last1, last2 []*api.Groups

	check := func() {
		checkGroups(owner1, last1)
		checkGroups(owner2, last2)
	}

	set1 := func(g []*api.Groups) {
		last1 = g
		egm.SetResourceGroups(gk, owner1.Namespace, owner1.Name, g)
		check()
	}
	set2 := func(g []*api.Groups) {
		last2 = g
		egm.SetResourceGroups(gk, owner2.Namespace, owner2.Name, g)
		check()
	}

	set1(groups1)
	set2(groups2)
	set1(groups12)
	set1(nil)
	require.Contains(t, egm.emptyResources, owner1)
	set1(nil)
	require.Contains(t, egm.emptyResources, owner1)
	set2(groups1)
	set1(groups12)
	require.NotContains(t, egm.emptyResources, owner1)
	set2(nil)
	set1(nil)
	set1(groups12)
	set2(groups12)
}

func TestExternalGroupMaxGroupSize(t *testing.T) {
	o1 := Owner{
		Group:     "blee.com",
		Kind:      "policy",
		Namespace: "ns-1",
		Name:      "owner1",
	}

	o2 := Owner{
		Group:     "fred.com",
		Kind:      "policy",
		Namespace: "ns-2",
		Name:      "owner2",
	}

	uu := map[string]struct {
		max              int
		o1, o2           Owner
		groups1, groups2 []*api.Groups
		ec1, ec2         int
	}{
		"no-limit": {
			max: 0,
			o1:  o1,
			groups1: []*api.Groups{
				{AWS: &api.AWSGroup{SecurityGroupsNames: []string{"grp1.1"}}},
				{AWS: &api.AWSGroup{SecurityGroupsNames: []string{"grp1.2"}}},
			},
			o2: o2,
			groups2: []*api.Groups{
				{AWS: &api.AWSGroup{SecurityGroupsNames: []string{"grp2.1"}}},
			},
			ec1: 2,
			ec2: 1,
		},

		"limited": {
			max: 1,
			groups1: []*api.Groups{
				{AWS: &api.AWSGroup{SecurityGroupsNames: []string{"grp1.1"}}},
				{AWS: &api.AWSGroup{SecurityGroupsNames: []string{"grp1.2"}}},
			},
			o2: o2,
			groups2: []*api.Groups{
				{AWS: &api.AWSGroup{SecurityGroupsNames: []string{"grp2.1"}}},
			},
			ec1: 1,
			ec2: 1,
		},
	}

	for k, u := range uu {
		t.Run(k, func(t *testing.T) {
			egm := newEGM(t)
			egm.cfg.ExternalGroupMaxGroupSizePerNS = u.max

			gk1 := schema.GroupKind{Group: u.o1.Group, Kind: u.o1.Kind}
			egm.SetResourceGroups(gk1, o1.Namespace, o1.Name, u.groups1)
			require.NotContains(t, egm.emptyResources, o1)
			require.Equal(t, u.ec1, egm.externalGroupSizeForNS(o1.Namespace))

			gk2 := schema.GroupKind{Group: u.o2.Group, Kind: u.o2.Kind}
			egm.SetResourceGroups(gk2, o2.Namespace, o2.Name, u.groups2)
			require.NotContains(t, egm.emptyResources, o2)
			require.Equal(t, u.ec1, egm.externalGroupSizeForNS(o1.Namespace))
			require.Equal(t, u.ec2, egm.externalGroupSizeForNS(o2.Namespace))
		})
	}
}
