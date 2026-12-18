// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium
package watchers

import (
	"fmt"
	"testing"

	"github.com/cilium/hive/hivetest"
	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	v1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8sTypes "k8s.io/apimachinery/pkg/types"

	"github.com/cilium/cilium/pkg/endpoint"
	v2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	"github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2alpha1"
	slim_metav1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
	"github.com/cilium/cilium/pkg/k8s/types"
)

const (
	testNamespace = "default"
)

type endpointUpdate struct {
	OldEP, NewEP *types.CiliumEndpoint
}

func repr(e *types.CiliumEndpoint) string {
	if e == nil {
		return "nil"
	}
	return fmt.Sprintf("CiliumEndpoint{Key: %q ID: %d}", fmt.Sprintf("%s/%s", e.Namespace, e.Name), e.Identity.ID)
}

func (u endpointUpdate) String() string {
	return fmt.Sprintf("(%s, %s)", repr(u.OldEP), repr(u.NewEP))
}

func epEqual(e1, e2 *types.CiliumEndpoint) bool {
	if (e1 == nil) != (e2 == nil) {
		return false
	}
	return e1 == nil ||
		(e1.Identity.ID == e2.Identity.ID &&
			e1.ServiceAccount == e2.ServiceAccount &&
			cmp.Equal(e1.Workload, e2.Workload))
}

func updateEqual(u1, u2 endpointUpdate) bool {
	return epEqual(u1.OldEP, u2.OldEP) && epEqual(u1.NewEP, u2.NewEP)
}

// endpointLess compares two endpoints for the purposes of sorting.
// Returns true if `b` is "greater".
// This function only considers name and ID, as those are the variables used during tests.
func endpointLess(a, b *types.CiliumEndpoint) bool {
	if a == nil {
		return true
	}
	if b == nil {
		return false
	}
	if b.Name == a.Name {
		return b.Identity.ID > a.Identity.ID
	}
	return b.Name > a.Name
}

// updateLess compares two endpoint updates for the purposes of sorting.
// This is safe because an update always has a new endpoint.
func updateLess(a, b endpointUpdate) bool {
	return endpointLess(a.NewEP, b.NewEP)
}

// fakeEPWatcher is a stub that stores observed events.
type fakeEPWatcher struct {
	updates []endpointUpdate
	deleted []*types.CiliumEndpoint
	events  []string
}

func newFakeEPWatcher() *fakeEPWatcher {
	return &fakeEPWatcher{}
}

func (w *fakeEPWatcher) reset() {
	w.updates = []endpointUpdate(nil)
	w.deleted = []*types.CiliumEndpoint(nil)
	w.events = []string(nil)
}

func (w *fakeEPWatcher) endpointUpdated(oldC, newC *types.CiliumEndpoint) {
	w.updates = append(w.updates, endpointUpdate{oldC, newC})
	w.events = append(w.events, fmt.Sprintf("update:%s->%s", repr(oldC), repr(newC)))
}

func (w *fakeEPWatcher) endpointDeleted(c *types.CiliumEndpoint) {
	w.deleted = append(w.deleted, c)
	w.events = append(w.events, fmt.Sprintf("delete:%s", repr(c)))
}

func (w *fakeEPWatcher) assertUpdate(u endpointUpdate) (string, bool) {
	var latest endpointUpdate
	if len(w.updates) > 0 {
		latest = w.updates[len(w.updates)-1]
	}
	if !updateEqual(latest, u) {
		return fmt.Sprintf("Expected %s, got %s", u, latest), false
	}
	return "", true
}

func (w *fakeEPWatcher) assertNoDelete() (string, bool) {
	if len(w.deleted) > 0 {
		return fmt.Sprintf("Expected no delete, got %v", w.deleted), false
	}
	return "", true
}

func (w *fakeEPWatcher) assertLastDelete(e *types.CiliumEndpoint) (string, bool) {
	var latest *types.CiliumEndpoint
	if len(w.deleted) > 0 {
		latest = w.deleted[len(w.deleted)-1]
	}
	if !epEqual(latest, e) {
		return fmt.Sprintf("Expected no delete, got %s", repr(latest)), false
	}
	return "", true
}

type cacheEntry struct {
	Key   string
	Value *endpoint.Endpoint
}

func newFakeEndpointCache(entries ...cacheEntry) *fakeEndpointCache {
	epByName := map[string]*endpoint.Endpoint{}
	for _, entry := range entries {
		epByName[entry.Key] = entry.Value
	}
	return &fakeEndpointCache{
		epByName: epByName,
	}
}

type fakeEndpointCache struct {
	epByName map[string]*endpoint.Endpoint
}

func (c *fakeEndpointCache) LookupCEPName(namespacedName string) *endpoint.Endpoint {
	// Current usage only necessitates returning non-nil object.
	if _, ok := c.epByName[namespacedName]; ok {
		return &endpoint.Endpoint{}
	}
	return nil
}

func newCES(name, namespace string, endpoints ...v2alpha1.CoreCiliumEndpoint) *v2alpha1.CiliumEndpointSlice {
	return &v2alpha1.CiliumEndpointSlice{
		Namespace: namespace,
		ObjectMeta: v1.ObjectMeta{
			Name: name,
		},
		Endpoints: endpoints,
	}
}

func newEndpoint(name, namespace string, id int64, serviceAccount string) *types.CiliumEndpoint {
	return &types.CiliumEndpoint{
		ObjectMeta: slim_metav1.ObjectMeta{
			Namespace: namespace,
			Name:      name,
		},
		Identity:       &v2.EndpointIdentity{ID: id},
		Encryption:     &v2.EncryptionSpec{},
		ServiceAccount: serviceAccount,
	}
}

func newEndpointWithPodUID(name, namespace string, id int64, serviceAccount, podUID string) *types.CiliumEndpoint {
	endpoint := newEndpoint(name, namespace, id, serviceAccount)
	endpoint.OwnerReferences = []slim_metav1.OwnerReference{
		{
			Kind: "Pod",
			UID:  k8sTypes.UID(podUID),
		},
	}
	return endpoint
}

func newEndpointWithWorkload(
	name, namespace string,
	id int64,
	serviceAccount string,
	workload *v2.EndpointWorkload,
) *types.CiliumEndpoint {
	endpoint := newEndpoint(name, namespace, id, serviceAccount)
	endpoint.Workload = workload
	return endpoint
}

// TestCESSubscriber_CEPTransfer tests a CEP being transferred between two
// CESes. The order of events:
// 1. CES add event for the new CES with latest CEP state
// 2. CES add event for the old CES with old CEP state
// 3. CES delete event for the old CES.
func TestCESSubscriber_CEPTransferOnStartup(t *testing.T) {
	cepNamespace := "ns1"
	cepName := "cep1"
	newCEPID := int64(3)
	oldCEPID := int64(2)
	fakeEPWatcher := newFakeEPWatcher()
	fakeEndpointCache := &fakeEndpointCache{}
	cesSub := &cesSubscriber{
		logger:    hivetest.Logger(t),
		epWatcher: fakeEPWatcher,
		epCache:   fakeEndpointCache,
		cepMap:    newCEPToCESMap(),
	}
	// Add for new CES
	cesSub.OnAdd(
		newCES("new-ces", cepNamespace,
			v2alpha1.CoreCiliumEndpoint{
				Name:           cepName,
				IdentityID:     newCEPID,
				ServiceAccount: "test-service-account",
			},
		))
	diff, ok := fakeEPWatcher.assertUpdate(endpointUpdate{
		NewEP: newEndpoint("cep1", "ns1", newCEPID, "test-service-account"),
	})
	if !ok {
		t.Fatal(diff)
	}
	// Add for old CES
	cesSub.OnAdd(
		newCES("old-ces", cepNamespace,
			v2alpha1.CoreCiliumEndpoint{
				Name:           cepName,
				IdentityID:     oldCEPID,
				ServiceAccount: "test-service-account",
			},
		))
	diff, ok = fakeEPWatcher.assertUpdate(endpointUpdate{
		OldEP: newEndpoint("cep1", "ns1", newCEPID, "test-service-account"),
		NewEP: newEndpoint("cep1", "ns1", oldCEPID, "test-service-account"),
	})
	if !ok {
		t.Fatal(diff)
	}
	// Delete the old CES
	cesSub.OnDelete(
		newCES("old-ces", cepNamespace,
			v2alpha1.CoreCiliumEndpoint{
				Name:           cepName,
				IdentityID:     oldCEPID,
				ServiceAccount: "test-service-account",
			},
		))
	diff, ok = fakeEPWatcher.assertUpdate(endpointUpdate{
		OldEP: newEndpoint("cep1", "ns1", oldCEPID, "test-service-account"),
		NewEP: newEndpoint("cep1", "ns1", newCEPID, "test-service-account"),
	})
	if !ok {
		t.Fatal(diff)
	}
	diff, ok = fakeEPWatcher.assertNoDelete()
	if !ok {
		t.Fatal(diff)
	}
	wantCEPMap := map[string]cesToCEPRef{
		"ns1/cep1": {
			"new-ces": newEndpoint("cep1", "ns1", 3, "test-service-account"),
		},
	}
	if diff := cmp.Diff(wantCEPMap, cesSub.cepMap.cepMap); diff != "" {
		t.Fatalf("Unexpected CEP map (-want +got):\n%s", diff)
	}
}

// TestCESSubscriber_CEPTransferViaUpdate tests a CEP being transferred between
// two CESes. The order of events:
// 1. CES add event for the old CES with old CEP state
// 2. CES update event for the old CES with deleting old CEP state
// 3. CES update event for the new CES with latest CEP state
func TestCESSubscriber_CEPTransferViaUpdate(t *testing.T) {
	cepNamespace := "ns1"
	cepName := "cep1"
	newCEPID := int64(3)
	oldCEPID := int64(2)
	fakeEPWatcher := newFakeEPWatcher()
	fakeEndpointCache := &fakeEndpointCache{}
	cesSub := &cesSubscriber{
		logger:    hivetest.Logger(t),
		epWatcher: fakeEPWatcher,
		epCache:   fakeEndpointCache,
		cepMap:    newCEPToCESMap(),
	}
	// Add for old CES
	cesSub.OnAdd(
		newCES("old-ces", cepNamespace,
			v2alpha1.CoreCiliumEndpoint{
				Name:           cepName,
				IdentityID:     oldCEPID,
				ServiceAccount: "test-service-account",
			},
		))
	diff, ok := fakeEPWatcher.assertUpdate(endpointUpdate{
		NewEP: newEndpoint("cep1", "ns1", oldCEPID, "test-service-account"),
	})
	if !ok {
		t.Fatal(diff)
	}
	// Update for old CES removing CEP
	cesSub.OnUpdate(
		newCES("old-ces", cepNamespace,
			v2alpha1.CoreCiliumEndpoint{
				Name:           cepName,
				IdentityID:     oldCEPID,
				ServiceAccount: "test-service-account",
			},
		),
		newCES("old-ces", cepNamespace))

	diff, ok = fakeEPWatcher.assertLastDelete(newEndpoint("cep1", "ns1", oldCEPID, "test-service-account"))
	if !ok {
		t.Fatal(diff)
	}
	// Update for new CES
	cesSub.OnUpdate(
		newCES("new-ces", cepNamespace),
		newCES("new-ces", cepNamespace,
			v2alpha1.CoreCiliumEndpoint{
				Name:           cepName,
				IdentityID:     newCEPID,
				ServiceAccount: "test-service-account",
			},
		))
	diff, ok = fakeEPWatcher.assertUpdate(endpointUpdate{
		NewEP: newEndpoint("cep1", "ns1", newCEPID, "test-service-account"),
	})
	if !ok {
		t.Fatal(diff)
	}
	wantCEPMap := map[string]cesToCEPRef{
		"ns1/cep1": {
			"new-ces": newEndpoint("cep1", "ns1", 3, "test-service-account"),
		},
	}
	if diff := cmp.Diff(wantCEPMap, cesSub.cepMap.cepMap); diff != "" {
		t.Fatalf("Unexpected CEP map (-want +got):\n%s", diff)
	}
}

func TestCESSubscriber_deleteCEPfromCES(t *testing.T) {
	for _, tc := range []struct {
		desc           string
		initCEPMap     map[string]cesToCEPRef
		initCurrentCES map[string]string
		deletedCesName string
		deletedCep     *types.CiliumEndpoint
		expectedUpdate endpointUpdate
		expectedDelete *types.CiliumEndpoint
	}{
		{
			desc: "delete CEP triggers deletion",
			initCEPMap: map[string]cesToCEPRef{
				"ns1/cep1": {
					"ces1": newEndpoint("cep1", "ns1", 3, "test-service-account"),
				},
			},
			initCurrentCES: map[string]string{"ns1/cep1": "ces1"},
			deletedCesName: "ces1",
			deletedCep:     newEndpoint("cep1", "ns1", 3, "test-service-account"),
			expectedDelete: newEndpoint("cep1", "ns1", 3, "test-service-account"),
		},
		{
			desc: "delete CEP triggers update",
			initCEPMap: map[string]cesToCEPRef{
				"ns1/cep1": {
					"ces1": newEndpoint("cep1", "ns1", 2, "test-service-account"),
					"ces2": newEndpoint("cep1", "ns1", 3, "test-service-account"),
				},
			},
			initCurrentCES: map[string]string{"ns1/cep1": "ces1"},
			deletedCesName: "ces1",
			deletedCep:     newEndpoint("cep1", "ns1", 2, "test-service-account"),
			expectedUpdate: endpointUpdate{
				OldEP: newEndpoint("cep1", "ns1", 2, "test-service-account"),
				NewEP: newEndpoint("cep1", "ns1", 3, "test-service-account"),
			},
		},
		{
			desc: "delete CEP triggers no update or deletion",
			initCEPMap: map[string]cesToCEPRef{
				"ns1/cep1": {
					"ces1": newEndpoint("cep1", "ns1", 1, "test-service-account"),
					"ces2": newEndpoint("cep1", "ns1", 2, "test-service-account"),
				},
			},
			initCurrentCES: map[string]string{"ns1/cep1": "ces1"},
			deletedCesName: "ces2",
			deletedCep:     newEndpoint("cep1", "ns1", 2, "test-service-account"),
		},
	} {
		t.Run(tc.desc, func(t *testing.T) {
			fakeEPWatcher := newFakeEPWatcher()
			cesSub := &cesSubscriber{
				logger:    hivetest.Logger(t),
				epWatcher: fakeEPWatcher,
				cepMap:    newCEPToCESMap(),
			}
			if tc.initCEPMap != nil {
				cesSub.cepMap.cepMap = tc.initCEPMap
			}
			if tc.initCurrentCES != nil {
				cesSub.cepMap.currentCES = tc.initCurrentCES
			}
			cepName := tc.deletedCep.Namespace + "/" + tc.deletedCep.Name
			cesSub.deleteCEPfromCES(cepName, tc.deletedCesName, tc.deletedCep)
			diff, ok := fakeEPWatcher.assertUpdate(tc.expectedUpdate)
			if !ok {
				t.Error(diff)
			}
			diff, ok = fakeEPWatcher.assertLastDelete(tc.expectedDelete)
			if !ok {
				t.Error(diff)
			}
		})
	}
}

func TestCEPToCESmap_insertCEP(t *testing.T) {
	for _, tc := range []struct {
		desc           string
		initCEPMap     map[string]cesToCEPRef
		initCurrentCES map[string]string
		initIPToCEPs   map[string][]string
		cesName        string
		cep            *types.CiliumEndpoint
		wantCEPMap     map[string]cesToCEPRef
		wantCurrentCES map[string]string
		wantIPToCEPs   map[string][]string
	}{
		{
			desc:    "add new cep",
			cep:     newEndpoint("cep1", "ns1", 3, "test-service-account"),
			cesName: "cesx",
			wantCEPMap: map[string]cesToCEPRef{
				"ns1/cep1": {
					"cesx": newEndpoint("cep1", "ns1", 3, "test-service-account"),
				},
			},
			wantCurrentCES: map[string]string{"ns1/cep1": "cesx"},
			wantIPToCEPs:   map[string][]string{},
		},
		{
			desc: "update cep object",
			initCEPMap: map[string]cesToCEPRef{
				"ns1/cep1": {
					"cesx": newEndpoint("cep1", "ns1", 3, "test-service-account"),
				},
			},
			initCurrentCES: map[string]string{"ns1/cep1": "cesx"},
			cep:            newEndpoint("cep1", "ns1", 1, "test-service-account"),
			cesName:        "cesx",
			wantCEPMap: map[string]cesToCEPRef{
				"ns1/cep1": {
					"cesx": newEndpoint("cep1", "ns1", 1, "test-service-account"),
				},
			},
			wantCurrentCES: map[string]string{"ns1/cep1": "cesx"},
			wantIPToCEPs:   map[string][]string{},
		},
		{
			desc: "add new ces for existing cep",
			initCEPMap: map[string]cesToCEPRef{
				"ns1/cep1": {
					"cesx": newEndpoint("cep1", "ns1", 3, "test-service-account"),
				},
			},
			initCurrentCES: map[string]string{"ns1/cep1": "cesx"},
			cep:            newEndpoint("cep1", "ns1", 1, "test-service-account"),
			cesName:        "cesy",
			wantCEPMap: map[string]cesToCEPRef{
				"ns1/cep1": {
					"cesx": newEndpoint("cep1", "ns1", 3, "test-service-account"),
					"cesy": newEndpoint("cep1", "ns1", 1, "test-service-account"),
				},
			},
			wantCurrentCES: map[string]string{"ns1/cep1": "cesy"},
			wantIPToCEPs:   map[string][]string{},
		},
		{
			desc: "cep ip change updates ipToCEPs",
			initCEPMap: map[string]cesToCEPRef{
				"ns1/cep1": {
					"cesx": newEndpointWithIPs("cep1", "ns1", 3, "10.0.0.1", ""),
				},
			},
			initCurrentCES: map[string]string{"ns1/cep1": "cesx"},
			initIPToCEPs:   map[string][]string{"10.0.0.1": {"ns1/cep1"}},
			cep:            newEndpointWithIPs("cep1", "ns1", 3, "10.0.0.2", ""),
			cesName:        "cesx",
			wantCEPMap: map[string]cesToCEPRef{
				"ns1/cep1": {
					"cesx": newEndpointWithIPs("cep1", "ns1", 3, "10.0.0.2", ""),
				},
			},
			wantCurrentCES: map[string]string{"ns1/cep1": "cesx"},
			wantIPToCEPs:   map[string][]string{"10.0.0.2": {"ns1/cep1"}},
		},
	} {
		t.Run(tc.desc, func(t *testing.T) {
			cepToCESmap := newCEPToCESMap()
			if tc.initCEPMap != nil {
				cepToCESmap.cepMap = tc.initCEPMap
			}
			if tc.initCurrentCES != nil {
				cepToCESmap.currentCES = tc.initCurrentCES
			}
			if tc.initIPToCEPs != nil {
				cepToCESmap.ipToCEPs = tc.initIPToCEPs
			}
			cepName := tc.cep.Namespace + "/" + tc.cep.Name
			cepToCESmap.insertCEPLocked(cepName, tc.cesName, tc.cep)
			if diff := cmp.Diff(tc.wantCEPMap, cepToCESmap.cepMap); diff != "" {
				t.Fatalf("Unexpected CEP map entries (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(tc.wantCurrentCES, cepToCESmap.currentCES); diff != "" {
				t.Fatalf("Unexpected currentCES map entries (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(tc.wantIPToCEPs, cepToCESmap.ipToCEPs); diff != "" {
				t.Fatalf("Unexpected ipToCEPs map entries (-want +got):\n%s", diff)
			}
		})
	}
}

func TestCEPToCESmap_deleteCEP(t *testing.T) {
	for _, tc := range []struct {
		desc           string
		initCEPMap     map[string]cesToCEPRef
		initCurrentCES map[string]string
		initIPToCEPs   map[string][]string
		cesName        string
		cepName        string
		wantCEPMap     map[string]cesToCEPRef
		wantCurrentCES map[string]string
		wantIPToCEPs   map[string][]string
	}{
		{
			desc: "missing ces does not delete any entries",
			initCEPMap: map[string]cesToCEPRef{
				"ns1/cep1": {
					"cesx": newEndpoint("cep1", "ns1", 3, "test-service-account"),
				},
			},
			initCurrentCES: map[string]string{"ns1/cep1": "cesx"},
			cepName:        "ns1/cep1",
			cesName:        "cesy",
			wantCEPMap: map[string]cesToCEPRef{
				"ns1/cep1": {
					"cesx": newEndpoint("cep1", "ns1", 3, "test-service-account"),
				},
			},
			wantCurrentCES: map[string]string{"ns1/cep1": "cesx"},
			wantIPToCEPs:   map[string][]string{},
		},
		{
			desc: "missing cep does not delete any entries",
			initCEPMap: map[string]cesToCEPRef{
				"ns1/cep1": {
					"cesx": newEndpoint("cep1", "ns1", 3, "test-service-account"),
				},
			},
			initCurrentCES: map[string]string{"ns1/cep1": "cesx"},
			cepName:        "ns1/cep2",
			cesName:        "cesx",
			wantCEPMap: map[string]cesToCEPRef{
				"ns1/cep1": {
					"cesx": newEndpoint("cep1", "ns1", 3, "test-service-account"),
				},
			},
			wantCurrentCES: map[string]string{"ns1/cep1": "cesx"},
			wantIPToCEPs:   map[string][]string{},
		},
		{
			desc: "last ces entry",
			initCEPMap: map[string]cesToCEPRef{
				"ns1/cep1": {
					"cesx": newEndpointWithIPs("cep1", "ns1", 3, "10.0.0.1", ""),
				},
			},
			initCurrentCES: map[string]string{"ns1/cep1": "cesx"},
			initIPToCEPs:   map[string][]string{"10.0.0.1": {"ns1/cep1"}},
			cepName:        "ns1/cep1",
			cesName:        "cesx",
			wantCEPMap:     map[string]cesToCEPRef{},
			wantCurrentCES: map[string]string{},
			wantIPToCEPs:   map[string][]string{},
		},
		{
			desc: "multiple ces entries",
			initCEPMap: map[string]cesToCEPRef{
				"ns1/cep1": {
					"cesx": newEndpointWithIPs("cep1", "ns1", 3, "10.0.0.1", ""),
					"cesy": newEndpointWithIPs("cep1", "ns1", 2, "10.0.0.2", ""),
				},
			},
			initCurrentCES: map[string]string{"ns1/cep1": "cesx"},
			initIPToCEPs:   map[string][]string{"10.0.0.1": {"ns1/cep1"}},
			cepName:        "ns1/cep1",
			cesName:        "cesx",
			wantCEPMap: map[string]cesToCEPRef{
				"ns1/cep1": {
					"cesy": newEndpointWithIPs("cep1", "ns1", 2, "10.0.0.2", ""),
				},
			},
			wantCurrentCES: map[string]string{"ns1/cep1": "cesy"},
			wantIPToCEPs:   map[string][]string{"10.0.0.2": {"ns1/cep1"}},
		},
	} {
		t.Run(tc.desc, func(t *testing.T) {
			cepToCESmap := newCEPToCESMap()
			if tc.initCEPMap != nil {
				cepToCESmap.cepMap = tc.initCEPMap
			}
			if tc.initCurrentCES != nil {
				cepToCESmap.currentCES = tc.initCurrentCES
			}
			if tc.initIPToCEPs != nil {
				cepToCESmap.ipToCEPs = tc.initIPToCEPs
			}
			cepToCESmap.deleteCEPLocked(tc.cepName, tc.cesName)
			if diff := cmp.Diff(tc.wantCEPMap, cepToCESmap.cepMap); diff != "" {
				t.Fatalf("Unexpected CEP map entries (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(tc.wantCurrentCES, cepToCESmap.currentCES); diff != "" {
				t.Fatalf("Unexpected currentCES map entries (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(tc.wantIPToCEPs, cepToCESmap.ipToCEPs); diff != "" {
				t.Fatalf("Unexpected ipToCEPs map entries (-want +got):\n%s", diff)
			}
		})
	}
}

func TestCESSubscriber_OnAdd(t *testing.T) {
	testCases := []struct {
		name       string
		local      []cacheEntry
		ces        *v2alpha1.CiliumEndpointSlice
		expectAdds []endpointUpdate
		// Expected cepToCESmap.expectedCurrentCES
		expectedCurrentCES map[string]string
	}{
		{
			name: "one_cep",
			ces: newCES("ces", testNamespace, v2alpha1.CoreCiliumEndpoint{
				Name:           "cep1",
				ServiceAccount: "test-service-account",
				Workload:       &v2.EndpointWorkload{Name: "workload-1", Kind: "Deployment"},
			}),
			expectAdds: []endpointUpdate{
				{NewEP: newEndpointWithWorkload(
					"cep1", testNamespace, 0, "test-service-account",
					&v2.EndpointWorkload{Name: "workload-1", Kind: "Deployment"},
				)},
			},
			expectedCurrentCES: map[string]string{
				"default/cep1": "ces",
			},
		},
		{
			name: "two_ceps",
			ces: newCES("ces", testNamespace,
				v2alpha1.CoreCiliumEndpoint{Name: "cep1", ServiceAccount: "test-service-account"},
				v2alpha1.CoreCiliumEndpoint{Name: "cep2", ServiceAccount: "test-service-account"},
			),
			expectAdds: []endpointUpdate{
				{NewEP: newEndpoint("cep1", testNamespace, 0, "test-service-account")},
				{NewEP: newEndpoint("cep2", testNamespace, 0, "test-service-account")},
			},
			expectedCurrentCES: map[string]string{
				"default/cep1": "ces",
				"default/cep2": "ces",
			},
		},
		{
			name: "add_local",
			local: []cacheEntry{
				{Key: "default/cep1"},
			},
			ces: newCES("ces", testNamespace, v2alpha1.CoreCiliumEndpoint{Name: "cep1", ServiceAccount: "test-service-account"}),
			expectAdds: []endpointUpdate{
				{NewEP: newEndpoint("cep1", testNamespace, 0, "test-service-account")},
			},
			expectedCurrentCES: map[string]string{
				"default/cep1": "ces",
			},
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			watcher := newFakeEPWatcher()
			m := &cepToCESmap{
				cepMap:     make(map[string]cesToCEPRef),
				currentCES: make(map[string]string),
			}
			subscriber := &cesSubscriber{
				logger:    hivetest.Logger(t),
				epWatcher: watcher,
				epCache:   newFakeEndpointCache(tc.local...),
				cepMap:    m,
			}

			subscriber.OnAdd(tc.ces)

			if diff := cmp.Diff(tc.expectAdds, watcher.updates, cmpopts.SortSlices(updateLess)); diff != "" {
				t.Errorf("Unexpected CEP updates(s) (-want +got):\n%s", diff)
			}

			if diff := cmp.Diff(tc.expectedCurrentCES, m.currentCES); diff != "" {
				t.Fatalf("Unexpected CEP to CES mapping (-want +got):\n%s", diff)
			}
		})
	}
}

func TestCESSubscriber_OnUpdate(t *testing.T) {
	testCases := []struct {
		name           string
		newCES, oldCES *v2alpha1.CiliumEndpointSlice
		expectUpdates  []endpointUpdate
		expectDeleted  []*types.CiliumEndpoint
		// Expected cepToCESmap.expectedCurrentCES
		expectedCurrentCES map[string]string
	}{
		{
			name: "update_all",
			oldCES: newCES("ces", testNamespace,
				v2alpha1.CoreCiliumEndpoint{
					Name:           "cep1",
					ServiceAccount: "test-service-account",
					IdentityID:     1,
				},
				v2alpha1.CoreCiliumEndpoint{
					Name:           "cep2",
					ServiceAccount: "test-service-account",
					IdentityID:     1,
				},
			),
			newCES: newCES("ces", testNamespace,
				v2alpha1.CoreCiliumEndpoint{
					Name:           "cep1",
					ServiceAccount: "test-service-account",
					IdentityID:     2,
				},
				v2alpha1.CoreCiliumEndpoint{
					Name:           "cep2",
					ServiceAccount: "test-service-account",
					IdentityID:     2,
				},
			),
			expectUpdates: []endpointUpdate{
				{
					OldEP: newEndpoint("cep1", testNamespace, 1, "test-service-account"),
					NewEP: newEndpoint("cep1", testNamespace, 2, "test-service-account"),
				},
				{
					OldEP: newEndpoint("cep2", testNamespace, 1, "test-service-account"),
					NewEP: newEndpoint("cep2", testNamespace, 2, "test-service-account"),
				},
			},
			expectedCurrentCES: map[string]string{
				"default/cep1": "ces",
				"default/cep2": "ces",
			},
		},
		{
			name: "update_cep1",
			oldCES: newCES("ces", testNamespace,
				v2alpha1.CoreCiliumEndpoint{
					Name:           "cep1",
					ServiceAccount: "test-service-account",
					IdentityID:     1,
				},
				v2alpha1.CoreCiliumEndpoint{
					Name:           "cep2",
					ServiceAccount: "test-service-account",
					IdentityID:     1,
				},
			),
			newCES: newCES("ces", testNamespace,
				v2alpha1.CoreCiliumEndpoint{
					Name:           "cep1",
					ServiceAccount: "test-service-account",
					IdentityID:     2,
				},
				v2alpha1.CoreCiliumEndpoint{
					Name:           "cep2",
					ServiceAccount: "test-service-account",
					IdentityID:     1,
				},
			),
			expectUpdates: []endpointUpdate{
				{
					OldEP: newEndpoint("cep1", testNamespace, 1, "test-service-account"),
					NewEP: newEndpoint("cep1", testNamespace, 2, "test-service-account"),
				},
			},
			expectedCurrentCES: map[string]string{
				"default/cep1": "ces",
				"default/cep2": "ces",
			},
		},
		{
			name: "update_pod_uid",
			oldCES: newCES("ces", testNamespace,
				v2alpha1.CoreCiliumEndpoint{
					Name:           "cep1",
					ServiceAccount: "test-service-account",
					PodUID:         "old-pod-uid",
				},
			),
			newCES: newCES("ces", testNamespace,
				v2alpha1.CoreCiliumEndpoint{
					Name:           "cep1",
					ServiceAccount: "test-service-account",
					PodUID:         "new-pod-uid",
				},
			),
			expectUpdates: []endpointUpdate{
				{
					OldEP: newEndpointWithPodUID("cep1", testNamespace, 0, "test-service-account", "old-pod-uid"),
					NewEP: newEndpointWithPodUID("cep1", testNamespace, 0, "test-service-account", "new-pod-uid"),
				},
			},
			expectedCurrentCES: map[string]string{
				"default/cep1": "ces",
			},
		},
		{
			name: "update_workload",
			oldCES: newCES("ces", testNamespace,
				v2alpha1.CoreCiliumEndpoint{
					Name:           "cep1",
					ServiceAccount: "test-service-account",
					Workload:       &v2.EndpointWorkload{Name: "old-workload", Kind: "Deployment"},
				},
			),
			newCES: newCES("ces", testNamespace,
				v2alpha1.CoreCiliumEndpoint{
					Name:           "cep1",
					ServiceAccount: "test-service-account",
					Workload:       &v2.EndpointWorkload{Name: "new-workload", Kind: "Deployment"},
				},
			),
			expectUpdates: []endpointUpdate{
				{
					OldEP: newEndpointWithWorkload(
						"cep1", testNamespace, 0, "test-service-account",
						&v2.EndpointWorkload{Name: "old-workload", Kind: "Deployment"},
					),
					NewEP: newEndpointWithWorkload(
						"cep1", testNamespace, 0, "test-service-account",
						&v2.EndpointWorkload{Name: "new-workload", Kind: "Deployment"},
					),
				},
			},
			expectedCurrentCES: map[string]string{
				"default/cep1": "ces",
			},
		},
		{
			name: "no_changes",
			oldCES: newCES("ces", testNamespace,
				v2alpha1.CoreCiliumEndpoint{Name: "cep1", ServiceAccount: "test-service-account"},
				v2alpha1.CoreCiliumEndpoint{Name: "cep2", ServiceAccount: "test-service-account"},
			),
			newCES: newCES("ces", testNamespace,
				v2alpha1.CoreCiliumEndpoint{Name: "cep1", ServiceAccount: "test-service-account"},
				v2alpha1.CoreCiliumEndpoint{Name: "cep2", ServiceAccount: "test-service-account"},
			),
			expectedCurrentCES: map[string]string{
				"default/cep1": "ces",
				"default/cep2": "ces",
			},
		},
		{
			name: "add_cep2",
			oldCES: newCES("ces", testNamespace,
				v2alpha1.CoreCiliumEndpoint{Name: "cep1", ServiceAccount: "test-service-account"},
			),
			newCES: newCES("ces", testNamespace,
				v2alpha1.CoreCiliumEndpoint{Name: "cep1", ServiceAccount: "test-service-account"},
				v2alpha1.CoreCiliumEndpoint{Name: "cep2", ServiceAccount: "test-service-account"},
			),
			expectUpdates: []endpointUpdate{
				{NewEP: newEndpoint("cep2", testNamespace, 0, "test-service-account")},
			},
			expectedCurrentCES: map[string]string{
				"default/cep1": "ces",
				"default/cep2": "ces",
			},
		},
		{
			name: "delete_cep2",
			oldCES: newCES("ces", testNamespace,
				v2alpha1.CoreCiliumEndpoint{Name: "cep1", ServiceAccount: "test-service-account"},
				v2alpha1.CoreCiliumEndpoint{Name: "cep2", ServiceAccount: "test-service-account"},
			),
			newCES: newCES("ces", testNamespace,
				v2alpha1.CoreCiliumEndpoint{Name: "cep1", ServiceAccount: "test-service-account"},
			),
			expectDeleted: []*types.CiliumEndpoint{
				newEndpoint("cep2", testNamespace, 0, "test-service-account"),
			},
			expectedCurrentCES: map[string]string{
				"default/cep1": "ces",
			},
		},
		{
			name: "add_update_delete",
			oldCES: newCES("ces", testNamespace,
				v2alpha1.CoreCiliumEndpoint{
					Name:           "cep1",
					ServiceAccount: "test-service-account",
					IdentityID:     1,
				},
				v2alpha1.CoreCiliumEndpoint{
					Name:           "cep2",
					ServiceAccount: "test-service-account",
				},
			),
			newCES: newCES("ces", testNamespace,
				v2alpha1.CoreCiliumEndpoint{
					Name:           "cep1",
					ServiceAccount: "test-service-account",
					IdentityID:     2,
				},
				v2alpha1.CoreCiliumEndpoint{
					Name:           "cep3",
					ServiceAccount: "test-service-account",
				},
			),
			expectUpdates: []endpointUpdate{
				{
					NewEP: newEndpoint("cep3", testNamespace, 0, "test-service-account"),
				},
				{
					OldEP: newEndpoint("cep1", testNamespace, 1, "test-service-account"),
					NewEP: newEndpoint("cep1", testNamespace, 2, "test-service-account"),
				},
			},
			expectDeleted: []*types.CiliumEndpoint{
				newEndpoint("cep2", testNamespace, 0, "test-service-account"),
			},
			expectedCurrentCES: map[string]string{
				"default/cep1": "ces",
				"default/cep3": "ces",
			},
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			watcher := newFakeEPWatcher()
			m := &cepToCESmap{
				cepMap:     make(map[string]cesToCEPRef),
				currentCES: make(map[string]string),
			}
			subscriber := &cesSubscriber{
				logger:    hivetest.Logger(t),
				epWatcher: watcher,
				epCache:   newFakeEndpointCache(),
				cepMap:    m,
			}
			// Initialize state, but do not record the events.
			subscriber.OnAdd(tc.oldCES)
			watcher.reset()

			subscriber.OnUpdate(tc.oldCES, tc.newCES)

			if diff := cmp.Diff(tc.expectUpdates, watcher.updates, cmpopts.SortSlices(updateLess)); diff != "" {
				t.Errorf("Unexpected CEP updates(s) (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(tc.expectDeleted, watcher.deleted); diff != "" {
				t.Errorf("Unexpected CEP deletion(s) (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(tc.expectedCurrentCES, m.currentCES); diff != "" {
				t.Fatalf("Unexpected CEP to CES mapping (-want +got):\n%s", diff)
			}
		})
	}
}

func newEndpointWithIPs(name, namespace string, id int64, ipv4, ipv6 string) *types.CiliumEndpoint {
	ep := newEndpoint(name, namespace, id, "")
	ep.Networking = &v2.EndpointNetworking{
		Addressing: v2.AddressPairList{
			{IPV4: ipv4, IPV6: ipv6},
		},
		NodeIP: "10.128.0.1",
	}
	return ep
}

// TestCESSubscriber_StaleCEPRemovalSameIP tests the race where a pod is recreated
// or churned and allocated the same IP address (10.124.4.7) in a different CES
// ("new-ces") before the stale CEP entry ("old-cep") is removed from "old-ces".
// When a node processes "new-ces" before "old-ces", and then "old-ces" removes
// "old-cep", cesSubscriber must re-assert "new-cep" via endpointUpdated before
// calling endpointDeleted on "old-cep".
func TestCESSubscriber_StaleCEPRemovalSameIP(t *testing.T) {
	cepNamespace := "ns1"
	oldCEPName := "old-pod"
	newCEPName := "new-pod"
	sharedIP := "10.124.4.7"
	oldCEPID := int64(200)
	newCEPID := int64(300)

	fakeEPWatcher := newFakeEPWatcher()
	cesSub := &cesSubscriber{
		logger:    hivetest.Logger(t),
		epWatcher: fakeEPWatcher,
		epCache:   newFakeEndpointCache(),
		cepMap:    newCEPToCESMap(),
	}

	newSlice := newCES("new-ces", cepNamespace,
		v2alpha1.CoreCiliumEndpoint{
			Name:       newCEPName,
			IdentityID: newCEPID,
			Networking: &v2.EndpointNetworking{
				Addressing: v2.AddressPairList{{IPV4: sharedIP}},
				NodeIP:     "10.128.0.1",
			},
		},
	)
	oldSlice := newCES("old-ces", cepNamespace,
		v2alpha1.CoreCiliumEndpoint{
			Name:       oldCEPName,
			IdentityID: oldCEPID,
			Networking: &v2.EndpointNetworking{
				Addressing: v2.AddressPairList{{IPV4: sharedIP}},
				NodeIP:     "10.128.0.1",
			},
		},
	)

	// 1. Node processes "new-ces" (containing new-pod with 10.124.4.7) first.
	cesSub.OnAdd(newSlice)
	// 2. Node processes "old-ces" (containing stale old-pod with 10.124.4.7) second.
	cesSub.OnAdd(oldSlice)
	fakeEPWatcher.reset()

	// 3. Operator removes stale old-pod from "old-ces".
	cesSub.OnUpdate(oldSlice, newCES("old-ces", cepNamespace))

	// Re-assert new-pod with nil oldEndpoint first, then fall through to endpointDeleted(old-pod).
	expectedOld := newEndpointWithIPs(oldCEPName, cepNamespace, oldCEPID, sharedIP, "")
	expectedNew := newEndpointWithIPs(newCEPName, cepNamespace, newCEPID, sharedIP, "")
	if diff := cmp.Diff([]endpointUpdate{{OldEP: nil, NewEP: expectedNew}}, fakeEPWatcher.updates); diff != "" {
		t.Fatalf("Unexpected CEP updates (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff([]*types.CiliumEndpoint{expectedOld}, fakeEPWatcher.deleted); diff != "" {
		t.Fatalf("Unexpected CEP deletions (-want +got):\n%s", diff)
	}
	wantEvents := []string{
		fmt.Sprintf("update:nil->%s", repr(expectedNew)),
		fmt.Sprintf("delete:%s", repr(expectedOld)),
	}
	if diff := cmp.Diff(wantEvents, fakeEPWatcher.events); diff != "" {
		t.Fatalf("Unexpected event order (-want +got):\n%s", diff)
	}
}

// TestCESSubscriber_StaleCEPRemovalDualStackSplitIPs tests the dual-stack race
// where a terminated pod's IPv4 and IPv6 addresses are independently reallocated
// to two different pods ("new-pod-v4" and "new-pod-v6"). When the stale CEP is
// removed from "old-ces", cesSubscriber must re-assert both surviving CEPs
// before calling endpointDeleted on the stale CEP.
func TestCESSubscriber_StaleCEPRemovalDualStackSplitIPs(t *testing.T) {
	cepNamespace := "ns1"
	oldCEPName := "old-pod"
	newCEPV4Name := "new-pod-v4"
	newCEPV6Name := "new-pod-v6"
	sharedIPV4 := "10.124.4.7"
	sharedIPV6 := "fd00::7"
	oldCEPID := int64(200)
	newCEPV4ID := int64(300)
	newCEPV6ID := int64(400)

	fakeEPWatcher := newFakeEPWatcher()
	cesSub := &cesSubscriber{
		logger:    hivetest.Logger(t),
		epWatcher: fakeEPWatcher,
		epCache:   newFakeEndpointCache(),
		cepMap:    newCEPToCESMap(),
	}

	newSlice := newCES("new-ces", cepNamespace,
		v2alpha1.CoreCiliumEndpoint{
			Name:       newCEPV4Name,
			IdentityID: newCEPV4ID,
			Networking: &v2.EndpointNetworking{
				Addressing: v2.AddressPairList{{IPV4: sharedIPV4, IPV6: "fd00::a"}},
				NodeIP:     "10.128.0.1",
			},
		},
		v2alpha1.CoreCiliumEndpoint{
			Name:       newCEPV6Name,
			IdentityID: newCEPV6ID,
			Networking: &v2.EndpointNetworking{
				Addressing: v2.AddressPairList{{IPV4: "10.124.4.8", IPV6: sharedIPV6}},
				NodeIP:     "10.128.0.1",
			},
		},
	)
	oldSlice := newCES("old-ces", cepNamespace,
		v2alpha1.CoreCiliumEndpoint{
			Name:       oldCEPName,
			IdentityID: oldCEPID,
			Networking: &v2.EndpointNetworking{
				Addressing: v2.AddressPairList{{IPV4: sharedIPV4, IPV6: sharedIPV6}},
				NodeIP:     "10.128.0.1",
			},
		},
	)

	// 1. Node processes "new-ces" containing new-pod-v4 (reusing IPv4) and
	// new-pod-v6 (reusing IPv6) before "old-ces".
	cesSub.OnAdd(newSlice)
	// 2. Node processes "old-ces" containing stale old-pod with both IPs.
	cesSub.OnAdd(oldSlice)
	fakeEPWatcher.reset()

	// 3. Operator removes stale old-pod from "old-ces".
	cesSub.OnUpdate(oldSlice, newCES("old-ces", cepNamespace))

	expectedOld := newEndpointWithIPs(oldCEPName, cepNamespace, oldCEPID, sharedIPV4, sharedIPV6)
	expectedNewV4 := newEndpointWithIPs(newCEPV4Name, cepNamespace, newCEPV4ID, sharedIPV4, "fd00::a")
	expectedNewV6 := newEndpointWithIPs(newCEPV6Name, cepNamespace, newCEPV6ID, "10.124.4.8", sharedIPV6)
	expectedUpdates := []endpointUpdate{
		{OldEP: nil, NewEP: expectedNewV4},
		{OldEP: nil, NewEP: expectedNewV6},
	}
	if diff := cmp.Diff(expectedUpdates, fakeEPWatcher.updates); diff != "" {
		t.Fatalf("Unexpected CEP updates (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff([]*types.CiliumEndpoint{expectedOld}, fakeEPWatcher.deleted); diff != "" {
		t.Fatalf("Unexpected CEP deletions (-want +got):\n%s", diff)
	}
	wantEvents := []string{
		fmt.Sprintf("update:nil->%s", repr(expectedNewV4)),
		fmt.Sprintf("update:nil->%s", repr(expectedNewV6)),
		fmt.Sprintf("delete:%s", repr(expectedOld)),
	}
	if diff := cmp.Diff(wantEvents, fakeEPWatcher.events); diff != "" {
		t.Fatalf("Unexpected event order (-want +got):\n%s", diff)
	}
}

// TestCESSubscriber_MultipleCEPsSameIP verifies that when several CEPs share
// the same IP, deletions re-assert the most recently inserted surviving CEP
// until the last CEP is removed, which deletes without extra updates.
func TestCESSubscriber_MultipleCEPsSameIP(t *testing.T) {
	cepNamespace := "ns1"
	sharedIP := "10.124.4.7"

	fakeEPWatcher := newFakeEPWatcher()
	cesSub := &cesSubscriber{
		logger:    hivetest.Logger(t),
		epWatcher: fakeEPWatcher,
		epCache:   newFakeEndpointCache(),
		cepMap:    newCEPToCESMap(),
	}

	makeCoreCEP := func(name string, id int64) v2alpha1.CoreCiliumEndpoint {
		return v2alpha1.CoreCiliumEndpoint{
			Name:       name,
			IdentityID: id,
			Networking: &v2.EndpointNetworking{
				Addressing: v2.AddressPairList{{IPV4: sharedIP}},
				NodeIP:     "10.128.0.1",
			},
		}
	}

	ces1 := newCES("ces-1", cepNamespace, makeCoreCEP("pod1", 100))
	ces2 := newCES("ces-2", cepNamespace, makeCoreCEP("pod2", 200))
	ces3 := newCES("ces-3", cepNamespace, makeCoreCEP("pod3", 300))

	cesSub.OnAdd(ces1)
	cesSub.OnAdd(ces2)
	cesSub.OnAdd(ces3)

	// Delete pod1: most recently inserted pod3 is re-asserted, then pod1 is deleted.
	fakeEPWatcher.reset()
	cesSub.OnDelete(ces1)
	pod1EP := newEndpointWithIPs("pod1", cepNamespace, 100, sharedIP, "")
	pod3EP := newEndpointWithIPs("pod3", cepNamespace, 300, sharedIP, "")
	if diff := cmp.Diff([]endpointUpdate{{OldEP: nil, NewEP: pod3EP}}, fakeEPWatcher.updates); diff != "" {
		t.Fatalf("Unexpected CEP updates on pod1 delete (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff([]*types.CiliumEndpoint{pod1EP}, fakeEPWatcher.deleted); diff != "" {
		t.Fatalf("Unexpected CEP deletions on pod1 delete (-want +got):\n%s", diff)
	}

	// Delete pod3: remaining pod2 is re-asserted, then pod3 is deleted.
	fakeEPWatcher.reset()
	cesSub.OnDelete(ces3)
	pod2EP := newEndpointWithIPs("pod2", cepNamespace, 200, sharedIP, "")
	if diff := cmp.Diff([]endpointUpdate{{OldEP: nil, NewEP: pod2EP}}, fakeEPWatcher.updates); diff != "" {
		t.Fatalf("Unexpected CEP updates on pod3 delete (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff([]*types.CiliumEndpoint{pod3EP}, fakeEPWatcher.deleted); diff != "" {
		t.Fatalf("Unexpected CEP deletions on pod3 delete (-want +got):\n%s", diff)
	}

	// Delete pod2 (last CEP): reaches endpointDeleted with no updates, and clears ipToCEPs.
	fakeEPWatcher.reset()
	cesSub.OnDelete(ces2)
	if len(fakeEPWatcher.updates) != 0 {
		t.Fatalf("Expected no updates on last CEP delete, got %v", fakeEPWatcher.updates)
	}
	if diff := cmp.Diff([]*types.CiliumEndpoint{pod2EP}, fakeEPWatcher.deleted); diff != "" {
		t.Fatalf("Unexpected CEP deletions on pod2 delete (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff(map[string][]string{}, cesSub.cepMap.ipToCEPs); diff != "" {
		t.Fatalf("Expected empty ipToCEPs after last CEP delete (-want +got):\n%s", diff)
	}
}

// TestCESSubscriber_SharedIPAcrossSliceDeleteAndUpdate covers the remaining
// cleanup paths (deleteCEPfromCES with another CES copy, and addCEPwithCES)
// both when a shared IP is dropped and when it is kept.
func TestCESSubscriber_SharedIPAcrossSliceDeleteAndUpdate(t *testing.T) {
	cepNamespace := "ns1"
	sharedIP := "10.124.4.7"
	newIP := "10.124.4.8"

	makeCoreCEP := func(name string, id int64, ip string) v2alpha1.CoreCiliumEndpoint {
		return v2alpha1.CoreCiliumEndpoint{
			Name:       name,
			IdentityID: id,
			Networking: &v2.EndpointNetworking{
				Addressing: v2.AddressPairList{{IPV4: ip}},
				NodeIP:     "10.128.0.1",
			},
		}
	}

	pod1Old := newEndpointWithIPs("pod1", cepNamespace, 100, sharedIP, "")
	pod1NewIP := newEndpointWithIPs("pod1", cepNamespace, 101, newIP, "")
	pod1SameIP := newEndpointWithIPs("pod1", cepNamespace, 101, sharedIP, "")
	pod2 := newEndpointWithIPs("pod2", cepNamespace, 200, sharedIP, "")
	cesOther := newCES("ces-other", cepNamespace, makeCoreCEP("pod2", 200, sharedIP))
	cesOld := newCES("ces-old", cepNamespace, makeCoreCEP("pod1", 100, sharedIP))
	ces1Old := newCES("ces-1", cepNamespace, makeCoreCEP("pod1", 100, sharedIP))

	t.Run("deleteCEPfromCES remaining copy drops IP", func(t *testing.T) {
		fakeEPWatcher := newFakeEPWatcher()
		cesSub := &cesSubscriber{
			logger:    hivetest.Logger(t),
			epWatcher: fakeEPWatcher,
			epCache:   newFakeEndpointCache(),
			cepMap:    newCEPToCESMap(),
		}
		// Add ces-new first so ces-old becomes currentCES[pod1].
		cesSub.OnAdd(newCES("ces-new", cepNamespace, makeCoreCEP("pod1", 101, newIP)))
		cesSub.OnAdd(cesOther)
		cesSub.OnAdd(cesOld)
		fakeEPWatcher.reset()

		// Deleting ces-old drops sharedIP in favor of ces-new (newIP), while pod2 still claims sharedIP.
		cesSub.OnDelete(cesOld)

		expectedUpdates := []endpointUpdate{
			{OldEP: nil, NewEP: pod2},
			{OldEP: pod1Old, NewEP: pod1NewIP},
		}
		if diff := cmp.Diff(expectedUpdates, fakeEPWatcher.updates); diff != "" {
			t.Fatalf("Unexpected CEP updates (-want +got):\n%s", diff)
		}
		if diff, ok := fakeEPWatcher.assertNoDelete(); !ok {
			t.Fatal(diff)
		}
	})

	t.Run("deleteCEPfromCES remaining copy keeps IP", func(t *testing.T) {
		fakeEPWatcher := newFakeEPWatcher()
		cesSub := &cesSubscriber{
			logger:    hivetest.Logger(t),
			epWatcher: fakeEPWatcher,
			epCache:   newFakeEndpointCache(),
			cepMap:    newCEPToCESMap(),
		}
		cesSub.OnAdd(newCES("ces-new", cepNamespace, makeCoreCEP("pod1", 101, sharedIP)))
		cesSub.OnAdd(cesOther)
		cesSub.OnAdd(cesOld)
		fakeEPWatcher.reset()

		// Deleting ces-old keeps sharedIP on ces-new, so pod2 (in ces-other) must not be re-asserted.
		cesSub.OnDelete(cesOld)

		expectedUpdates := []endpointUpdate{
			{OldEP: pod1Old, NewEP: pod1SameIP},
		}
		if diff := cmp.Diff(expectedUpdates, fakeEPWatcher.updates); diff != "" {
			t.Fatalf("Unexpected CEP updates (-want +got):\n%s", diff)
		}
		if diff, ok := fakeEPWatcher.assertNoDelete(); !ok {
			t.Fatal(diff)
		}
	})

	t.Run("addCEPwithCES update drops IP", func(t *testing.T) {
		fakeEPWatcher := newFakeEPWatcher()
		cesSub := &cesSubscriber{
			logger:    hivetest.Logger(t),
			epWatcher: fakeEPWatcher,
			epCache:   newFakeEndpointCache(),
			cepMap:    newCEPToCESMap(),
		}
		cesSub.OnAdd(cesOther)
		cesSub.OnAdd(ces1Old)
		fakeEPWatcher.reset()

		// Updating pod1 from sharedIP to newIP must re-assert pod2 (in ces-other) before updating pod1.
		cesSub.OnUpdate(ces1Old, newCES("ces-1", cepNamespace, makeCoreCEP("pod1", 101, newIP)))

		expectedUpdates := []endpointUpdate{
			{OldEP: nil, NewEP: pod2},
			{OldEP: pod1Old, NewEP: pod1NewIP},
		}
		if diff := cmp.Diff(expectedUpdates, fakeEPWatcher.updates); diff != "" {
			t.Fatalf("Unexpected CEP updates (-want +got):\n%s", diff)
		}
		if diff, ok := fakeEPWatcher.assertNoDelete(); !ok {
			t.Fatal(diff)
		}
	})

	t.Run("addCEPwithCES update keeps IP", func(t *testing.T) {
		fakeEPWatcher := newFakeEPWatcher()
		cesSub := &cesSubscriber{
			logger:    hivetest.Logger(t),
			epWatcher: fakeEPWatcher,
			epCache:   newFakeEndpointCache(),
			cepMap:    newCEPToCESMap(),
		}
		cesSub.OnAdd(cesOther)
		cesSub.OnAdd(ces1Old)
		fakeEPWatcher.reset()

		// Updating pod1 while keeping sharedIP must not emit an extra update for pod2 (in ces-other).
		cesSub.OnUpdate(ces1Old, newCES("ces-1", cepNamespace, makeCoreCEP("pod1", 101, sharedIP)))

		expectedUpdates := []endpointUpdate{
			{OldEP: pod1Old, NewEP: pod1SameIP},
		}
		if diff := cmp.Diff(expectedUpdates, fakeEPWatcher.updates); diff != "" {
			t.Fatalf("Unexpected CEP updates (-want +got):\n%s", diff)
		}
		if diff, ok := fakeEPWatcher.assertNoDelete(); !ok {
			t.Fatal(diff)
		}
	})
}

func TestCESSubscriber_OnDelete(t *testing.T) {
	testCases := []struct {
		name          string
		ces           *v2alpha1.CiliumEndpointSlice
		expectDeleted []*types.CiliumEndpoint
		// Expected cepToCESmap.expectedCurrentCES
		expectedCurrentCES map[string]string
	}{
		{
			name: "one_cep",
			ces:  newCES("ces", testNamespace, v2alpha1.CoreCiliumEndpoint{Name: "cep1", ServiceAccount: "test-service-account"}),
			expectDeleted: []*types.CiliumEndpoint{
				newEndpoint("cep1", testNamespace, 0, "test-service-account"),
			},
			expectedCurrentCES: map[string]string{},
		},
		{
			name: "two_ceps",
			ces: newCES("ces", testNamespace,
				v2alpha1.CoreCiliumEndpoint{Name: "cep1", ServiceAccount: "test-service-account"},
				v2alpha1.CoreCiliumEndpoint{Name: "cep2", ServiceAccount: "test-service-account"},
			),
			expectDeleted: []*types.CiliumEndpoint{
				newEndpoint("cep1", testNamespace, 0, "test-service-account"),
				newEndpoint("cep2", testNamespace, 0, "test-service-account"),
			},
			expectedCurrentCES: map[string]string{},
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			watcher := newFakeEPWatcher()
			m := &cepToCESmap{
				cepMap:     make(map[string]cesToCEPRef),
				currentCES: make(map[string]string),
			}
			subscriber := &cesSubscriber{
				logger:    hivetest.Logger(t),
				epWatcher: watcher,
				epCache:   newFakeEndpointCache(),
				cepMap:    m,
			}
			// Initialize state, but do not record the events.
			subscriber.OnAdd(tc.ces)
			watcher.reset()

			subscriber.OnDelete(tc.ces)

			if diff := cmp.Diff(tc.expectDeleted, watcher.deleted); diff != "" {
				t.Errorf("Unexpected CEP deletion(s) (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(tc.expectedCurrentCES, m.currentCES); diff != "" {
				t.Fatalf("Unexpected CEP to CES mapping (-want +got):\n%s", diff)
			}
		})
	}
}
