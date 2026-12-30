// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package clustermesh

import (
	"testing"

	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	mcsapiv1beta1 "sigs.k8s.io/mcs-api/pkg/apis/v1beta1"

	"github.com/cilium/cilium/pkg/k8s/resource"
	slim_corev1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/api/core/v1"
	slim_metav1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
)

type serviceExportSyncFixture struct {
	svcs    *fakeResource[*slim_corev1.Service]
	ses     *fakeResource[*mcsapiv1beta1.ServiceExport]
	kvstore *fakeSyncStore

	svc *slim_corev1.Service
	se  *mcsapiv1beta1.ServiceExport
}

// newServiceExportSyncFixture starts the synchronization loop, with a service
// and the corresponding service export in the stores, but not yet emitted.
func newServiceExportSyncFixture(t *testing.T) *serviceExportSyncFixture {
	f := &serviceExportSyncFixture{
		svcs:    newFakeResource[*slim_corev1.Service](nil),
		ses:     newFakeResource[*mcsapiv1beta1.ServiceExport](nil),
		kvstore: newFakeSyncStore(),

		svc: &slim_corev1.Service{ObjectMeta: slim_metav1.ObjectMeta{Namespace: "quixote", Name: "svc"}},
		se:  &mcsapiv1beta1.ServiceExport{ObjectMeta: metav1.ObjectMeta{Namespace: "quixote", Name: "svc"}},
	}
	f.svcs.store.add(f.svc)
	f.ses.store.add(f.se)

	nss := newFakeResource[*slim_corev1.Namespace](nil)
	sync := &serviceExportSync{
		logger:           hivetest.Logger(t),
		enabled:          true,
		clusterName:      "cluster1",
		serviceExports:   f.ses,
		services:         f.svcs,
		store:            f.kvstore,
		namespaceManager: &fakeNamespaceManager{},
		namespaces:       nss,
	}

	go sync.loop(t.Context())
	t.Cleanup(func() {
		close(f.svcs.events)
		close(f.ses.events)
		close(nss.events)
	})
	return f
}

// TestServiceExportSyncServiceLostDelete covers the case in which a service
// export event propagates a service not yet emitted by the subscriber, which
// is then deleted. The subscriber does not emit the delete event, as it never
// emitted the upsert event either.
func TestServiceExportSyncServiceLostDelete(t *testing.T) {
	f := newServiceExportSyncFixture(t)

	f.ses.emit(resource.Upsert, f.se)
	f.svcs.store.remove(f.svc)

	require.Empty(t, f.kvstore.kvs, "No service spec should be leaked")
}

// TestServiceExportSyncServiceExportLostDelete is the same as above, but with
// the service export not yet emitted by the subscriber.
func TestServiceExportSyncServiceExportLostDelete(t *testing.T) {
	f := newServiceExportSyncFixture(t)

	f.svcs.emit(resource.Upsert, f.svc)
	f.ses.store.remove(f.se)

	require.Empty(t, f.kvstore.kvs, "No service spec should be leaked")
}
