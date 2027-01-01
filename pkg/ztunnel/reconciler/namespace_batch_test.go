// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package reconciler

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/cilium/cilium/pkg/endpoint"
	slim_metav1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
	"github.com/cilium/cilium/pkg/k8s/types"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/ztunnel/table"
	"github.com/cilium/cilium/pkg/ztunnel/xds"
)

type partialFailureEnroller struct {
	*MockEndpointEnroller
	err error
}

func (m *partialFailureEnroller) EnrollEndpoint(ep *endpoint.Endpoint) error {
	if ep.ID == 1 {
		return m.err
	}
	return m.MockEndpointEnroller.EnrollEndpoint(ep)
}

func (m *partialFailureEnroller) DisenrollEndpoint(ep *endpoint.Endpoint) error {
	if ep.ID == 1 {
		return m.err
	}
	return m.MockEndpointEnroller.DisenrollEndpoint(ep)
}

func TestEnrollmentReconciler_ContinuesAfterEndpointError(t *testing.T) {
	original := option.Config.EnableCiliumEndpointSlice
	t.Cleanup(func() { option.Config.EnableCiliumEndpointSlice = original })
	option.Config.EnableCiliumEndpointSlice = false

	for _, action := range []string{"Update", "Delete"} {
		t.Run(action, func(t *testing.T) {
			db, _, mgr, mock, ops, events := setupTest(t)
			ns := &table.EnrolledNamespace{Name: "test-ns"}
			mgr.Endpoints = []*endpoint.Endpoint{
				createTestEndpoint(1, ns.Name, "pod-1", "/var/run/netns/test1"),
				createTestEndpoint(2, ns.Name, "pod-2", "/var/run/netns/test2"),
			}
			failure := errors.New("first endpoint failed")
			ops.endpointEnroller = &partialFailureEnroller{mock, failure}
			store := ops.ciliumEndpointResource.(*MockCiliumEndpointResource).store
			store.endpoints["test-ns/pod-1"] = &types.CiliumEndpoint{
				ObjectMeta: slim_metav1.ObjectMeta{Namespace: ns.Name, Name: "pod-1"},
			}

			switch action {
			case "Update":
				err := ops.Update(t.Context(), db.ReadTxn(), 1, ns)
				require.ErrorIs(t, err, failure)
				require.Same(t, mgr.Endpoints[1], mock.enrolledEndpoints[2])
				drainEndpointEvents(t, events, 1, xds.CREATE)
			case "Delete":
				mock.SeedInitialSnapshot(mgr.Endpoints...)
				err := ops.Delete(t.Context(), db.ReadTxn(), 1, ns)
				require.ErrorIs(t, err, failure)
				require.Equal(t, []uint16{2}, mock.disenrolledIDs)
				require.Contains(t, mock.enrolledEndpoints, uint16(1))
				require.Empty(t, events, "partial failure must not emit REMOVED")
			}
		})
	}
}
