// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package translation

import (
	"testing"

	envoy_config_cluster_v3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	"github.com/cilium/cilium/operator/pkg/model"
)

// Test_desiredEnvoyCluster_sameBackendOnHTTPAndTLSPassthrough is the
// regression test for https://github.com/cilium/cilium/issues/49434.
//
// getClusterName() names a Cluster "namespace:name:port" with no listener or
// TLS-mode dimension, and both the HTTP and the TLS-passthrough loops in
// desiredEnvoyCluster append that name without checking envoyClusters. A
// backend reachable from a terminate listener and a passthrough listener is
// therefore emitted twice. The CEC then carries a duplicate xDS resource and
// the agent drops the whole object on ingest.
func Test_desiredEnvoyCluster_sameBackendOnHTTPAndTLSPassthrough(t *testing.T) {
	backend := model.Backend{
		Namespace: "forgejo",
		Name:      "forgejo-forgejo-http",
		Port:      &model.BackendPort{Port: 3000},
	}
	m := &model.Model{
		HTTP: []model.HTTPListener{
			{Routes: []model.HTTPRoute{{Backends: []model.Backend{backend}}}},
		},
		TLSPassthrough: []model.TLSPassthroughListener{
			{Routes: []model.TLSPassthroughRoute{{Backends: []model.Backend{backend}}}},
		},
	}

	c := &cecTranslator{}
	clusters, err := c.desiredEnvoyCluster(m)
	require.NoError(t, err)

	names := make([]string, 0, len(clusters))
	for _, res := range clusters {
		cluster := &envoy_config_cluster_v3.Cluster{}
		require.NoError(t, proto.Unmarshal(res.Value, cluster))
		names = append(names, cluster.Name)
	}

	require.Equal(t, []string{"forgejo:forgejo-forgejo-http:3000"}, names,
		"one backend must produce one Cluster; a duplicate makes the agent drop the whole CEC")
}
