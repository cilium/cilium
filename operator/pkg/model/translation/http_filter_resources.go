package translation

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"

	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/cilium/cilium/pkg/envoy"
	ciliumv2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	"github.com/cilium/cilium/pkg/policy/api"
)

func (scope HTTPFilterContext) QualifiedClusterName(name string) string {
	return scope.Namespace + "/" + scope.Name + "/" + name
}

type httpFilterWireConfig struct {
	typeURL string
	value   string
}

func buildHTTPFilter(
	definition HTTPFilterDefinition, scope HTTPFilterContext, active map[httpFilterWireConfig]*anypb.Any,
	clusters map[string]*clusterv3.Cluster,
) (*anypb.Any, error) {
	keys := slices.SortedFunc(maps.Keys(active), func(a, b httpFilterWireConfig) int {
		return cmp.Or(cmp.Compare(a.typeURL, b.typeURL), cmp.Compare(a.value, b.value))
	})
	configs := make([]*anypb.Any, 0, len(keys))
	for _, key := range keys {
		configs = append(configs, active[key])
	}
	result, err := definition.Build(scope, configs)
	if err != nil {
		return nil, err
	}
	for _, cluster := range result.Clusters {
		name := cluster.GetName()
		if name == "" {
			return nil, fmt.Errorf("HTTP filter cluster must have a name")
		}
		if suffix, ok := strings.CutPrefix(name, scope.QualifiedClusterName("")); !ok || suffix == "" {
			return nil, fmt.Errorf("HTTP filter cluster %q must use its qualified name", name)
		}
		if existing := clusters[name]; existing != nil && !proto.Equal(existing, cluster) {
			return nil, fmt.Errorf("conflicting HTTP filter clusters for %q", name)
		}
		clusters[name] = cluster
	}
	return marshalHTTPFilterConfig(result.Config)
}

func appendHTTPFilterClusters(
	resources []ciliumv2.XDSResource, clusters map[string]*clusterv3.Cluster, scope HTTPFilterContext,
) ([]ciliumv2.XDSResource, error) {
	if len(clusters) == 0 {
		return resources, nil
	}
	for _, resource := range resources {
		if resource.GetTypeUrl() != envoy.ClusterTypeURL {
			continue
		}
		var cluster clusterv3.Cluster
		if err := resource.UnmarshalTo(&cluster); err != nil {
			return nil, fmt.Errorf("decode existing cluster: %w", err)
		}
		name, _ := api.ResourceQualifiedName(scope.Namespace, scope.Name, cluster.Name)
		if _, exists := clusters[name]; exists {
			return nil, fmt.Errorf("HTTP filter cluster %q conflicts with an existing cluster", cluster.Name)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(clusters)) {
		resource, err := toXdsResource(clusters[name], envoy.ClusterTypeURL)
		if err != nil {
			return nil, err
		}
		resources = append(resources, resource)
	}
	return resources, nil
}
