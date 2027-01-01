package routefilters

import (
	"slices"

	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

func (ref Reference) ObjectKey() types.NamespacedName {
	return types.NamespacedName{Namespace: ref.Route.Name.Namespace, Name: string(ref.Object.Name)}
}

func ReferencesFor(
	resolver ExtensionFilterResolver, httpRoutes []gatewayv1.HTTPRoute, grpcRoutes []gatewayv1.GRPCRoute,
) []Reference {
	refs, _ := collectReferences(httpRoutes, grpcRoutes)
	kind := resolver.FilterKind()
	return slices.DeleteFunc(refs, func(ref Reference) bool {
		groupKind := schema.GroupKind{Group: string(ref.Object.Group), Kind: string(ref.Object.Kind)}
		return ref.Object.Name == "" || groupKind != kind || !resolver.SupportsRouteKind(ref.Route.Kind)
	})
}
