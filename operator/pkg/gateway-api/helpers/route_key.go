package helpers

import (
	"k8s.io/apimachinery/pkg/types"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

type RouteKey struct {
	Kind gatewayv1.Kind
	Name types.NamespacedName
}

func NewRouteKey(kind gatewayv1.Kind, namespace, name string) RouteKey {
	return RouteKey{Kind: kind, Name: types.NamespacedName{Namespace: namespace, Name: name}}
}
