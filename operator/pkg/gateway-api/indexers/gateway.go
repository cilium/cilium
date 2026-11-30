// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package indexers

import (
	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

// IndexGatewayByClassName uses the Gateway's own fields so the cache can
// remove the index entry even if the referenced GatewayClass no longer exists.
func IndexGatewayByClassName(rawObj client.Object) []string {
	gw := rawObj.(*gatewayv1.Gateway)
	return []string{string(gw.Spec.GatewayClassName)}
}
