// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package indexers

import (
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/cilium/cilium/operator/pkg/gateway-api/predicates"
	gwModel "github.com/cilium/cilium/operator/pkg/model/translation/gateway-api"
)

// IndexFrontendEndpointSliceByBackend indexes managed slices by backend namespace/name.
func IndexFrontendEndpointSliceByBackend(obj client.Object) []string {
	if !predicates.IsManagedFrontendEndpointSlice(obj) {
		return nil
	}
	if backend := obj.GetAnnotations()[gwModel.BackendServiceAnnotation]; backend != "" {
		return []string{backend}
	}
	return nil
}
