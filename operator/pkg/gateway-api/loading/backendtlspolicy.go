// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package loading

import (
	"context"

	"sigs.k8s.io/controller-runtime/pkg/client"
)

func LoadBackendTLSPolicies(ctx context.Context, reader client.Reader, state *LoadState) error {
	return nil
}
