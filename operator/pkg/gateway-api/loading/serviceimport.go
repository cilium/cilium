// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package loading

import (
	"context"
	"fmt"

	"sigs.k8s.io/controller-runtime/pkg/client"
	mcsapiv1beta1 "sigs.k8s.io/mcs-api/pkg/apis/v1beta1"
)

func LoadServiceImports(ctx context.Context, reader client.Reader, state *LoadState) error {
	keys := sortedBackendRefKeys(state.backendReferences().serviceImportKeys)
	imports := make([]mcsapiv1beta1.ServiceImport, 0, len(keys))
	if err := loadReferencedBackends(keys, func(key client.ObjectKey) error {
		var serviceImport mcsapiv1beta1.ServiceImport
		if err := reader.Get(ctx, key, &serviceImport); err != nil {
			return err
		}
		imports = append(imports, serviceImport)
		return nil
	}); err != nil {
		return fmt.Errorf("failed to load backend resources: %w", err)
	}
	state.Inputs.ServiceImports = imports

	return nil
}
