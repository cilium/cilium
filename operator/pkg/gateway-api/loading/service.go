// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package loading

import (
	"context"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/cilium/cilium/operator/pkg/gateway-api/helpers"
)

func LoadServices(ctx context.Context, reader client.Reader, state *LoadState) error {
	refs := state.backendReferences()
	for i := range state.Inputs.ServiceImports {
		serviceImport := &state.Inputs.ServiceImports[i]
		name, err := helpers.GetServiceName(serviceImport)
		if err != nil {
			continue
		}
		refs.serviceKeys[client.ObjectKey{Namespace: serviceImport.Namespace, Name: name}] = struct{}{}
	}

	keys := sortedBackendRefKeys(refs.serviceKeys)
	services := make([]corev1.Service, 0, len(keys))
	if err := loadReferencedBackends(keys, func(key client.ObjectKey) error {
		var service corev1.Service
		if err := reader.Get(ctx, key, &service); err != nil {
			return err
		}
		services = append(services, service)
		return nil
	}); err != nil {
		return fmt.Errorf("failed to load backend resources: %w", err)
	}
	state.Inputs.Services = services

	return nil
}
