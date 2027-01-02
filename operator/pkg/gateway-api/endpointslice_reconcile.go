// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package gateway_api

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/cilium/cilium/operator/pkg/gateway-api/predicates"
	gwModel "github.com/cilium/cilium/operator/pkg/model/translation/gateway-api"
)

// populateEndpointSlice resolves the backend before the Gateway writes the
// frontend EndpointSlice. An absent backend or port leaves the slice empty.
func (r *gatewayReconciler) populateEndpointSlice(ctx context.Context, frontend *discoveryv1.EndpointSlice) error {
	backendRef := frontend.Annotations[gwModel.BackendServiceAnnotation]
	backendNs, backendName, ok := strings.Cut(backendRef, "/")
	if !ok || backendNs == "" || backendName == "" {
		return fmt.Errorf("invalid backend-service annotation %q", backendRef)
	}
	servicePort, err := strconv.ParseUint(frontend.Annotations[gwModel.BackendPortAnnotation], 10, 16)
	if err != nil {
		return fmt.Errorf("invalid backend-port annotation %q: %w",
			frontend.Annotations[gwModel.BackendPortAnnotation], err)
	}

	frontend.Endpoints = []discoveryv1.Endpoint{}
	backendSvc := &corev1.Service{}
	if err := r.client.Get(ctx, types.NamespacedName{Namespace: backendNs, Name: backendName}, backendSvc); err != nil {
		if k8serrors.IsNotFound(err) {
			return nil
		}
		return fmt.Errorf("failed to get backend Service %s: %w", backendRef, err)
	}
	matchedPort := matchServicePort(backendSvc.Spec.Ports, uint16(servicePort), portProtocol(frontend.Ports))
	if matchedPort == nil {
		return nil
	}

	endpointPort, endpoints, err := r.resolveBackendEndpoints(ctx, backendNs, backendName, frontend.AddressType, *matchedPort)
	if err != nil {
		return err
	}
	frontend.Endpoints = append(frontend.Endpoints, endpoints...)
	if endpointPort != nil {
		// Every port entry on a frontend slice refers to the same backend port.
		for i := range frontend.Ports {
			frontend.Ports[i].Port = endpointPort
		}
	}
	return nil
}

// matchServicePort returns the ServicePort matching the requested port number
// and protocol, or nil when not found.
func matchServicePort(ports []corev1.ServicePort, want uint16, proto corev1.Protocol) *corev1.ServicePort {
	for i := range ports {
		p := ports[i]
		if uint16(p.Port) != want {
			continue
		}
		if p.Protocol != "" && p.Protocol != proto {
			continue
		}
		return &p
	}
	return nil
}

// resolveBackendEndpoints returns the resolved target port and endpoint addresses
// for the given backend Service's ServicePort. The target port is determined by
// matching backend EndpointSlice ports by name (preferred) or by port number.
func (r *gatewayReconciler) resolveBackendEndpoints(ctx context.Context, ns, svcName string, family discoveryv1.AddressType, svcPort corev1.ServicePort) (*int32, []discoveryv1.Endpoint, error) {
	list := &discoveryv1.EndpointSliceList{}
	if err := r.client.List(ctx, list,
		client.InNamespace(ns),
		client.MatchingLabels{gwModel.EndpointSliceServiceNameLabel: svcName},
	); err != nil {
		return nil, nil, fmt.Errorf("failed to list backend EndpointSlices for %s/%s: %w", ns, svcName, err)
	}

	var resolvedPort *int32
	addrSeen := make(map[string]struct{})
	var endpoints []discoveryv1.Endpoint
	for i := range list.Items {
		be := list.Items[i]
		if be.AddressType != family {
			continue
		}
		if predicates.IsManagedFrontendEndpointSlice(&be) {
			continue
		}
		bePort := matchEndpointSlicePort(be.Ports, svcPort)
		if bePort == nil {
			continue
		}
		if resolvedPort == nil {
			resolvedPort = new(*bePort)
		}
		for _, ep := range be.Endpoints {
			if len(ep.Addresses) == 0 {
				continue
			}
			key := strings.Join(ep.Addresses, ",")
			if _, ok := addrSeen[key]; ok {
				continue
			}
			addrSeen[key] = struct{}{}
			endpoints = append(endpoints, discoveryv1.Endpoint{
				Addresses:  append([]string(nil), ep.Addresses...),
				Conditions: ep.Conditions,
				Hostname:   ep.Hostname,
				TargetRef:  ep.TargetRef,
				NodeName:   ep.NodeName,
				Zone:       ep.Zone,
				Hints:      ep.Hints,
			})
		}
	}

	sort.SliceStable(endpoints, func(i, j int) bool {
		return strings.Join(endpoints[i].Addresses, ",") < strings.Join(endpoints[j].Addresses, ",")
	})
	return resolvedPort, endpoints, nil
}

// matchEndpointSlicePort returns the EPS port number whose name matches the
// ServicePort name, or whose numeric port matches the ServicePort targetPort.
func matchEndpointSlicePort(ports []discoveryv1.EndpointPort, svcPort corev1.ServicePort) *int32 {
	wantProto := svcPort.Protocol
	wantName := svcPort.Name
	wantNumeric := int32(0)
	if svcPort.TargetPort.Type == 0 { // intstr.Int
		wantNumeric = svcPort.TargetPort.IntVal
	}

	for _, p := range ports {
		if p.Port == nil {
			continue
		}
		if p.Protocol != nil && wantProto != "" && *p.Protocol != wantProto {
			continue
		}
		// Prefer name match.
		if p.Name != nil && wantName != "" && *p.Name == wantName {
			return p.Port
		}
		// Fall back to numeric targetPort match.
		if wantNumeric != 0 && *p.Port == wantNumeric {
			return p.Port
		}
	}
	// If the Service has only one port and no name match was found, use the first EPS port.
	if len(ports) == 1 && ports[0].Port != nil {
		return ports[0].Port
	}
	return nil
}

func portProtocol(ports []discoveryv1.EndpointPort) corev1.Protocol {
	for _, p := range ports {
		if p.Protocol != nil {
			return *p.Protocol
		}
	}
	return corev1.ProtocolTCP
}
