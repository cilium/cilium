// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package ingestion

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	gateway_inf_ext "sigs.k8s.io/gateway-api-inference-extension/api/v1"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
	gatewayv1beta1 "sigs.k8s.io/gateway-api/apis/v1beta1"
	mcsapiv1beta1 "sigs.k8s.io/mcs-api/pkg/apis/v1beta1"

	"github.com/cilium/cilium/operator/pkg/gateway-api/helpers"
	"github.com/cilium/cilium/operator/pkg/model"
	"github.com/cilium/cilium/pkg/annotation"
	"github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2alpha1"
	"github.com/cilium/cilium/pkg/logging/logfields"
)

const (
	allHosts = "*"
)

type ListenerWithContext struct {
	gatewayv1.Listener
	// Source is where this listener appears: Gateway or ListenerSet
	Source           model.FullyQualifiedResource
	SourceGeneration int64
	TLSOptions       *model.TLSOptions

	NamespaceLabels helpers.NamespaceLabelIndex
}

func parentRefMatchesSource(parent gatewayv1.ParentReference, source model.FullyQualifiedResource, routeNamespace string) bool {
	parentKind := "Gateway"
	if parent.Kind != nil {
		parentKind = string(*parent.Kind)
	}
	if parentKind != source.Kind {
		return false
	}
	if string(parent.Name) != source.Name {
		return false
	}
	parentNS := routeNamespace
	if parent.Namespace != nil {
		parentNS = string(*parent.Namespace)
	}
	return parentNS == source.Namespace
}

func (l *ListenerWithContext) routeAllowedByParent(route metav1.Object, parentRefs []gatewayv1.ParentReference) bool {
	if !helpers.IsRouteAllowedByListener(l.Source.Namespace, &l.Listener, route, l.NamespaceLabels) {
		return false
	}

	for _, parent := range parentRefs {
		if parentRefMatchesSource(parent, l.Source, route.GetNamespace()) {
			if parent.SectionName != nil && string(*parent.SectionName) != string(l.Listener.Name) {
				// We didn't find a listener yet that matches the section name
				continue
			}
			return true
		}
	}

	return false
}

func (l *ListenerWithContext) FilterHTTPRoutes(routes []gatewayv1.HTTPRoute) []gatewayv1.HTTPRoute {
	var filtered []gatewayv1.HTTPRoute
	for _, r := range routes {
		if l.routeAllowedByParent(&r, r.Spec.ParentRefs) {
			filtered = append(filtered, r)
		}
	}
	return filtered
}

func (l *ListenerWithContext) FilterGRPCRoutes(routes []gatewayv1.GRPCRoute) []gatewayv1.GRPCRoute {
	var filtered []gatewayv1.GRPCRoute
	for _, r := range routes {
		if l.routeAllowedByParent(&r, r.Spec.ParentRefs) {
			filtered = append(filtered, r)
		}
	}
	return filtered
}

func (l *ListenerWithContext) TerminatesTLS() bool {
	return l.Protocol == gatewayv1.TLSProtocolType && toTLSMode(l.TLS) == model.TLSModeTerminate
}

func (l *ListenerWithContext) FilterTLSRoutes(routes []gatewayv1.TLSRoute) []gatewayv1.TLSRoute {
	var filtered []gatewayv1.TLSRoute
	for _, r := range routes {
		if !helpers.IsRouteAllowedByListener(l.Source.Namespace, &l.Listener, &r, l.NamespaceLabels) {
			continue
		}
		for _, parent := range r.Spec.ParentRefs {
			if parentRefMatchesSource(parent, l.Source, r.Namespace) && parentRefMatchesListener(parent, l.Listener) {
				filtered = append(filtered, r)
				break
			}
		}
	}
	return filtered
}

func (l *ListenerWithContext) FilterTCPRoutes(routes []gatewayv1.TCPRoute) []gatewayv1.TCPRoute {
	var filtered []gatewayv1.TCPRoute
	for _, r := range routes {
		if l.routeAllowedByParent(&r, r.Spec.ParentRefs) {
			filtered = append(filtered, r)
		}
	}
	return filtered
}

func (l *ListenerWithContext) FilterUDPRoutes(routes []gatewayv1.UDPRoute) []gatewayv1.UDPRoute {
	var filtered []gatewayv1.UDPRoute
	for _, r := range routes {
		if l.routeAllowedByParent(&r, r.Spec.ParentRefs) {
			filtered = append(filtered, r)
		}
	}
	return filtered
}

// Input is the input for GatewayAPI.
type Input struct {
	GatewayClass       gatewayv1.GatewayClass
	GatewayClassConfig *v2alpha1.CiliumGatewayClassConfig

	Gateway             gatewayv1.Gateway
	HTTPRoutes          []gatewayv1.HTTPRoute
	TLSRoutes           []gatewayv1.TLSRoute
	GRPCRoutes          []gatewayv1.GRPCRoute
	TCPRoutes           []gatewayv1.TCPRoute
	UDPRoutes           []gatewayv1.UDPRoute
	ReferenceGrants     []gatewayv1.ReferenceGrant
	Services            []corev1.Service
	ServiceImports      []mcsapiv1beta1.ServiceImport
	BackendTLSPolicyMap helpers.BackendTLSPolicyServiceMap
	MergedListeners     []ListenerWithContext
	InferencePools      []gateway_inf_ext.InferencePool

	EnableExtensionRefFilters bool
	CiliumEnvoyExtProcFilters []v2alpha1.CiliumEnvoyExtProcFilter
}

// GatewayAPI translates Gateway API resources into a model.
func GatewayAPI(log *slog.Logger, input Input) *model.Model {
	m := &model.Model{}

	labels := make(map[string]string)
	annotations := make(map[string]string)
	if input.Gateway.Spec.Infrastructure != nil {
		labels = toMapString(input.Gateway.Spec.Infrastructure.Labels)
		annotations = toMapString(input.Gateway.Spec.Infrastructure.Annotations)
	}
	ips := make([]string, 0, len(input.Gateway.Spec.Addresses))
	for _, address := range input.Gateway.Spec.Addresses {
		if address.Type == nil || *address.Type == gatewayv1.IPAddressType {
			ips = append(ips, address.Value)
		}
	}
	// If already use the LBIPAMIPKeyAlias to specify the IP, don't overwrite it.
	// At a future date this annotation will be removed if no spec.addresses are set.
	if len(ips) != 0 && annotations[annotation.LBIPAMIPKeyAlias] == "" {
		annotations[annotation.LBIPAMIPKeyAlias] = strings.Join(ips, ",")
	}
	var infra *model.Infrastructure
	if len(labels) != 0 || len(annotations) != 0 {
		infra = &model.Infrastructure{
			Labels:      labels,
			Annotations: annotations,
		}
	}

	listeners := input.MergedListeners

	// Hostname precedence applies to listeners serving the same protocol and port.
	type listenerPort struct {
		protocol gatewayv1.ProtocolType
		port     gatewayv1.PortNumber
	}
	hostnamesByPort := make(map[listenerPort][]string)
	for _, l := range listeners {
		if l.Hostname != nil {
			key := listenerPort{protocol: l.Protocol, port: l.Port}
			hostnamesByPort[key] = append(hostnamesByPort[key], toHostname(l.Hostname))
		}
	}

	// build out a map for the inference pool to keep track
	infPoolsByKey := make(map[types.NamespacedName]*gateway_inf_ext.InferencePool, len(input.InferencePools))
	for i := range input.InferencePools {
		p := &input.InferencePools[i]
		infPoolsByKey[types.NamespacedName{Namespace: p.Namespace, Name: p.Name}] = p
	}

	for _, l := range listeners {
		listenerHostnames := hostnamesByPort[listenerPort{protocol: l.Protocol, port: l.Port}]
		switch l.Protocol {
		case gatewayv1.HTTPProtocolType, gatewayv1.HTTPSProtocolType:
			var frontendTLSValidation *model.FrontendTLSValidation
			if l.Protocol == gatewayv1.HTTPSProtocolType {
				frontendTLSValidation = toFrontendTLSValidation(&input.Gateway, l.Port)
			}
			filteredHTTPRoutes := l.FilterHTTPRoutes(input.HTTPRoutes)
			filteredGRPCRoutes := l.FilterGRPCRoutes(input.GRPCRoutes)

			var httpRoutes []model.HTTPRoute

			httpRoutes = append(httpRoutes, toHTTPRoutes(log, l.Listener, listenerHostnames, filteredHTTPRoutes, input.Services, input.ServiceImports, input.ReferenceGrants, input.BackendTLSPolicyMap, infPoolsByKey, input.EnableExtensionRefFilters, input.CiliumEnvoyExtProcFilters)...)
			httpRoutes = append(httpRoutes, toGRPCRoutes(log, l.Listener, listenerHostnames, filteredGRPCRoutes, input.Services, input.ServiceImports, input.ReferenceGrants, input.BackendTLSPolicyMap, input.EnableExtensionRefFilters, input.CiliumEnvoyExtProcFilters)...)
			m.HTTP = append(m.HTTP, model.HTTPListener{
				Name:                       string(l.Name),
				Sources:                    []model.FullyQualifiedResource{l.Source},
				Port:                       uint32(l.Port),
				Hostname:                   toHostname(l.Hostname),
				TLS:                        toTLS(l.TLS, input.ReferenceGrants, l.Source.Namespace, schema.GroupVersionKind{Group: l.Source.Group, Version: l.Source.Version, Kind: l.Source.Kind}),
				FrontendTLSValidation:      frontendTLSValidation,
				TLSOptions:                 l.TLSOptions,
				Routes:                     httpRoutes,
				Infrastructure:             infra,
				Service:                    toServiceModel(input.GatewayClassConfig),
				ServerHeaderTransformation: toServerHeaderTransformation(input.GatewayClassConfig),
			})

		case gatewayv1.TLSProtocolType:
			m.TLS = append(m.TLS, model.TLSListener{
				Name:           string(l.Name),
				Sources:        []model.FullyQualifiedResource{l.Source},
				Port:           uint32(l.Port),
				Hostname:       toHostname(l.Hostname),
				Mode:           toTLSMode(l.TLS),
				TLS:            toTLS(l.TLS, input.ReferenceGrants, l.Source.Namespace, schema.GroupVersionKind{Group: l.Source.Group, Version: l.Source.Version, Kind: l.Source.Kind}),
				TLSOptions:     l.TLSOptions,
				Routes:         toTLSRoutes(log, l.Listener, listenerHostnames, l.FilterTLSRoutes(input.TLSRoutes), input.Services, input.ServiceImports, input.ReferenceGrants, input.BackendTLSPolicyMap),
				Infrastructure: infra,
				Service:        toServiceModel(input.GatewayClassConfig),
			})

		case gatewayv1.TCPProtocolType:
			m.L4 = append(m.L4, model.L4Listener{
				Name:           string(l.Name),
				Sources:        []model.FullyQualifiedResource{l.Source},
				Port:           uint32(l.Port),
				Protocol:       model.L4ProtocolTCP,
				Routes:         toTCPRoutes(l.Listener, l.FilterTCPRoutes(input.TCPRoutes), input.Services, input.ServiceImports, input.ReferenceGrants),
				Infrastructure: infra,
				Service:        toServiceModel(input.GatewayClassConfig),
			})

		case gatewayv1.UDPProtocolType:
			m.L4 = append(m.L4, model.L4Listener{
				Name:           string(l.Name),
				Sources:        []model.FullyQualifiedResource{l.Source},
				Port:           uint32(l.Port),
				Protocol:       model.L4ProtocolUDP,
				Routes:         toUDPRoutes(l.Listener, l.FilterUDPRoutes(input.UDPRoutes), input.Services, input.ServiceImports, input.ReferenceGrants),
				Infrastructure: infra,
				Service:        toServiceModel(input.GatewayClassConfig),
			})
		}
	}

	if gcc := input.GatewayClassConfig; gcc != nil {
		// HTTP Options
		m.HTTPOptions = &model.HTTPOptions{
			GRPCWebTranslation: &model.GRPCWebTranslationConfig{
				Enabled: gcc.GRPCWebTranslationEnabled(),
			},
		}
		// Telemetry
		if gcc.IsTelemetryConfigured() {
			nn := types.NamespacedName{
				Namespace: input.Gateway.GetNamespace(),
				Name:      input.Gateway.GetName(),
			}
			m.Telemetry = toTelemetryConfig(nn, gcc.Spec.Telemetry)
		}
	}

	return m
}

func getBackendServiceName(namespace string, services []corev1.Service, serviceImports []mcsapiv1beta1.ServiceImport, backendObjectReference gatewayv1.BackendObjectReference) (string, error) {
	svcName := string(backendObjectReference.Name)

	switch {
	case helpers.IsService(backendObjectReference):
		// We don't have to do anything here
	case helpers.IsServiceImport(backendObjectReference):
		svcImport := getServiceImport(string(backendObjectReference.Name), namespace, serviceImports)
		if svcImport == nil {
			return "", fmt.Errorf("Service Import %s/%s does not exists", string(backendObjectReference.Name), namespace)
		}

		var err error
		svcName, err = helpers.GetServiceName(svcImport)
		if err != nil {
			return "", err
		}
	case helpers.IsInferencePool(backendObjectReference):
		svcName = helpers.ShadowServiceName(string(backendObjectReference.Name))
	default:
		return "", fmt.Errorf("Unsupported backend kind %s", *backendObjectReference.Kind)
	}

	svc := getServiceSpec(svcName, namespace, services)
	if svc == nil {
		return "", fmt.Errorf("Service %s/%s does not exist", svcName, namespace)
	}
	return svcName, nil
}

func toHTTPRoutes(log *slog.Logger,
	listener gatewayv1.Listener,
	listenerHostnames []string,
	input []gatewayv1.HTTPRoute,
	services []corev1.Service,
	serviceImports []mcsapiv1beta1.ServiceImport,
	grants []gatewayv1.ReferenceGrant,
	btlspMap helpers.BackendTLSPolicyServiceMap,
	infPoolsByKey map[types.NamespacedName]*gateway_inf_ext.InferencePool,
	enableExtensionRefFilters bool,
	extProcFilters []v2alpha1.CiliumEnvoyExtProcFilter,
) []model.HTTPRoute {
	input = slices.Clone(input)
	// Sort by age, namespace and name. Rule identity keeps equal-priority
	// matches separate through translation, and the stable sort preserves their order.
	sortRoutesByCreationTimeThenNamespacedName(input, func(r gatewayv1.HTTPRoute) metav1.ObjectMeta { return r.ObjectMeta })

	var httpRoutes []model.HTTPRoute
	for _, r := range input {
		if !parentRefsMatchListener(r.Spec.ParentRefs, listener) {
			continue
		}

		sourceHostnames := toStringSlice(r.Spec.Hostnames)
		computedHost := slices.Compact(model.ComputeHosts(sourceHostnames, (*string)(listener.Hostname), listenerHostnames))
		// No matching host, skip this route
		if len(computedHost) == 0 {
			continue
		}

		if len(computedHost) == 1 && computedHost[0] == allHosts {
			computedHost = nil
		}

		routes := extractRoutes(log, int32(listener.Port), computedHost, r, services, serviceImports, grants, btlspMap, infPoolsByKey, enableExtensionRefFilters, extProcFilters)
		for i := range routes {
			routes[i].SourceHostnames = sourceHostnames
		}
		httpRoutes = append(httpRoutes, routes...)
	}
	return httpRoutes
}

func extractRoutes(logger *slog.Logger,
	listenerPort int32,
	hostnames []string,
	hr gatewayv1.HTTPRoute,
	services []corev1.Service,
	serviceImports []mcsapiv1beta1.ServiceImport,
	grants []gatewayv1.ReferenceGrant,
	btlspMap helpers.BackendTLSPolicyServiceMap,
	infPoolsByKey map[types.NamespacedName]*gateway_inf_ext.InferencePool,
	enableExtensionRefFilters bool,
	extProcFilters []v2alpha1.CiliumEnvoyExtProcFilter,
) []model.HTTPRoute {
	var httpRoutes []model.HTTPRoute
	for ruleIndex, rule := range hr.Spec.Rules {
		if helpers.HTTPRouteRuleExtProcError(rule) != "" {
			// Keep the match eligible to win, but never forward without its processor.
			matches := rule.Matches
			if len(matches) == 0 {
				matches = []gatewayv1.HTTPRouteMatch{{}}
			}
			for matchIndex, match := range matches {
				httpRoutes = append(httpRoutes, model.HTTPRoute{
					SourceRule:       sourceHTTPRouteRule(hr, ruleIndex, matchIndex),
					Hostnames:        hostnames,
					PathMatch:        toPathMatch(match),
					HeadersMatch:     toHeaderMatch(match),
					QueryParamsMatch: toQueryMatch(match),
					Method:           (*string)(match.Method),
					DirectResponse:   &model.DirectResponse{StatusCode: 500},
				})
			}
			continue
		}
		var backendHTTPFilters []*model.BackendHTTPFilter
		var backendRewrite *model.HTTPURLRewriteFilter
		bes := make([]model.Backend, 0, len(rule.BackendRefs))
		for _, be := range rule.BackendRefs {
			toAppend, svc, ok := resolveBackendRef(hr.GetNamespace(), be.BackendRef, gatewayv1.SchemeGroupVersion.WithKind("HTTPRoute"), services, serviceImports, grants)
			if !ok {
				continue
			}
			var include bool
			toAppend, include = addBackendTLSDetails(logger, toAppend, svc, btlspMap)
			if !include {
				continue
			}

			// if the backendref is an InferencePool
			if helpers.IsInferencePool(be.BackendRef.BackendObjectReference) {
				ns := helpers.NamespaceDerefOr(be.Namespace, hr.GetNamespace())
				if pool, ok := infPoolsByKey[types.NamespacedName{Namespace: ns, Name: string(be.Name)}]; ok {
					toAppend.EndpointPicker = toEndpointPicker(pool)
				}
			}

			bes = append(bes, toAppend)
			for _, f := range be.Filters {
				switch f.Type {
				case gatewayv1.HTTPRouteFilterRequestHeaderModifier:
					backendHTTPFilters = append(backendHTTPFilters, &model.BackendHTTPFilter{
						Name: fmt.Sprintf("%s:%s:%d", toAppend.Namespace, toAppend.Name, toAppend.Port.Port),
						RequestHeaderFilter: &model.HTTPHeaderFilter{
							HeadersToAdd:    toHTTPHeaders(f.RequestHeaderModifier.Add),
							HeadersToSet:    toHTTPHeaders(f.RequestHeaderModifier.Set),
							HeadersToRemove: f.RequestHeaderModifier.Remove,
						},
					})
				case gatewayv1.HTTPRouteFilterResponseHeaderModifier:
					backendHTTPFilters = append(backendHTTPFilters, &model.BackendHTTPFilter{
						Name: fmt.Sprintf("%s:%s:%d", toAppend.Namespace, toAppend.Name, toAppend.Port.Port),
						ResponseHeaderModifier: &model.HTTPHeaderFilter{
							HeadersToAdd:    toHTTPHeaders(f.ResponseHeaderModifier.Add),
							HeadersToSet:    toHTTPHeaders(f.ResponseHeaderModifier.Set),
							HeadersToRemove: f.ResponseHeaderModifier.Remove,
						},
					})

				case gatewayv1.HTTPRouteFilterURLRewrite:
					backendRewrite = toHTTPRewriteFilter(f.URLRewrite)
				}
			}
		}

		var requestHeaderFilter *model.HTTPHeaderFilter
		var responseHeaderFilter *model.HTTPHeaderFilter
		var requestRedirectFilter *model.HTTPRequestRedirectFilter
		var rewriteFilter *model.HTTPURLRewriteFilter
		var requestMirrors []*model.HTTPRequestMirror
		var externalAuth *model.HTTPExternalAuthFilter
		var externalAuthInvalid bool
		var requestCORS *model.HTTPCORSFilter
		var extensionRefFilter *model.ExtensionRefFilter
		var dr *model.DirectResponse
		extensionRefResolutionFailed := false

		for _, f := range rule.Filters {
			switch f.Type {
			case gatewayv1.HTTPRouteFilterRequestHeaderModifier:
				requestHeaderFilter = &model.HTTPHeaderFilter{
					HeadersToAdd:    toHTTPHeaders(f.RequestHeaderModifier.Add),
					HeadersToSet:    toHTTPHeaders(f.RequestHeaderModifier.Set),
					HeadersToRemove: f.RequestHeaderModifier.Remove,
				}
			case gatewayv1.HTTPRouteFilterResponseHeaderModifier:
				responseHeaderFilter = &model.HTTPHeaderFilter{
					HeadersToAdd:    toHTTPHeaders(f.ResponseHeaderModifier.Add),
					HeadersToSet:    toHTTPHeaders(f.ResponseHeaderModifier.Set),
					HeadersToRemove: f.ResponseHeaderModifier.Remove,
				}
			case gatewayv1.HTTPRouteFilterRequestRedirect:
				requestRedirectFilter = toHTTPRequestRedirectFilter(listenerPort, f.RequestRedirect)
			case gatewayv1.HTTPRouteFilterURLRewrite:
				rewriteFilter = toHTTPRewriteFilter(f.URLRewrite)
			case gatewayv1.HTTPRouteFilterRequestMirror:
				if f.RequestMirror == nil {
					continue
				}

				backend, svc, ok := resolveBackendRef(hr.GetNamespace(), gatewayv1.BackendRef{BackendObjectReference: f.RequestMirror.BackendRef}, gatewayv1.SchemeGroupVersion.WithKind("HTTPRoute"), services, serviceImports, grants)
				if !ok {
					continue
				}
				backend, include := addBackendTLSDetails(logger, backend, svc, btlspMap)
				if !include {
					continue
				}
				requestMirrors = append(requestMirrors, toHTTPRequestMirror(backend, f.RequestMirror))
			case gatewayv1.HTTPRouteFilterExternalAuth:
				if f.ExternalAuth == nil {
					continue
				}

				beRef := gatewayv1.BackendRef{BackendObjectReference: f.ExternalAuth.BackendRef}
				if !helpers.IsBackendReferenceAllowed(hr.GetNamespace(), beRef, helpers.GatewayV1GVK("HTTPRoute"), grants) {
					externalAuthInvalid = true
					continue
				}

				externalAuth = toHTTPExternalAuthFilter(logger, f.ExternalAuth, hr.Namespace, services, serviceImports, btlspMap)
				if externalAuth == nil {
					externalAuthInvalid = true
				}
			case gatewayv1.HTTPRouteFilterCORS:
				ac := false
				if f.CORS.AllowCredentials != nil {
					ac = *f.CORS.AllowCredentials
				}
				requestCORS = &model.HTTPCORSFilter{
					AllowOrigins:     toStringSlice(f.CORS.AllowOrigins),
					AllowCredentials: ac,
					AllowMethods:     toStringSlice(f.CORS.AllowMethods),
					AllowHeaders:     toStringSlice(f.CORS.AllowHeaders),
					ExposeHeaders:    toStringSlice(f.CORS.ExposeHeaders),
					// CRD defaults the value to 5 and allows values of 1 or higher.
					// Local tests can bypass this, ensuring we always get a default.
					MaxAge: cmp.Or(f.CORS.MaxAge, int32(5)),
				}
			case gatewayv1.HTTPRouteFilterExtensionRef:
				if f.ExtensionRef != nil {
					resolvedFilter, ok := resolveExtensionRef(
						logger,
						enableExtensionRefFilters,
						hr.Namespace,
						f.ExtensionRef,
						extProcFilters,
						grants,
						services,
					)
					if ok {
						extensionRefFilter = resolvedFilter
					} else {
						extensionRefResolutionFailed = true
						logger.Debug(
							"ExtensionRef resolution failed; route will return 500",
							logfields.K8sNamespace, hr.Namespace,
							logfields.Name, string(f.ExtensionRef.Name),
							logfields.Group, string(f.ExtensionRef.Group),
							logfields.Kind, string(f.ExtensionRef.Kind),
						)
						dr = &model.DirectResponse{StatusCode: 500}
						// Fail-closed: route will return 500, cleanup happens after loop
					}
				}
			}
		}

		if len(bes) == 0 && requestRedirectFilter == nil {
			dr = &model.DirectResponse{
				StatusCode: 500,
			}
		}
		// Envoy configures a path rewrite on the route (not per-weighted cluster), so
		// a backend-level URL rewrite can only be applied when the rule has a single backend.
		// With more than one, it is ignored.
		// A rule level URL rewrite is combined with it per field, backend's wins on conflict.
		if len(bes) == 1 && backendRewrite != nil {
			rewriteFilter = mergeURLRewrite(rewriteFilter, backendRewrite)
		}
		if externalAuthInvalid {
			dr = &model.DirectResponse{
				StatusCode: 500,
			}
		}

		// Fail closed without a backend or ext_proc filter.
		if dr != nil && dr.StatusCode == 500 {
			bes = nil
			extensionRefFilter = nil
		}

		var sourceRule *model.HTTPRouteRule
		if !extensionRefResolutionFailed {
			sourceRule = sourceHTTPRouteRule(hr, ruleIndex, 0)
		}

		if len(rule.Matches) == 0 {
			httpRoutes = append(httpRoutes, model.HTTPRoute{
				SourceRule:             sourceRule,
				Hostnames:              hostnames,
				Backends:               bes,
				BackendHTTPFilters:     backendHTTPFilters,
				DirectResponse:         dr,
				RequestHeaderFilter:    requestHeaderFilter,
				ResponseHeaderModifier: responseHeaderFilter,
				RequestRedirect:        requestRedirectFilter,
				Rewrite:                rewriteFilter,
				RequestMirrors:         requestMirrors,
				ExternalAuth:           externalAuth,
				ExtensionRefFilter:     extensionRefFilter,
				Timeout:                toTimeout(rule.Timeouts),
				Retry:                  toHTTPRetry(rule.Retry),
				CORS:                   requestCORS,
				SessionPersistence:     toHTTPSessionPersistence(rule.SessionPersistence, helpers.HTTPRouteKind, hr.Namespace, hr.Name, ruleIndex, model.StringMatch{}),
			})
		}

		for matchIndex, match := range rule.Matches {
			pathMatch := toPathMatch(match)
			httpRoutes = append(httpRoutes, model.HTTPRoute{
				SourceRule:             sourceHTTPRouteRuleForMatch(sourceRule, matchIndex),
				Hostnames:              hostnames,
				PathMatch:              pathMatch,
				HeadersMatch:           toHeaderMatch(match),
				QueryParamsMatch:       toQueryMatch(match),
				Method:                 (*string)(match.Method),
				Backends:               bes,
				BackendHTTPFilters:     backendHTTPFilters,
				DirectResponse:         dr,
				RequestHeaderFilter:    requestHeaderFilter,
				ResponseHeaderModifier: responseHeaderFilter,
				RequestRedirect:        requestRedirectFilter,
				Rewrite:                rewriteFilter,
				RequestMirrors:         requestMirrors,
				ExternalAuth:           externalAuth,
				ExtensionRefFilter:     extensionRefFilter,
				Timeout:                toTimeout(rule.Timeouts),
				Retry:                  toHTTPRetry(rule.Retry),
				CORS:                   requestCORS,
				SessionPersistence:     toHTTPSessionPersistence(rule.SessionPersistence, helpers.HTTPRouteKind, hr.Namespace, hr.Name, ruleIndex, pathMatch),
			})
		}
	}

	return httpRoutes
}

func sourceHTTPRouteRuleForMatch(sourceRule *model.HTTPRouteRule, matchIndex int) *model.HTTPRouteRule {
	if sourceRule == nil {
		return nil
	}
	rule := *sourceRule
	rule.MatchIndex = matchIndex
	return &rule
}

func sourceHTTPRouteRule(hr gatewayv1.HTTPRoute, ruleIndex, matchIndex int) *model.HTTPRouteRule {
	return &model.HTTPRouteRule{
		Source: model.FullyQualifiedResource{
			Name:      hr.GetName(),
			Namespace: hr.GetNamespace(),
			Group:     gatewayv1.GroupVersion.Group,
			Kind:      "HTTPRoute",
			Version:   gatewayv1.GroupVersion.Version,
			UID:       string(hr.GetUID()),
		},
		RuleIndex:  ruleIndex,
		MatchIndex: matchIndex,
	}
}

func sourceGRPCRouteRule(grpcr gatewayv1.GRPCRoute, ruleIndex, matchIndex int) *model.HTTPRouteRule {
	return &model.HTTPRouteRule{
		Source: model.FullyQualifiedResource{
			Name:      grpcr.GetName(),
			Namespace: grpcr.GetNamespace(),
			Group:     gatewayv1.GroupVersion.Group,
			Kind:      "GRPCRoute",
			Version:   gatewayv1.GroupVersion.Version,
			UID:       string(grpcr.GetUID()),
		},
		RuleIndex:  ruleIndex,
		MatchIndex: matchIndex,
	}
}

// retainDuplicateRuleSources keeps rule identity for identical matches across rules
// and for rules denied by static validation. Other routes keep match-key backend
// aggregation.
func retainDuplicateRuleSources(routes []model.HTTPRoute, deniedRuleIndexes ...int) {
	ruleIndexesByMatch := map[string]map[int]struct{}{}
	// Keep static 500s separate from forwarding routes with the same match.
	for i := range routes {
		if routes[i].SourceRule == nil || slices.Contains(deniedRuleIndexes, routes[i].SourceRule.RuleIndex) {
			continue
		}
		key := routes[i].GetMatchKey()
		if _, ok := ruleIndexesByMatch[key]; !ok {
			ruleIndexesByMatch[key] = map[int]struct{}{}
		}
		ruleIndexesByMatch[key][routes[i].SourceRule.RuleIndex] = struct{}{}
	}

	// For other rules, keep rule identity only when the match spans multiple rules.
	for i := range routes {
		if routes[i].SourceRule == nil || slices.Contains(deniedRuleIndexes, routes[i].SourceRule.RuleIndex) {
			continue
		}
		key := routes[i].GetMatchKey()
		if len(ruleIndexesByMatch[key]) < 2 {
			routes[i].SourceRule = nil
		}
	}
}

func addBackendTLSDetails(log *slog.Logger, be model.Backend, svc *corev1.Service, btlspMap helpers.BackendTLSPolicyServiceMap) (model.Backend, bool) {
	svcFullName := types.NamespacedName{Name: svc.GetName(), Namespace: svc.GetNamespace()}

	log = log.With(logfields.Service, svcFullName)
	log.Debug("Checking Backend TLS Details for service",
		logfields.Backend, be,
		logfields.Port, be.Port.Port)

	// Check for relevant BackendTLSPolicies
	if collection, ok := btlspMap[svcFullName]; ok {
		// A BackendTLSPolicy is relevant to this object.
		// Now, we check to see if the port matches.
		for _, port := range svc.Spec.Ports {
			if port.Port != int32(be.Port.Port) {
				continue
			}
			// Port matches, so now we need to check the sections that are valid.
			// There are two possibilities here:
			// * Specific section name, matches only that Service port.
			// * no specific section name, matches any Service port
			//
			// The more specific section name must beat the less specific, so we check for that first,
			// and in this case can blindly set the TLS settings correctly.
			//
			// When we are checking the no specific section name case, we need to allow for a more
			// specific section name already handling this backend, and so skip if the TLS is already updated.
			//
			// Finally, if the TLS has been changed, we're done, so return after checking all the valid
			// sections.
			for sectionName, btlsp := range collection.Valid {

				scopedLog := log.With(
					logfields.BackendTLSPolicyName, btlsp.Name,
					logfields.Port, port.Name,
					logfields.Section, sectionName,
				)

				scopedLog.Debug("Checking valid BTLSP on port")

				if port.Name == string(sectionName) {
					scopedLog.Debug("Got a match for valid BTLSP on specific port, adding")
					// We need to add the BackendTLSPolicy details into the backend, then eject
					be.TLS = &model.BackendTLSOrigination{
						SNI: string(btlsp.Spec.Validation.Hostname),
					}
					if len(btlsp.Spec.Validation.CACertificateRefs) > 0 {
						// Cilium only supports ConfigMap currently
						be.TLS.CACertRef = &model.FullyQualifiedResource{
							Group:     "",
							Kind:      "ConfigMap",
							Version:   "v1",
							Name:      string(btlsp.Spec.Validation.CACertificateRefs[0].Name),
							Namespace: btlsp.GetNamespace(),
						}
					}
				}

				if sectionName == "" {
					scopedLog.Debug("Got a match for valid BTLSP on all ports, adding")
					// If the TLS is already set, then a specific target reference has already claimed this port, and
					// we need to skip it.
					if be.TLS == nil {
						be.TLS = &model.BackendTLSOrigination{
							SNI: string(btlsp.Spec.Validation.Hostname),
						}
						if len(btlsp.Spec.Validation.CACertificateRefs) > 0 {
							// Cilium only supports ConfigMap currently
							be.TLS.CACertRef = &model.FullyQualifiedResource{
								Group:     "",
								Kind:      "ConfigMap",
								Version:   "v1",
								Name:      string(btlsp.Spec.Validation.CACertificateRefs[0].Name),
								Namespace: btlsp.GetNamespace(),
							}
						}
					}
				}

			}
			if be.TLS != nil {
				return be, true
			}

			// No valid BackendTLSPolicy matched this port. Check if an invalid policy
			// would have matched. If so, the backend must be excluded.
			for sectionName := range collection.Invalid {
				if port.Name == string(sectionName) || sectionName == "" {
					log.Info("Service has an invalid BackendTLSPolicy for this port, excluding backend",
						logfields.Section, sectionName)
					return be, false
				}
			}

		}
	}
	// There was no relevant BackendTLSPolicy, no changes.
	return be, true
}

func toTimeout(timeouts *gatewayv1.HTTPRouteTimeouts) model.Timeout {
	res := model.Timeout{}
	if timeouts == nil {
		return res
	}
	if timeouts.BackendRequest != nil {
		if duration, err := time.ParseDuration(string(*timeouts.BackendRequest)); err == nil {
			res.Backend = ptr.To(duration)
		}
	}
	if timeouts.Request != nil {
		if duration, err := time.ParseDuration(string(*timeouts.Request)); err == nil {
			res.Request = ptr.To(duration)
		}
	}
	return res
}

func toHTTPRetry(retry *gatewayv1.HTTPRouteRetry) *model.HTTPRetry {
	if retry == nil {
		return nil
	}

	codes := make([]uint32, 0, len(retry.Codes))
	for _, c := range retry.Codes {
		codes = append(codes, uint32(c))
	}

	res := &model.HTTPRetry{
		Codes:    codes,
		Attempts: retry.Attempts,
	}

	if retry.Backoff != nil {
		if duration, err := time.ParseDuration(string(*retry.Backoff)); err == nil {
			res.Backoff = ptr.To(duration)
		}
	}

	return res
}

func toGRPCRoutes(log *slog.Logger,
	listener gatewayv1beta1.Listener,
	listenerHostnames []string,
	input []gatewayv1.GRPCRoute,
	services []corev1.Service,
	serviceImports []mcsapiv1beta1.ServiceImport,
	grants []gatewayv1.ReferenceGrant,
	btlspMap helpers.BackendTLSPolicyServiceMap,
	enableExtensionRefFilters bool,
	extProcFilters []v2alpha1.CiliumEnvoyExtProcFilter,
) []model.HTTPRoute {
	input = slices.Clone(input)
	sortRoutesByCreationTimeThenNamespacedName(input, func(r gatewayv1.GRPCRoute) metav1.ObjectMeta { return r.ObjectMeta })

	var grpcRoutes []model.HTTPRoute
	for _, r := range input {
		if !parentRefsMatchListener(r.Spec.ParentRefs, listener) {
			continue
		}

		sourceHostnames := toStringSlice(r.Spec.Hostnames)
		computedHost := slices.Compact(model.ComputeHosts(sourceHostnames, (*string)(listener.Hostname), listenerHostnames))
		// No matching host, skip this route
		if len(computedHost) == 0 {
			continue
		}

		if len(computedHost) == 1 && computedHost[0] == allHosts {
			computedHost = nil
		}
		routes := extractGRPCRoutes(log, computedHost, r, services, serviceImports, grants, btlspMap, enableExtensionRefFilters, extProcFilters)
		for i := range routes {
			routes[i].SourceHostnames = sourceHostnames
		}
		grpcRoutes = append(grpcRoutes, routes...)
	}
	return grpcRoutes
}

func extractGRPCRoutes(log *slog.Logger, hostnames []string, grpcr gatewayv1.GRPCRoute, services []corev1.Service, serviceImports []mcsapiv1beta1.ServiceImport, grants []gatewayv1.ReferenceGrant, btlspMap helpers.BackendTLSPolicyServiceMap, enableExtensionRefFilters bool, extProcFilters []v2alpha1.CiliumEnvoyExtProcFilter) []model.HTTPRoute {
	var grpcRoutes []model.HTTPRoute
	var deniedRuleIndexes []int
	for ruleIndex, rule := range grpcr.Spec.Rules {
		if helpers.GRPCRouteRuleExtProcError(rule) != "" {
			deniedRuleIndexes = append(deniedRuleIndexes, ruleIndex)
			matches := rule.Matches
			if len(matches) == 0 {
				matches = []gatewayv1.GRPCRouteMatch{{}}
			}
			for matchIndex, match := range matches {
				grpcRoutes = append(grpcRoutes, model.HTTPRoute{
					SourceRule:     sourceGRPCRouteRule(grpcr, ruleIndex, matchIndex),
					Hostnames:      hostnames,
					PathMatch:      toGRPCPathMatch(match),
					HeadersMatch:   toGRPCHeaderMatch(match),
					IsGRPC:         true,
					DirectResponse: &model.DirectResponse{StatusCode: 500},
				})
			}
			continue
		}
		bes := make([]model.Backend, 0, len(rule.BackendRefs))
		for _, be := range rule.BackendRefs {
			backend, svc, ok := resolveBackendRef(grpcr.GetNamespace(), be.BackendRef, gatewayv1.SchemeGroupVersion.WithKind("GRPCRoute"), services, serviceImports, grants)
			if !ok {
				continue
			}
			backend, include := addBackendTLSDetails(log, backend, svc, btlspMap)
			if !include {
				continue
			}
			bes = append(bes, backend)
		}

		var dr *model.DirectResponse
		if len(bes) == 0 {
			dr = &model.DirectResponse{
				StatusCode: 500,
			}
		}

		var requestHeaderFilter *model.HTTPHeaderFilter
		var responseHeaderFilter *model.HTTPHeaderFilter
		var requestMirrors []*model.HTTPRequestMirror
		var extensionRefFilter *model.ExtensionRefFilter

		for _, f := range rule.Filters {
			switch f.Type {
			case gatewayv1.GRPCRouteFilterRequestHeaderModifier:
				requestHeaderFilter = &model.HTTPHeaderFilter{
					HeadersToAdd:    toHTTPHeaders(f.RequestHeaderModifier.Add),
					HeadersToSet:    toHTTPHeaders(f.RequestHeaderModifier.Set),
					HeadersToRemove: f.RequestHeaderModifier.Remove,
				}
			case gatewayv1.GRPCRouteFilterResponseHeaderModifier:
				responseHeaderFilter = &model.HTTPHeaderFilter{
					HeadersToAdd:    toHTTPHeaders(f.ResponseHeaderModifier.Add),
					HeadersToSet:    toHTTPHeaders(f.ResponseHeaderModifier.Set),
					HeadersToRemove: f.ResponseHeaderModifier.Remove,
				}
			case gatewayv1.GRPCRouteFilterRequestMirror:
				if f.RequestMirror == nil {
					continue
				}

				backend, svc, ok := resolveBackendRef(grpcr.GetNamespace(), gatewayv1.BackendRef{BackendObjectReference: f.RequestMirror.BackendRef}, gatewayv1.SchemeGroupVersion.WithKind("GRPCRoute"), services, serviceImports, grants)
				if !ok {
					continue
				}
				backend, include := addBackendTLSDetails(log, backend, svc, btlspMap)
				if !include {
					continue
				}
				requestMirrors = append(requestMirrors, toHTTPRequestMirror(backend, f.RequestMirror))
			case gatewayv1.GRPCRouteFilterExtensionRef:
				if f.ExtensionRef != nil {
					resolvedFilter, ok := resolveExtensionRef(
						log,
						enableExtensionRefFilters,
						grpcr.Namespace,
						f.ExtensionRef,
						extProcFilters,
						grants,
						services,
					)
					if ok {
						extensionRefFilter = resolvedFilter
					} else {
						log.Debug(
							"ExtensionRef resolution failed; route will return 500",
							logfields.K8sNamespace, grpcr.Namespace,
							logfields.Name, string(f.ExtensionRef.Name),
							logfields.Group, string(f.ExtensionRef.Group),
							logfields.Kind, string(f.ExtensionRef.Kind),
						)
						dr = &model.DirectResponse{StatusCode: 500}
						// Fail-closed: route will return 500, cleanup happens after loop
					}
				}
			}
		}

		// Fail closed without a backend or ext_proc filter.
		if dr != nil && dr.StatusCode == 500 {
			bes = nil
			extensionRefFilter = nil
		}

		if len(rule.Matches) == 0 {
			grpcRoutes = append(grpcRoutes, model.HTTPRoute{
				SourceRule:             sourceGRPCRouteRule(grpcr, ruleIndex, 0),
				Hostnames:              hostnames,
				Backends:               bes,
				DirectResponse:         dr,
				RequestHeaderFilter:    requestHeaderFilter,
				ResponseHeaderModifier: responseHeaderFilter,
				RequestMirrors:         requestMirrors,
				SessionPersistence:     toHTTPSessionPersistence(rule.SessionPersistence, helpers.GRPCRouteKind, grpcr.Namespace, grpcr.Name, ruleIndex, model.StringMatch{}),
				ExtensionRefFilter:     extensionRefFilter,
			})
		}

		for matchIndex, match := range rule.Matches {
			pathMatch := toGRPCPathMatch(match)
			grpcRoutes = append(grpcRoutes, model.HTTPRoute{
				SourceRule:             sourceGRPCRouteRule(grpcr, ruleIndex, matchIndex),
				Hostnames:              hostnames,
				PathMatch:              pathMatch,
				HeadersMatch:           toGRPCHeaderMatch(match),
				Backends:               bes,
				DirectResponse:         dr,
				RequestHeaderFilter:    requestHeaderFilter,
				ResponseHeaderModifier: responseHeaderFilter,
				RequestMirrors:         requestMirrors,
				ExtensionRefFilter:     extensionRefFilter,
				IsGRPC:                 true,
				SessionPersistence:     toHTTPSessionPersistence(rule.SessionPersistence, helpers.GRPCRouteKind, grpcr.Namespace, grpcr.Name, ruleIndex, pathMatch),
			})
		}
	}
	retainDuplicateRuleSources(grpcRoutes, deniedRuleIndexes...)
	return grpcRoutes
}

func toTLSRoutes(log *slog.Logger, listener gatewayv1.Listener, listenerHostnames []string, input []gatewayv1.TLSRoute, services []corev1.Service, serviceImports []mcsapiv1beta1.ServiceImport, grants []gatewayv1.ReferenceGrant, policies helpers.BackendTLSPolicyServiceMap) []model.TLSRoute {
	terminate := toTLSMode(listener.TLS) == model.TLSModeTerminate
	// Oldest first, then namespace and name, so ties in hostname precedence
	// resolve the same way as for HTTPRoutes.
	input = slices.Clone(input)
	sortRoutesByCreationTimeThenNamespacedName(input, func(r gatewayv1.TLSRoute) metav1.ObjectMeta { return r.ObjectMeta })

	type candidate struct {
		route int
		host  string // intersected hostname for this listener
		prec  int    // precedence of the route's original hostnames
	}

	var candidates []candidate
	for i, r := range input {
		routeHosts := toStringSlice(r.Spec.Hostnames)
		if len(routeHosts) == 0 {
			// hostnames are required by the API; keep the match-any behaviour for an empty list
			routeHosts = []string{allHosts}
		}
		for _, h := range routeHosts {
			hosts := model.ComputeHosts([]string{h}, (*string)(listener.Hostname), listenerHostnames)
			// No matching host, skip this hostname
			if len(hosts) == 0 {
				continue
			}

			candidates = append(candidates, candidate{
				route: i,
				host:  hosts[0],
				prec:  model.HostnamePrecedence(h),
			})
		}
	}

	// Highest hostname precedence first. The sort is stable, so candidates with the
	// same precedence keep the creation-time order from above.
	slices.SortStableFunc(candidates, func(a, b candidate) int {
		return cmp.Compare(b.prec, a.prec)
	})

	var tlsRoutes []model.TLSRoute
	// One TLS passthrough filter chain is built per model route, so a hostname
	// belongs to a single route. TLSRoutes are ranked by their original hostname,
	// and the highest ranked route claims each hostname
	claimed := map[string]struct{}{}
	hostsByRoute := map[int][]string{}
	for _, c := range candidates {
		if _, taken := claimed[c.host]; taken {
			continue // already claimed by a better route
		}
		claimed[c.host] = struct{}{}
		hostsByRoute[c.route] = append(hostsByRoute[c.route], c.host)
	}
	for i, r := range input {
		hosts, ok := hostsByRoute[i]
		if !ok {
			continue
		}
		if len(hosts) == 1 && hosts[0] == allHosts {
			hosts = nil
		}
		for _, rule := range r.Spec.Rules {
			bes := make([]model.Backend, 0, len(rule.BackendRefs))
			for _, be := range rule.BackendRefs {
				backend, svc, ok := resolveBackendRef(r.Namespace, be, gatewayv1.SchemeGroupVersion.WithKind("TLSRoute"), services, serviceImports, grants)
				if !ok {
					continue
				}
				if terminate && helpers.IsService(be.BackendObjectReference) {
					backend, ok = addBackendTLSDetails(log, backend, svc, policies)
					// An unsupported trust source must not downgrade to plaintext.
					if !ok || (backend.TLS != nil && (backend.TLS.CACertRef == nil || backend.TLS.SNI == "")) {
						continue
					}
				}
				bes = append(bes, backend)
			}
			// Keep the hostname match when no backend can be resolved so the
			// listener can reject the connection.
			tlsRoutes = append(tlsRoutes, model.TLSRoute{Hostnames: hosts, Backends: bes})
		}
	}

	return tlsRoutes
}

func toEndpointPicker(pool *gateway_inf_ext.InferencePool) *model.EndpointPicker {
	ref := pool.Spec.EndpointPickerRef
	if ref == nil {
		return nil
	}
	ep := &model.EndpointPicker{
		Name:        string(ref.Name),
		Namespace:   pool.Namespace,
		FailureMode: string(ref.FailureMode),
		AppProtocol: string(pool.Spec.AppProtocol),
	}
	if ref.Port != nil {
		ep.Port = uint32(ref.Port.Number)
	}
	if ep.FailureMode == "" {
		ep.FailureMode = string(gateway_inf_ext.EndpointPickerFailClose) // the default if not set
	}
	return ep
}

func toTLSMode(tls *gatewayv1.ListenerTLSConfig) model.TLSMode {
	if tls == nil || tls.Mode == nil {
		return model.TLSModeTerminate
	}

	return model.TLSMode(*tls.Mode)
}

func parentRefsMatchListener(parentRefs []gatewayv1.ParentReference, listener gatewayv1.Listener) bool {
	for _, parent := range parentRefs {
		if parentRefMatchesListener(parent, listener) {
			return true
		}
	}
	return false
}

func parentRefMatchesListener(parent gatewayv1.ParentReference, listener gatewayv1.Listener) bool {
	return (parent.SectionName == nil || *parent.SectionName == listener.Name) &&
		(parent.Port == nil || *parent.Port == listener.Port)
}

// sortRoutesByCreationTimeThenNamespacedName orders routes oldest-first by creation timestamp,
// tie-broken by the alphabetically ordered namespace and then name, providing deterministic
// ordering for Gateway API Routes.
func sortRoutesByCreationTimeThenNamespacedName[T any](routes []T, meta func(T) metav1.ObjectMeta) {
	slices.SortStableFunc(routes, func(a, b T) int {
		return helpers.CompareCreationTimeThenNamespacedName(meta(a), meta(b))
	})
}

func toTCPRoutes(listener gatewayv1beta1.Listener,
	input []gatewayv1.TCPRoute,
	services []corev1.Service,
	serviceImports []mcsapiv1beta1.ServiceImport,
	grants []gatewayv1.ReferenceGrant,
) []model.L4Route {
	// Collect every TCPRoute that attaches to this listener, then keep only the
	// oldest. Per Gateway API conflict resolution
	// (https://gateway-api.sigs.k8s.io/guides/api-design/#conflicts), an L4
	// listener binds traffic to a single route: the oldest by creation
	// timestamp, tie-broken by namespace/name. Newer routes still report
	// Accepted=True (handled by the status reconciler) but route no traffic.
	attached := make([]gatewayv1.TCPRoute, 0, len(input))
	for _, r := range input {
		if parentRefsMatchListener(r.Spec.ParentRefs, listener) {
			attached = append(attached, r)
		}
	}
	if len(attached) == 0 {
		return nil
	}
	sortRoutesByCreationTimeThenNamespacedName(attached, func(r gatewayv1.TCPRoute) metav1.ObjectMeta { return r.ObjectMeta })

	var l4Routes []model.L4Route
	{
		r := attached[0]
		for _, rule := range r.Spec.Rules {
			bes := make([]model.Backend, 0, len(rule.BackendRefs))
			for _, be := range rule.BackendRefs {
				if backend, _, ok := resolveBackendRef(r.GetNamespace(), be, gatewayv1.SchemeGroupVersion.WithKind("TCPRoute"), services, serviceImports, grants); ok {
					bes = append(bes, backend)
				}
			}

			l4Routes = append(l4Routes, model.L4Route{
				Backends: bes,
			})
		}
	}
	return l4Routes
}

func toUDPRoutes(listener gatewayv1beta1.Listener,
	input []gatewayv1.UDPRoute,
	services []corev1.Service,
	serviceImports []mcsapiv1beta1.ServiceImport,
	grants []gatewayv1.ReferenceGrant,
) []model.L4Route {
	// Keep only the oldest attaching UDPRoute. See toTCPRoutes for the rationale.
	attached := make([]gatewayv1.UDPRoute, 0, len(input))
	for _, r := range input {
		if parentRefsMatchListener(r.Spec.ParentRefs, listener) {
			attached = append(attached, r)
		}
	}
	if len(attached) == 0 {
		return nil
	}
	sortRoutesByCreationTimeThenNamespacedName(attached, func(r gatewayv1.UDPRoute) metav1.ObjectMeta { return r.ObjectMeta })

	var l4Routes []model.L4Route
	{
		r := attached[0]
		for _, rule := range r.Spec.Rules {
			bes := make([]model.Backend, 0, len(rule.BackendRefs))
			for _, be := range rule.BackendRefs {
				if backend, _, ok := resolveBackendRef(r.GetNamespace(), be, gatewayv1.SchemeGroupVersion.WithKind("UDPRoute"), services, serviceImports, grants); ok {
					bes = append(bes, backend)
				}
			}

			l4Routes = append(l4Routes, model.L4Route{
				Backends: bes,
			})
		}
	}
	return l4Routes
}

func toHTTPRequestRedirectFilter(listenerPort int32, redirect *gatewayv1.HTTPRequestRedirectFilter) *model.HTTPRequestRedirectFilter {
	if redirect == nil {
		return nil
	}
	var pathModifier *model.StringMatch
	if redirect.Path != nil {
		pathModifier = &model.StringMatch{}

		switch redirect.Path.Type {
		case gatewayv1.FullPathHTTPPathModifier:
			pathModifier.Exact = *redirect.Path.ReplaceFullPath
		case gatewayv1.PrefixMatchHTTPPathModifier:
			pathModifier.Prefix = *redirect.Path.ReplacePrefixMatch
		}
	}
	var redirectPort *int32
	if redirect.Port == nil {
		if redirect.Scheme == nil {
			// If redirect scheme is empty, the redirect port MUST be the Gateway
			// Listener port.
			// Refer to: https://github.com/kubernetes-sigs/gateway-api/blob/35fe25d1384a41c9b89dd5af7ae3214c431f008c/apis/v1/httproute_types.go#L1040-L1041
			redirectPort = ptr.To(listenerPort)
		}
	} else {
		redirectPort = (*int32)(redirect.Port)
	}
	return &model.HTTPRequestRedirectFilter{
		Scheme:     redirect.Scheme,
		Hostname:   (*string)(redirect.Hostname),
		Path:       pathModifier,
		Port:       redirectPort,
		StatusCode: redirect.StatusCode,
	}
}

func toHTTPRewriteFilter(rewrite *gatewayv1.HTTPURLRewriteFilter) *model.HTTPURLRewriteFilter {
	if rewrite == nil {
		return nil
	}
	var path *model.StringMatch
	if rewrite.Path != nil {
		switch rewrite.Path.Type {
		case gatewayv1.FullPathHTTPPathModifier:
			if rewrite.Path.ReplaceFullPath != nil {
				path = &model.StringMatch{
					Exact: *rewrite.Path.ReplaceFullPath,
				}
			}
		case gatewayv1.PrefixMatchHTTPPathModifier:
			if rewrite.Path.ReplacePrefixMatch != nil {
				path = &model.StringMatch{
					// a trailing `/` is ignored
					Prefix: strings.TrimSuffix(*rewrite.Path.ReplacePrefixMatch, "/"),
				}
			}
		}
	}
	return &model.HTTPURLRewriteFilter{
		HostName: (*string)(rewrite.Hostname),
		Path:     path,
	}
}

func toHTTPExternalAuthFilter(log *slog.Logger, ea *gatewayv1.HTTPExternalAuthFilter, defaultNamespace string, services []corev1.Service, serviceImports []mcsapiv1beta1.ServiceImport, btlspMap helpers.BackendTLSPolicyServiceMap) *model.HTTPExternalAuthFilter {
	if ea == nil {
		return nil
	}
	if ea.BackendRef.Port == nil {
		log.Warn("ExternalAuth filter has no port specified; filter will be ignored",
			logfields.K8sNamespace, helpers.NamespaceDerefOr(ea.BackendRef.Namespace, defaultNamespace),
			logfields.Name, string(ea.BackendRef.Name),
		)
		return nil
	}
	ns := helpers.NamespaceDerefOr(ea.BackendRef.Namespace, defaultNamespace)
	svcName, err := getBackendServiceName(ns, services, serviceImports, ea.BackendRef)
	if err != nil {
		return nil
	}
	svc := getServiceSpec(svcName, ns, services)
	if svc == nil {
		return nil
	}

	be := model.Backend{
		Name:      svcName,
		Namespace: ns,
		Port:      &model.BackendPort{Port: uint32(*ea.BackendRef.Port)},
	}
	var include bool
	be, include = addBackendTLSDetails(log, be, svc, btlspMap)
	if !include {
		return nil
	}

	filter := &model.HTTPExternalAuthFilter{
		Backend:  be,
		Protocol: model.ExternalAuthProtocol(ea.ExternalAuthProtocol),
	}
	if ea.HTTPAuthConfig != nil {
		filter.PathPrefix = ea.HTTPAuthConfig.Path
		filter.AllowedRequestHeaders = ea.HTTPAuthConfig.AllowedRequestHeaders
		filter.AllowedResponseHeaders = ea.HTTPAuthConfig.AllowedResponseHeaders
	}
	if ea.GRPCAuthConfig != nil {
		filter.AllowedRequestHeaders = ea.GRPCAuthConfig.AllowedRequestHeaders
	}
	if ea.ForwardBody != nil && ea.ForwardBody.MaxSize > 0 {
		filter.ForwardBody = &model.ForwardBodyConfig{MaxSize: uint32(ea.ForwardBody.MaxSize)}
	}
	return filter
}

func toHTTPRequestMirror(backend model.Backend, mirror *gatewayv1.HTTPRequestMirrorFilter) *model.HTTPRequestMirror {
	var n, d int32 = 100, 100

	switch {
	case mirror.Percent != nil:
		n = *mirror.Percent
	case mirror.Fraction != nil:
		n = mirror.Fraction.Numerator
		if mirror.Fraction.Denominator != nil {
			d = *mirror.Fraction.Denominator
		}
	}

	return &model.HTTPRequestMirror{
		Backend:     ptr.To(backend),
		Numerator:   n,
		Denominator: d,
	}
}

// resolveExtensionRef resolves a rule's ExtensionRef to a model filter.
// On failure it returns nil, false so the caller can return HTTP 500 for that rule.
func resolveExtensionRef(
	log *slog.Logger,
	enableExtensionRefFilters bool,
	namespace string,
	ref *gatewayv1.LocalObjectReference,
	extProcFilters []v2alpha1.CiliumEnvoyExtProcFilter,
	grants []gatewayv1.ReferenceGrant,
	services []corev1.Service,
) (*model.ExtensionRefFilter, bool) {
	if !enableExtensionRefFilters {
		log.Debug(
			"ExtensionRef filters are disabled",
			logfields.K8sNamespace, namespace,
			logfields.Name, string(ref.Name),
		)
		return nil, false
	}

	if !helpers.IsExtProcExtensionRef(ref) {
		log.Debug(
			"ExtensionRef group/kind not supported",
			logfields.Group, string(ref.Group),
			logfields.Kind, string(ref.Kind),
		)
		return nil, false
	}

	found := helpers.FindExtProcFilter(extProcFilters, namespace, string(ref.Name))
	if found == nil {
		log.Debug(
			"Referenced CiliumEnvoyExtProcFilter not found",
			logfields.K8sNamespace, namespace,
			logfields.Name, string(ref.Name),
		)
		return nil, false
	}

	return crdToExtensionRefFilter(log, found, grants, services)
}

// crdToExtensionRefFilter resolves the processor backend and maps the filter config into the model.
func crdToExtensionRefFilter(log *slog.Logger, crd *v2alpha1.CiliumEnvoyExtProcFilter, grants []gatewayv1.ReferenceGrant, services []corev1.Service) (*model.ExtensionRefFilter, bool) {
	backendNamespace := helpers.ExtProcBackendRefNamespace(crd.Spec.BackendRef)
	if !helpers.IsReferenceAllowed(
		crd.Namespace,
		crd.Spec.BackendRef.Name,
		backendNamespace,
		v2alpha1.SchemeGroupVersion.WithKind(v2alpha1.CEEPFKindDefinition),
		corev1.SchemeGroupVersion.WithKind("Service"),
		grants,
	) {
		log.Debug(
			"CiliumEnvoyExtProcFilter backendRef is not allowed by ReferenceGrant",
			logfields.ResourceName, crd.Name,
			logfields.K8sNamespace, crd.Namespace,
			logfields.BackendName, crd.Spec.BackendRef.Name,
			logfields.ServiceNamespace, helpers.NamespaceDerefOr(backendNamespace, crd.Namespace),
		)
		return nil, false
	}

	ns := helpers.NamespaceDerefOr(backendNamespace, crd.Namespace)
	service := getServiceSpec(crd.Spec.BackendRef.Name, ns, services)
	if service != nil && service.Spec.Type == corev1.ServiceTypeExternalName {
		log.Debug(
			"CiliumEnvoyExtProcFilter backend Service type ExternalName is not supported",
			logfields.ResourceName, crd.Name,
			logfields.K8sNamespace, crd.Namespace,
			logfields.BackendName, service.Name,
			logfields.ServiceNamespace, service.Namespace,
		)
		return nil, false
	}
	if service == nil || helpers.MatchServicePort(service.Spec.Ports, uint16(crd.Spec.BackendRef.Port), corev1.ProtocolTCP) == nil {
		log.Debug(
			"CiliumEnvoyExtProcFilter backend Service or TCP port was not found",
			logfields.ResourceName, crd.Name,
			logfields.K8sNamespace, crd.Namespace,
			logfields.BackendName, crd.Spec.BackendRef.Name,
			logfields.ServiceNamespace, ns,
			logfields.Port, crd.Spec.BackendRef.Port,
		)
		return nil, false
	}

	backend := &model.Backend{
		Name:      crd.Spec.BackendRef.Name,
		Namespace: ns,
		Port: &model.BackendPort{
			Port: uint32(crd.Spec.BackendRef.Port),
		},
	}

	var messageTimeout *time.Duration
	if timeout := crd.Spec.MessageTimeout; timeout != nil {
		duration, err := time.ParseDuration(*timeout)
		if err != nil {
			log.Debug(
				"Invalid CiliumEnvoyExtProcFilter messageTimeout",
				logfields.ResourceName, crd.Name,
				logfields.K8sNamespace, crd.Namespace,
				logfields.Error, err,
			)
			return nil, false
		}
		if duration < 0 || duration > time.Hour {
			log.Debug(
				"CiliumEnvoyExtProcFilter messageTimeout is outside Envoy's supported range",
				logfields.ResourceName, crd.Name,
				logfields.K8sNamespace, crd.Namespace,
				logfields.Duration, duration,
			)
			return nil, false
		}
		messageTimeout = ptr.To(duration)
	}

	return &model.ExtensionRefFilter{
		Name:           types.NamespacedName{Namespace: crd.Namespace, Name: crd.Name}.String(),
		Backend:        backend,
		ProcessingMode: toExtProcProcessingMode(crd.Spec.ProcessingMode),
		MessageTimeout: messageTimeout,
	}, true
}

func toExtProcProcessingMode(pm *v2alpha1.ExtProcProcessingMode) *model.ExtProcProcessingMode {
	if pm == nil {
		return nil
	}
	return &model.ExtProcProcessingMode{
		RequestHeaderMode:   model.ExtProcHeaderMode(ptr.Deref(pm.RequestHeaderMode, "")),
		ResponseHeaderMode:  model.ExtProcHeaderMode(ptr.Deref(pm.ResponseHeaderMode, "")),
		RequestBodyMode:     model.ExtProcBodyMode(ptr.Deref(pm.RequestBodyMode, "")),
		ResponseBodyMode:    model.ExtProcBodyMode(ptr.Deref(pm.ResponseBodyMode, "")),
		RequestTrailerMode:  model.ExtProcHeaderMode(ptr.Deref(pm.RequestTrailerMode, "")),
		ResponseTrailerMode: model.ExtProcHeaderMode(ptr.Deref(pm.ResponseTrailerMode, "")),
	}
}

func toHostname(hostname *gatewayv1.Hostname) string {
	if hostname != nil {
		return string(*hostname)
	}
	return allHosts
}

func getServiceSpec(svcName, svcNamespace string, services []corev1.Service) *corev1.Service {
	for _, svc := range services {
		if svc.GetName() == svcName && svc.GetNamespace() == svcNamespace {
			return &svc
		}
	}
	return nil
}

func getServiceImport(svcName, svcNamespace string, serviceImports []mcsapiv1beta1.ServiceImport) *mcsapiv1beta1.ServiceImport {
	for _, svc := range serviceImports {
		if svc.GetName() == svcName && svc.GetNamespace() == svcNamespace {
			return &svc
		}
	}
	return nil
}

func resolveBackendRef(routeNamespace string, be gatewayv1.BackendRef, routeGVK schema.GroupVersionKind, services []corev1.Service, serviceImports []mcsapiv1beta1.ServiceImport, grants []gatewayv1.ReferenceGrant) (model.Backend, *corev1.Service, bool) {
	if !helpers.IsBackendReferenceAllowed(routeNamespace, be, routeGVK, grants) {
		return model.Backend{}, nil, false
	}

	isInferencePool := helpers.IsInferencePool(be.BackendObjectReference)
	backendNamespace := helpers.NamespaceDerefOr(be.Namespace, routeNamespace)
	svcName, err := getBackendServiceName(backendNamespace, services, serviceImports, be.BackendObjectReference)
	if err != nil {
		return model.Backend{}, nil, false
	}

	if svcName != string(be.Name) {
		be = *be.DeepCopy()
		be.BackendObjectReference = gatewayv1beta1.BackendObjectReference{
			Name:      gatewayv1beta1.ObjectName(svcName),
			Port:      be.Port,
			Namespace: be.Namespace,
		}
	}
	svc := getServiceSpec(string(be.Name), helpers.NamespaceDerefOr(be.Namespace, routeNamespace), services)
	if svc == nil {
		return model.Backend{}, nil, false
	}
	if isInferencePool {
		if len(svc.Spec.Ports) == 0 {
			return model.Backend{}, nil, false
		}
		p := gatewayv1.PortNumber(svc.Spec.Ports[0].Port)
		be.Port = &p
	} else if be.Port == nil {
		return model.Backend{}, nil, false
	}

	return backendToModelBackend(*svc, be, routeNamespace), svc, true
}

func backendToModelBackend(svc corev1.Service, be gatewayv1.BackendRef, defaultNamespace string) model.Backend {
	res := backendRefToModelBackend(svc, be.BackendObjectReference, defaultNamespace)
	res.Weight = be.Weight
	return res
}

func backendRefToModelBackend(svc corev1.Service, be gatewayv1.BackendObjectReference, defaultNamespace string) model.Backend {
	ns := helpers.NamespaceDerefOr(be.Namespace, defaultNamespace)
	var port *model.BackendPort
	var appProtocol *string

	if be.Port != nil {
		backendPort := uint32(*be.Port)
		appProtocol = backendRefToAppProtocol(svc, int32(*be.Port))

		port = &model.BackendPort{
			Port: backendPort,
		}
	}

	return model.Backend{
		Name:        string(be.Name),
		Namespace:   ns,
		Port:        port,
		AppProtocol: appProtocol,
	}
}

func backendRefToAppProtocol(svc corev1.Service, backendPort int32) *string {
	for _, portSpec := range svc.Spec.Ports {
		if backendPort == portSpec.Port {
			return portSpec.AppProtocol
		}
	}

	return nil
}

func toPathMatch(match gatewayv1.HTTPRouteMatch) model.StringMatch {
	if match.Path == nil {
		return model.StringMatch{}
	}

	switch *match.Path.Type {
	case gatewayv1.PathMatchExact:
		return model.StringMatch{
			Exact: *match.Path.Value,
		}
	case gatewayv1.PathMatchPathPrefix:
		return model.StringMatch{
			Prefix: *match.Path.Value,
		}
	case gatewayv1.PathMatchRegularExpression:
		return model.StringMatch{
			Regex: *match.Path.Value,
		}
	}
	return model.StringMatch{}
}

func toGRPCPathMatch(match gatewayv1.GRPCRouteMatch) model.StringMatch {
	if match.Method == nil {
		return model.StringMatch{}
	}

	t := gatewayv1.GRPCMethodMatchExact
	if match.Method.Type != nil {
		t = *match.Method.Type
	}
	switch t {
	case gatewayv1.GRPCMethodMatchExact:
		if match.Method.Service != nil && match.Method.Method != nil {
			return model.StringMatch{
				Exact: "/" + *match.Method.Service + "/" + *match.Method.Method,
			}
		} else if match.Method.Service != nil {
			return model.StringMatch{
				Prefix: "/" + *match.Method.Service + "/",
			}
		} else if match.Method.Method != nil {
			return model.StringMatch{
				Regex: "/.+/" + *match.Method.Method,
			}
		} else {
			// This case is not allowed by the spec
		}
	case gatewayv1.GRPCMethodMatchRegularExpression:
		if match.Method.Service != nil && match.Method.Method != nil {
			return model.StringMatch{
				Regex: "/" + *match.Method.Service + "/" + *match.Method.Method,
			}
		} else if match.Method.Service != nil {
			return model.StringMatch{
				Regex: "/" + *match.Method.Service + "/.+",
			}
		} else if match.Method.Method != nil {
			return model.StringMatch{
				Regex: "/.+/" + *match.Method.Method,
			}
		} else {
			return model.StringMatch{
				Prefix: "/",
			}
		}
	}
	return model.StringMatch{}
}

func toHeaderMatch(match gatewayv1.HTTPRouteMatch) []model.KeyValueMatch {
	if len(match.Headers) == 0 {
		return nil
	}
	res := make([]model.KeyValueMatch, 0, len(match.Headers))
	for _, h := range match.Headers {
		t := gatewayv1.HeaderMatchExact
		if h.Type != nil {
			t = *h.Type
		}
		switch t {
		case gatewayv1.HeaderMatchExact:
			res = append(res, model.KeyValueMatch{
				Key: string(h.Name),
				Match: model.StringMatch{
					Exact: h.Value,
				},
			})
		case gatewayv1.HeaderMatchRegularExpression:
			res = append(res, model.KeyValueMatch{
				Key: string(h.Name),
				Match: model.StringMatch{
					Regex: h.Value,
				},
			})
		}
	}
	return res
}

func toGRPCHeaderMatch(match gatewayv1.GRPCRouteMatch) []model.KeyValueMatch {
	if len(match.Headers) == 0 {
		return nil
	}
	res := make([]model.KeyValueMatch, 0, len(match.Headers))
	for _, h := range match.Headers {
		t := gatewayv1.GRPCHeaderMatchExact
		if h.Type != nil {
			t = *h.Type
		}
		switch t {
		case gatewayv1.GRPCHeaderMatchExact:
			res = append(res, model.KeyValueMatch{
				Key: string(h.Name),
				Match: model.StringMatch{
					Exact: h.Value,
				},
			})
		case gatewayv1.GRPCHeaderMatchRegularExpression:
			res = append(res, model.KeyValueMatch{
				Key: string(h.Name),
				Match: model.StringMatch{
					Regex: h.Value,
				},
			})
		}
	}
	return res
}

func toQueryMatch(match gatewayv1.HTTPRouteMatch) []model.KeyValueMatch {
	if len(match.QueryParams) == 0 {
		return nil
	}
	res := make([]model.KeyValueMatch, 0, len(match.QueryParams))
	for _, h := range match.QueryParams {
		t := gatewayv1.QueryParamMatchExact
		if h.Type != nil {
			t = *h.Type
		}
		switch t {
		case gatewayv1.QueryParamMatchExact:
			res = append(res, model.KeyValueMatch{
				Key: string(h.Name),
				Match: model.StringMatch{
					Exact: h.Value,
				},
			})
		case gatewayv1.QueryParamMatchRegularExpression:
			res = append(res, model.KeyValueMatch{
				Key: string(h.Name),
				Match: model.StringMatch{
					Regex: h.Value,
				},
			})
		}
	}
	return res
}

func toTLS(tls *gatewayv1.ListenerTLSConfig, grants []gatewayv1.ReferenceGrant, defaultNamespace string, sourceGVK schema.GroupVersionKind) []model.TLSSecret {
	if tls == nil {
		return nil
	}

	res := make([]model.TLSSecret, 0, len(tls.CertificateRefs))
	for _, cert := range tls.CertificateRefs {
		if !helpers.IsSecretReferenceAllowed(defaultNamespace, cert, sourceGVK, grants) {
			// not allowed to be referred to, skipping
			continue
		}
		res = append(res, model.TLSSecret{
			Name:      string(cert.Name),
			Namespace: helpers.NamespaceDerefOr(cert.Namespace, defaultNamespace),
		})
	}
	return res
}

// toFrontendTLSValidation converts Gateway API FrontendTLSValidation to model.FrontendTLSValidation
// for client certificate validation (mTLS).
func toFrontendTLSValidation(gw *gatewayv1.Gateway, listenerPort gatewayv1.PortNumber) *model.FrontendTLSValidation {
	validation := helpers.FrontendTLSValidationForPort(gw, listenerPort)
	if validation == nil {
		return nil
	}

	ref, _ := helpers.FirstFrontendTLSCACertificateRef(validation)
	refNs := helpers.NamespaceDerefOr(ref.Namespace, gw.Namespace)

	caCertRef := model.FullyQualifiedResource{
		Group:     string(ref.Group),
		Kind:      string(ref.Kind),
		Name:      string(ref.Name),
		Namespace: refNs,
	}

	return &model.FrontendTLSValidation{
		CACertRefs:               []model.FullyQualifiedResource{caCertRef},
		RequireClientCertificate: validation.Mode != gatewayv1.AllowInsecureFallback,
	}
}

func toHTTPHeaders(headers []gatewayv1.HTTPHeader) []model.Header {
	if len(headers) == 0 {
		return nil
	}
	res := make([]model.Header, 0, len(headers))
	for _, h := range headers {
		res = append(res, model.Header{
			Name:  string(h.Name),
			Value: h.Value,
		})
	}
	return res
}

func toMapString[K, V ~string](in map[K]V) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[string(k)] = string(v)
	}
	return out
}

func toStringSlice[S ~string](s []S) []string {
	res := make([]string, 0, len(s))
	for _, h := range s {
		res = append(res, string(h))
	}
	return res
}

func toHTTPSessionPersistence(sp *gatewayv1.SessionPersistence, kind, namespace, routeName string, ruleIndex int, pathMatch model.StringMatch) *model.HTTPSessionPersistence {
	if sp == nil {
		return nil
	}

	sessionName := defaultSessionName(kind, namespace, routeName, ruleIndex)
	if sp.Cookie != nil && sp.Cookie.Name != nil {
		sessionName = string(*sp.Cookie.Name)
	}

	cookiePath := ""
	switch {
	case sp.Cookie != nil && sp.Cookie.Path != nil && *sp.Cookie.Path != "":
		cookiePath = *sp.Cookie.Path
	case pathMatch.Exact != "":
		cookiePath = pathMatch.Exact
	case pathMatch.Prefix != "":
		cookiePath = pathMatch.Prefix
	default:
		cookiePath = "/"
	}

	return &model.HTTPSessionPersistence{
		Cookie: &model.HTTPCookieSessionPersistence{
			Name:     sessionName,
			Path:     cookiePath,
			Secure:   true,
			HTTPOnly: true,
			SameSite: "Strict",
		},
	}
}

func defaultSessionName(kind, namespace, routeName string, ruleIndex int) string {
	sum := sha256.Sum256(fmt.Appendf(nil, "%s/%s/%s/%d", kind, namespace, routeName, ruleIndex))
	return fmt.Sprintf("cilium-gw-session-%s", hex.EncodeToString(sum[:8]))
}

func mergeURLRewrite(rule, backend *model.HTTPURLRewriteFilter) *model.HTTPURLRewriteFilter {
	if rule == nil {
		return backend
	}
	merged := *rule
	if backend.HostName != nil {
		merged.HostName = backend.HostName
	}
	if backend.Path != nil {
		merged.Path = backend.Path
	}
	return &merged
}
