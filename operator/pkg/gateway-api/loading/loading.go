// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package loading

import (
	"context"
	"fmt"
	"log/slog"
	"sort"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gateway_inf_ext "sigs.k8s.io/gateway-api-inference-extension/api/v1"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
	mcsapiv1beta1 "sigs.k8s.io/mcs-api/pkg/apis/v1beta1"

	"github.com/cilium/cilium/operator/pkg/gateway-api/helpers"
	"github.com/cilium/cilium/operator/pkg/gateway-api/resource"
	"github.com/cilium/cilium/operator/pkg/model"
	"github.com/cilium/cilium/operator/pkg/model/ingestion"
	ciliumv2alpha1 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2alpha1"
	"github.com/cilium/cilium/pkg/logging/logfields"
)

type TranslationInputs struct {
	GatewayClass           gatewayv1.GatewayClass
	GatewayClassConfig     *ciliumv2alpha1.CiliumGatewayClassConfig
	MergedListeners        []ingestion.ListenerWithContext
	AttachedListenerSets   []gatewayv1.ListenerSet
	DisallowedListenerSets []gatewayv1.ListenerSet
	HTTPRoutes             []gatewayv1.HTTPRoute
	TLSRoutes              []gatewayv1.TLSRoute
	GRPCRoutes             []gatewayv1.GRPCRoute
	TCPRoutes              []gatewayv1.TCPRoute
	UDPRoutes              []gatewayv1.UDPRoute
	ReferenceGrants        []gatewayv1.ReferenceGrant
	NamespaceLabels        helpers.NamespaceLabelIndex
	BackendTLSPolicies     []gatewayv1.BackendTLSPolicy
	Services               []corev1.Service
	ServiceImports         []mcsapiv1beta1.ServiceImport
	InferencePools         []gateway_inf_ext.InferencePool
}

// The Gateway-level filters only select Routes with an accepted parent belonging
// to the Gateway or one of its attached ListenerSets. Listener-specific policy
// and hostname checks happen during model ingestion, where the parent source is
// known and the correct listener can be evaluated.

func (r *TranslationInputs) AttachedHTTPRoutes(gw *gatewayv1.Gateway) []gatewayv1.HTTPRoute {
	var filtered []gatewayv1.HTTPRoute
	for _, route := range r.HTTPRoutes {
		if helpers.IsParentAttachable(gw, &route, route.Status.Parents, string(r.GatewayClass.Spec.ControllerName), r.AttachedListenerSets) {
			filtered = append(filtered, route)
		}
	}
	return filtered
}

func (r *TranslationInputs) AttachedGRPCRoutes(gw *gatewayv1.Gateway) []gatewayv1.GRPCRoute {
	var filtered []gatewayv1.GRPCRoute
	for _, route := range r.GRPCRoutes {
		if helpers.IsParentAttachable(gw, &route, route.Status.Parents, string(r.GatewayClass.Spec.ControllerName), r.AttachedListenerSets) {
			filtered = append(filtered, route)
		}
	}
	return filtered
}

func (r *TranslationInputs) AttachedTLSRoutes(gw *gatewayv1.Gateway) []gatewayv1.TLSRoute {
	var filtered []gatewayv1.TLSRoute
	for _, route := range r.TLSRoutes {
		if helpers.IsParentAttachable(gw, &route, route.Status.Parents, string(r.GatewayClass.Spec.ControllerName), r.AttachedListenerSets) {
			filtered = append(filtered, route)
		}
	}
	return filtered
}

// AttachedTerminatingTLSRoutes selects routes attached to at least one TLS listener in Terminate mode.
func (r *TranslationInputs) AttachedTerminatingTLSRoutes(attached []gatewayv1.TLSRoute) []gatewayv1.TLSRoute {
	var filtered []gatewayv1.TLSRoute
	seen := map[types.NamespacedName]struct{}{}
	for _, listener := range r.MergedListeners {
		if !listener.TerminatesTLS() {
			continue
		}
		for _, route := range listener.FilterTLSRoutes(attached) {
			key := client.ObjectKeyFromObject(&route)
			if _, ok := seen[key]; ok {
				continue
			}
			hostnames := make([]string, 0, len(route.Spec.Hostnames))
			for _, hostname := range route.Spec.Hostnames {
				hostnames = append(hostnames, string(hostname))
			}
			if len(model.ComputeHosts(hostnames, (*string)(listener.Hostname), nil)) == 0 {
				continue
			}
			seen[key] = struct{}{}
			filtered = append(filtered, route)
		}
	}
	return filtered
}

func (r *TranslationInputs) AttachedTCPRoutes(gw *gatewayv1.Gateway) []gatewayv1.TCPRoute {
	var filtered []gatewayv1.TCPRoute
	for _, route := range r.TCPRoutes {
		if helpers.IsParentAttachable(gw, &route, route.Status.Parents, string(r.GatewayClass.Spec.ControllerName), r.AttachedListenerSets) {
			filtered = append(filtered, route)
		}
	}
	return filtered
}

func (r *TranslationInputs) AttachedUDPRoutes(gw *gatewayv1.Gateway) []gatewayv1.UDPRoute {
	var filtered []gatewayv1.UDPRoute
	for _, route := range r.UDPRoutes {
		if helpers.IsParentAttachable(gw, &route, route.Status.Parents, string(r.GatewayClass.Spec.ControllerName), r.AttachedListenerSets) {
			filtered = append(filtered, route)
		}
	}
	return filtered
}

type TranslationInputLoader struct {
	reader  client.Reader
	loaders []resource.Loadable
}

func NewTranslationInputLoader(reader client.Reader, loaders []resource.Loadable) *TranslationInputLoader {
	return &TranslationInputLoader{reader: reader, loaders: loaders}
}

type loadState struct {
	gateway        *gatewayv1.Gateway
	gatewayClass   *gatewayv1.GatewayClass
	scopedLog      *slog.Logger
	results        resource.LoadResults
	listenerInputs listenerRouteInputs
}

type loadStep func(context.Context, *loadState) error

func (l *TranslationInputLoader) Load(ctx context.Context, scopedLog *slog.Logger, gw *gatewayv1.Gateway, gatewayClass *gatewayv1.GatewayClass) (TranslationInputs, error) {
	state := loadState{gateway: gw, gatewayClass: gatewayClass, scopedLog: scopedLog}
	for _, step := range l.loadSteps() {
		if err := step(ctx, &state); err != nil {
			return TranslationInputs{}, err
		}
	}
	return state.translationInputs(), nil
}

func (l *TranslationInputLoader) loadSteps() []loadStep {
	return []loadStep{
		l.loadGatewayClassConfig,
		l.loadListenersAndRoutes,
		l.loadReferencedBackendResources,
		l.loadGatewayInputs,
	}
}

func (l *TranslationInputLoader) loadGatewayClassConfig(ctx context.Context, state *loadState) error {
	return l.loadResources(ctx, resource.LoadRequest{
		Phase:        resource.LoadGatewayClassConfig,
		GatewayClass: state.gatewayClass,
	}, &state.results)
}

type listenerRouteInputs struct {
	mergedListeners        []ingestion.ListenerWithContext
	attachedListenerSets   []gatewayv1.ListenerSet
	disallowedListenerSets []gatewayv1.ListenerSet
	routes                 routeCollections
}

func (l *TranslationInputLoader) loadListenersAndRoutes(ctx context.Context, state *loadState) error {
	gw := state.gateway
	if err := l.loadResources(ctx, resource.LoadRequest{Phase: resource.LoadParentRoutes, Parent: gw}, &state.results); err != nil {
		return err
	}

	mergedListeners := resolveListenersFromGateway(gw)
	routes := newRouteCollections(&state.results)

	listenerSetListeners, attachedListenerSets, disallowedListenerSets, err := l.resolveAllowedListenersFromListenerSets(ctx, state.scopedLog, gw)
	if err != nil {
		return err
	}
	mergedListeners = append(mergedListeners, listenerSetListeners...)

	for i := range attachedListenerSets {
		var listenerSetRoutes resource.LoadResults
		if err := l.loadResources(ctx, resource.LoadRequest{Phase: resource.LoadParentRoutes, Parent: &attachedListenerSets[i]}, &listenerSetRoutes); err != nil {
			return err
		}
		routes.appendRoutes(&listenerSetRoutes)
	}

	state.listenerInputs = listenerRouteInputs{
		mergedListeners:        mergedListeners,
		attachedListenerSets:   attachedListenerSets,
		disallowedListenerSets: disallowedListenerSets,
		routes:                 routes,
	}
	return nil
}

func (l *TranslationInputLoader) loadGatewayInputs(ctx context.Context, state *loadState) error {
	req := resource.LoadRequest{
		Phase:               resource.LoadGatewayInputs,
		NeedNamespaceLabels: hasAllowedRoutesNamespaceSelector(state.gateway, state.listenerInputs.attachedListenerSets),
	}
	return l.loadResources(ctx, req, &state.results)
}

func (state *loadState) translationInputs() TranslationInputs {
	listenerInputs := &state.listenerInputs
	inputs := &state.results
	namespaceLabels := helpers.NewNamespaceLabelIndex(resource.RouteNamespacesResult.GetOrZero(inputs))
	for i := range listenerInputs.mergedListeners {
		listenerInputs.mergedListeners[i].NamespaceLabels = namespaceLabels
	}

	return TranslationInputs{
		GatewayClass:           *state.gatewayClass,
		GatewayClassConfig:     resource.GatewayClassConfigResult.GetOrZero(inputs),
		MergedListeners:        listenerInputs.mergedListeners,
		AttachedListenerSets:   listenerInputs.attachedListenerSets,
		DisallowedListenerSets: listenerInputs.disallowedListenerSets,
		HTTPRoutes:             listenerInputs.routes.httpRoutes,
		TLSRoutes:              listenerInputs.routes.tlsRoutes,
		GRPCRoutes:             listenerInputs.routes.grpcRoutes,
		TCPRoutes:              listenerInputs.routes.tcpRoutes,
		UDPRoutes:              listenerInputs.routes.udpRoutes,
		ReferenceGrants:        resource.ReferenceGrantsResult.GetOrZero(inputs),
		NamespaceLabels:        namespaceLabels,
		BackendTLSPolicies:     resource.BackendTLSPoliciesResult.GetOrZero(inputs),
		Services:               resource.ServicesResult.GetOrZero(inputs),
		ServiceImports:         resource.ServiceImportsResult.GetOrZero(inputs),
		InferencePools:         resource.InferencePoolsResult.GetOrZero(inputs),
	}
}

func (l *TranslationInputLoader) loadResources(ctx context.Context, req resource.LoadRequest, out *resource.LoadResults) error {
	for _, loader := range l.loaders {
		if !loader.ShouldLoad(req) {
			continue
		}
		if err := loader.Load(ctx, l.reader, req, out); err != nil {
			return err
		}
	}
	return nil
}

type serviceImportLookup map[types.NamespacedName]string

type backendReferenceSet struct {
	serviceKeys       map[types.NamespacedName]struct{}
	serviceImportKeys map[types.NamespacedName]struct{}
}

func newBackendReferenceSet() backendReferenceSet {
	return backendReferenceSet{
		serviceKeys:       make(map[types.NamespacedName]struct{}),
		serviceImportKeys: make(map[types.NamespacedName]struct{}),
	}
}

func newServiceImportLookup(serviceImports []mcsapiv1beta1.ServiceImport) serviceImportLookup {
	lookup := make(serviceImportLookup, len(serviceImports))
	for _, svcImport := range serviceImports {
		serviceName, err := helpers.GetServiceName(&svcImport)
		if err != nil {
			continue
		}
		lookup[client.ObjectKeyFromObject(&svcImport)] = serviceName
	}
	return lookup
}

func appendBackendRef(refs backendReferenceSet, routeNamespace string, backendRef gatewayv1.BackendObjectReference) {
	backendKey := types.NamespacedName{
		Namespace: helpers.NamespaceDerefOr(backendRef.Namespace, routeNamespace),
		Name:      string(backendRef.Name),
	}

	switch {
	case helpers.IsService(backendRef):
		refs.serviceKeys[backendKey] = struct{}{}
	case helpers.IsServiceImport(backendRef):
		refs.serviceImportKeys[backendKey] = struct{}{}
	case helpers.IsInferencePool(backendRef):
		// A pool backendRef resolves to its shadow Service during ingestion,
		// so load that Service (not the pool name) into the input set.
		refs.serviceKeys[types.NamespacedName{
			Namespace: backendKey.Namespace,
			Name:      helpers.ShadowServiceName(string(backendRef.Name)),
		}] = struct{}{}
	}
}

func (l *TranslationInputLoader) collectBackendReferencesFromHTTPRoutes(refs backendReferenceSet, routes []gatewayv1.HTTPRoute) {
	for _, route := range routes {
		for _, rule := range route.Spec.Rules {
			for _, backend := range rule.BackendRefs {
				appendBackendRef(refs, route.Namespace, backend.BackendObjectReference)
			}
			for _, filter := range rule.Filters {
				var backendRef gatewayv1.BackendObjectReference
				switch {
				case filter.Type == gatewayv1.HTTPRouteFilterRequestMirror && filter.RequestMirror != nil:
					backendRef = filter.RequestMirror.BackendRef
				case filter.Type == gatewayv1.HTTPRouteFilterExternalAuth && filter.ExternalAuth != nil:
					backendRef = filter.ExternalAuth.BackendRef
				default:
					continue
				}

				appendBackendRef(refs, route.Namespace, backendRef)
			}
		}
	}
}

func (l *TranslationInputLoader) collectBackendReferencesFromGRPCRoutes(refs backendReferenceSet, routes []gatewayv1.GRPCRoute) {
	for _, route := range routes {
		for _, rule := range route.Spec.Rules {
			for _, backend := range rule.BackendRefs {
				appendBackendRef(refs, route.Namespace, backend.BackendObjectReference)
			}
			for _, filter := range rule.Filters {
				if filter.Type != gatewayv1.GRPCRouteFilterRequestMirror || filter.RequestMirror == nil {
					continue
				}

				appendBackendRef(refs, route.Namespace, filter.RequestMirror.BackendRef)
			}
		}
	}
}

func (l *TranslationInputLoader) collectBackendReferencesFromTLSRoutes(refs backendReferenceSet, routes []gatewayv1.TLSRoute) {
	for _, route := range routes {
		for _, rule := range route.Spec.Rules {
			for _, backend := range rule.BackendRefs {
				appendBackendRef(refs, route.Namespace, backend.BackendObjectReference)
			}
		}
	}
}

func (l *TranslationInputLoader) collectBackendReferencesFromTCPRoutes(refs backendReferenceSet, routes []gatewayv1.TCPRoute) {
	for _, route := range routes {
		for _, rule := range route.Spec.Rules {
			for _, backend := range rule.BackendRefs {
				appendBackendRef(refs, route.Namespace, backend.BackendObjectReference)
			}
		}
	}
}

func (l *TranslationInputLoader) collectBackendReferencesFromUDPRoutes(refs backendReferenceSet, routes []gatewayv1.UDPRoute) {
	for _, route := range routes {
		for _, rule := range route.Spec.Rules {
			for _, backend := range rule.BackendRefs {
				appendBackendRef(refs, route.Namespace, backend.BackendObjectReference)
			}
		}
	}
}

func sortedBackendRefKeys(keys map[types.NamespacedName]struct{}) []types.NamespacedName {
	names := make([]types.NamespacedName, 0, len(keys))
	for key := range keys {
		names = append(names, key)
	}
	sort.Slice(names, func(i, j int) bool {
		return names[i].String() < names[j].String()
	})
	return names
}

func (l *TranslationInputLoader) loadReferencedBackendResources(ctx context.Context, state *loadState) error {
	routes := &state.listenerInputs.routes
	out := &state.results
	refs := newBackendReferenceSet()
	l.collectBackendReferencesFromHTTPRoutes(refs, routes.httpRoutes)
	l.collectBackendReferencesFromGRPCRoutes(refs, routes.grpcRoutes)
	l.collectBackendReferencesFromTLSRoutes(refs, routes.tlsRoutes)
	l.collectBackendReferencesFromTCPRoutes(refs, routes.tcpRoutes)
	l.collectBackendReferencesFromUDPRoutes(refs, routes.udpRoutes)

	if err := l.loadResources(ctx, resource.LoadRequest{
		Phase:       resource.LoadServiceImports,
		BackendKeys: sortedBackendRefKeys(refs.serviceImportKeys),
	}, out); err != nil {
		return fmt.Errorf("failed to load backend resources: %w", err)
	}

	// Add backing Services from ServiceImport references before loading Services.
	for serviceImportName, serviceName := range newServiceImportLookup(resource.ServiceImportsResult.GetOrZero(out)) {
		refs.serviceKeys[types.NamespacedName{
			Namespace: serviceImportName.Namespace,
			Name:      serviceName,
		}] = struct{}{}
	}

	if err := l.loadResources(ctx, resource.LoadRequest{
		Phase:       resource.LoadServices,
		BackendKeys: sortedBackendRefKeys(refs.serviceKeys),
	}, out); err != nil {
		return fmt.Errorf("failed to load backend resources: %w", err)
	}
	return nil
}

func resolveListenersFromGateway(gw *gatewayv1.Gateway) []ingestion.ListenerWithContext {
	gwSource := gatewayFQR(gw)

	var listeners []ingestion.ListenerWithContext
	for _, listener := range gw.Spec.Listeners {
		listeners = append(listeners, ingestion.ListenerWithContext{
			Listener:         listener,
			Source:           gwSource,
			SourceGeneration: gw.Generation,
		})
	}

	return listeners
}

func (l *TranslationInputLoader) filterToAllowedListenerSets(
	ctx context.Context,
	scopedLog *slog.Logger,
	gw *gatewayv1.Gateway,
	listenerSets []gatewayv1.ListenerSet,
) ([]gatewayv1.ListenerSet, []gatewayv1.ListenerSet) {
	var attachedSets []gatewayv1.ListenerSet
	var disallowedSets []gatewayv1.ListenerSet
	for i := range listenerSets {
		ls := &listenerSets[i]
		if !l.isListenerSetAllowed(ctx, gw, ls, scopedLog) {
			disallowedSets = append(disallowedSets, *ls)
			continue
		}

		attachedSets = append(attachedSets, *ls)
	}

	return attachedSets, disallowedSets
}

func (l *TranslationInputLoader) resolveAllowedListenersFromListenerSets(
	ctx context.Context,
	scopedLog *slog.Logger,
	gw *gatewayv1.Gateway,
) ([]ingestion.ListenerWithContext, []gatewayv1.ListenerSet, []gatewayv1.ListenerSet, error) {
	var inputs resource.LoadResults
	if err := l.loadResources(ctx, resource.LoadRequest{Phase: resource.LoadListenerSets, Parent: gw}, &inputs); err != nil {
		return nil, nil, nil, err
	}
	listenerSets := resource.ListenerSetsResult.GetOrZero(&inputs)
	sortListenerSets(listenerSets)
	attachedSets, disallowedSets := l.filterToAllowedListenerSets(ctx, scopedLog, gw, listenerSets)

	var listeners []ingestion.ListenerWithContext
	for i := range attachedSets {
		ls := &attachedSets[i]
		lsSource := listenerSetFQR(ls)
		for _, entry := range ls.Spec.Listeners {
			listener := helpers.ListenerEntryToListener(entry)
			listeners = append(listeners, ingestion.ListenerWithContext{
				Listener:         listener,
				Source:           lsSource,
				SourceGeneration: ls.Generation,
			})
		}
	}

	return listeners, attachedSets, disallowedSets, nil
}

func (l *TranslationInputLoader) isListenerSetAllowed(
	ctx context.Context,
	gw *gatewayv1.Gateway,
	ls *gatewayv1.ListenerSet,
	logger *slog.Logger,
) bool {
	if gw.Spec.AllowedListeners == nil {
		return false
	}
	ns := gw.Spec.AllowedListeners.Namespaces
	if ns == nil || ns.From == nil {
		return false
	}
	switch *ns.From {
	case gatewayv1.NamespacesFromNone:
		return false
	case gatewayv1.NamespacesFromAll:
		return true
	case gatewayv1.NamespacesFromSame:
		return ls.GetNamespace() == gw.GetNamespace()
	case gatewayv1.NamespacesFromSelector:
		selector, err := metav1.LabelSelectorAsSelector(ns.Selector)
		if err != nil {
			logger.ErrorContext(ctx, "Unable to parse namespace selector", logfields.Error, err)
			return false
		}
		var inputs resource.LoadResults
		req := resource.LoadRequest{Phase: resource.LoadListenerSetNamespaces, NamespaceSelector: selector}
		if err := l.loadResources(ctx, req, &inputs); err != nil {
			logger.ErrorContext(ctx, "Unable to list namespaces", logfields.Error, err)
			return false
		}
		for _, n := range resource.ListenerSetNamespacesResult.GetOrZero(&inputs) {
			if n.Name == ls.GetNamespace() {
				return true
			}
		}
	}
	return false
}

func gatewayFQR(gw *gatewayv1.Gateway) model.FullyQualifiedResource {
	return model.FullyQualifiedResource{
		Name:      gw.GetName(),
		Namespace: gw.GetNamespace(),
		Group:     gatewayv1.SchemeGroupVersion.Group,
		Version:   gatewayv1.SchemeGroupVersion.Version,
		Kind:      "Gateway",
		UID:       string(gw.GetUID()),
	}
}

func listenerSetFQR(ls *gatewayv1.ListenerSet) model.FullyQualifiedResource {
	return model.FullyQualifiedResource{
		Name:      ls.GetName(),
		Namespace: ls.GetNamespace(),
		Group:     gatewayv1.SchemeGroupVersion.Group,
		Version:   gatewayv1.SchemeGroupVersion.Version,
		Kind:      "ListenerSet",
		UID:       string(ls.GetUID()),
	}
}

func sortListenerSets(sets []gatewayv1.ListenerSet) {
	sort.Slice(sets, func(i, j int) bool {
		return helpers.CompareCreationTimeThenNamespacedName(sets[i].ObjectMeta, sets[j].ObjectMeta) < 0
	})
}

func hasAllowedRoutesNamespaceSelector(gw *gatewayv1.Gateway, attachedListenerSets []gatewayv1.ListenerSet) bool {
	for _, listener := range gw.Spec.Listeners {
		if listener.AllowedRoutes == nil || listener.AllowedRoutes.Namespaces == nil {
			continue
		}
		if listener.AllowedRoutes.Namespaces.From != nil && *listener.AllowedRoutes.Namespaces.From == gatewayv1.NamespacesFromSelector {
			return true
		}
		if listener.AllowedRoutes.Namespaces.From == nil && listener.AllowedRoutes.Namespaces.Selector != nil {
			return true
		}
	}
	for _, ls := range attachedListenerSets {
		for _, entry := range ls.Spec.Listeners {
			listener := helpers.ListenerEntryToListener(entry)
			if listener.AllowedRoutes == nil || listener.AllowedRoutes.Namespaces == nil {
				continue
			}
			if listener.AllowedRoutes.Namespaces.From != nil && *listener.AllowedRoutes.Namespaces.From == gatewayv1.NamespacesFromSelector {
				return true
			}
			if listener.AllowedRoutes.Namespaces.From == nil && listener.AllowedRoutes.Namespaces.Selector != nil {
				return true
			}
		}
	}
	return false
}

type routeCollections struct {
	httpRoutes []gatewayv1.HTTPRoute
	grpcRoutes []gatewayv1.GRPCRoute
	tlsRoutes  []gatewayv1.TLSRoute
	tcpRoutes  []gatewayv1.TCPRoute
	udpRoutes  []gatewayv1.UDPRoute

	seenHTTPRoutes map[types.NamespacedName]struct{}
	seenGRPCRoutes map[types.NamespacedName]struct{}
	seenTLSRoutes  map[types.NamespacedName]struct{}
	seenTCPRoutes  map[types.NamespacedName]struct{}
	seenUDPRoutes  map[types.NamespacedName]struct{}
}

func newRouteCollections(inputs *resource.LoadResults) routeCollections {
	httpRoutes := resource.HTTPRoutesResult.GetOrZero(inputs)
	grpcRoutes := resource.GRPCRoutesResult.GetOrZero(inputs)
	tlsRoutes := resource.TLSRoutesResult.GetOrZero(inputs)
	tcpRoutes := resource.TCPRoutesResult.GetOrZero(inputs)
	udpRoutes := resource.UDPRoutesResult.GetOrZero(inputs)

	collections := routeCollections{
		httpRoutes:     httpRoutes,
		grpcRoutes:     grpcRoutes,
		tlsRoutes:      tlsRoutes,
		tcpRoutes:      tcpRoutes,
		udpRoutes:      udpRoutes,
		seenHTTPRoutes: make(map[types.NamespacedName]struct{}, len(httpRoutes)),
		seenGRPCRoutes: make(map[types.NamespacedName]struct{}, len(grpcRoutes)),
		seenTLSRoutes:  make(map[types.NamespacedName]struct{}, len(tlsRoutes)),
		seenTCPRoutes:  make(map[types.NamespacedName]struct{}, len(tcpRoutes)),
		seenUDPRoutes:  make(map[types.NamespacedName]struct{}, len(udpRoutes)),
	}

	for _, route := range httpRoutes {
		collections.seenHTTPRoutes[types.NamespacedName{Namespace: route.Namespace, Name: route.Name}] = struct{}{}
	}
	for _, route := range grpcRoutes {
		collections.seenGRPCRoutes[types.NamespacedName{Namespace: route.Namespace, Name: route.Name}] = struct{}{}
	}
	for _, route := range tlsRoutes {
		collections.seenTLSRoutes[types.NamespacedName{Namespace: route.Namespace, Name: route.Name}] = struct{}{}
	}
	for _, route := range tcpRoutes {
		collections.seenTCPRoutes[types.NamespacedName{Namespace: route.Namespace, Name: route.Name}] = struct{}{}
	}
	for _, route := range udpRoutes {
		collections.seenUDPRoutes[types.NamespacedName{Namespace: route.Namespace, Name: route.Name}] = struct{}{}
	}

	return collections
}

func (c *routeCollections) appendRoutes(inputs *resource.LoadResults) {
	c.appendHTTPRoutes(resource.HTTPRoutesResult.GetOrZero(inputs))
	c.appendGRPCRoutes(resource.GRPCRoutesResult.GetOrZero(inputs))
	c.appendTLSRoutes(resource.TLSRoutesResult.GetOrZero(inputs))
	c.appendTCPRoutes(resource.TCPRoutesResult.GetOrZero(inputs))
	c.appendUDPRoutes(resource.UDPRoutesResult.GetOrZero(inputs))
}

func (c *routeCollections) appendHTTPRoutes(routes []gatewayv1.HTTPRoute) {
	for _, route := range routes {
		key := types.NamespacedName{Namespace: route.Namespace, Name: route.Name}
		if _, exists := c.seenHTTPRoutes[key]; exists {
			continue
		}
		c.seenHTTPRoutes[key] = struct{}{}
		c.httpRoutes = append(c.httpRoutes, route)
	}
}

func (c *routeCollections) appendGRPCRoutes(routes []gatewayv1.GRPCRoute) {
	for _, route := range routes {
		key := types.NamespacedName{Namespace: route.Namespace, Name: route.Name}
		if _, exists := c.seenGRPCRoutes[key]; exists {
			continue
		}
		c.seenGRPCRoutes[key] = struct{}{}
		c.grpcRoutes = append(c.grpcRoutes, route)
	}
}

func (c *routeCollections) appendTLSRoutes(routes []gatewayv1.TLSRoute) {
	for _, route := range routes {
		key := types.NamespacedName{Namespace: route.Namespace, Name: route.Name}
		if _, exists := c.seenTLSRoutes[key]; exists {
			continue
		}
		c.seenTLSRoutes[key] = struct{}{}
		c.tlsRoutes = append(c.tlsRoutes, route)
	}
}

func (c *routeCollections) appendTCPRoutes(routes []gatewayv1.TCPRoute) {
	for _, route := range routes {
		key := types.NamespacedName{Namespace: route.Namespace, Name: route.Name}
		if _, exists := c.seenTCPRoutes[key]; exists {
			continue
		}
		c.seenTCPRoutes[key] = struct{}{}
		c.tcpRoutes = append(c.tcpRoutes, route)
	}
}

func (c *routeCollections) appendUDPRoutes(routes []gatewayv1.UDPRoute) {
	for _, route := range routes {
		key := types.NamespacedName{Namespace: route.Namespace, Name: route.Name}
		if _, exists := c.seenUDPRoutes[key]; exists {
			continue
		}
		c.seenUDPRoutes[key] = struct{}{}
		c.udpRoutes = append(c.udpRoutes, route)
	}
}
