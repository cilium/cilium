// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package translation

import (
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	envoy_config_core_v3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	envoy_config_route_v3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	envoy_extensions_filters_http_cors_v3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/cors/v3"
	extauthzv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_authz/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"

	statefulsessionv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/stateful_session/v3"
	cookiev3 "github.com/envoyproxy/go-control-plane/envoy/extensions/http/stateful_session/cookie/v3"
	envoy_type_http_v3 "github.com/envoyproxy/go-control-plane/envoy/type/http/v3"
	envoy_type_matcher_v3 "github.com/envoyproxy/go-control-plane/envoy/type/matcher/v3"
	envoy_type_v3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/wrapperspb"
	"k8s.io/utils/ptr"

	"github.com/cilium/cilium/operator/pkg/model"
)

const (
	wildCard       = "*"
	envoyAuthority = ":authority"
	dot            = "."
	starDot        = "*."
	dotRegex       = "[.]"
	notDotRegex    = "[^.]"
	dotStar        = ".*"
)

type VirtualHostMutator func(*envoy_config_route_v3.VirtualHost) *envoy_config_route_v3.VirtualHost

// SortableRoute is a slice of envoy Route, which can be sorted based on
// matching order as per Ingress requirement.
//
// The sorting order is as follows, continuing on ties, and also noting that
// when Exact, Regex, or Prefix matches are unset, their length is zero:
//   - Exact Match length
//   - Regex Match length
//   - Prefix match length
//   - Method match
//   - Number of header matches
//   - Number of query parameter matches
//
// As Envoy route matching logic is done sequentially, we need to enforce
// such sorting order.
type SortableRoute []*envoy_config_route_v3.Route

func (s SortableRoute) Len() int {
	return len(s)
}

func (s SortableRoute) Less(i, j int) bool {
	// Make sure Exact Match always comes first
	exactMatch1 := len(s[i].Match.GetPath())
	exactMatch2 := len(s[j].Match.GetPath())
	if exactMatch1 != exactMatch2 {
		return exactMatch1 > exactMatch2
	}

	// Make sure longest Regex match always after Exact
	regexMatch1 := len(s[i].Match.GetSafeRegex().GetRegex())
	regexMatch2 := len(s[j].Match.GetSafeRegex().GetRegex())
	if regexMatch1 != regexMatch2 {
		return regexMatch1 > regexMatch2
	}

	// There are two types of prefix match, so get whichever one is bigger
	prefixMatch1 := max(len(s[i].Match.GetPathSeparatedPrefix()), len(s[i].Match.GetPrefix()))
	prefixMatch2 := max(len(s[j].Match.GetPathSeparatedPrefix()), len(s[j].Match.GetPrefix()))

	// Next up, sort by prefix match length
	if prefixMatch1 != prefixMatch2 {
		return prefixMatch1 > prefixMatch2
	}

	// Next up, sort by method based on :method header
	// Give higher priority for the route having method specified
	method1 := getMethod(s[i].Match.GetHeaders())
	method2 := getMethod(s[j].Match.GetHeaders())
	if method1 == nil && method2 != nil {
		return false
	}
	if method1 != nil && method2 == nil {
		return true
	}
	if method1 != nil && *method1 != *method2 {
		return *method1 < *method2
	}

	// If that's the same, then sort by header length
	headerMatch1 := countMatchingHeaders(s[i].Match.GetHeaders())
	headerMatch2 := countMatchingHeaders(s[j].Match.GetHeaders())
	if headerMatch1 != headerMatch2 {
		return headerMatch1 > headerMatch2
	}

	// lastly, sort by query match length
	queryMatch1 := len(s[i].Match.GetQueryParameters())
	queryMatch2 := len(s[j].Match.GetQueryParameters())
	return queryMatch1 > queryMatch2
}

// countMatchingHeaders returns the number of Gateway API header matches that
// contribute to HTTPRoute precedence.
func countMatchingHeaders(headers []*envoy_config_route_v3.HeaderMatcher) int {
	count := 0
	for _, header := range headers {
		sm := header.GetStringMatch()
		// Cilium adds an inverted X-Forwarded-Proto match to prevent redirect loops.
		// Since this is an internal scheme redirect guard rather than a Gateway API
		// header match, ignore it when counting headers for route precedence. Only
		// Cilium-generated redirect guards set IgnoreCase here, which lets us
		// distinguish them from user-defined X-Forwarded-Proto matches.
		if header.Name == "X-Forwarded-Proto" && header.GetInvertMatch() && sm != nil && sm.IgnoreCase {
			continue
		}
		count++
	}

	return count
}

func getMethod(headers []*envoy_config_route_v3.HeaderMatcher) *string {
	for _, h := range headers {
		if h.Name == ":method" {
			return ptr.To(h.GetStringMatch().GetExact())
		}
	}
	return nil
}

func (s SortableRoute) Swap(i, j int) {
	s[i], s[j] = s[j], s[i]
}

// VirtualHostParameter is the parameter for NewVirtualHost
type VirtualHostParameter struct {
	HostNames                    []string
	HTTPSRedirect                bool
	ListenerPort                 uint32
	StatefulSessionFilterEnabled bool
	// AllAuthFilters is the deduplicated list of external auth filters active on this listener.
	// It is used to build per-route TypedPerFilterConfig entries that enable/disable each filter.
	AllAuthFilters []*model.HTTPExternalAuthFilter
	// AllEndpointPickers is the deduplicated list of inference EPPs active on this listener.
	AllEndpointPickers []*model.EndpointPicker
	// AllExtProcFilters is the deduplicated list of ext_proc filters active on this listener.
	// It is used to build per-route TypedPerFilterConfig entries that disable each filter on
	// routes that do not reference it.
	AllExtProcFilters []model.ExtensionRefFilter
}

// desiredVirtualHost creates a new VirtualHost with the given HTTP routes, set of pre-defined params as well mutator
// based on global configuration.
func (i *cecTranslator) desiredVirtualHost(httpRoutes []model.HTTPRoute, param VirtualHostParameter, mutators ...VirtualHostMutator) *envoy_config_route_v3.VirtualHost {
	var routes SortableRoute
	if param.HTTPSRedirect {
		routes = envoyHTTPSRoutes(httpRoutes, param.HostNames, i.Config.RouteConfig.HostNameSuffixMatch, param.AllAuthFilters, param.AllEndpointPickers, param.AllExtProcFilters, param.StatefulSessionFilterEnabled)
	} else {
		routes = envoyHTTPRoutes(httpRoutes, param.HostNames, i.Config.RouteConfig.HostNameSuffixMatch, param.ListenerPort, param.AllAuthFilters, param.AllEndpointPickers, param.AllExtProcFilters, param.StatefulSessionFilterEnabled)
	}

	// This is to make sure that the Exact match is always having higher priority.
	// Each route entry in the virtual host is checked, in order. If there is a
	// match, the route is used and no further route checks are made.
	// Related docs https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_conn_man/route_matching
	sort.Stable(routes)

	var domains []string
	for _, host := range param.HostNames {
		if host == wildCard {
			domains = []string{wildCard}
			break
		}
		domains = append(
			domains,
			host,
			// match authority header with port (e.g. "example.com:80")
			net.JoinHostPort(host, wildCard),
		)
	}

	res := &envoy_config_route_v3.VirtualHost{
		Name:    domains[0],
		Domains: domains,
		Routes:  routes,
	}

	for _, fn := range mutators {
		res = fn(res)
	}

	return res
}

func getCORSStringMatcher(origin string) *envoy_type_matcher_v3.StringMatcher {
	if !strings.Contains(origin, wildCard) {
		return &envoy_type_matcher_v3.StringMatcher{
			MatchPattern: &envoy_type_matcher_v3.StringMatcher_Exact{
				Exact: origin,
			},
		}
	}

	regex := dotStar
	if origin != wildCard {
		regex = regexp.QuoteMeta(origin)
		regex = strings.ReplaceAll(regex, regexp.QuoteMeta(wildCard), "[A-Za-z0-9.-]+")
	}

	return &envoy_type_matcher_v3.StringMatcher{
		MatchPattern: &envoy_type_matcher_v3.StringMatcher_SafeRegex{
			SafeRegex: &envoy_type_matcher_v3.RegexMatcher{
				Regex: "^" + regex + "$",
			},
		},
	}
}

func getCORS(cors *model.HTTPCORSFilter) *anypb.Any {
	ao := make([]*envoy_type_matcher_v3.StringMatcher, 0, len(cors.AllowOrigins))
	for _, o := range cors.AllowOrigins {
		ao = append(ao, getCORSStringMatcher(o))
	}

	return toAny(&envoy_extensions_filters_http_cors_v3.CorsPolicy{
		AllowOriginStringMatch: ao,
		AllowCredentials:       wrapperspb.Bool(cors.AllowCredentials),
		AllowMethods:           strings.Join(cors.AllowMethods, ", "),
		AllowHeaders:           strings.Join(cors.AllowHeaders, ", "),
		ExposeHeaders:          strings.Join(cors.ExposeHeaders, ", "),
		MaxAge:                 strconv.Itoa(int(cors.MaxAge)),
		// Gateway API implementation is expected to be the final authority on a CORS preflight request,
		// so any path containing a CORS filter MUST NOT pass the request to the upstream.
		ForwardNotMatchingPreflights: wrapperspb.Bool(false),
	})
}

func getStatefulSession(sp *model.HTTPSessionPersistence) *anypb.Any {
	if sp == nil || sp.Cookie == nil {
		return toAny(&statefulsessionv3.StatefulSessionPerRoute{
			Override: &statefulsessionv3.StatefulSessionPerRoute_Disabled{
				Disabled: true,
			},
		})
	}

	return toAny(&statefulsessionv3.StatefulSessionPerRoute{
		Override: &statefulsessionv3.StatefulSessionPerRoute_StatefulSession{
			StatefulSession: &statefulsessionv3.StatefulSession{
				SessionState: &envoy_config_core_v3.TypedExtensionConfig{
					Name: "envoy.http.stateful_session.cookie",
					TypedConfig: toAny(&cookiev3.CookieBasedSessionState{
						Cookie: &envoy_type_http_v3.Cookie{
							Name: sp.Cookie.Name,
							Path: sp.Cookie.Path,
							Ttl:  durationpb.New(0),
							Attributes: []*envoy_type_http_v3.CookieAttribute{
								{Name: "Secure"},
								{Name: "HttpOnly"},
								{Name: "SameSite", Value: "Strict"},
							},
						},
					}),
				},
				Strict: false,
			},
		},
	})
}

// getTypedPerFilterConfig returns the TypedPerFilterConfig map for a route.
func getTypedPerFilterConfig(routeAuth *model.HTTPExternalAuthFilter, allAuthFilters []*model.HTTPExternalAuthFilter, routeEPPs []*model.EndpointPicker, allEPPs []*model.EndpointPicker, allExtProcFilters []model.ExtensionRefFilter, route model.HTTPRoute, statefulSessionFilterEnabled bool) map[string]*anypb.Any {
	var activeKey string
	if routeAuth != nil {
		activeKey = extAuthzFilterKey(routeAuth)
	}

	config := make(map[string]*anypb.Any, len(allAuthFilters))
	// For each ext_authz filter active on the listener:
	//   - If this route's ExternalAuth uses that filter's cluster: no entry (enabled by default).
	//   - Otherwise: disabled via ExtAuthzPerRoute{Disabled: true}.
	for _, af := range allAuthFilters {
		filterKey := extAuthzFilterKey(af)
		filterName := ExtAuthzFilterName(filterKey)
		if filterKey == activeKey {
			// This filter is enabled for this route; no per-route override needed.
			continue
		}
		// Disable this filter for this route.
		disabled := toAny(&extauthzv3.ExtAuthzPerRoute{
			Override: &extauthzv3.ExtAuthzPerRoute_Disabled{Disabled: true},
		})
		config[filterName] = disabled
	}

	// enable only the EPP that this route targets
	activeEPP := make(map[string]struct{}, len(routeEPPs))
	for _, epp := range routeEPPs {
		name := getEPPClusterName(epp)
		activeEPP[name] = struct{}{}
	}
	for _, epp := range allEPPs {
		name := getEPPClusterName(epp)
		if _, ok := activeEPP[name]; ok {
			continue // enabled
		}
		disabled := toAny(&extprocv3.ExtProcPerRoute{
			Override: &extprocv3.ExtProcPerRoute_Disabled{Disabled: true},
		})
		config[ExtProcFilterName(name)] = disabled
	}

	// For each ext_proc filter active on the listener:
	//   - If this route references the filter: no entry (enabled by default).
	//   - Otherwise: disabled via ExtProcPerRoute{Disabled: true}.
	if len(allExtProcFilters) > 0 {
		activeExtProc := make(map[string]struct{}, len(route.ExtensionRefFilters))
		for _, f := range route.ExtensionRefFilters {
			activeExtProc[f.Name] = struct{}{}
		}
		for _, f := range allExtProcFilters {
			if _, active := activeExtProc[f.Name]; !active {
				config[ExtProcFilterName(f.Name)] = toAny(&extprocv3.ExtProcPerRoute{
					Override: &extprocv3.ExtProcPerRoute_Disabled{Disabled: true},
				})
			}
		}
	}

	if route.CORS != nil {
		config["envoy.filters.http.cors"] = getCORS(route.CORS)
	}

	if statefulSessionFilterEnabled {
		config["envoy.filters.http.stateful_session"] = getStatefulSession(route.SessionPersistence)
	}

	if len(config) == 0 {
		return nil
	}

	return config
}

// getTypedPerFilterConfigForSyntheticRoute returns the TypedPerFilterConfig map
// for a route Cilium generates itself rather than one backed by a Service, such
// as an HTTPS redirect or the 500 served when a rule has no resolvable backend.
// External authorization and external processing are disabled on these routes:
// the request never reaches a backend, so calling out is wasted work and exposes
// those services to traffic for a route that cannot be served. Non-external
// per-route configuration such as CORS and session persistence is retained.
func getTypedPerFilterConfigForSyntheticRoute(route model.HTTPRoute, allAuthFilters []*model.HTTPExternalAuthFilter, allEPPs []*model.EndpointPicker, allExtProcFilters []model.ExtensionRefFilter, statefulSessionFilterEnabled bool) map[string]*anypb.Any {
	route.ExtensionRefFilters = nil
	return getTypedPerFilterConfig(nil, allAuthFilters, nil, allEPPs, allExtProcFilters, route, statefulSessionFilterEnabled)
}

func envoyHTTPSRoutes(httpRoutes []model.HTTPRoute, hostnames []string, hostNameSuffixMatch bool, allAuthFilters []*model.HTTPExternalAuthFilter, allEPPs []*model.EndpointPicker, allExtProcFilters []model.ExtensionRefFilter, statefulSessionFilterEnabled bool) []*envoy_config_route_v3.Route {
	matchBackendMap := make(map[string][]model.HTTPRoute)
	for _, r := range httpRoutes {
		key := r.GetBackendAggregationKey()
		matchBackendMap[key] = append(matchBackendMap[key], r)
	}

	routes := make([]*envoy_config_route_v3.Route, 0, len(matchBackendMap))
	for _, r := range httpRoutes {
		key := r.GetBackendAggregationKey()
		hRoutes, exists := matchBackendMap[key]
		// if not exists, it means this route is already added to the routes
		if !exists {
			continue
		}
		rRedirect := &envoy_config_route_v3.Route_Redirect{
			Redirect: &envoy_config_route_v3.RedirectAction{
				SchemeRewriteSpecifier: &envoy_config_route_v3.RedirectAction_HttpsRedirect{
					HttpsRedirect: true,
				},
			},
		}

		// always disable session persistence for HTTPS redirects, since Envoy does not route to a backend.
		r.SessionPersistence = nil
		route := envoy_config_route_v3.Route{
			Match: getRouteMatch(hostnames,
				hostNameSuffixMatch,
				hRoutes[0].PathMatch,
				hRoutes[0].QueryParamsMatch,
				hRoutes[0].HeadersMatch,
				hRoutes[0].Method),
			Action:               rRedirect,
			TypedPerFilterConfig: getTypedPerFilterConfigForSyntheticRoute(r, allAuthFilters, allEPPs, allExtProcFilters, statefulSessionFilterEnabled),
		}
		routes = append(routes, &route)
		delete(matchBackendMap, key)
	}
	return routes
}

func envoyHTTPRoutes(httpRoutes []model.HTTPRoute, hostnames []string, hostNameSuffixMatch bool, listenerPort uint32, allAuthFilters []*model.HTTPExternalAuthFilter, allEPPs []*model.EndpointPicker, allExtProcFilters []model.ExtensionRefFilter, statefulSessionFilterEnabled bool) []*envoy_config_route_v3.Route {
	matchBackendMap := make(map[string][]model.HTTPRoute)
	for _, r := range httpRoutes {
		key := r.GetBackendAggregationKey()
		matchBackendMap[key] = append(matchBackendMap[key], r)
	}

	routes := make([]*envoy_config_route_v3.Route, 0, len(matchBackendMap))
	for _, r := range httpRoutes {
		key := r.GetBackendAggregationKey()
		hRoutes, exists := matchBackendMap[key]
		if !exists {
			continue
		}
		var backends []model.Backend
		for _, r := range hRoutes {
			backends = append(backends, r.Backends...)
		}

		if hRoutes[0].DirectResponse != nil {
			noBackendRoute := envoyHTTPRouteDirectResponse(hRoutes[0], hostnames, hostNameSuffixMatch, allAuthFilters, allEPPs, allExtProcFilters, statefulSessionFilterEnabled)
			routes = append(routes, noBackendRoute)
			delete(matchBackendMap, key)
			continue
		}

		if hRoutes[0].RequestRedirect != nil {
			// redirects don't select an upstream backend.
			r.SessionPersistence = nil
		}
		routeEPPs := routeEndpointPicker(r)
		route := envoy_config_route_v3.Route{
			Match: getRouteMatch(hostnames,
				hostNameSuffixMatch,
				hRoutes[0].PathMatch,
				hRoutes[0].HeadersMatch,
				hRoutes[0].QueryParamsMatch,
				hRoutes[0].Method),
			RequestHeadersToAdd:     getHeadersToAdd(hRoutes[0].RequestHeaderFilter),
			RequestHeadersToRemove:  getHeadersToRemove(hRoutes[0].RequestHeaderFilter),
			ResponseHeadersToAdd:    getHeadersToAdd(hRoutes[0].ResponseHeaderModifier),
			ResponseHeadersToRemove: getHeadersToRemove(hRoutes[0].ResponseHeaderModifier),
			TypedPerFilterConfig:    getTypedPerFilterConfig(hRoutes[0].ExternalAuth, allAuthFilters, routeEPPs, allEPPs, allExtProcFilters, r, statefulSessionFilterEnabled),
		}

		if hRoutes[0].RequestRedirect != nil {
			if hRoutes[0].RequestRedirect.Scheme != nil {
				route.Match.Headers = append(route.Match.Headers, getRouteRedirectMatch(*hRoutes[0].RequestRedirect.Scheme))
			}
			route.Action = getRouteRedirect(hRoutes[0].RequestRedirect, listenerPort)
		} else {
			route.Action = getRouteAction(&r, backends, r.BackendHTTPFilters, r.Rewrite, r.RequestMirrors)
		}
		// If there is only one backend, we can add the header filter to the route
		if len(backends) == 1 {
			for _, fn := range hRoutes[0].BackendHTTPFilters {
				route.RequestHeadersToAdd = append(route.RequestHeadersToAdd, getHeadersToAdd(fn.RequestHeaderFilter)...)
				route.RequestHeadersToRemove = append(route.RequestHeadersToRemove, getHeadersToRemove(fn.RequestHeaderFilter)...)
				route.ResponseHeadersToAdd = append(route.ResponseHeadersToAdd, getHeadersToAdd(fn.ResponseHeaderModifier)...)
				route.ResponseHeadersToRemove = append(route.ResponseHeadersToRemove, getHeadersToRemove(fn.ResponseHeaderModifier)...)
			}
		}
		routes = append(routes, &route)
		delete(matchBackendMap, key)
	}
	return routes
}

type routeActionMutation func(*envoy_config_route_v3.Route_Route) *envoy_config_route_v3.Route_Route

func hostRewriteMutation(rewrite *model.HTTPURLRewriteFilter) routeActionMutation {
	return func(route *envoy_config_route_v3.Route_Route) *envoy_config_route_v3.Route_Route {
		if rewrite == nil || rewrite.HostName == nil || route.Route == nil {
			return route
		}
		route.Route.HostRewriteSpecifier = &envoy_config_route_v3.RouteAction_HostRewriteLiteral{
			HostRewriteLiteral: *rewrite.HostName,
		}
		return route
	}
}

func pathPrefixMutation(rewrite *model.HTTPURLRewriteFilter, httpRoute *model.HTTPRoute) routeActionMutation {
	return func(route *envoy_config_route_v3.Route_Route) *envoy_config_route_v3.Route_Route {
		if rewrite == nil || rewrite.Path == nil || httpRoute == nil || len(rewrite.Path.Exact) != 0 || len(rewrite.Path.Regex) != 0 {
			return route
		}

		// Refer to: https://gateway-api.sigs.k8s.io/references/spec/#gateway.networking.k8s.io%2fv1beta1.HTTPPathModifier
		// ReplacePrefix is allowed to be empty.
		if len(rewrite.Path.Prefix) == 0 || rewrite.Path.Prefix == "/" {
			route.Route.RegexRewrite = &envoy_type_matcher_v3.RegexMatchAndSubstitute{
				Pattern: &envoy_type_matcher_v3.RegexMatcher{
					Regex: fmt.Sprintf(`^%s(/?)(.*)`, regexp.QuoteMeta(httpRoute.PathMatch.Prefix)),
				},
				// hold `/` in case the entire path is removed
				Substitution: `/\2`,
			}
		} else if httpRoute.PathMatch.Prefix == "/" {
			route.Route.RegexRewrite = &envoy_type_matcher_v3.RegexMatchAndSubstitute{
				Pattern: &envoy_type_matcher_v3.RegexMatcher{
					Regex: `^/(.*)`,
				},
				Substitution: strings.ReplaceAll(strings.TrimSuffix(rewrite.Path.Prefix, "/"), `\`, `\\`) + `/\1`,
			}
		} else {
			route.Route.PrefixRewrite = rewrite.Path.Prefix
		}
		return route
	}
}

func pathFullReplaceMutation(rewrite *model.HTTPURLRewriteFilter) routeActionMutation {
	return func(route *envoy_config_route_v3.Route_Route) *envoy_config_route_v3.Route_Route {
		if rewrite == nil || rewrite.Path == nil || len(rewrite.Path.Exact) == 0 {
			return route
		}
		route.Route.RegexRewrite = &envoy_type_matcher_v3.RegexMatchAndSubstitute{
			Pattern: &envoy_type_matcher_v3.RegexMatcher{
				Regex: "^/.*$",
			},
			Substitution: strings.ReplaceAll(rewrite.Path.Exact, `\`, `\\`),
		}
		return route
	}
}

func requestMirrorMutation(mirrors []*model.HTTPRequestMirror) routeActionMutation {
	return func(route *envoy_config_route_v3.Route_Route) *envoy_config_route_v3.Route_Route {
		if len(mirrors) == 0 {
			return route
		}
		var action []*envoy_config_route_v3.RouteAction_RequestMirrorPolicy
		for _, m := range mirrors {
			if m.Backend == nil {
				continue
			}
			action = append(action, &envoy_config_route_v3.RouteAction_RequestMirrorPolicy{
				Cluster: fmt.Sprintf("%s:%s:%s", m.Backend.Namespace, m.Backend.Name, m.Backend.Port.GetPort()),
				RuntimeFraction: &envoy_config_core_v3.RuntimeFractionalPercent{
					DefaultValue: &envoy_type_v3.FractionalPercent{
						Numerator: uint32(m.Numerator * 100 / m.Denominator),
						// Normalized to HUNDRED
						Denominator: envoy_type_v3.FractionalPercent_HUNDRED,
					},
				},
			})
		}
		route.Route.RequestMirrorPolicies = action
		return route
	}
}

// defaultRetryOn is the Envoy retry_on policy applied whenever an HTTPRoute
// retry stanza is configured. "retriable-status-codes" is required for the
// route's RetriableStatusCodes to take effect (Envoy ignores them otherwise,
// and an empty retry_on disables retries entirely). connect-failure, reset and
// refused-stream cover connection errors, which GEP-1731 recommends retrying
// when a retry stanza is set. Note that, like any Envoy retry policy, this
// applies to all HTTP methods, including non-idempotent ones.
const defaultRetryOn = "retriable-status-codes,connect-failure,reset,refused-stream"

func retryMutation(retry *model.HTTPRetry) routeActionMutation {
	return func(route *envoy_config_route_v3.Route_Route) *envoy_config_route_v3.Route_Route {
		if retry == nil {
			return route
		}

		rp := &envoy_config_route_v3.RetryPolicy{
			RetryOn:              defaultRetryOn,
			RetriableStatusCodes: retry.Codes,
		}

		if retry.Attempts != nil {
			rp.NumRetries = wrapperspb.UInt32(uint32(*retry.Attempts))
		}

		if retry.Backoff != nil {
			baseInterval := *retry.Backoff
			rp.RetryBackOff = &envoy_config_route_v3.RetryPolicy_RetryBackOff{
				BaseInterval: durationpb.New(baseInterval),
				// By default, the maximum interval is 10 times the base interval, which is
				// too high for most use cases. Reduce it to 2 times the base interval.
				MaxInterval: durationpb.New(2 * baseInterval),
			}
		}

		route.Route.RetryPolicy = rp
		return route
	}
}

func timeoutMutation(backend *time.Duration, request *time.Duration) routeActionMutation {
	return func(route *envoy_config_route_v3.Route_Route) *envoy_config_route_v3.Route_Route {
		if backend == nil && request == nil {
			route.Route.MaxStreamDuration = &envoy_config_route_v3.RouteAction_MaxStreamDuration{
				MaxStreamDuration: &durationpb.Duration{
					Seconds: 0,
				},
			}
			return route
		}
		minTimeout := backend
		if request != nil && (minTimeout == nil || *request < *minTimeout) {
			minTimeout = request
		}
		route.Route.Timeout = durationpb.New(*minTimeout)
		return route
	}
}

func getRouteAction(route *model.HTTPRoute, backends []model.Backend, backendHTTPFilter []*model.BackendHTTPFilter, rewrite *model.HTTPURLRewriteFilter, mirrors []*model.HTTPRequestMirror) *envoy_config_route_v3.Route_Route {
	var routeAction *envoy_config_route_v3.Route_Route

	mutators := []routeActionMutation{
		hostRewriteMutation(rewrite),
		pathPrefixMutation(rewrite, route),
		pathFullReplaceMutation(rewrite),
		requestMirrorMutation(mirrors),
		timeoutMutation(route.Timeout.Backend, route.Timeout.Request),
		retryMutation(route.Retry),
	}

	if len(backends) == 1 {
		r := &envoy_config_route_v3.Route_Route{
			Route: &envoy_config_route_v3.RouteAction{
				ClusterSpecifier: &envoy_config_route_v3.RouteAction_Cluster{
					Cluster: getClusterName(backends[0].Namespace, backends[0].Name, backends[0].Port.GetPort()),
				},
			},
		}

		for _, mutator := range mutators {
			r = mutator(r)
		}
		return r
	}
	backendFilter := make(map[string]*model.BackendHTTPFilter)
	for _, f := range backendHTTPFilter {
		backendFilter[f.Name] = f
	}
	weightedClusters := make([]*envoy_config_route_v3.WeightedCluster_ClusterWeight, 0, len(backends))
	for _, be := range backends {
		var weight int32 = 1
		if be.Weight != nil {
			weight = *be.Weight
		}
		clusterWeight := &envoy_config_route_v3.WeightedCluster_ClusterWeight{
			Name:   getClusterName(be.Namespace, be.Name, be.Port.GetPort()),
			Weight: wrapperspb.UInt32(uint32(weight)),
		}
		// If their two or more backends, we need to add the header filter to the clusterWeight level.
		if fn, ok := backendFilter[getClusterName(be.Namespace, be.Name, be.Port.GetPort())]; ok {
			clusterWeight.RequestHeadersToAdd = append(clusterWeight.RequestHeadersToAdd, getHeadersToAdd(fn.RequestHeaderFilter)...)
			clusterWeight.RequestHeadersToRemove = append(clusterWeight.RequestHeadersToRemove, getHeadersToRemove(fn.RequestHeaderFilter)...)
			clusterWeight.ResponseHeadersToAdd = append(clusterWeight.ResponseHeadersToAdd, getHeadersToAdd(fn.ResponseHeaderModifier)...)
			clusterWeight.ResponseHeadersToRemove = append(clusterWeight.ResponseHeadersToRemove, getHeadersToRemove(fn.ResponseHeaderModifier)...)
		}
		weightedClusters = append(weightedClusters, clusterWeight)
	}
	routeAction = &envoy_config_route_v3.Route_Route{
		Route: &envoy_config_route_v3.RouteAction{
			ClusterSpecifier: &envoy_config_route_v3.RouteAction_WeightedClusters{
				WeightedClusters: &envoy_config_route_v3.WeightedCluster{
					Clusters: weightedClusters,
				},
			},
		},
	}
	for _, mutator := range mutators {
		routeAction = mutator(routeAction)
	}
	return routeAction
}

func getRouteRedirect(redirect *model.HTTPRequestRedirectFilter, listenerPort uint32) *envoy_config_route_v3.Route_Redirect {
	redirectAction := &envoy_config_route_v3.RedirectAction{}

	if redirect.Scheme != nil {
		redirectAction.SchemeRewriteSpecifier = &envoy_config_route_v3.RedirectAction_SchemeRedirect{
			SchemeRedirect: *redirect.Scheme,
		}
	}

	if redirect.Hostname != nil {
		redirectAction.HostRedirect = *redirect.Hostname
	}

	if redirect.Port != nil {
		redirectAction.PortRedirect = uint32(*redirect.Port)
	} else {
		if redirect.Scheme != nil {
			if *redirect.Scheme == "https" {
				redirectAction.PortRedirect = 443
			} else if *redirect.Scheme == "http" {
				redirectAction.PortRedirect = 80
			}
		} else {
			redirectAction.PortRedirect = listenerPort
		}
	}

	if redirect.StatusCode != nil {
		redirectAction.ResponseCode = toRedirectResponseCode(*redirect.StatusCode)
	}

	if redirect.Path != nil {
		if len(redirect.Path.Prefix) != 0 {
			redirectAction.PathRewriteSpecifier = &envoy_config_route_v3.RedirectAction_PrefixRewrite{
				PrefixRewrite: redirect.Path.Prefix,
			}
		}
		if len(redirect.Path.Exact) != 0 {
			redirectAction.PathRewriteSpecifier = &envoy_config_route_v3.RedirectAction_PathRedirect{
				PathRedirect: redirect.Path.Exact,
			}
		}
	}

	return &envoy_config_route_v3.Route_Redirect{
		Redirect: redirectAction,
	}
}

func getRouteRedirectMatch(match string) *envoy_config_route_v3.HeaderMatcher {
	return &envoy_config_route_v3.HeaderMatcher{
		Name: "X-Forwarded-Proto",
		HeaderMatchSpecifier: &envoy_config_route_v3.HeaderMatcher_StringMatch{
			StringMatch: &envoy_type_matcher_v3.StringMatcher{
				MatchPattern: &envoy_type_matcher_v3.StringMatcher_Exact{
					Exact: match,
				},
				IgnoreCase: true,
			},
		},
		InvertMatch: true,
	}
}

func envoyHTTPRouteDirectResponse(route model.HTTPRoute, hostnames []string, hostNameSuffixMatch bool, allAuthFilters []*model.HTTPExternalAuthFilter, allEPPs []*model.EndpointPicker, allExtProcFilters []model.ExtensionRefFilter, statefulSessionFilterEnabled bool) *envoy_config_route_v3.Route {
	if route.DirectResponse == nil {
		return nil
	}

	route.SessionPersistence = nil

	return &envoy_config_route_v3.Route{
		Match: getRouteMatch(hostnames,
			hostNameSuffixMatch,
			route.PathMatch,
			route.HeadersMatch,
			route.QueryParamsMatch,
			route.Method),
		Action: &envoy_config_route_v3.Route_DirectResponse{
			DirectResponse: &envoy_config_route_v3.DirectResponseAction{
				Status: uint32(route.DirectResponse.StatusCode),
				Body: &envoy_config_core_v3.DataSource{
					Specifier: &envoy_config_core_v3.DataSource_InlineString{
						InlineString: route.DirectResponse.Body,
					},
				},
			},
		},
		TypedPerFilterConfig: getTypedPerFilterConfigForSyntheticRoute(route, allAuthFilters, allEPPs, allExtProcFilters, statefulSessionFilterEnabled),
	}
}

func getRouteMatch(hostnames []string, hostNameSuffixMatch bool, pathMatch model.StringMatch, headers []model.KeyValueMatch, query []model.KeyValueMatch, method *string) *envoy_config_route_v3.RouteMatch {
	headerMatchers := getHeaderMatchers(hostnames, hostNameSuffixMatch, sortedKeyValueMatches(headers), method)
	queryMatchers := getQueryMatchers(sortedKeyValueMatches(query))

	switch {
	case pathMatch.Exact != "":
		return &envoy_config_route_v3.RouteMatch{
			PathSpecifier: &envoy_config_route_v3.RouteMatch_Path{
				Path: pathMatch.Exact,
			},
			Headers:         headerMatchers,
			QueryParameters: queryMatchers,
		}
	case pathMatch.Prefix == "/":
		return &envoy_config_route_v3.RouteMatch{
			PathSpecifier: &envoy_config_route_v3.RouteMatch_Prefix{
				Prefix: pathMatch.Prefix,
			},
			Headers:         headerMatchers,
			QueryParameters: queryMatchers,
		}
	case pathMatch.Prefix != "":
		return &envoy_config_route_v3.RouteMatch{
			PathSpecifier: &envoy_config_route_v3.RouteMatch_PathSeparatedPrefix{
				PathSeparatedPrefix: strings.TrimSuffix(pathMatch.Prefix, "/"),
			},
			Headers:         headerMatchers,
			QueryParameters: queryMatchers,
		}
	case pathMatch.Regex != "":
		return &envoy_config_route_v3.RouteMatch{
			PathSpecifier: &envoy_config_route_v3.RouteMatch_SafeRegex{
				SafeRegex: &envoy_type_matcher_v3.RegexMatcher{
					Regex: pathMatch.Regex,
				},
			},
			Headers:         headerMatchers,
			QueryParameters: queryMatchers,
		}
	default:
		return &envoy_config_route_v3.RouteMatch{
			PathSpecifier: &envoy_config_route_v3.RouteMatch_Prefix{
				Prefix: "/",
			},
			Headers:         headerMatchers,
			QueryParameters: queryMatchers,
		}
	}
}

func sortedKeyValueMatches(matches []model.KeyValueMatch) []model.KeyValueMatch {
	sorted := append([]model.KeyValueMatch(nil), matches...)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].String() < sorted[j].String()
	})
	return sorted
}

func getQueryMatchers(query []model.KeyValueMatch) []*envoy_config_route_v3.QueryParameterMatcher {
	res := make([]*envoy_config_route_v3.QueryParameterMatcher, 0, len(query))
	for _, q := range query {
		res = append(res, &envoy_config_route_v3.QueryParameterMatcher{
			Name: q.Key,
			QueryParameterMatchSpecifier: &envoy_config_route_v3.QueryParameterMatcher_StringMatch{
				StringMatch: getEnvoyStringMatcher(q.Match),
			},
		})
	}
	return res
}

func getHeaderMatchers(hostnames []string, hostNameSuffixMatch bool, headers []model.KeyValueMatch, method *string) []*envoy_config_route_v3.HeaderMatcher {
	var result []*envoy_config_route_v3.HeaderMatcher

	if !hostNameSuffixMatch {
		for _, host := range hostnames {
			if len(host) != 0 && host != wildCard && strings.Contains(host, wildCard) {
				// Make sure that wildcard character only match one single dns domain.
				// For example, if host is *.foo.com, baz.bar.foo.com should not match
				result = append(result, &envoy_config_route_v3.HeaderMatcher{
					Name: envoyAuthority,
					HeaderMatchSpecifier: &envoy_config_route_v3.HeaderMatcher_StringMatch{
						StringMatch: &envoy_type_matcher_v3.StringMatcher{
							MatchPattern: &envoy_type_matcher_v3.StringMatcher_SafeRegex{
								SafeRegex: &envoy_type_matcher_v3.RegexMatcher{
									Regex: getMatchingHeaderRegex(host),
								},
							},
						},
					},
				})
			}
		}
	}

	for _, h := range headers {
		result = append(result, &envoy_config_route_v3.HeaderMatcher{
			Name: h.Key,
			HeaderMatchSpecifier: &envoy_config_route_v3.HeaderMatcher_StringMatch{
				StringMatch: getEnvoyStringMatcher(h.Match),
			},
		})
	}

	if method != nil {
		result = append(result, &envoy_config_route_v3.HeaderMatcher{
			Name: ":method",
			HeaderMatchSpecifier: &envoy_config_route_v3.HeaderMatcher_StringMatch{
				StringMatch: &envoy_type_matcher_v3.StringMatcher{
					MatchPattern: &envoy_type_matcher_v3.StringMatcher_Exact{
						Exact: strings.ToUpper(*method),
					},
				},
			},
		})
	}

	return result
}

// getMatchingHeaderRegex is to make sure that one and only one single
// subdomain is matched e.g. For example, *.foo.com should only match
// bar.foo.com but not baz.bar.foo.com
func getMatchingHeaderRegex(host string) string {
	if strings.HasPrefix(host, starDot) {
		return fmt.Sprintf("^%s+%s%s$", notDotRegex, dotRegex, strings.ReplaceAll(host[2:], dot, dotRegex))
	}
	return fmt.Sprintf("^%s$", strings.ReplaceAll(host, dot, dotRegex))
}

func getEnvoyStringMatcher(s model.StringMatch) *envoy_type_matcher_v3.StringMatcher {
	if s.Exact != "" {
		return &envoy_type_matcher_v3.StringMatcher{
			MatchPattern: &envoy_type_matcher_v3.StringMatcher_Exact{
				Exact: s.Exact,
			},
		}
	}
	if s.Prefix != "" {
		return &envoy_type_matcher_v3.StringMatcher{
			MatchPattern: &envoy_type_matcher_v3.StringMatcher_Prefix{
				Prefix: s.Prefix,
			},
		}
	}
	if s.Regex != "" {
		return &envoy_type_matcher_v3.StringMatcher{
			MatchPattern: &envoy_type_matcher_v3.StringMatcher_SafeRegex{
				SafeRegex: &envoy_type_matcher_v3.RegexMatcher{
					Regex: s.Regex,
				},
			},
		}
	}
	return nil
}

func getHeadersToAdd(filter *model.HTTPHeaderFilter) []*envoy_config_core_v3.HeaderValueOption {
	if filter == nil {
		return nil
	}
	result := make(
		[]*envoy_config_core_v3.HeaderValueOption,
		0,
		len(filter.HeadersToAdd)+len(filter.HeadersToSet),
	)
	for _, h := range filter.HeadersToAdd {
		result = append(result, &envoy_config_core_v3.HeaderValueOption{
			Header: &envoy_config_core_v3.HeaderValue{
				Key:   h.Name,
				Value: h.Value,
			},
			AppendAction: envoy_config_core_v3.HeaderValueOption_APPEND_IF_EXISTS_OR_ADD,
		})
	}

	for _, h := range filter.HeadersToSet {
		result = append(result, &envoy_config_core_v3.HeaderValueOption{
			Header: &envoy_config_core_v3.HeaderValue{
				Key:   h.Name,
				Value: h.Value,
			},
			AppendAction: envoy_config_core_v3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
		})
	}
	return result
}

func getHeadersToRemove(filter *model.HTTPHeaderFilter) []string {
	if filter == nil {
		return nil
	}
	return filter.HeadersToRemove
}

func toRedirectResponseCode(statusCode int) envoy_config_route_v3.RedirectAction_RedirectResponseCode {
	switch statusCode {
	case 301:
		return envoy_config_route_v3.RedirectAction_MOVED_PERMANENTLY
	case 302:
		return envoy_config_route_v3.RedirectAction_FOUND
	case 303:
		return envoy_config_route_v3.RedirectAction_SEE_OTHER
	case 307:
		return envoy_config_route_v3.RedirectAction_TEMPORARY_REDIRECT
	case 308:
		return envoy_config_route_v3.RedirectAction_PERMANENT_REDIRECT
	default:
		return envoy_config_route_v3.RedirectAction_MOVED_PERMANENTLY
	}
}

// routeEndpointPicker returns the EPPs referenced by a route's backends
func routeEndpointPicker(route model.HTTPRoute) []*model.EndpointPicker {
	var epps []*model.EndpointPicker
	for _, be := range route.Backends {
		if be.EndpointPicker != nil {
			epps = append(epps, be.EndpointPicker)
		}
	}
	return epps
}
