// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package translation

import (
	"cmp"
	"fmt"
	goslices "slices"
	"strconv"

	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	envoy_config_route_v3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/cilium/cilium/operator/pkg/model"
	"github.com/cilium/cilium/pkg/envoy"
	ciliumv2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	"github.com/cilium/cilium/pkg/slices"
)

// RouteConfigurationMutator transforms a RouteConfiguration before serialization.
type RouteConfigurationMutator func(*envoy_config_route_v3.RouteConfiguration) *envoy_config_route_v3.RouteConfiguration

type httpRouteResources struct {
	routes   []ciliumv2.XDSResource
	managers httpConnectionManagers
	clusters map[string]*clusterv3.Cluster
}

func (i *cecTranslator) desiredHTTPRouteResources(
	m *model.Model, definitions HTTPFilterDefinitions, scope HTTPFilterContext,
) (httpRouteResources, error) {
	routeFilters, err := prepareHTTPRouteFilters(m, definitions)
	if err != nil {
		return httpRouteResources{}, err
	}
	res := httpRouteResources{
		managers: make(httpConnectionManagers),
		clusters: make(map[string]*clusterv3.Cluster),
	}
	filterConfigs := make(map[string]*anypb.Any)
	add := func(port string, virtualHosts []*envoy_config_route_v3.VirtualHost) error {
		config := &envoy_config_route_v3.RouteConfiguration{VirtualHosts: virtualHosts}
		filters, err := buildRouteHTTPFilters(config, definitions, scope, filterConfigs, res.clusters)
		if err != nil {
			return err
		}
		manager, err := i.desiredHTTPConnectionManager("", m, port, filters)
		if err != nil {
			return err
		}
		config.Name = manager.GetRds().GetRouteConfigName()
		resource, err := toXdsResource(config, envoy.RouteTypeURL)
		if err != nil {
			return err
		}
		res.managers[port] = manager
		res.routes = append(res.routes, resource)
		return nil
	}

	allAuthFilters := i.getUniqueAuthFilters(m)
	allEPPs := getUniqueEPPs(m)
	statefulSessionFilterEnabled := m.IsSessionPersistenceConfigured()

	type hostnameRedirect struct {
		hostname string
		redirect bool
	}

	portHostNameRedirect := map[string][]hostnameRedirect{}
	hostNamePortRoutes := map[string]map[string][]model.HTTPRoute{}
	insecurePorts := map[string]uint32{}
	splitHTTP := m.NeedsPerPortHTTPListeners()

	for _, l := range m.HTTP {
		port := insecureHost
		if len(l.TLS) > 0 {
			if m.NeedsPerPortListeners() {
				port = fmt.Sprintf("%d", l.Port)
			} else {
				port = secureHost
			}
		} else {
			if splitHTTP {
				port = fmt.Sprintf("%d-%s", l.Port, insecureHost)
			}
			insecurePorts[port] = l.Port
		}
		for _, r := range l.Routes {
			if len(r.Hostnames) == 0 {
				hnr := hostnameRedirect{
					hostname: l.Hostname,
					redirect: l.ForceHTTPtoHTTPSRedirect,
				}
				portHostNameRedirect[port] = append(portHostNameRedirect[port], hnr)
				if _, ok := hostNamePortRoutes[l.Hostname]; !ok {
					hostNamePortRoutes[l.Hostname] = map[string][]model.HTTPRoute{}
				}
				hostNamePortRoutes[l.Hostname][port] = append(hostNamePortRoutes[l.Hostname][port], r)
				continue
			}
			for _, h := range r.Hostnames {
				hnr := hostnameRedirect{
					hostname: h,
					redirect: l.ForceHTTPtoHTTPSRedirect,
				}
				portHostNameRedirect[port] = append(portHostNameRedirect[port], hnr)
				if _, ok := hostNamePortRoutes[h]; !ok {
					hostNamePortRoutes[h] = map[string][]model.HTTPRoute{}
				}
				hostNamePortRoutes[h][port] = append(hostNamePortRoutes[h][port], r)
			}
		}
	}

	// Collect all port keys in a deterministic order.
	allPorts := make([]string, 0, len(portHostNameRedirect))
	for p := range portHostNameRedirect {
		allPorts = append(allPorts, p)
	}
	goslices.Sort(allPorts)

	// Also emit an empty RouteConfiguration for configured ports with no routes.
	// Preserve the legacy empty insecure configuration for HTTPS-only models.
	if !splitHTTP && len(insecurePorts) == 0 && m.IsHTTPListenerConfigured() {
		insecurePorts[insecureHost] = m.HTTP[0].Port
	}
	for port := range insecurePorts {
		if !goslices.Contains(allPorts, port) {
			allPorts = append(allPorts, port)
		}
	}
	for _, httpsPort := range httpsPortKeys(m) {
		if !goslices.Contains(allPorts, httpsPort) {
			allPorts = append(allPorts, httpsPort)
		}
	}
	goslices.SortFunc(allPorts, func(a, b string) int {
		_, aInsecure := insecurePorts[a]
		_, bInsecure := insecurePorts[b]
		if aInsecure != bInsecure {
			if aInsecure {
				return -1
			}
			return 1
		}
		return cmp.Compare(a, b)
	})

	for _, port := range allPorts {
		listenerPort, insecure := insecurePorts[port]
		if !insecure {
			listenerPort = m.HTTP[0].Port
		}
		hostNames, exists := portHostNameRedirect[port]
		if !exists {
			if insecure {
				if !m.IsHTTPListenerConfigured() {
					continue
				}
			} else if port == secureHost {
				// Legacy single-HTTPS-port mode.
				if !m.IsHTTPSListenerConfigured() {
					continue
				}
			} else {
				// per-port mode: skip if no HTTPS listener uses this port.
				if !m.IsHTTPSPortConfigured(parseUint32(port)) {
					continue
				}
			}
			if err := add(port, nil); err != nil {
				return httpRouteResources{}, err
			}
			continue
		}
		var virtualhosts []*envoy_config_route_v3.VirtualHost

		redirectedHost := map[string]struct{}{}
		// Add HTTPS redirect virtual hosts across all configured HTTPS ports.
		if insecure {
			for _, httpsPort := range httpsPortKeys(m) {
				for _, h := range slices.Unique(portHostNameRedirect[httpsPort]) {
					if h.redirect {
						if _, already := redirectedHost[h.hostname]; already {
							continue
						}
						redirectedHost[h.hostname] = struct{}{}
						vhs := i.desiredVirtualHost(hostNamePortRoutes[h.hostname][httpsPort], VirtualHostParameter{
							HostNames:                    []string{h.hostname},
							HTTPSRedirect:                true,
							ListenerPort:                 listenerPort,
							AllAuthFilters:               allAuthFilters,
							AllEndpointPickers:           allEPPs,
							StatefulSessionFilterEnabled: statefulSessionFilterEnabled,
						})
						virtualhosts = append(virtualhosts, vhs)
					}
				}
			}
		}
		for _, h := range slices.Unique(hostNames) {
			if insecure {
				if _, ok := redirectedHost[h.hostname]; ok {
					continue
				}
			}
			routes, exists := hostNamePortRoutes[h.hostname][port]
			if !exists {
				continue
			}
			vhs := i.desiredVirtualHost(routes, VirtualHostParameter{
				HostNames:                    []string{h.hostname},
				HTTPSRedirect:                false,
				ListenerPort:                 listenerPort,
				AllAuthFilters:               allAuthFilters,
				AllEndpointPickers:           allEPPs,
				StatefulSessionFilterEnabled: statefulSessionFilterEnabled,
				routeFilters:                 routeFilters,
			})
			virtualhosts = append(virtualhosts, vhs)
		}

		goslices.SortStableFunc(virtualhosts, func(a, b *envoy_config_route_v3.VirtualHost) int { return cmp.Compare(a.Name, b.Name) })
		if err := add(port, virtualhosts); err != nil {
			return httpRouteResources{}, err
		}
	}

	return res, nil
}

// httpsPortKeys returns sorted, unique port strings for all HTTPS listeners in the model.
func httpsPortKeys(m *model.Model) []string {
	if !m.NeedsPerPortListeners() {
		// No per-port splitting needed: use the legacy "secure" key for the HTTPS port.
		if m.IsHTTPSListenerConfigured() {
			return []string{secureHost}
		}
		return nil
	}
	seen := map[string]struct{}{}
	for _, l := range m.HTTP {
		if len(l.TLS) > 0 {
			seen[fmt.Sprintf("%d", l.Port)] = struct{}{}
		}
	}
	keys := make([]string, 0, len(seen))
	for k := range seen {
		keys = append(keys, k)
	}
	goslices.Sort(keys)
	return keys
}

// parseUint32 parses a base-10 uint32 string. The callers only pass strings
// produced by fmt.Sprintf("%d", l.Port) where l.Port is already a uint32, so
// parse failure is not possible in practice; zero is returned on error.
func parseUint32(s string) uint32 {
	v, _ := strconv.ParseUint(s, 10, 32)
	return uint32(v)
}
