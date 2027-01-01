package translation

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"

	"github.com/cilium/cilium/operator/pkg/model"
)

func addHTTPFilterLocalResponses(
	host *routev3.VirtualHost, filters map[string]struct{}, definitions HTTPFilterDefinitions,
) error {
	var responses []*routev3.Route
	paths := make(map[string]struct{})
	for _, name := range slices.Sorted(maps.Keys(filters)) {
		response := definitions[name].LocalResponse
		if response == nil {
			continue
		}
		if !strings.HasPrefix(response.Path, "/") ||
			response.Response.StatusCode < 100 || response.Response.StatusCode > 599 {
			return fmt.Errorf("invalid local response for HTTP filter %q", name)
		}
		if _, exists := paths[response.Path]; exists || slices.ContainsFunc(host.Routes, func(route *routev3.Route) bool {
			return route.GetMatch().GetPath() == response.Path
		}) {
			return fmt.Errorf("HTTP filter %q local response path %q conflicts with an existing route", name, response.Path)
		}
		paths[response.Path] = struct{}{}
		responses = append(responses, envoyHTTPRouteDirectResponse(model.HTTPRoute{
			PathMatch:      model.StringMatch{Exact: response.Path},
			DirectResponse: &response.Response,
		}, nil, false, nil, nil, false))
	}
	if len(responses) != 0 {
		host.Routes = append(responses, host.Routes...)
	}
	return nil
}
