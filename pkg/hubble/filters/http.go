// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Hubble

package filters

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	flowpb "github.com/cilium/cilium/api/v1/flow"
	v1 "github.com/cilium/cilium/pkg/hubble/api/v1"
	"github.com/cilium/cilium/pkg/monitor/api"
)

func httpMatchCompatibleEventFilter(types []*flowpb.EventTypeFilter) bool {
	if len(types) == 0 {
		return true
	}

	return slices.ContainsFunc(types, func(t *flowpb.EventTypeFilter) bool {
		return t.GetType() == api.MessageTypeAccessLog
	})
}

func filterByHTTPStatusCode(statusCodePrefixes []string) (FilterFunc, error) {
	type codeRange struct{ min, max uint32 }
	var windows []codeRange

	// parse each prefix into a codeRange for later evaluation.
	for _, s := range statusCodePrefixes {
		var min, max uint32
		switch {
		case len(s) == 2 && s[1] == '+': // e.g. "2+"
			n1, err := strconv.ParseUint(s[:1], 10, 32)
			if err != nil || n1 < 1 || n1 >= 6 {
				return nil, fmt.Errorf("invalid status code prefix: %q", s)
			}
			// "2+" means [200, 299]
			min = uint32(n1) * 100
			max = min + 99
		case len(s) == 3 && s[2] == '+': // e.g. "30+"
			n2, err := strconv.ParseUint(s[:2], 10, 32)
			if err != nil || n2 < 10 || n2 >= 60 {
				return nil, fmt.Errorf("invalid status code prefix: %q", s)
			}
			// "30+" means [300, 309]
			min = uint32(n2) * 10
			max = min + 9
		case len(s) == 3: // e.g. "404"
			n3, err := strconv.ParseUint(s, 10, 32)
			if err != nil || n3 < 100 || n3 >= 600 {
				return nil, fmt.Errorf("invalid status code prefix: %q", s)
			}
			// "404" means [404, 404]
			min = uint32(n3)
			max = min
		default:
			return nil, fmt.Errorf("invalid status code prefix: %q", s)
		}
		windows = append(windows, codeRange{min, max})
	}

	return func(ev *v1.Event) bool {
		code := ev.GetFlow().GetL7().GetHttp().GetCode()
		// shortcut path for non-http flows.
		if code == 0 {
			return false
		}

		for _, r := range windows {
			if code >= r.min && code <= r.max {
				return true
			}
		}
		return false
	}, nil
}

func filterByHTTPMethods(methods []string) FilterFunc {
	return func(ev *v1.Event) bool {
		http := ev.GetFlow().GetL7().GetHttp()

		if http == nil || http.Method == "" {
			// Not an HTTP or method is missing
			return false
		}

		return slices.ContainsFunc(methods, func(method string) bool {
			return strings.EqualFold(http.Method, method)
		})
	}
}

func filterByHTTPUrls(urlRegexps []*regexp.Regexp) FilterFunc {
	return func(ev *v1.Event) bool {
		http := ev.GetFlow().GetL7().GetHttp()

		if http == nil || http.Url == "" {
			return false
		}

		return slices.ContainsFunc(urlRegexps, func(urlRegexp *regexp.Regexp) bool {
			return urlRegexp.MatchString(http.Url)
		})
	}
}

// httpURLLength and httpPathLength are the lengths of a flow's HTTP URL and of
// its path the costs of the HTTP URL and path filters assume. A regular
// expression's cost grows with the input it matches, and the request cannot
// bound the URL, which any HTTP client sets: a typical API URL has 50 to 150
// characters with its query, so assume a few times that, and half of it for
// the path.
const (
	httpURLLength  = 512
	httpPathLength = 256
)

// httpURLParseCost is the cost of parsing the flow's URL, which the HTTP path
// filter does on each evaluation to match its path. A URL of httpURLLength
// characters with escapes takes about 200 units: BenchmarkParseRequestURI
// measures it.
const httpURLParseCost Cost = 300

// httpHeaderCount is the number of headers the cost of the HTTP header
// filter assumes a flow has. The filter compares each entry with each header
// of the flow, and the request cannot bound their number: assume twice the 10
// headers of a typical request, so that only flows with unusually many
// headers cost more than charged.
const httpHeaderCount = 20

func filterByHTTPHeaders(headers []*flowpb.HTTPHeader) FilterFunc {
	return func(ev *v1.Event) bool {
		http := ev.GetFlow().GetL7().GetHttp()

		if http == nil || http.GetHeaders() == nil {
			// Not an HTTP or headers are missing
			return false
		}

		for _, httpHeader := range http.GetHeaders() {
			if slices.ContainsFunc(headers, func(header *flowpb.HTTPHeader) bool {
				return header.Key == httpHeader.Key && header.Value == httpHeader.Value
			}) {
				return true
			}
		}

		return false
	}
}

func filterByHTTPPaths(pathRegexps []*regexp.Regexp) FilterFunc {
	return func(ev *v1.Event) bool {
		http := ev.GetFlow().GetL7().GetHttp()

		if http == nil || http.Url == "" {
			return false
		}

		uri, err := url.ParseRequestURI(http.Url)
		if err != nil {
			// Silently drop all invalid URIs as there is nothing else we can
			// do.
			return false
		}
		return slices.ContainsFunc(pathRegexps, func(pathRegexp *regexp.Regexp) bool {
			return pathRegexp.MatchString(uri.Path)
		})
	}
}

// HTTPFilter implements filtering based on HTTP metadata
type HTTPFilter struct{}

// OnBuildFilter builds a HTTP filter
func (h *HTTPFilter) OnBuildFilter(ctx context.Context, ff *flowpb.FlowFilter, b *Budget) ([]FilterFunc, error) {
	var fs []FilterFunc

	if codes := ff.GetHttpStatusCode(); codes != nil {
		if !httpMatchCompatibleEventFilter(ff.GetEventType()) {
			return nil, errors.New("filtering by http status code requires " +
				"the event type filter to only match 'l7' events")
		}

		if err := b.Charge(CheapCost(len(codes))); err != nil {
			return nil, err
		}
		hsf, err := filterByHTTPStatusCode(codes)
		if err != nil {
			return nil, fmt.Errorf("invalid http status code filter: %w", err)
		}
		fs = append(fs, hsf)
	}

	if methods := ff.GetHttpMethod(); methods != nil {
		if !httpMatchCompatibleEventFilter(ff.GetEventType()) {
			return nil, errors.New("filtering by http method requires " +
				"the event type filter to only match 'l7' events")
		}

		if err := b.Charge(CheapCost(len(methods))); err != nil {
			return nil, err
		}
		fs = append(fs, filterByHTTPMethods(methods))
	}

	if paths := ff.GetHttpPath(); paths != nil {
		if !httpMatchCompatibleEventFilter(ff.GetEventType()) {
			return nil, errors.New("filtering by http path requires " +
				"the event type filter to only match 'l7' events")
		}

		// The filter parses the URL once, then matches each regular
		// expression against its path.
		if err := b.Charge(httpURLParseCost); err != nil {
			return nil, err
		}
		if err := chargeRegexps(b, paths, httpPathLength); err != nil {
			return nil, err
		}
		pathRegexps, err := compileRegexps(paths)
		if err != nil {
			return nil, fmt.Errorf("invalid http path filter: %w", err)
		}
		fs = append(fs, filterByHTTPPaths(pathRegexps))
	}

	if urls := ff.GetHttpUrl(); urls != nil {
		if !httpMatchCompatibleEventFilter(ff.GetEventType()) {
			return nil, errors.New("filtering by http url requires " +
				"the event type filter to only match 'l7' events")
		}

		if err := chargeRegexps(b, urls, httpURLLength); err != nil {
			return nil, err
		}
		urlRegexps, err := compileRegexps(urls)
		if err != nil {
			return nil, fmt.Errorf("invalid http url filter: %w", err)
		}
		fs = append(fs, filterByHTTPUrls(urlRegexps))
	}

	if headers := ff.GetHttpHeader(); headers != nil {
		if !httpMatchCompatibleEventFilter(ff.GetEventType()) {
			return nil, errors.New("filtering by http headers requires " +
				"the event type filter to only match 'l7' events")
		}

		// Comparing an entry with a header of the flow is cheap, and the
		// filter compares each entry with each header.
		if err := b.Charge(CheapCost(len(headers) * httpHeaderCount)); err != nil {
			return nil, err
		}
		fs = append(fs, filterByHTTPHeaders(headers))
	}

	return fs, nil
}
