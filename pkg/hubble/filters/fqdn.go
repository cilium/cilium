// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Hubble

package filters

import (
	"context"
	"fmt"
	"regexp"
	"slices"

	flowpb "github.com/cilium/cilium/api/v1/flow"
	v1 "github.com/cilium/cilium/pkg/hubble/api/v1"
)

func sourceFQDN(ev *v1.Event) []string {
	return ev.GetFlow().GetSourceNames()
}

func destinationFQDN(ev *v1.Event) []string {
	return ev.GetFlow().GetDestinationNames()
}

// filterByFQDNs returns a FilterFunc that filters a flow by its DNS names, as
// returned by getFQDNs. The filter function returns true if and only if one of
// the names matches one of patterns.
func filterByFQDNs(patterns wildcardPatterns, getFQDNs func(*v1.Event) []string) FilterFunc {
	return func(ev *v1.Event) bool {
		return slices.ContainsFunc(getFQDNs(ev), patterns.matches)
	}
}

// filterByDNSQueries returns a FilterFunc that filters a flow by L7.DNS.query field.
// The filter function returns true if and only if the DNS query field matches any of
// the regular expressions.
func filterByDNSQueries(queries []*regexp.Regexp) FilterFunc {
	return func(ev *v1.Event) bool {
		dns := ev.GetFlow().GetL7().GetDns()
		if dns == nil {
			return false
		}
		return slices.ContainsFunc(queries, func(query *regexp.Regexp) bool {
			return query.MatchString(dns.Query)
		})
	}
}

// FQDNFilter implements filtering based on FQDN information
type FQDNFilter struct{}

// OnBuildFilter builds a FQDN filter
func (f *FQDNFilter) OnBuildFilter(ctx context.Context, ff *flowpb.FlowFilter, _ *Budget) ([]FilterFunc, error) {
	var fs []FilterFunc

	if patterns := ff.GetSourceFqdn(); patterns != nil {
		compiled, err := parseFQDNPatterns(patterns)
		if err != nil {
			return nil, err
		}
		fs = append(fs, filterByFQDNs(compiled, sourceFQDN))
	}

	if patterns := ff.GetDestinationFqdn(); patterns != nil {
		compiled, err := parseFQDNPatterns(patterns)
		if err != nil {
			return nil, err
		}
		fs = append(fs, filterByFQDNs(compiled, destinationFQDN))
	}

	if queryPatterns := ff.GetDnsQuery(); queryPatterns != nil {
		queries, err := compileRegexps(queryPatterns)
		if err != nil {
			return nil, fmt.Errorf("invalid DNS query filter: %w", err)
		}
		fs = append(fs, filterByDNSQueries(queries))
	}

	return fs, nil
}
