// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Hubble

package filters

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	flowpb "github.com/cilium/cilium/api/v1/flow"
	v1 "github.com/cilium/cilium/pkg/hubble/api/v1"
)

func sourceIP(ev *v1.Event) string {
	return ev.GetFlow().GetIP().GetSource()
}

func destinationIP(ev *v1.Event) string {
	return ev.GetFlow().GetIP().GetDestination()
}

func sourceIPXlated(ev *v1.Event) string {
	return ev.GetFlow().GetIP().GetSourceXlated()
}

// flowIPParseCost is the cost of parsing the flow's address, which the IP
// filter does on each evaluation when one of its entries is a prefix. An IPv6
// address with eight groups of four digits, the longest to parse, takes about
// 10 units: charge half as much again, as that ratio varies between machines.
const flowIPParseCost Cost = 15

// filterByIPs returns a filter matching the flows whose address, as returned
// by getIP, is one of ips or in one of its prefixes. It charges b for the
// filter before building it.
func filterByIPs(ips []string, getIP func(*v1.Event) string, b *Budget) (FilterFunc, error) {
	// IP filter can either be an exact match (e.g. "1.1.1.1") or a CIDR range
	// (e.g. "1.1.1.0/24"). Put them into 2 separate lists here.
	var addresses []string
	var prefixes []netip.Prefix
	for _, ip := range ips {
		if strings.Contains(ip, "/") {
			prefix, err := netip.ParsePrefix(ip)
			if err != nil {
				return nil, fmt.Errorf("invalid IP prefix %q in filter: %w", ip, err)
			}
			prefixes = append(prefixes, prefix)
		} else {
			_, err := netip.ParseAddr(ip)
			if err != nil {
				return nil, fmt.Errorf("invalid IP address %q in filter: %w", ip, err)
			}
			addresses = append(addresses, ip)
		}
	}

	// CheapCost charges each entry, prefixes included, as each is cheap to
	// compare. Addresses are compared with the flow's address as strings,
	// but prefixes need it as a netip.Addr, which the filter parses once per
	// evaluation: charge that parse once, on top of the entries.
	cost := CheapCost(len(ips))
	if len(prefixes) > 0 {
		cost += flowIPParseCost
	}
	if err := b.Charge(cost); err != nil {
		return nil, err
	}

	return func(ev *v1.Event) bool {
		eventIP := getIP(ev)
		if eventIP == "" {
			return false
		}

		if slices.Contains(addresses, eventIP) {
			return true
		}

		if len(prefixes) > 0 {
			addr, err := netip.ParseAddr(eventIP)
			if err != nil {
				return false
			}
			return slices.ContainsFunc(prefixes, func(prefix netip.Prefix) bool {
				return prefix.Contains(addr)
			})
		}

		return false
	}, nil
}

// IPFilter implements IP addressing filtering for the source and destination
// address
type IPFilter struct{}

// OnBuildFilter builds an IP address filter
func (f *IPFilter) OnBuildFilter(ctx context.Context, ff *flowpb.FlowFilter, b *Budget) ([]FilterFunc, error) {
	var fs []FilterFunc

	if ff.GetSourceIp() != nil {
		ipf, err := filterByIPs(ff.GetSourceIp(), sourceIP, b)
		if err != nil {
			return nil, err
		}
		fs = append(fs, ipf)
	}

	if ff.GetDestinationIp() != nil {
		ipf, err := filterByIPs(ff.GetDestinationIp(), destinationIP, b)
		if err != nil {
			return nil, err
		}
		fs = append(fs, ipf)
	}

	if ff.GetSourceIpXlated() != nil {
		ipf, err := filterByIPs(ff.GetSourceIpXlated(), sourceIPXlated, b)
		if err != nil {
			return nil, err
		}
		fs = append(fs, ipf)
	}

	return fs, nil
}

func filterByIPVersion(ipver []flowpb.IPVersion) FilterFunc {
	return func(ev *v1.Event) bool {
		flow := ev.GetFlow()
		if flow == nil {
			return false
		}
		return slices.Contains(ipver, flow.GetIP().GetIpVersion())
	}
}

// IPVersionFilter implements IP version based filtering
type IPVersionFilter struct{}

// OnBuildFilter builds an IP version filter
func (f *IPVersionFilter) OnBuildFilter(ctx context.Context, ff *flowpb.FlowFilter, b *Budget) ([]FilterFunc, error) {
	var fs []FilterFunc

	if ipv := ff.GetIpVersion(); ipv != nil {
		if err := b.Charge(CheapCost(len(ipv))); err != nil {
			return nil, err
		}
		fs = append(fs, filterByIPVersion(ipv))
	}

	return fs, nil
}
