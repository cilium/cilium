// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Hubble

package filters

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/cilium/hive/cell"
	"github.com/spf13/pflag"
)

// Cell provides the CostLimits of the flow filters of every Use that a
// component declares with ProvideUse, from the hubble-filters-cost-limits
// flag.
var Cell = cell.Module(
	"hubble-filters",
	"Hubble flow filters",

	cell.Config(defaultConfig),
	cell.Provide(newCostLimits),
)

// Use is what a component builds flow filters for, such as the flows a client
// requests through Hubble's gRPC API. Each Use has its own cost limit, set by
// the hubble-filters-cost-limits flag.
type Use string

const (
	// GRPC is the use of flow filters of the requests to Hubble's gRPC API,
	// through either of its listeners: the TCP one, which Hubble Relay
	// queries, and the local unix domain socket, which the Hubble CLI uses
	// from within the cilium pod.
	GRPC Use = "grpc"
	// Export is the use of flow filters of the flow exporters.
	Export Use = "export"
	// Metrics is the use of flow filters of the flow metrics.
	Metrics Use = "metrics"
)

// defaultCostLimits are the cost limits of the uses that the
// hubble-filters-cost-limits flag doesn't set. Only GRPC has one, as any
// client of Hubble's gRPC API sends its own flow filters. Export and Metrics
// have none: the operator defines their filters in the agent's
// configuration, so a limit would only reject configurations that work
// today.
//
// GRPC's limit lets a request cost, against a flow, about as much as
// evaluating 25000 verdict filters with one entry. It fits for example about
// 250 endpoint label selectors or wildcard FQDN patterns, 140 node label
// selectors, eight to ten HTTP path or DNS query regular expressions, three
// HTTP URL ones, or eight CEL expressions with a comprehension, four if they
// match on both endpoints. It rejects CEL expressions with nested
// comprehensions.
var defaultCostLimits = map[Use]Cost{
	GRPC: 25000,
}

// UseOut declares a Use to Cell, which accepts only the keys of the
// hubble-filters-cost-limits flag that a component declares.
type UseOut struct {
	cell.Out

	Use Use `group:"hubble-filters-uses"`
}

// ProvideUse returns a constructor for cell.Provide that declares use to Cell.
// Provide it from the component's cell, whether the component is enabled or
// not, so that the limit of its use is accepted in every configuration.
func ProvideUse(use Use) func() UseOut {
	return func() UseOut {
		return UseOut{Use: use}
	}
}

type config struct {
	// CostLimits is the cost limit of the flow filters of each use, 0 for no
	// limit.
	CostLimits map[string]string `mapstructure:"hubble-filters-cost-limits"`
}

var defaultConfig = config{
	CostLimits: map[string]string{},
}

func (def config) Flags(flags *pflag.FlagSet) {
	flags.StringToString("hubble-filters-cost-limits", def.CostLimits,
		fmt.Sprintf("Cost limit of the flow filters of each use, 0 for no limit, for example grpc=50000,export=50000. "+
			"By default, only grpc has a limit, %d.", defaultCostLimits[GRPC]))
}

// CostLimits are the cost limits of the flow filters of each Use.
type CostLimits struct {
	limits map[Use]Cost
}

// Limit returns the cost limit of the flow filters of use, NoLimit if it has
// none.
func (l CostLimits) Limit(use Use) Cost {
	if limit, ok := l.limits[use]; ok {
		return limit
	}
	return NoLimit
}

type costLimitsParams struct {
	cell.In

	Config config
	Uses   []Use `group:"hubble-filters-uses"`
}

func newCostLimits(params costLimitsParams) (CostLimits, error) {
	return parseCostLimits(params.Config.CostLimits, params.Uses)
}

// parseCostLimits returns the cost limits of uses, from the values of the
// hubble-filters-cost-limits flag, and defaultCostLimits for the uses it
// doesn't set. It rejects a key that isn't one of uses, and a value that
// isn't a non-negative integer.
func parseCostLimits(values map[string]string, uses []Use) (CostLimits, error) {
	limits := make(map[Use]Cost, len(uses))
	for _, use := range uses {
		if limit, ok := defaultCostLimits[use]; ok {
			limits[use] = limit
		}
	}
	for key, value := range values {
		if !slices.Contains(uses, Use(key)) {
			var known []string
			for _, use := range uses {
				known = append(known, string(use))
			}
			slices.Sort(known)
			return CostLimits{}, fmt.Errorf("hubble-filters-cost-limits: unknown use %q, must be one of %s",
				key, strings.Join(known, ", "))
		}
		limit, err := strconv.ParseUint(value, 10, 0)
		if err != nil {
			return CostLimits{}, fmt.Errorf("hubble-filters-cost-limits: invalid limit %q for %q: %w", value, key, err)
		}
		// A limit of 0 means none.
		if limit == 0 {
			limits[Use(key)] = NoLimit
		} else {
			limits[Use(key)] = Cost(limit)
		}
	}
	return CostLimits{limits: limits}, nil
}
