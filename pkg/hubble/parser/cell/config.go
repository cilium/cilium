// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Hubble

package cell

import (
	"fmt"
	"log/slog"
	"slices"
	"strings"

	"github.com/spf13/pflag"
)

const (
	flowLookupPolicyCorrelation  = "policy-correlation"
	flowLookupEndpointNodeLabels = "endpoint-node-labels"
)

var validFlowLookups = []string{
	flowLookupPolicyCorrelation,
	flowLookupEndpointNodeLabels,
}

type config struct {
	// SkipUnknownCGroupIDs specifies if events with unknown cgroup ids should
	// be skipped.
	SkipUnknownCGroupIDs bool `mapstructure:"hubble-skip-unknown-cgroup-ids"`

	// FlowLookups controls which optional flow enrichment lookups are enabled.
	FlowLookups []string `mapstructure:"hubble-flow-lookups"`

	// EnableNetworkPolicyCorrelation controls whether to enable network policy
	// correlation of Hubble flows. Deprecated in favor of FlowLookups.
	EnableNetworkPolicyCorrelation bool `mapstructure:"hubble-network-policy-correlation-enabled"`

	// EnableRedact controls if sensitive information will be redacted from L7
	// flows.
	EnableRedact bool `mapstructure:"hubble-redact-enabled"`
	// RedactHttpURLQuery controls if the URL query will be redacted from flows.
	RedactHttpURLQuery bool `mapstructure:"hubble-redact-http-urlquery"`
	// RedactHttpUserInfo controls if the user info will be redacted from flows.
	RedactHttpUserInfo bool `mapstructure:"hubble-redact-http-userinfo"`
	// RedactHttpHeadersAllow controls which http headers will not be redacted
	// from flows.
	RedactHttpHeadersAllow []string `mapstructure:"hubble-redact-http-headers-allow"`
	// RedactHttpHeadersDeny controls which http headers will be redacted from
	// flows.
	RedactHttpHeadersDeny []string `mapstructure:"hubble-redact-http-headers-deny"`
}

var defaultConfig = config{
	SkipUnknownCGroupIDs: true,
	FlowLookups: []string{
		flowLookupPolicyCorrelation,
		flowLookupEndpointNodeLabels,
	},
	EnableNetworkPolicyCorrelation: true,
	EnableRedact:                   false,
	RedactHttpURLQuery:             false,
	RedactHttpUserInfo:             true,
	RedactHttpHeadersAllow:         []string{},
	RedactHttpHeadersDeny:          []string{},
}

func (cfg config) validate() error {
	if len(cfg.RedactHttpHeadersAllow) > 0 && len(cfg.RedactHttpHeadersDeny) > 0 {
		return fmt.Errorf("Only one of --hubble-redact-http-headers-allow and --hubble-redact-http-headers-deny can be specified, not both")
	}
	for _, raw := range cfg.FlowLookups {
		lookup := strings.TrimSpace(raw)
		if !slices.Contains(validFlowLookups, lookup) {
			return fmt.Errorf(
				"unknown hubble flow lookup %q; valid values are: %s",
				lookup,
				strings.Join(validFlowLookups, ", "),
			)
		}
	}
	return nil
}

func (cfg config) hasFlowLookup(name string) bool {
	for _, raw := range cfg.FlowLookups {
		if strings.TrimSpace(raw) == name {
			return true
		}
	}
	return false
}

func (cfg config) networkPolicyCorrelationEnabled() bool {
	return cfg.hasFlowLookup(flowLookupPolicyCorrelation)
}

func (cfg config) endpointNodeLabelsEnabled() bool {
	return cfg.hasFlowLookup(flowLookupEndpointNodeLabels)
}

// applyDeprecatedNetworkPolicyCorrelation applies the deprecated
// --hubble-network-policy-correlation-enabled flag to FlowLookups for backward
// compatibility. Setting it to false disables policy-correlation even when
// --hubble-flow-lookups is left at its default.
//
// TODO(v1.23): Remove this function, its call site in cell.go, and the
// EnableNetworkPolicyCorrelation config field/flag.
func (cfg *config) applyDeprecatedNetworkPolicyCorrelation(log *slog.Logger) {
	if cfg.EnableNetworkPolicyCorrelation {
		return
	}
	log.Warn(
		"Flag --hubble-network-policy-correlation-enabled is deprecated and will be removed in v1.23; use --hubble-flow-lookups instead",
	)
	cfg.FlowLookups = slices.DeleteFunc(slices.Clone(cfg.FlowLookups), func(raw string) bool {
		return strings.TrimSpace(raw) == flowLookupPolicyCorrelation
	})
}

func (def config) Flags(flags *pflag.FlagSet) {
	flags.Bool("hubble-skip-unknown-cgroup-ids", def.SkipUnknownCGroupIDs, "Skip Hubble events with unknown cgroup ids")
	// Hubble field redaction configuration
	flags.Bool("hubble-redact-enabled", def.EnableRedact, "Hubble redact sensitive information from flows")
	flags.Bool("hubble-redact-http-urlquery", def.RedactHttpURLQuery, "Hubble redact http URL query from flows")
	flags.Bool("hubble-redact-http-userinfo", def.RedactHttpUserInfo, "Hubble redact http user info from flows")
	flags.StringSlice("hubble-redact-http-headers-allow", def.RedactHttpHeadersAllow, "HTTP headers to keep visible in flows")
	flags.StringSlice("hubble-redact-http-headers-deny", def.RedactHttpHeadersDeny, "HTTP headers to redact from flows")
	flags.StringSlice(
		"hubble-flow-lookups",
		def.FlowLookups,
		fmt.Sprintf(
			"Optional flow enrichment lookups to enable: [%s]. Pass an empty value to disable all optional lookups.",
			strings.Join(validFlowLookups, ", "),
		),
	)
	flags.Bool("hubble-network-policy-correlation-enabled", def.EnableNetworkPolicyCorrelation, "Enable network policy correlation of Hubble flows")
	flags.MarkDeprecated("hubble-network-policy-correlation-enabled", "Use --hubble-flow-lookups instead. Will be removed in v1.23.")
}
