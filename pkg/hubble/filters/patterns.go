// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Hubble

package filters

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

var (
	// fqdnRegexpStr matches an FQDN, inluding underscores.
	// FIXME this should not match components that begin or end with hyphens, e.g. -foo-
	fqdnRegexpStr = `(?:[-0-9_a-z]+(?:\.[-0-9_a-z]+)*)`
	_             = regexp.MustCompile(fqdnRegexpStr) // compile regexp to ensure that it is valid

	errEmptyPattern                  = errors.New("empty pattern")
	errMultipleTrailingDotsInPattern = errors.New("multiple trailing dots in pattern")
	errTooManySlashesInPattern       = errors.New("too many slashes in pattern")
)

// canonicalizeFQDNPattern canonicalizes fqdnPattern by trimming space, trimming
// up to one trailing dot, and converting it to lowercase.
func canonicalizeFQDNPattern(fqdnPattern string) string {
	fqdnPattern = strings.TrimSpace(fqdnPattern)
	fqdnPattern = strings.TrimSuffix(fqdnPattern, ".")
	fqdnPattern = strings.ToLower(fqdnPattern)
	return fqdnPattern
}

// validateFQDNPattern returns an error if the canonicalized fqdnPattern is
// empty, ends with a dot, or has a rune other than a dot, a '*', a digit, a
// lowercase letter, '-' or '_'.
func validateFQDNPattern(fqdnPattern string) error {
	switch {
	case fqdnPattern == "":
		return errEmptyPattern
	case strings.HasSuffix(fqdnPattern, "."):
		return errMultipleTrailingDotsInPattern
	}
	for _, r := range fqdnPattern {
		switch {
		case r == '.', r == '*', r == '-', r == '_':
		case '0' <= r && r <= '9':
		case 'a' <= r && r <= 'z':
		default:
			return fmt.Errorf("%q: invalid rune in pattern", r)
		}
	}
	return nil
}

// appendFQDNPatternRegexp appends the regular expression equivalent to
// fqdnPattern to sb. Node name patterns compile their elements with it, as
// they are matched with a regular expression. FQDN patterns are matched by
// wildcardPattern instead, which the tests check against this translation.
func appendFQDNPatternRegexp(sb *strings.Builder, fqdnPattern string) error {
	fqdnPattern = canonicalizeFQDNPattern(fqdnPattern)
	if err := validateFQDNPattern(fqdnPattern); err != nil {
		return err
	}
	for _, r := range fqdnPattern {
		switch r {
		case '.':
			sb.WriteString(`\.`)
		case '*':
			sb.WriteString(`[-.0-9a-z]*`)
		default:
			sb.WriteRune(r)
		}
	}
	return nil
}

// wildcardPattern is a wildcard FQDN pattern, split at each '*' into its
// literal segments. A name matches if it is the segments in order, separated
// by runs of the characters a '*' matches. Only the first and last segments
// may be empty.
type wildcardPattern []string

// parseFQDNPattern canonicalizes and validates pattern, and splits it at each
// '*'.
func parseFQDNPattern(pattern string) (wildcardPattern, error) {
	pattern = canonicalizeFQDNPattern(pattern)
	if err := validateFQDNPattern(pattern); err != nil {
		return nil, err
	}
	// Consecutive '*' match the same runs as a single one, but each would
	// leave an empty middle segment that matching checks on every name, at a
	// cost the pattern's charge doesn't count.
	for strings.Contains(pattern, "**") {
		pattern = strings.ReplaceAll(pattern, "**", "*")
	}
	return strings.Split(pattern, "*"), nil
}

// matches returns whether name matches the pattern: whether name is the
// pattern's segments in order, with only characters a '*' matches between
// them. The comments follow the pattern api-*.eu-*.example.com, whose
// segments are "api-", ".eu-" and ".example.com", and the name
// api-v2.eu-west-1.example.com.
func (p wildcardPattern) matches(name string) bool {
	// Without a '*', the pattern is a single segment: the whole name.
	if len(p) == 1 {
		return name == p[0]
	}

	// The name starts with the first segment and ends with the last one, which
	// must not overlap: api-*.eu-*.example.com starts with "api-" and ends
	// with ".example.com".
	first, last := p[0], p[len(p)-1]
	if len(name) < len(first)+len(last) || !strings.HasPrefix(name, first) || !strings.HasSuffix(name, last) {
		return false
	}

	// Between them, find each middle segment in order, each one preceded by
	// a run of characters a '*' matches. Take the leftmost occurrence of each
	// segment: a later one would only lengthen the run before it. Between
	// "api-" and ".example.com" is "v2.eu-west-1": the middle segment ".eu-"
	// is found after the run "v2", which leaves "west-1".
	between := name[len(first) : len(name)-len(last)]
	middle := p[1 : len(p)-1]
	for _, segment := range middle {
		run, after, found := strings.Cut(between, segment)
		if !found || !isWildcardRun(run) {
			return false
		}
		between = after
	}

	// What remains is the run before the last segment: "west-1", which the
	// second '*' matches.
	return isWildcardRun(between)
}

// isWildcardRun returns whether s only has the characters a '*' matches: a
// dot, a digit, a lowercase letter or '-'.
func isWildcardRun(s string) bool {
	for i := range len(s) {
		c := s[i]
		if c != '.' && c != '-' && (c < '0' || c > '9') && (c < 'a' || c > 'z') {
			return false
		}
	}
	return true
}

// wildcardPatterns are the wildcard FQDN patterns of a filter: a name matches
// if it matches one of them.
type wildcardPatterns []wildcardPattern

// matches returns whether name matches one of the patterns.
func (ps wildcardPatterns) matches(name string) bool {
	return slices.ContainsFunc(ps, func(p wildcardPattern) bool {
		return p.matches(name)
	})
}

// appendNodeNamePatternRegexp appends the regular expression equivalent to
// nodeNamePattern to sb. The returned regular expression matches node names
// that include a cluster name.
//
// Node name patterns consist of a cluster pattern element and a node pattern
// element separated by a forward slash. Each element is an FQDN pattern, with
// an empty pattern matching everything. If there is no forward slash then the
// pattern is treated as a node pattern and matches all clusters.
func appendNodeNamePatternRegexp(sb *strings.Builder, nodeNamePattern string) error {
	if nodeNamePattern == "" {
		return errEmptyPattern
	}
	clusterPattern := ""
	nodePattern := ""
	elems := strings.Split(nodeNamePattern, "/")
	switch len(elems) {
	case 1:
		nodePattern = elems[0]
	case 2:
		clusterPattern = elems[0]
		nodePattern = elems[1]
	default:
		return errTooManySlashesInPattern
	}

	if clusterPattern == "" {
		sb.WriteString(fqdnRegexpStr)
	} else if err := appendFQDNPatternRegexp(sb, clusterPattern); err != nil {
		return err
	}
	sb.WriteByte('/')
	if nodePattern == "" {
		sb.WriteString(fqdnRegexpStr)
	} else if err := appendFQDNPatternRegexp(sb, nodePattern); err != nil {
		return err
	}
	return nil
}

// compileRegexps compiles each of the regular expressions in patterns. Its
// error names the pattern that failed to compile.
func compileRegexps(patterns []string) ([]*regexp.Regexp, error) {
	regexps := make([]*regexp.Regexp, 0, len(patterns))
	for _, pattern := range patterns {
		re, err := regexp.Compile(pattern)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", pattern, err)
		}
		regexps = append(regexps, re)
	}
	return regexps, nil
}

// parseFQDNPatterns parses each of the wildcard FQDN patterns in
// patterns. The FQDN filters match them directly rather than through a
// regular expression, as the DNS query and HTTP filters do: those match one
// value of a flow, while a flow can carry many DNS names for each endpoint,
// each of which the FQDN filters match against every pattern.
func parseFQDNPatterns(patterns []string) (wildcardPatterns, error) {
	compiled := make(wildcardPatterns, 0, len(patterns))
	for _, pattern := range patterns {
		p, err := parseFQDNPattern(pattern)
		if err != nil {
			return nil, err
		}
		compiled = append(compiled, p)
	}
	return compiled, nil
}

// compileNodeNamePattern returns a regular expression equivalent to the node
// name patterns in nodeNamePatterns.
func compileNodeNamePattern(nodeNamePatterns []string) (*regexp.Regexp, error) {
	sb := strings.Builder{}
	sb.WriteString(`\A(?:`)
	for i, nodeNamePattern := range nodeNamePatterns {
		if i > 0 {
			sb.WriteByte('|')
		}
		if err := appendNodeNamePatternRegexp(&sb, nodeNamePattern); err != nil {
			return nil, err
		}
	}
	sb.WriteString(`)\z`)
	return regexp.Compile(sb.String())
}
