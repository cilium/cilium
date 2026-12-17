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

// wildcardCharsPerUnit is the number of characters of a name a wildcard
// pattern checks for one Cost unit. Its worst case, a middle segment found at
// the end of the name after a run checked to its start, takes about 0.23
// units per character: BenchmarkWildcardPatterns measures it.
const wildcardCharsPerUnit = 4

// cost returns the cost of matching a name of nameLength characters against
// every pattern, as each may check the whole name.
func (ps wildcardPatterns) cost(nameLength int) Cost {
	perPattern := (nameLength + wildcardCharsPerUnit - 1) / wildcardCharsPerUnit
	return Cost(len(ps)) * Cost(perPattern)
}

// matches returns whether name matches one of the patterns.
func (ps wildcardPatterns) matches(name string) bool {
	return slices.ContainsFunc(ps, func(p wildcardPattern) bool {
		return p.matches(name)
	})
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

// isFQDN returns whether name is labels of digits, lowercase letters, '-' and
// '_', separated by dots, as an empty element of a node name pattern matches.
// FIXME this should not match labels that begin or end with hyphens, e.g. -foo-
func isFQDN(name string) bool {
	for label := range strings.SplitSeq(name, ".") {
		if label == "" || !isFQDNLabel(label) {
			return false
		}
	}
	return true
}

// isFQDNLabel returns whether label only has digits, lowercase letters, '-'
// and '_'.
func isFQDNLabel(label string) bool {
	for i := range len(label) {
		c := label[i]
		if c != '-' && c != '_' && (c < '0' || c > '9') && (c < 'a' || c > 'z') {
			return false
		}
	}
	return true
}

// nodeNamePattern is a node name pattern: a cluster element and a node
// element, which match a node name with its cluster name, cluster/node. Each
// element is a wildcard FQDN pattern, or any FQDN when that side of the
// pattern's '/' is empty.
type nodeNamePattern struct {
	cluster, node nodeNameElement
}

// nodeNameElement is the cluster or node element of a nodeNamePattern.
type nodeNameElement struct {
	// anyFQDN is whether the element matches any FQDN.
	anyFQDN bool
	// pattern is the wildcard FQDN pattern the element matches, unless
	// anyFQDN.
	pattern wildcardPattern
}

// parseNodeNameElement returns the element of a node name pattern
// written as element.
func parseNodeNameElement(element string) (nodeNameElement, error) {
	if element == "" {
		return nodeNameElement{anyFQDN: true}, nil
	}
	pattern, err := parseFQDNPattern(element)
	if err != nil {
		return nodeNameElement{}, err
	}
	return nodeNameElement{pattern: pattern}, nil
}

// matches returns whether name matches the element.
func (e nodeNameElement) matches(name string) bool {
	if e.anyFQDN {
		return isFQDN(name)
	}
	return e.pattern.matches(name)
}

// parseNodeNamePattern parses a node name pattern. It consists of a cluster
// element and a node element separated by a forward slash. Each element is an
// FQDN pattern, with an empty element matching any FQDN. If there is no
// forward slash then the pattern is a node element and matches all clusters.
func parseNodeNamePattern(pattern string) (nodeNamePattern, error) {
	if pattern == "" {
		return nodeNamePattern{}, errEmptyPattern
	}
	clusterElement, nodeElement := "", ""
	elements := strings.Split(pattern, "/")
	switch len(elements) {
	case 1:
		nodeElement = elements[0]
	case 2:
		clusterElement, nodeElement = elements[0], elements[1]
	default:
		return nodeNamePattern{}, errTooManySlashesInPattern
	}

	cluster, err := parseNodeNameElement(clusterElement)
	if err != nil {
		return nodeNamePattern{}, err
	}
	node, err := parseNodeNameElement(nodeElement)
	if err != nil {
		return nodeNamePattern{}, err
	}
	return nodeNamePattern{cluster: cluster, node: node}, nil
}

// matches returns whether a node name with its cluster name, cluster/node,
// matches the pattern. Neither element matches a '/', so a name with more
// than one doesn't match.
func (p nodeNamePattern) matches(clusterAndNode string) bool {
	cluster, node, found := strings.Cut(clusterAndNode, "/")
	return found && p.cluster.matches(cluster) && p.node.matches(node)
}

// nodeNamePatterns are the node name patterns of a filter: a node name
// matches if it matches one of them.
type nodeNamePatterns []nodeNamePattern

// cost returns the cost of matching a node name with its cluster name of
// nameLength characters against every pattern. Each pattern checks at most
// each character of the name, as a wildcard pattern does, or as isFQDN does
// for an empty element.
func (ps nodeNamePatterns) cost(nameLength int) Cost {
	perPattern := (nameLength + wildcardCharsPerUnit - 1) / wildcardCharsPerUnit
	return Cost(len(ps)) * Cost(perPattern)
}

// matches returns whether a node name with its cluster name, cluster/node,
// matches one of the patterns.
func (ps nodeNamePatterns) matches(clusterAndNode string) bool {
	return slices.ContainsFunc(ps, func(p nodeNamePattern) bool {
		return p.matches(clusterAndNode)
	})
}

// parseNodeNamePatterns parses each of the node name patterns in patterns.
// They share the grammar of the FQDN patterns, which wildcardPattern matches
// without a regular expression, so the node name filter matches them the same
// way.
func parseNodeNamePatterns(patterns []string) (nodeNamePatterns, error) {
	compiled := make(nodeNamePatterns, 0, len(patterns))
	for _, pattern := range patterns {
		p, err := parseNodeNamePattern(pattern)
		if err != nil {
			return nil, err
		}
		compiled = append(compiled, p)
	}
	return compiled, nil
}
