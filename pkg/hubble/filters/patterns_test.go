// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Hubble

package filters

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCompileRegexps(t *testing.T) {
	tests := []struct {
		name            string
		patterns        []string
		wantErr         bool
		wantErrContains string
		want            []string
	}{
		{
			name:     "none",
			patterns: []string{},
			want:     []string{},
		},
		{
			name:     "one",
			patterns: []string{`.*\.cilium\.io$`},
			want:     []string{`.*\.cilium\.io$`},
		},
		{
			name:     "multiple_in_order",
			patterns: []string{`^/api/`, `^/healthz$`},
			want:     []string{`^/api/`, `^/healthz$`},
		},
		{
			name:            "invalid",
			patterns:        []string{`^/api/`, `(unclosed`},
			wantErr:         true,
			wantErrContains: "(unclosed: error parsing regexp: missing closing )",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := compileRegexps(tt.patterns)
			if tt.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantErrContains)
				return
			}

			require.NoError(t, err)
			gotPatterns := make([]string, 0, len(got))
			for _, re := range got {
				gotPatterns = append(gotPatterns, re.String())
			}
			assert.Equal(t, tt.want, gotPatterns)
		})
	}
}

func TestParseFQDNPatterns(t *testing.T) {
	tests := []struct {
		name            string
		fqdnPatterns    []string
		wantErr         bool
		wantErrContains string
		want            wildcardPatterns
	}{
		{
			name:            "empty",
			fqdnPatterns:    []string{""},
			wantErr:         true,
			wantErrContains: "empty pattern",
		},
		{
			name:         "simple",
			fqdnPatterns: []string{"cilium.io"},
			want:         wildcardPatterns{{"cilium.io"}},
		},
		{
			name:         "multiple",
			fqdnPatterns: []string{"cilium.io", "ebpf.io"},
			want:         wildcardPatterns{{"cilium.io"}, {"ebpf.io"}},
		},
		{
			name:         "star",
			fqdnPatterns: []string{"*.cilium.io"},
			want:         wildcardPatterns{{"", ".cilium.io"}},
		},
		{
			name:         "consecutive_stars",
			fqdnPatterns: []string{"api**.eu-***.cilium.io"},
			want:         wildcardPatterns{{"api", ".eu-", ".cilium.io"}},
		},
		{
			name:         "only_stars",
			fqdnPatterns: []string{"***"},
			want:         wildcardPatterns{{"", ""}},
		},
		{
			name:         "trailing_dot",
			fqdnPatterns: []string{"cilium.io."},
			want:         wildcardPatterns{{"cilium.io"}},
		},
		{
			name:         "spaces",
			fqdnPatterns: []string{"  cilium.io  "},
			want:         wildcardPatterns{{"cilium.io"}},
		},
		{
			name:         "upper_case",
			fqdnPatterns: []string{"CILIUM.IO"},
			want:         wildcardPatterns{{"cilium.io"}},
		},
		{
			name:         "spaces_trailing_dot_upper_case",
			fqdnPatterns: []string{"  CILIUM.IO.  "},
			want:         wildcardPatterns{{"cilium.io"}},
		},
		{
			name:         "underscores",
			fqdnPatterns: []string{"_ldap._tcp.example.com"},
			want:         wildcardPatterns{{"_ldap._tcp.example.com"}},
		},
		{
			name:            "empty_after_trim",
			fqdnPatterns:    []string{"  .  "},
			wantErr:         true,
			wantErrContains: "empty pattern",
		},
		{
			name:            "invalid rune",
			fqdnPatterns:    []string{"?"},
			wantErr:         true,
			wantErrContains: "invalid rune in pattern",
		},
		{
			name:            "multiple_trailing_dots",
			fqdnPatterns:    []string{"cilium.io.."},
			wantErr:         true,
			wantErrContains: "multiple trailing dots",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseFQDNPatterns(tt.fqdnPatterns)
			if tt.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantErrContains)
				return
			}

			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestParseNodeNamePatterns(t *testing.T) {
	type test struct {
		name             string
		nodeNamePatterns []string
		wantErr          bool
		wantErrContains  string
		want             nodeNamePatterns
	}

	tests := []test{
		{
			name:             "all",
			nodeNamePatterns: []string{"/"},
			want: nodeNamePatterns{
				{
					cluster: nodeNameElement{anyFQDN: true},
					node:    nodeNameElement{anyFQDN: true},
				},
			},
		},
		{
			name:             "node_pattern_only",
			nodeNamePatterns: []string{"runtime1"},
			want: nodeNamePatterns{
				{
					cluster: nodeNameElement{anyFQDN: true},
					node:    nodeNameElement{pattern: wildcardPattern{"runtime1"}},
				},
			},
		},
		{
			name:             "cluster_pattern_only",
			nodeNamePatterns: []string{"cluster-name/"},
			want: nodeNamePatterns{
				{
					cluster: nodeNameElement{pattern: wildcardPattern{"cluster-name"}},
					node:    nodeNameElement{anyFQDN: true},
				},
			},
		},
		{
			name:             "wildcard_node_pattern",
			nodeNamePatterns: []string{"k8s*"},
			want: nodeNamePatterns{
				{
					cluster: nodeNameElement{anyFQDN: true},
					node:    nodeNameElement{pattern: wildcardPattern{"k8s", ""}},
				},
			},
		},
		{
			name:             "multiple_patterns",
			nodeNamePatterns: []string{"runtime1", "test-cluster/k8s1"},
			want: nodeNamePatterns{
				{
					cluster: nodeNameElement{anyFQDN: true},
					node:    nodeNameElement{pattern: wildcardPattern{"runtime1"}},
				},
				{
					cluster: nodeNameElement{pattern: wildcardPattern{"test-cluster"}},
					node:    nodeNameElement{pattern: wildcardPattern{"k8s1"}},
				},
			},
		},
		{
			name:             "empty_pattern",
			nodeNamePatterns: []string{""},
			wantErr:          true,
			wantErrContains:  "empty pattern",
		},
		{
			name:             "invalid_rune_in_node_pattern",
			nodeNamePatterns: []string{"?"},
			wantErr:          true,
			wantErrContains:  "invalid rune in pattern",
		},
		{
			name:             "invalid_rune_in_cluster_pattern",
			nodeNamePatterns: []string{"?/"},
			wantErr:          true,
			wantErrContains:  "invalid rune in pattern",
		},
		{
			name:             "too_many_slashes",
			nodeNamePatterns: []string{"default/runtime1/k8s1"},
			wantErr:          true,
			wantErrContains:  "too many slashes in pattern",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseNodeNamePatterns(tt.nodeNamePatterns)
			if tt.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantErrContains)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

// fqdnRegexpStr matches an FQDN, inluding underscores: how an empty element
// of a node name pattern was matched before isFQDN, and the reference the
// tests check it against.
const fqdnRegexpStr = `(?:[-0-9_a-z]+(?:\.[-0-9_a-z]+)*)`

// appendFQDNPatternRegexp appends the regular expression equivalent to
// fqdnPattern to sb, in which a '*' matches [-.0-9a-z]*: how FQDN patterns
// were matched before wildcardPattern, and the reference the tests check it
// against.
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

// appendNodeNamePatternRegexp appends the regular expression equivalent to
// nodeNamePattern to sb: how node name patterns were matched before
// nodeNamePattern, and the reference the tests check it against. It matches
// node names that include a cluster name.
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

// compileNodeNamePatternRegexp returns the regular expression the node name
// patterns were compiled to before nodeNamePatterns matched them: the
// reference nodeNamePatterns must agree with.
func compileNodeNamePatternRegexp(patterns []string) (*regexp.Regexp, error) {
	var sb strings.Builder
	sb.WriteString(`\A(?:`)
	for i, pattern := range patterns {
		if i > 0 {
			sb.WriteByte('|')
		}
		if err := appendNodeNamePatternRegexp(&sb, pattern); err != nil {
			return nil, err
		}
	}
	sb.WriteString(`)\z`)
	return regexp.Compile(sb.String())
}

// compileFQDNPatternRegexp returns the regular expression the FQDN patterns
// were compiled to before wildcardPatterns matched them: the reference
// wildcardPatterns must agree with.
func compileFQDNPatternRegexp(patterns []string) (*regexp.Regexp, error) {
	var sb strings.Builder
	sb.WriteString(`\A(?:`)
	for i, pattern := range patterns {
		if i > 0 {
			sb.WriteByte('|')
		}
		if err := appendFQDNPatternRegexp(&sb, pattern); err != nil {
			return nil, err
		}
	}
	sb.WriteString(`)\z`)
	return regexp.Compile(sb.String())
}

func TestWildcardPatternsMatches(t *testing.T) {
	tests := []struct {
		pattern string
		name    string
		want    bool
	}{
		// Without a '*', the pattern is the whole name.
		{pattern: "cilium.io", name: "cilium.io", want: true},
		{pattern: "cilium.io", name: "www.cilium.io", want: false},

		// A '*' matches any run of dots, digits, lowercase letters and '-',
		// the empty run included, across labels.
		{pattern: "*.cilium.io", name: "www.cilium.io", want: true},
		{pattern: "*.cilium.io", name: "a.b.cilium.io", want: true},
		{pattern: "*.cilium.io", name: ".cilium.io", want: true},
		{pattern: "*.cilium.io", name: "cilium.io", want: false},
		{pattern: "www.*", name: "www.cilium.io", want: true},
		{pattern: "*", name: "", want: true},
		{pattern: "**", name: "cilium.io", want: true},

		// A '*' doesn't match '_' or uppercase letters, which a literal
		// segment may hold.
		{pattern: "*.cilium.io", name: "a_b.cilium.io", want: false},
		{pattern: "*.cilium.io", name: "WWW.cilium.io", want: false},
		{pattern: "*", name: "_", want: false},
		{pattern: "_ldap._tcp.*", name: "_ldap._tcp.example.com", want: true},

		// The middle segments must all be found, in order.
		{pattern: "a*b*c", name: "abc", want: true},
		{pattern: "a*b*c", name: "acb", want: false},
		{pattern: "a*b*c", name: "ab", want: false},
		{pattern: "x*_*y", name: "x_y", want: true},
		// The pattern's literal '_' matches one of the name's two, and a '*'
		// would have to match the other.
		{pattern: "x*_*y", name: "xa_b_y", want: false},
		// The example of wildcardPattern.matches.
		{pattern: "api-*.eu-*.example.com", name: "api-v2.eu-west-1.example.com", want: true},
	}
	for _, tt := range tests {
		t.Run(tt.pattern+"/"+tt.name, func(t *testing.T) {
			patterns, err := parseFQDNPatterns([]string{tt.pattern})
			require.NoError(t, err)
			assert.Equal(t, tt.want, patterns.matches(tt.name), "whether %q matches %q", tt.name, tt.pattern)
		})
	}
}

// wildcardRunRegexp is the regular expression of a run that a '*' matches, as
// appendFQDNPatternRegexp translates a '*'.
var wildcardRunRegexp = regexp.MustCompile(`\A[-.0-9a-z]*\z`)

// TestIsWildcardRun checks isWildcardRun against wildcardRunRegexp on every
// byte value, which covers each edge of its ranges, such as '/' and ':'
// around the digits.
func TestIsWildcardRun(t *testing.T) {
	for b := range 256 {
		run := string([]byte{byte(b)})
		assert.Equal(t, wildcardRunRegexp.MatchString(run), isWildcardRun(run), "whether a '*' matches %q", run)
	}
}

// Every pattern of up to agreementPatternLength characters of
// agreementPatternAlphabet, and every name of up to agreementNameLength
// characters of agreementNameAlphabet, which TestWildcardPatternsMatchRegexp
// matches against each other. The alphabets have a literal, a dot, a '*' and
// '_', which a '*' doesn't match, and in names an uppercase letter, which no
// pattern matches. TestIsWildcardRun covers the other characters.
const (
	agreementPatternAlphabet = "a_.*"
	agreementPatternLength   = 4
	agreementNameAlphabet    = "a_.A"
	agreementNameLength      = 5
)

// TestWildcardPatternsMatchRegexp checks that wildcardPatterns matches the
// same names as compileFQDNPatternRegexp, the regular expression it replaces,
// on every short pattern and name: the leftmost search of the middle segments
// is right whenever they agree.
func TestWildcardPatternsMatchRegexp(t *testing.T) {
	names := stringsUpTo(agreementNameAlphabet, agreementNameLength)
	patterns := stringsUpTo(agreementPatternAlphabet, agreementPatternLength)
	for _, pattern := range patterns {
		reference, referenceErr := compileFQDNPatternRegexp([]string{pattern})
		pp, err := parseFQDNPatterns([]string{pattern})
		// Both reject the same patterns, with the same error.
		if !assert.Equal(t, referenceErr, err, "error compiling %q", pattern) || err != nil {
			continue
		}
		for _, name := range names {
			want := reference.MatchString(name)
			if got := pp.matches(name); got != want {
				t.Errorf("pattern %q, name %q: matches returns %v, the regular expression %v", pattern, name, got, want)
			}
		}
	}
}

// stringsUpTo returns every string of up to maxLength characters of alphabet,
// the empty string included.
func stringsUpTo(alphabet string, maxLength int) []string {
	if maxLength == 0 {
		return []string{""}
	}
	shorter := stringsUpTo(alphabet, maxLength-1)
	// shorter has every string up to maxLength-1 characters: add those of
	// maxLength characters, each a string of maxLength-1 and one more.
	upToMaxLength := shorter
	for _, s := range shorter {
		if len(s) == maxLength-1 {
			for _, c := range alphabet {
				upToMaxLength = append(upToMaxLength, s+string(c))
			}
		}
	}
	return upToMaxLength
}

// fqdnRegexp is the regular expression of a name that an empty element of a
// node name pattern matches.
var fqdnRegexp = regexp.MustCompile(`\A` + fqdnRegexpStr + `\z`)

// TestIsFQDN checks isFQDN against fqdnRegexp on every byte value, which covers
// each edge of its ranges, and on every name of up to 4 characters of
// "a_.A", which covers how its labels and dots are arranged.
func TestIsFQDN(t *testing.T) {
	var names []string
	for b := range 256 {
		names = append(names, string([]byte{byte(b)}))
	}
	names = append(names, stringsUpTo("a_.A", 4)...)
	for _, name := range names {
		assert.Equal(t, fqdnRegexp.MatchString(name), isFQDN(name), "whether %q is an FQDN", name)
	}
}

// TestNodeNamePatternsMatchRegexp checks that nodeNamePatterns matches the
// same node names as compileNodeNamePatternRegexp, the regular expression it
// replaces, and rejects the same patterns, on every short pattern and name.
// Patterns and names are those of TestWildcardPatternsMatchRegexp, with the
// '/' between the cluster and node elements.
func TestNodeNamePatternsMatchRegexp(t *testing.T) {
	names := stringsUpTo(agreementNameAlphabet+"/", agreementNameLength)
	patterns := stringsUpTo(agreementPatternAlphabet+"/", agreementPatternLength)
	for _, pattern := range patterns {
		reference, referenceErr := compileNodeNamePatternRegexp([]string{pattern})
		compiled, err := parseNodeNamePatterns([]string{pattern})
		// Both reject the same patterns, with the same error.
		if !assert.Equal(t, referenceErr, err, "error compiling %q", pattern) || err != nil {
			continue
		}
		for _, name := range names {
			want := reference.MatchString(name)
			if got := compiled.matches(name); got != want {
				t.Errorf("pattern %q, name %q: matches returns %v, the regular expression %v", pattern, name, got, want)
			}
		}
	}
}

// BenchmarkNodeNamePatterns measures nodeNamePatterns and
// compileNodeNamePatternRegexp against a node name that none of the patterns
// matches, for 1, 10 and 100 patterns, the number of entries of a node name
// filter. Each pattern fails at the name's last character, after checking
// all the rest: the worst case of nodeNamePatterns, for a wildcard node
// element and for an empty one, which matches any FQDN.
func BenchmarkNodeNamePatterns(b *testing.B) {
	type benchmark struct {
		name     string
		patterns []string
		nodeName string
	}
	// The node element *.compute.internal ends like the node name, so its run
	// is checked to its end, where a '_' makes it fail.
	unmatchedRun := "default/ip-10-0-1-23.eu-west-1_.compute.internal"
	// The empty node element matches any FQDN, and the node name only stops
	// being one at its last character, an uppercase letter.
	unmatchedFQDN := "default/ip-10-0-1-23.eu-west-1.compute.internaL"
	var benchmarks []benchmark
	for _, n := range []int{1, 10, 100} {
		benchmarks = append(benchmarks,
			benchmark{name: fmt.Sprintf("wildcard/patterns=%d", n), patterns: slices.Repeat([]string{"*/*.compute.internal"}, n), nodeName: unmatchedRun},
			benchmark{name: fmt.Sprintf("any-fqdn/patterns=%d", n), patterns: slices.Repeat([]string{"default/"}, n), nodeName: unmatchedFQDN},
		)
	}
	for _, bm := range benchmarks {
		re, err := compileNodeNamePatternRegexp(bm.patterns)
		require.NoError(b, err)
		compiled, err := parseNodeNamePatterns(bm.patterns)
		require.NoError(b, err)
		require.False(b, re.MatchString(bm.nodeName), "the regular expression matches %q", bm.nodeName)
		require.False(b, compiled.matches(bm.nodeName), "nodeNamePatterns matches %q", bm.nodeName)
		b.Run(bm.name+"/regexp", func(b *testing.B) {
			for b.Loop() {
				re.MatchString(bm.nodeName)
			}
		})
		b.Run(bm.name+"/nodeNamePatterns", func(b *testing.B) {
			for b.Loop() {
				compiled.matches(bm.nodeName)
			}
		})
	}
}

// BenchmarkWildcardPatterns measures wildcardPatterns and
// compileFQDNPatternRegexp against a name of 128 characters that none of the
// patterns matches. For 1, 10 and 100 patterns, the number of entries of an
// FQDN filter, it measures a name that ends like none of them, the best case
// of wildcardPatterns, and one that ends like all of them, its worst case. It
// also measures a pattern with middle segments.
func BenchmarkWildcardPatterns(b *testing.B) {
	type benchmark struct {
		name     string
		patterns []string
		fqdn     string
	}
	// suffixPatterns returns n patterns that each match the names of a
	// different domain, for example *.example00.com, *.example01.com and
	// *.example02.com for 3.
	suffixPatterns := func(n int) []string {
		patterns := make([]string, n)
		for i := range patterns {
			patterns[i] = fmt.Sprintf("*.example%02d.com", i)
		}
		return patterns
	}
	// sameSuffixPatterns returns n copies of *.example.com, which each end
	// like unmatchedRun and fail only at the end of its run. Copies cost the
	// same as distinct patterns that all end like the name.
	sameSuffixPatterns := func(n int) []string {
		return slices.Repeat([]string{"*.example.com"}, n)
	}
	// The name ends with x, unlike any of suffixPatterns: each pattern fails
	// at its suffix check, after comparing a few bytes.
	unmatchedSuffix := strings.Repeat("abcdefg.", 16)[:127] + "x"
	// For run-to-the-end. *.example.com has a single '*', so two segments, ""
	// and ".example.com", and no middle segment. The name ends with
	// .example.com, so matches checks the whole run before it, 115
	// characters, which fails only at its last one, the '_'. This measures
	// the run check alone. 115 + len("_.example.com") = 128.
	unmatchedRun := strings.Repeat("abcdefg.", 16)[:115] + "_.example.com"
	// For middle-segments. *.a*.b*.c*.example.com has four '*', so five
	// segments, "", ".a", ".b", ".c" and ".example.com", the middle three
	// between the first and the last. The name has them only after a run of
	// 109 characters without them, so matches searches that whole run for
	// ".a" and checks it, finds ".b" and ".c" right after, and fails on the
	// last run, the '_'. This measures the search of the middle segments,
	// which run-to-the-end doesn't. 109 + len(".a.b.c_.example.com") = 128.
	unmatchedMiddleRun := strings.Repeat("defghij.", 14)[:109] + ".a.b.c_.example.com"
	benchmarks := []benchmark{
		{name: "other-suffix/patterns=1", patterns: suffixPatterns(1), fqdn: unmatchedSuffix},
		{name: "other-suffix/patterns=10", patterns: suffixPatterns(10), fqdn: unmatchedSuffix},
		{name: "other-suffix/patterns=100", patterns: suffixPatterns(100), fqdn: unmatchedSuffix},
		{name: "run-to-the-end/patterns=1", patterns: sameSuffixPatterns(1), fqdn: unmatchedRun},
		{name: "run-to-the-end/patterns=10", patterns: sameSuffixPatterns(10), fqdn: unmatchedRun},
		{name: "run-to-the-end/patterns=100", patterns: sameSuffixPatterns(100), fqdn: unmatchedRun},
		{name: "middle-segments", patterns: []string{"*.a*.b*.c*.example.com"}, fqdn: unmatchedMiddleRun},
	}
	for _, bm := range benchmarks {
		re, err := compileFQDNPatternRegexp(bm.patterns)
		require.NoError(b, err)
		compiled, err := parseFQDNPatterns(bm.patterns)
		require.NoError(b, err)
		require.False(b, re.MatchString(bm.fqdn), "the regular expression matches %q", bm.fqdn)
		require.False(b, compiled.matches(bm.fqdn), "wildcardPatterns matches %q", bm.fqdn)
		b.Run(bm.name+"/regexp", func(b *testing.B) {
			for b.Loop() {
				re.MatchString(bm.fqdn)
			}
		})
		b.Run(bm.name+"/wildcardPatterns", func(b *testing.B) {
			for b.Loop() {
				compiled.matches(bm.fqdn)
			}
		})
	}
}
