// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package envoy

import (
	"context"
	"iter"
	"strconv"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cilium/hive/hivetest"
	cilium "github.com/cilium/proxy/go/cilium/api"
	envoy_config_cluster "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	envoy_config_core "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	envoy_config_listener "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	envoy_config_route "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	envoy_type_matcher "github.com/envoyproxy/go-control-plane/envoy/type/matcher/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	k8sTypes "k8s.io/apimachinery/pkg/types"

	cmtypes "github.com/cilium/cilium/pkg/clustermesh/types"
	"github.com/cilium/cilium/pkg/completion"
	"github.com/cilium/cilium/pkg/crypto/certificatemanager"
	"github.com/cilium/cilium/pkg/endpoint/regeneration"
	"github.com/cilium/cilium/pkg/endpointstate"
	envoypolicy "github.com/cilium/cilium/pkg/envoy/policy"
	"github.com/cilium/cilium/pkg/envoy/test"
	"github.com/cilium/cilium/pkg/envoy/xds"
	"github.com/cilium/cilium/pkg/identity"
	"github.com/cilium/cilium/pkg/identity/identitymanager"
	k8sConst "github.com/cilium/cilium/pkg/k8s/apis/cilium.io"
	"github.com/cilium/cilium/pkg/labels"
	"github.com/cilium/cilium/pkg/logging"
	"github.com/cilium/cilium/pkg/policy"
	"github.com/cilium/cilium/pkg/policy/api"
	"github.com/cilium/cilium/pkg/policy/types"
	policyTypes "github.com/cilium/cilium/pkg/policy/types"
	"github.com/cilium/cilium/pkg/promise"
	syncnames "github.com/cilium/cilium/pkg/secretsync/names"
	testpolicy "github.com/cilium/cilium/pkg/testutils/policy"
	ciliumTypes "github.com/cilium/cilium/pkg/types"
	"github.com/cilium/cilium/pkg/u8proto"
)

var (
	IPv4Addr = "10.1.1.1"

	ep = &test.ProxyUpdaterMock{
		Id:   1000,
		Ipv4: "10.0.0.1",
		Ipv6: "f00d::1",
	}
)

type listenerProxyUpdaterMock struct {
	*test.ProxyUpdaterMock
	listenerProxyPorts map[string]uint16
}

func (m *listenerProxyUpdaterMock) GetListenerProxyPort(listener string) uint16 {
	return m.listenerProxyPorts[listener]
}

func (m *listenerProxyUpdaterMock) PolicyDebug(string, ...any) {}

func (m *listenerProxyUpdaterMock) IsHost() bool { return false }

func (m *listenerProxyUpdaterMock) PreviousMapStateSizes() policy.MapStateSizes {
	return policy.MapStateSizes{}
}

func (m *listenerProxyUpdaterMock) RegenerateIfAlive(*regeneration.ExternalRegenerationMetadata) <-chan bool {
	ch := make(chan bool)
	close(ch)
	return ch
}

func getEgressNamedPortsFunc(portMap map[identity.NumericIdentity]uint16) GetEgressNamedPorts {
	return func(name string, proto u8proto.U8proto, idents iter.Seq[identity.NumericIdentity]) ciliumTypes.NidPortSeq {
		return func(yield func(identity.NumericIdentity, uint16) bool) {
			for nid := range idents {
				if port, ok := portMap[nid]; ok {
					if !yield(nid, port) {
						return
					}
				}
			}
		}
	}
}

func newProxyUpdaterMock(t testing.TB, namedPort uint16) *test.ProxyUpdaterMock {
	t.Helper()
	return &test.ProxyUpdaterMock{Id: 1000, Ipv4: "10.0.0.1", Ipv6: "f00d::1", NamedPort: namedPort}
}

type noopXDSMetrics struct{}

func (noopXDSMetrics) IncreaseNACK(string)   {}
func (noopXDSMetrics) IncreaseACK(string)    {}
func (noopXDSMetrics) IncreaseCancel(string) {}

var PortRuleHTTP1 = &api.PortRuleHTTP{
	Path:    "/foo",
	Method:  "GET",
	Host:    "foo.cilium.io",
	Headers: []string{"header2: value", "header1"},
}

var PortRuleHTTP2 = &api.PortRuleHTTP{
	Path:   "/bar",
	Method: "PUT",
}

var PortRuleHTTP2HeaderMatch = &api.PortRuleHTTP{
	Path:          "/bar",
	Method:        "PUT",
	HeaderMatches: []*api.HeaderMatch{{Mismatch: api.MismatchActionReplace, Name: "user-agent", Value: "dummy-agent"}},
}

var PortRuleHTTP3 = &api.PortRuleHTTP{
	Path:   "/bar",
	Method: "GET",
}

var ExpectedHeaders1 = []*envoy_config_route.HeaderMatcher{
	{
		Name: ":authority",
		HeaderMatchSpecifier: &envoy_config_route.HeaderMatcher_StringMatch{
			StringMatch: &envoy_type_matcher.StringMatcher{
				MatchPattern: &envoy_type_matcher.StringMatcher_SafeRegex{
					SafeRegex: &envoy_type_matcher.RegexMatcher{
						Regex: "foo.cilium.io",
					},
				},
			},
		},
	},
	{
		Name: ":method",
		HeaderMatchSpecifier: &envoy_config_route.HeaderMatcher_StringMatch{
			StringMatch: &envoy_type_matcher.StringMatcher{
				MatchPattern: &envoy_type_matcher.StringMatcher_SafeRegex{
					SafeRegex: &envoy_type_matcher.RegexMatcher{
						Regex: "GET",
					},
				},
			},
		},
	},
	{
		Name: ":path",
		HeaderMatchSpecifier: &envoy_config_route.HeaderMatcher_StringMatch{
			StringMatch: &envoy_type_matcher.StringMatcher{
				MatchPattern: &envoy_type_matcher.StringMatcher_SafeRegex{
					SafeRegex: &envoy_type_matcher.RegexMatcher{
						Regex: "/foo",
					},
				},
			},
		},
	},
	{
		Name:                 "header1",
		HeaderMatchSpecifier: &envoy_config_route.HeaderMatcher_PresentMatch{PresentMatch: true},
	},
	{
		Name: "header2",
		HeaderMatchSpecifier: &envoy_config_route.HeaderMatcher_StringMatch{
			StringMatch: &envoy_type_matcher.StringMatcher{
				MatchPattern: &envoy_type_matcher.StringMatcher_Exact{
					Exact: "value",
				},
			},
		},
	},
}

var ExpectedHeaders2 = []*envoy_config_route.HeaderMatcher{
	{
		Name: ":method",
		HeaderMatchSpecifier: &envoy_config_route.HeaderMatcher_StringMatch{
			StringMatch: &envoy_type_matcher.StringMatcher{
				MatchPattern: &envoy_type_matcher.StringMatcher_SafeRegex{
					SafeRegex: &envoy_type_matcher.RegexMatcher{
						Regex: "PUT",
					},
				},
			},
		},
	},
	{
		Name: ":path",
		HeaderMatchSpecifier: &envoy_config_route.HeaderMatcher_StringMatch{
			StringMatch: &envoy_type_matcher.StringMatcher{
				MatchPattern: &envoy_type_matcher.StringMatcher_SafeRegex{
					SafeRegex: &envoy_type_matcher.RegexMatcher{
						Regex: "/bar",
					},
				},
			},
		},
	},
}

var ExpectedHeaderMatches2 = []*cilium.HeaderMatch{
	{
		MismatchAction: cilium.HeaderMatch_REPLACE_ON_MISMATCH,
		Name:           "user-agent",
		Value:          "dummy-agent",
	},
}

var ExpectedHeaders3 = []*envoy_config_route.HeaderMatcher{
	{
		Name: ":method",
		HeaderMatchSpecifier: &envoy_config_route.HeaderMatcher_StringMatch{
			StringMatch: &envoy_type_matcher.StringMatcher{
				MatchPattern: &envoy_type_matcher.StringMatcher_SafeRegex{
					SafeRegex: &envoy_type_matcher.RegexMatcher{
						Regex: "GET",
					},
				},
			},
		},
	},
	{
		Name: ":path",
		HeaderMatchSpecifier: &envoy_config_route.HeaderMatcher_StringMatch{
			StringMatch: &envoy_type_matcher.StringMatcher{
				MatchPattern: &envoy_type_matcher.StringMatcher_SafeRegex{
					SafeRegex: &envoy_type_matcher.RegexMatcher{
						Regex: "/bar",
					},
				},
			},
		},
	},
}

var (
	dummySelectorCacheUser = &testpolicy.DummySelectorCacheUser{}

	IdentityCache = identity.IdentityMap{
		1001: labels.LabelArray{
			labels.NewLabel("app", "etcd", labels.LabelSourceK8s),
			labels.NewLabel("version", "v1", labels.LabelSourceK8s),
		}.Labels(),
		1002: labels.LabelArray{
			labels.NewLabel("app", "etcd", labels.LabelSourceK8s),
			labels.NewLabel("version", "v2", labels.LabelSourceK8s),
		}.Labels(),
		1003: labels.LabelArray{
			labels.NewLabel("app", "cassandra", labels.LabelSourceK8s),
			labels.NewLabel("version", "v1", labels.LabelSourceK8s),
		}.Labels(),
	}
	// slogloggercheck: the default logger is enough for tests.
	testSelectorCache = policy.NewSelectorCache(logging.DefaultSlogLogger, IdentityCache)

	wildcardCachedSelector, _ = testSelectorCache.AddIdentitySelectorForTest(dummySelectorCacheUser, api.WildcardEndpointSelector)

	EndpointSelector1 = api.NewESFromLabels(
		labels.NewLabel("app", "etcd", labels.LabelSourceK8s),
	)
	cachedSelector1, _ = testSelectorCache.AddIdentitySelectorForTest(dummySelectorCacheUser, EndpointSelector1)

	// EndpointSelector1 with FromRequires("k8s:version=v2") folded in
	RequiresV2Selector1 = api.NewESFromLabels(
		labels.NewLabel("app", "etcd", labels.LabelSourceK8s),
		labels.NewLabel("version", "v2", labels.LabelSourceK8s),
	)
	cachedRequiresV2Selector1, _ = testSelectorCache.AddIdentitySelectorForTest(dummySelectorCacheUser, RequiresV2Selector1)

	EndpointSelector2 = api.NewESFromLabels(
		labels.NewLabel("version", "v1", labels.LabelSourceK8s),
	)
	cachedSelector2, _ = testSelectorCache.AddIdentitySelectorForTest(dummySelectorCacheUser, EndpointSelector2)
)

var L7Rules12 = &policy.PerSelectorPolicy{
	L7Parser: policy.ParserTypeHTTP,
	L7Rules:  api.L7Rules{HTTP: []api.PortRuleHTTP{*PortRuleHTTP1, *PortRuleHTTP2}},
}

var denyPerSelectorPolicy = &policy.PerSelectorPolicy{Verdict: types.Deny}

var L7Rules12Deny = &policy.PerSelectorPolicy{
	Verdict:  types.Deny,
	L7Parser: policy.ParserTypeHTTP,
	L7Rules:  api.L7Rules{HTTP: []api.PortRuleHTTP{*PortRuleHTTP1, *PortRuleHTTP2}},
}

var L7Rules12HeaderMatch = &policy.PerSelectorPolicy{
	L7Parser: policy.ParserTypeHTTP,
	L7Rules:  api.L7Rules{HTTP: []api.PortRuleHTTP{*PortRuleHTTP1, *PortRuleHTTP2HeaderMatch}},
}

var L7Rules1 = &policy.PerSelectorPolicy{
	L7Parser: policy.ParserTypeHTTP,
	L7Rules:  api.L7Rules{HTTP: []api.PortRuleHTTP{*PortRuleHTTP1}},
}

var ExpectedHttpRule1 = &cilium.PortNetworkPolicyRule_HttpRules{
	HttpRules: &cilium.HttpNetworkPolicyRules{
		HttpRules: []*cilium.HttpNetworkPolicyRule{
			{Headers: ExpectedHeaders1},
		},
	},
}

var ExpectedHttpRule12 = &cilium.PortNetworkPolicyRule_HttpRules{
	HttpRules: &cilium.HttpNetworkPolicyRules{
		HttpRules: []*cilium.HttpNetworkPolicyRule{
			{Headers: ExpectedHeaders2},
			{Headers: ExpectedHeaders1},
		},
	},
}

var ExpectedHttpRule122HeaderMatch = &cilium.PortNetworkPolicyRule_HttpRules{
	HttpRules: &cilium.HttpNetworkPolicyRules{
		HttpRules: []*cilium.HttpNetworkPolicyRule{
			{Headers: ExpectedHeaders2, HeaderMatches: ExpectedHeaderMatches2},
			{Headers: ExpectedHeaders1},
		},
	},
}

var ExpectedPortNetworkPolicyRule12 = &cilium.PortNetworkPolicyRule{
	Precedence:     uint32(policyTypes.MaxAllowPrecedence + 1),
	RemotePolicies: []uint32{1001, 1002},
	L7:             ExpectedHttpRule12,
}

var ExpectedPortNetworkPolicyRule12Precedence = &cilium.PortNetworkPolicyRule{
	Precedence:     uint32(policyTypes.MaxAllowPrecedence + 1),
	RemotePolicies: []uint32{1001, 1002},
	L7:             ExpectedHttpRule12,
}

var ExpectedPortNetworkPolicyRule12Deny = &cilium.PortNetworkPolicyRule{
	Precedence:     uint32(policyTypes.MaxDenyPrecedence),
	Verdict:        DenyVerdict,
	RemotePolicies: []uint32{1001, 1002},
}

var ExpectedPortNetworkPolicyRule12DenyPrecedence = &cilium.PortNetworkPolicyRule{
	Verdict:        DenyVerdict,
	RemotePolicies: []uint32{1001, 1002},
	Precedence:     uint32(policyTypes.MaxDenyPrecedence),
}

var ExpectedPortNetworkPolicyRule12Wildcard = &cilium.PortNetworkPolicyRule{
	Precedence: uint32(policyTypes.MaxAllowPrecedence + 1),
	L7:         ExpectedHttpRule12,
}

var ExpectedPortNetworkPolicyRule122HeaderMatch = &cilium.PortNetworkPolicyRule{
	Precedence:     uint32(policyTypes.MaxAllowPrecedence + 1),
	RemotePolicies: []uint32{1001, 1002},
	L7:             ExpectedHttpRule122HeaderMatch,
}

var ExpectedPortNetworkPolicyRule122HeaderMatchPrecedence = &cilium.PortNetworkPolicyRule{
	RemotePolicies: []uint32{1001, 1002},
	L7:             ExpectedHttpRule122HeaderMatch,
	Precedence:     uint32(policyTypes.MaxAllowPrecedence + 1),
}

var ExpectedPortNetworkPolicyRule1 = &cilium.PortNetworkPolicyRule{
	Precedence:     uint32(policyTypes.MaxAllowPrecedence + 1),
	RemotePolicies: []uint32{1001, 1003},
	L7:             ExpectedHttpRule1,
}

var ExpectedPortNetworkPolicyRule1Precedence = &cilium.PortNetworkPolicyRule{
	RemotePolicies: []uint32{1001, 1003},
	L7:             ExpectedHttpRule1,
	Precedence:     uint32(policyTypes.MaxAllowPrecedence + 1),
}

var ExpectedPortNetworkPolicyRule1Wildcard = &cilium.PortNetworkPolicyRule{
	L7: ExpectedHttpRule1,
}

var L4PolicyMap1 = policy.NewL4PolicyMapWithValues(map[string]*policy.L4Filter{
	"80/TCP": {
		Port:     80,
		Protocol: api.ProtoTCP, U8Proto: u8proto.TCP,
		PerSelectorPolicies: policy.L7DataMap{
			cachedSelector1: L7Rules12,
		},
	},
})

var L4PolicyMap1HeaderMatch = policy.NewL4PolicyMapWithValues(map[string]*policy.L4Filter{
	"80/TCP": {
		Port:     80,
		Protocol: api.ProtoTCP, U8Proto: u8proto.TCP,
		PerSelectorPolicies: policy.L7DataMap{
			cachedSelector1: L7Rules12HeaderMatch,
		},
	},
})

var L4PolicyMap1RequiresV2 = policy.NewL4PolicyMapWithValues(map[string]*policy.L4Filter{
	"80/TCP": {
		Port:     80,
		Protocol: api.ProtoTCP, U8Proto: u8proto.TCP,
		PerSelectorPolicies: policy.L7DataMap{
			cachedSelector1:           L7Rules1,
			cachedRequiresV2Selector1: L7Rules12,
		},
	},
})

var L4PolicyMap2 = policy.NewL4PolicyMapWithValues(map[string]*policy.L4Filter{
	"8080/TCP": {
		Port:     8080,
		Protocol: api.ProtoTCP, U8Proto: u8proto.TCP,
		PerSelectorPolicies: policy.L7DataMap{
			cachedSelector2: L7Rules1,
		},
	},
})

var L4PolicyMap1Deny2 = policy.NewL4PolicyMapWithValues(map[string]*policy.L4Filter{
	"8080/TCP": {
		Port:     8080,
		Protocol: api.ProtoTCP, U8Proto: u8proto.TCP,
		PerSelectorPolicies: policy.L7DataMap{
			cachedSelector1: denyPerSelectorPolicy,
			cachedSelector2: L7Rules1,
		},
	},
})

var L4PolicyMap3 = policy.NewL4PolicyMapWithValues(map[string]*policy.L4Filter{
	"80/TCP": {
		Port:     80,
		Protocol: api.ProtoTCP, U8Proto: u8proto.TCP,
		PerSelectorPolicies: policy.L7DataMap{
			wildcardCachedSelector: L7Rules12,
		},
	},
})

// L4PolicyMap4 is an L4-only policy, with no L7 rules.
var L4PolicyMap4 = policy.NewL4PolicyMapWithValues(map[string]*policy.L4Filter{
	"80/TCP": {
		Port:     80,
		Protocol: api.ProtoTCP, U8Proto: u8proto.TCP,
		PerSelectorPolicies: policy.L7DataMap{
			cachedSelector1: &policy.PerSelectorPolicy{L7Rules: api.L7Rules{}},
		},
	},
})

// L4PolicyMap5 is an L4-only policy, with no L7 rules.
var L4PolicyMap5 = policy.NewL4PolicyMapWithValues(map[string]*policy.L4Filter{
	"80/TCP": {
		Port:     80,
		Protocol: api.ProtoTCP, U8Proto: u8proto.TCP,
		PerSelectorPolicies: policy.L7DataMap{
			wildcardCachedSelector: &policy.PerSelectorPolicy{L7Rules: api.L7Rules{}},
		},
	},
})

// L4PolicyMap5 is an L4-only policy, with no L7 rules.
var L4PolicyMap5LowestPriority = policy.NewL4PolicyMapWithValues(map[string]*policy.L4Filter{
	"80/TCP": {
		Port:     80,
		Protocol: api.ProtoTCP, U8Proto: u8proto.TCP,
		PerSelectorPolicies: policy.L7DataMap{
			wildcardCachedSelector: &policy.PerSelectorPolicy{
				Priority: policyTypes.LowestPriority,
				L7Rules:  api.L7Rules{},
			},
		},
	},
})

// L4PolicyMapSNI is an L4-only policy, with SNI enforcement
var L4PolicyMapSNI = policy.NewL4PolicyMapWithValues(map[string]*policy.L4Filter{
	"443/TCP": {
		Port:     443,
		Protocol: api.ProtoTCP, U8Proto: u8proto.TCP,
		PerSelectorPolicies: policy.L7DataMap{
			wildcardCachedSelector: &policy.PerSelectorPolicy{
				ServerNames: policy.NewStringSet([]string{
					"jarno.cilium.rocks",
					"ab.cd.com",
				}),
			},
		},
	},
})

var ExpectedPerPortPoliciesSNI = []*cilium.PortNetworkPolicy{
	{
		Port:     443,
		Protocol: envoy_config_core.SocketAddress_TCP,
		Rules: []*cilium.PortNetworkPolicyRule{
			{
				Precedence:  uint32(policyTypes.MaxAllowPrecedence),
				ServerNames: []string{"ab.cd.com", "jarno.cilium.rocks"},
			},
		},
	},
}

// L4PassPolicy is a policy with a pass verdict
var L4PassPolicy = &policy.L4Policy{
	Ingress: policy.NewL4DirectionPolicyForTest(L4PolicyMapPass,
		[]types.Priority{0, 0x2000}),
}

var L4PolicyMapPass = policy.NewL4PolicyMapWithValues(map[string]*policy.L4Filter{
	"0/TCP": {
		Tier:     0,
		Port:     0,
		Protocol: api.ProtoTCP, U8Proto: u8proto.TCP,
		PerSelectorPolicies: policy.L7DataMap{
			cachedSelector1: &policy.PerSelectorPolicy{
				Priority: 0,
				Verdict:  policyTypes.Pass,
			},
			wildcardCachedSelector: &policy.PerSelectorPolicy{
				Priority: 40,
				Verdict:  policyTypes.Deny,
			},
		},
	},
	"443/TCP": {
		Tier:     1,
		Port:     443,
		Protocol: api.ProtoTCP, U8Proto: u8proto.TCP,
		PerSelectorPolicies: policy.L7DataMap{
			cachedSelector1: &policy.PerSelectorPolicy{
				Priority: 50,
			},
		},
	},
})

var ExpectedPerPortPoliciesPass = []*cilium.PortNetworkPolicy{
	{
		Port:     0,
		Protocol: envoy_config_core.SocketAddress_TCP,
		Rules: []*cilium.PortNetworkPolicyRule{
			{
				Verdict: &cilium.PortNetworkPolicyRule_PassPrecedence{
					PassPrecedence: 0xffe00000,
				},
				RemotePolicies: []uint32{1001, 1002},
				Precedence:     0xffffff00,
			},
			{
				Verdict:    DenyVerdict,
				Precedence: 0xffffd7ff, // ~40
			},
		},
	},
	{
		Port:     443,
		Protocol: envoy_config_core.SocketAddress_TCP,
		Rules: []*cilium.PortNetworkPolicyRule{
			{
				RemotePolicies: []uint32{1001, 1002},
				Precedence:     0xffffcd01, // ~50
			},
		},
	},
}

var ExpectedPerPortPolicies1 = []*cilium.PortNetworkPolicy{
	{
		Port:     8080,
		Protocol: envoy_config_core.SocketAddress_TCP,
		Rules: []*cilium.PortNetworkPolicyRule{
			ExpectedPortNetworkPolicyRule1,
		},
	},
}

var ExpectedPerPortPolicies1Deny2 = []*cilium.PortNetworkPolicy{
	{
		Port:     8080,
		Protocol: envoy_config_core.SocketAddress_TCP,
		Rules: []*cilium.PortNetworkPolicyRule{
			ExpectedPortNetworkPolicyRule12Deny,
			ExpectedPortNetworkPolicyRule1,
		},
	},
}

var ExpectedPerPortPolicies1Wildcard = []*cilium.PortNetworkPolicy{
	{
		Port:     8080,
		Protocol: envoy_config_core.SocketAddress_TCP,
		Rules: []*cilium.PortNetworkPolicyRule{
			ExpectedPortNetworkPolicyRule1Wildcard,
		},
	},
}

var ExpectedPerPortPolicies122HeaderMatch = []*cilium.PortNetworkPolicy{
	{
		Port:     80,
		Protocol: envoy_config_core.SocketAddress_TCP,
		Rules: []*cilium.PortNetworkPolicyRule{
			ExpectedPortNetworkPolicyRule122HeaderMatch,
		},
	},
}

var ExpectedPerPortPolicies12 = []*cilium.PortNetworkPolicy{
	{
		Port:     80,
		Protocol: envoy_config_core.SocketAddress_TCP,
		Rules: []*cilium.PortNetworkPolicyRule{
			ExpectedPortNetworkPolicyRule12,
		},
	},
}

var ExpectedPerPortPolicies12Wildcard = []*cilium.PortNetworkPolicy{
	{
		Port:     80,
		Protocol: envoy_config_core.SocketAddress_TCP,
		Rules: []*cilium.PortNetworkPolicyRule{
			ExpectedPortNetworkPolicyRule12Wildcard,
		},
	},
}

var ExpectedPerPortPolicies12RequiresV2 = []*cilium.PortNetworkPolicy{
	{
		Port:     80,
		Protocol: envoy_config_core.SocketAddress_TCP,
		Rules: []*cilium.PortNetworkPolicyRule{{
			Precedence:     uint32(policyTypes.MaxAllowPrecedence + 1),
			RemotePolicies: []uint32{1001, 1002},
			L7:             ExpectedHttpRule1,
		}, {
			Precedence:     uint32(policyTypes.MaxAllowPrecedence + 1),
			RemotePolicies: []uint32{1002},
			L7:             ExpectedHttpRule12,
		}},
	},
}

var ExpectedPerPortPolicies = []*cilium.PortNetworkPolicy{
	{
		Port:     80,
		Protocol: envoy_config_core.SocketAddress_TCP,
		Rules: []*cilium.PortNetworkPolicyRule{{
			Precedence:     uint32(policyTypes.MaxAllowPrecedence),
			RemotePolicies: []uint32{1001, 1002},
		}},
	},
}

var ExpectedPerPortPoliciesWildcard = []*cilium.PortNetworkPolicy{
	{
		Port:     80,
		Protocol: envoy_config_core.SocketAddress_TCP,
		Rules: []*cilium.PortNetworkPolicyRule{{
			Precedence: uint32(policyTypes.MaxAllowPrecedence),
		}},
	},
}

var L4Deny2Policy1 = &policy.L4Policy{
	Ingress: policy.L4DirectionPolicy{PortRules: L4PolicyMap1Deny2},
}

var L4Policy4 = &policy.L4Policy{
	Ingress: policy.L4DirectionPolicy{PortRules: L4PolicyMap4},
}

var L4Policy5 = &policy.L4Policy{
	Ingress: policy.L4DirectionPolicy{PortRules: L4PolicyMap5},
}

var L4HeaderMatchPolicy1 = &policy.L4Policy{
	Ingress: policy.L4DirectionPolicy{PortRules: L4PolicyMap1HeaderMatch},
}

var L4SNIPolicy = &policy.L4Policy{
	Ingress: policy.L4DirectionPolicy{PortRules: L4PolicyMapSNI},
}

var L4Policy1 = &policy.L4Policy{
	Ingress: policy.L4DirectionPolicy{PortRules: L4PolicyMap1},
	Egress:  policy.L4DirectionPolicy{PortRules: L4PolicyMap2},
}

var L4Policy1RequiresV2 = &policy.L4Policy{
	Ingress: policy.L4DirectionPolicy{PortRules: L4PolicyMap1RequiresV2},
	Egress:  policy.L4DirectionPolicy{PortRules: L4PolicyMap2},
}

var L4Policy2 = &policy.L4Policy{
	Ingress: policy.L4DirectionPolicy{PortRules: L4PolicyMap3},
	Egress:  policy.L4DirectionPolicy{PortRules: L4PolicyMap2},
}

var PortRuleHeaderMatchSecret = &api.PortRuleHTTP{
	HeaderMatches: []*api.HeaderMatch{
		{
			Mismatch: "",
			Name:     "VeryImportantHeader",
			Secret: &api.Secret{
				Name:      "secretName",
				Namespace: "cilium-secrets",
			},
		},
	},
}

var PortRuleHeaderMatchSecretLogOnMismatch = &api.PortRuleHTTP{
	HeaderMatches: []*api.HeaderMatch{
		{
			Mismatch: api.MismatchActionLog,
			Name:     "VeryImportantHeader",
			Secret: &api.Secret{
				Name:      "secretName",
				Namespace: "cilium-secrets",
			},
		},
	},
}

func Test_getWildcardNetworkPolicyRules(t *testing.T) {
	xds := testXdsServer(t)
	version := testSelectorCache.GetSelectorSnapshot()

	t.Run("allow_wildcard_and_specific_rules", func(t *testing.T) {
		perSelectorPoliciesWithWildcard := policy.L7DataMap{
			cachedSelector1:           nil,
			cachedRequiresV2Selector1: nil,
			wildcardCachedSelector:    nil,
		}

		obtained, isPass, wildcardSelectorPrecedence := GetWildcardPortNetworkPolicyRules(ep, version, policyTypes.HighestPriority, policyTypes.LowestPriority, perSelectorPoliciesWithWildcard, false, false, "", xds.logger, xds.l7RulesTranslator)
		require.Equal(t, []*cilium.PortNetworkPolicyRule{{
			Precedence: uint32(policyTypes.MaxAllowPrecedence),
		}}, obtained)
		require.False(t, isPass)
		require.NotZero(t, wildcardSelectorPrecedence)
		require.True(t, wildcardSelectorPrecedence.IsAllow())
	})

	t.Run("non_wildcard_allow_and_deny_rules_are_grouped", func(t *testing.T) {
		// both cachedSelector2 and cachedSelector2 select identity 1001, but duplicates must have been removed
		perSelectorPolicies := policy.L7DataMap{
			cachedSelector2:           nil,
			cachedSelector1:           denyPerSelectorPolicy,
			cachedRequiresV2Selector1: nil,
		}

		obtained, isPass, wildcardSelectorPrecedence := GetWildcardPortNetworkPolicyRules(ep, version, policyTypes.HighestPriority, policyTypes.LowestPriority, perSelectorPolicies, false, false, "", xds.logger, xds.l7RulesTranslator)
		require.Equal(t, []*cilium.PortNetworkPolicyRule{{
			Precedence:     uint32(policyTypes.MaxDenyPrecedence),
			Verdict:        DenyVerdict,
			RemotePolicies: []uint32{1001, 1002},
		}, {
			Precedence:     uint32(policyTypes.MaxAllowPrecedence),
			RemotePolicies: []uint32{1001, 1002, 1003},
		}}, obtained)
		require.False(t, isPass)
		require.Zero(t, wildcardSelectorPrecedence)
	})

	t.Run("single_selector_wildcard_pass_sets_have_pass_and_precedence", func(t *testing.T) {
		passPriority := policyTypes.Priority(7)
		passPolicy := &policy.PerSelectorPolicy{
			Priority: passPriority,
			Verdict:  types.Pass,
		}

		obtained, isPass, wildcardSelectorPrecedence := GetWildcardPortNetworkPolicyRules(ep, version, policyTypes.HighestPriority, policyTypes.LowestPriority, policy.L7DataMap{
			wildcardCachedSelector: passPolicy,
		}, false, false, "", xds.logger, xds.l7RulesTranslator)

		require.Equal(t, []*cilium.PortNetworkPolicyRule{{
			Precedence: uint32(passPriority.ToPassPrecedence()),
			Verdict: &cilium.PortNetworkPolicyRule_PassPrecedence{
				PassPrecedence: uint32(policyTypes.LowestPriority.ToPassPrecedence()),
			},
		}}, obtained)
		require.True(t, isPass)
		require.Equal(t, passPriority.ToPassPrecedence(), wildcardSelectorPrecedence)
		require.True(t, wildcardSelectorPrecedence.IsPass())
	})

	t.Run("grouped_wildcard_pass_keeps_same_priority_allow_and_deny", func(t *testing.T) {
		passPriority := policyTypes.Priority(9)
		allowPriority := passPriority
		denyPriority := passPriority

		obtained, isPass, wildcardSelectorPrecedence := GetWildcardPortNetworkPolicyRules(ep, version, policyTypes.HighestPriority, policyTypes.LowestPriority, policy.L7DataMap{
			wildcardCachedSelector: {
				Priority: passPriority,
				Verdict:  types.Pass,
			},
			cachedSelector1: {
				Priority: allowPriority,
			},
			cachedSelector2: {
				Priority: denyPriority,
				Verdict:  types.Deny,
			},
		}, false, false, "", xds.logger, xds.l7RulesTranslator)

		require.True(t, isPass)
		require.Equal(t, passPriority.ToPassPrecedence(), wildcardSelectorPrecedence)
		require.Len(t, obtained, 3)
		require.Contains(t, obtained, &cilium.PortNetworkPolicyRule{
			Precedence: uint32(passPriority.ToPassPrecedence()),
			Verdict: &cilium.PortNetworkPolicyRule_PassPrecedence{
				PassPrecedence: uint32(policyTypes.LowestPriority.ToPassPrecedence()),
			},
		})
		require.Contains(t, obtained, &cilium.PortNetworkPolicyRule{
			Precedence:     uint32(allowPriority.ToAllowPrecedence()),
			RemotePolicies: []uint32{1001, 1002},
		})
		require.Contains(t, obtained, &cilium.PortNetworkPolicyRule{
			Precedence:     uint32(denyPriority.ToDenyPrecedence()),
			Verdict:        DenyVerdict,
			RemotePolicies: []uint32{1001, 1003},
		})
	})

	t.Run("grouped_non_wildcard_pass_with_empty_selection_is_skipped", func(t *testing.T) {
		noneCachedSelector, _ := testSelectorCache.AddIdentitySelectorForTest(dummySelectorCacheUser, api.EndpointSelectorNone)

		obtained, isPass, wildcardSelectorPrecedence := GetWildcardPortNetworkPolicyRules(ep, version, policyTypes.HighestPriority, policyTypes.LowestPriority, policy.L7DataMap{
			cachedSelector1: {
				Priority: policyTypes.Priority(3),
			},
			noneCachedSelector: {
				Priority: policyTypes.Priority(2),
				Verdict:  types.Pass,
			},
		}, false, false, "", xds.logger, xds.l7RulesTranslator)

		require.Equal(t, []*cilium.PortNetworkPolicyRule{{
			Precedence:     uint32(policyTypes.Priority(3).ToAllowPrecedence()),
			RemotePolicies: []uint32{1001, 1002},
		}}, obtained)
		require.False(t, isPass)
		require.Zero(t, wildcardSelectorPrecedence)
	})
}

func TestGetPortNetworkPolicyRule(t *testing.T) {
	xds := testXdsServer(t)

	version := testSelectorCache.GetSelectorSnapshot()

	obtained, canShortCircuit := GetPortNetworkPolicyRule(ep, version, cachedSelector1, L7Rules12, policyTypes.LowestPriority, policyTypes.LowestPriority, false, false, "", xds.l7RulesTranslator, xds.logger)
	require.Equal(t, ExpectedPortNetworkPolicyRule12, obtained)
	require.True(t, canShortCircuit)

	obtained, canShortCircuit = GetPortNetworkPolicyRule(ep, version, cachedSelector1, L7Rules12Deny, policyTypes.LowestPriority, policyTypes.LowestPriority, false, false, "", xds.l7RulesTranslator, xds.logger)
	require.Equal(t, ExpectedPortNetworkPolicyRule12Deny, obtained)
	require.False(t, canShortCircuit)

	obtained, canShortCircuit = GetPortNetworkPolicyRule(ep, version, cachedSelector1, L7Rules12HeaderMatch, policyTypes.LowestPriority, policyTypes.LowestPriority, false, false, "", xds.l7RulesTranslator, xds.logger)
	require.Equal(t, ExpectedPortNetworkPolicyRule122HeaderMatch, obtained)
	require.False(t, canShortCircuit)

	obtained, canShortCircuit = GetPortNetworkPolicyRule(ep, version, cachedSelector2, L7Rules1, policyTypes.LowestPriority, policyTypes.LowestPriority, false, false, "", xds.l7RulesTranslator, xds.logger)
	require.Equal(t, ExpectedPortNetworkPolicyRule1, obtained)
	require.True(t, canShortCircuit)

	// With precedence

	obtained, canShortCircuit = GetPortNetworkPolicyRule(ep, version, cachedSelector1, L7Rules12, policyTypes.HighestPriority, policyTypes.LowestPriority, false, false, "", xds.l7RulesTranslator, xds.logger)
	require.Equal(t, ExpectedPortNetworkPolicyRule12Precedence, obtained)
	require.True(t, canShortCircuit)

	obtained, canShortCircuit = GetPortNetworkPolicyRule(ep, version, cachedSelector1, L7Rules12Deny, policyTypes.HighestPriority, policyTypes.LowestPriority, false, false, "", xds.l7RulesTranslator, xds.logger)
	require.Equal(t, ExpectedPortNetworkPolicyRule12DenyPrecedence, obtained)
	require.False(t, canShortCircuit)

	obtained, canShortCircuit = GetPortNetworkPolicyRule(ep, version, cachedSelector1, L7Rules12HeaderMatch, policyTypes.HighestPriority, policyTypes.LowestPriority, false, false, "", xds.l7RulesTranslator, xds.logger)
	require.Equal(t, ExpectedPortNetworkPolicyRule122HeaderMatchPrecedence, obtained)
	require.False(t, canShortCircuit)

	obtained, canShortCircuit = GetPortNetworkPolicyRule(ep, version, cachedSelector2, L7Rules1, policyTypes.HighestPriority, policyTypes.LowestPriority, false, false, "", xds.l7RulesTranslator, xds.logger)
	require.Equal(t, ExpectedPortNetworkPolicyRule1Precedence, obtained)
	require.True(t, canShortCircuit)

	// with pass verdict

	obtained, canShortCircuit = GetPortNetworkPolicyRule(ep, version, cachedSelector1,
		&policy.PerSelectorPolicy{Verdict: types.Pass, Priority: 0xffff},
		0xffff, 0x1ffff, false, false, "", xds.l7RulesTranslator, xds.logger)
	require.Equal(t, &cilium.PortNetworkPolicyRule{
		Precedence:     0xff000000,
		Verdict:        &cilium.PortNetworkPolicyRule_PassPrecedence{PassPrecedence: 0xfe000000},
		RemotePolicies: []uint32{1001, 1002},
	}, obtained)
	require.True(t, canShortCircuit)
}

func TestGetDirectionNetworkPolicy(t *testing.T) {
	// L4+L7
	xds := testXdsServer(t)
	selectors := testSelectorCache.GetSelectorSnapshot()
	obtained := GetDirectionNetworkPolicy(ep, nil, selectors, &L4Policy1.Ingress, true, false, false, "ingress", "", xds.logger, xds.l7RulesTranslator)
	require.Equal(t, ExpectedPerPortPolicies12, obtained)

	// L4+L7 with header mods
	obtained = GetDirectionNetworkPolicy(ep, nil, selectors, &L4HeaderMatchPolicy1.Ingress, true, false, false, "ingress", "", xds.logger, xds.l7RulesTranslator)
	require.Equal(t, ExpectedPerPortPolicies122HeaderMatch, obtained)

	// L4+L7
	obtained = GetDirectionNetworkPolicy(ep, nil, selectors, &L4Policy1.Egress, true, false, false, "egress", "", xds.logger, xds.l7RulesTranslator)
	require.Equal(t, ExpectedPerPortPolicies1, obtained)

	// L4+L7 with Deny L3
	obtained = GetDirectionNetworkPolicy(ep, nil, selectors, &L4Deny2Policy1.Ingress, true, false, false, "ingress", "", xds.logger, xds.l7RulesTranslator)
	require.Equal(t, ExpectedPerPortPolicies1Deny2, obtained)

	// L4-only
	obtained = GetDirectionNetworkPolicy(ep, nil, selectors, &L4Policy4.Ingress, true, false, false, "ingress", "", xds.logger, xds.l7RulesTranslator)
	require.Equal(t, ExpectedPerPortPolicies, obtained)

	// L4-only
	obtained = GetDirectionNetworkPolicy(ep, nil, selectors, &L4Policy5.Ingress, true, false, false, "ingress", "", xds.logger, xds.l7RulesTranslator)
	require.Equal(t, ExpectedPerPortPoliciesWildcard, obtained)

	// L4-only with SNI
	obtained = GetDirectionNetworkPolicy(ep, nil, selectors, &L4SNIPolicy.Ingress, true, false, false, "ingress", "", xds.logger, xds.l7RulesTranslator)
	require.Equal(t, ExpectedPerPortPoliciesSNI, obtained)

	// with pass verdict
	obtained = GetDirectionNetworkPolicy(ep, nil, selectors, &L4PassPolicy.Ingress, true, false, false, "ingress", "", xds.logger, xds.l7RulesTranslator)
	require.Equal(t, ExpectedPerPortPoliciesPass, obtained)

}

func TestGetDirectionNetworkPolicyCoalescesFiltersByResolvedPort(t *testing.T) {
	xds := testXdsServer(t)
	selectors := testSelectorCache.GetSelectorSnapshot()

	t.Run("merges numeric and named port rules", func(t *testing.T) {
		ep := newProxyUpdaterMock(t, 0)
		egressPortFunc := getEgressNamedPortsFunc(map[identity.NumericIdentity]uint16{
			1001: 80,
			1002: 80,
		})
		l4DirectionPolicy := &policy.L4DirectionPolicy{
			PortRules: policy.NewL4PolicyMapWithValues(map[string]*policy.L4Filter{
				"80/TCP": {
					Port:     80,
					Protocol: api.ProtoTCP, U8Proto: u8proto.TCP,
					PerSelectorPolicies: policy.L7DataMap{
						cachedSelector2: nil,
					},
				},
				"http/TCP": {
					PortName: "http",
					Protocol: api.ProtoTCP, U8Proto: u8proto.TCP,
					PerSelectorPolicies: policy.L7DataMap{
						cachedSelector1: L7Rules12,
					},
				},
			}),
		}

		obtained := GetDirectionNetworkPolicy(ep, egressPortFunc, selectors, l4DirectionPolicy, true, false, false, "egress", "", xds.logger, xds.l7RulesTranslator)
		require.Len(t, obtained, 1)
		require.Equal(t, uint32(80), obtained[0].Port)
		require.Equal(t, envoy_config_core.SocketAddress_TCP, obtained[0].Protocol)
		require.Len(t, obtained[0].Rules, 2)
		require.Contains(t, obtained[0].Rules, &cilium.PortNetworkPolicyRule{
			Precedence:     uint32(policyTypes.MaxAllowPrecedence),
			RemotePolicies: []uint32{1001, 1003},
		})
		require.Contains(t, obtained[0].Rules, ExpectedPortNetworkPolicyRule12)
	})

	t.Run("prunes wildcard rules across filters", func(t *testing.T) {
		ep := newProxyUpdaterMock(t, 0)
		egressPortFunc := getEgressNamedPortsFunc(map[identity.NumericIdentity]uint16{
			1001: 80,
			1002: 80,
		})
		l4DirectionPolicy := &policy.L4DirectionPolicy{
			PortRules: policy.NewL4PolicyMapWithValues(map[string]*policy.L4Filter{
				"80/TCP": {
					Port:     80,
					Protocol: api.ProtoTCP, U8Proto: u8proto.TCP,
					PerSelectorPolicies: policy.L7DataMap{
						wildcardCachedSelector: nil,
					},
				},
				"http/TCP": {
					PortName: "http",
					Protocol: api.ProtoTCP, U8Proto: u8proto.TCP,
					PerSelectorPolicies: policy.L7DataMap{
						cachedSelector1: nil,
					},
				},
			}),
		}

		obtained := GetDirectionNetworkPolicy(ep, egressPortFunc, selectors, l4DirectionPolicy, true, false, false, "egress", "", xds.logger, xds.l7RulesTranslator)
		require.Equal(t, []*cilium.PortNetworkPolicy{{
			Port:     80,
			Protocol: envoy_config_core.SocketAddress_TCP,
			Rules: []*cilium.PortNetworkPolicyRule{{
				Precedence: uint32(policyTypes.MaxAllowPrecedence),
			}},
		}}, obtained)
	})

	t.Run("keeps named port header mutation rules across wildcard pruning", func(t *testing.T) {
		ep := newProxyUpdaterMock(t, 0)
		egressPortFunc := getEgressNamedPortsFunc(map[identity.NumericIdentity]uint16{
			1001: 80,
			1002: 80,
		})
		l4DirectionPolicy := &policy.L4DirectionPolicy{
			PortRules: policy.NewL4PolicyMapWithValues(map[string]*policy.L4Filter{
				"80/TCP": {
					Port:     80,
					Protocol: api.ProtoTCP, U8Proto: u8proto.TCP,
					PerSelectorPolicies: policy.L7DataMap{
						wildcardCachedSelector: &policy.PerSelectorPolicy{
							L7Parser: policy.ParserTypeHTTP,
						},
					},
				},
				"http/TCP": {
					PortName: "http",
					Protocol: api.ProtoTCP, U8Proto: u8proto.TCP,
					PerSelectorPolicies: policy.L7DataMap{
						cachedSelector1: L7Rules12HeaderMatch,
					},
				},
			}),
		}

		obtained := GetDirectionNetworkPolicy(ep, egressPortFunc, selectors, l4DirectionPolicy, true, false, false, "egress", "", xds.logger, xds.l7RulesTranslator)
		require.Equal(t, []*cilium.PortNetworkPolicy{{
			Port:     80,
			Protocol: envoy_config_core.SocketAddress_TCP,
			Rules: []*cilium.PortNetworkPolicyRule{{
				Precedence: uint32(policyTypes.MaxAllowPrecedence + 1),
			}, ExpectedPortNetworkPolicyRule122HeaderMatch},
		}}, obtained)
	})
}

func TestGetDirectionNetworkPolicyPortRanges(t *testing.T) {
	xds := testXdsServer(t)
	selectors := testSelectorCache.GetSelectorSnapshot()
	ep := newProxyUpdaterMock(t, 80)
	egressNamedPorts := getEgressNamedPortsFunc(map[identity.NumericIdentity]uint16{1001: 80, 1002: 80})

	for _, tt := range []struct {
		direction string
		ingress   bool
	}{
		{direction: "ingress", ingress: true},
		{direction: "egress"},
	} {
		t.Run(tt.direction, func(t *testing.T) {
			l4DirectionPolicy := &policy.L4DirectionPolicy{
				PortRules: policy.NewL4PolicyMapWithValues(map[string]*policy.L4Filter{
					"http/TCP": {
						PortName:            "http",
						EndPort:             90,
						Protocol:            api.ProtoTCP,
						U8Proto:             u8proto.TCP,
						Ingress:             tt.ingress,
						PerSelectorPolicies: policy.L7DataMap{cachedSelector1: nil},
					},
					"81-90/TCP": {
						Port:                81,
						EndPort:             90,
						Protocol:            api.ProtoTCP,
						U8Proto:             u8proto.TCP,
						Ingress:             tt.ingress,
						PerSelectorPolicies: policy.L7DataMap{cachedSelector1: nil},
					},
					"92-91/TCP": {
						Port:                92,
						EndPort:             91,
						Protocol:            api.ProtoTCP,
						U8Proto:             u8proto.TCP,
						Ingress:             tt.ingress,
						PerSelectorPolicies: policy.L7DataMap{cachedSelector1: nil},
					},
				}),
			}
			obtained := GetDirectionNetworkPolicy(ep, egressNamedPorts, selectors, l4DirectionPolicy, true, false, false, tt.direction, "", xds.logger, xds.l7RulesTranslator)
			require.Len(t, obtained, 3)
			require.Equal(t, uint32(80), obtained[0].GetPort())
			require.Zero(t, obtained[0].GetEndPort())
			require.Equal(t, uint32(81), obtained[1].GetPort())
			require.Equal(t, uint32(90), obtained[1].GetEndPort())
			require.Equal(t, uint32(92), obtained[2].GetPort())
			require.Zero(t, obtained[2].GetEndPort())
		})
	}
}

func TestGetDirectionNetworkPolicyEgressNamedPorts(t *testing.T) {
	xds := testXdsServer(t)
	selectors := testSelectorCache.GetSelectorSnapshot()

	t.Run("multi port filters remote policies per named port", func(t *testing.T) {
		ep := newProxyUpdaterMock(t, 0)
		egressPortFunc := getEgressNamedPortsFunc(map[identity.NumericIdentity]uint16{
			1001: 8080,
			1002: 9090,
		})
		l4DirectionPolicy := &policy.L4DirectionPolicy{
			PortRules: policy.NewL4PolicyMapWithValues(map[string]*policy.L4Filter{
				"http/TCP": {
					PortName: "http",
					Protocol: api.ProtoTCP, U8Proto: u8proto.TCP,
					PerSelectorPolicies: policy.L7DataMap{
						cachedSelector1: L7Rules12,
					},
				},
			}),
		}

		obtained := GetDirectionNetworkPolicy(ep, egressPortFunc, selectors, l4DirectionPolicy, true, false, false, "egress", "", xds.logger, xds.l7RulesTranslator)
		require.Equal(t, []*cilium.PortNetworkPolicy{{
			Port:     8080,
			Protocol: envoy_config_core.SocketAddress_TCP,
			Rules: []*cilium.PortNetworkPolicyRule{{
				Precedence:     uint32(policyTypes.MaxAllowPrecedence + 1),
				RemotePolicies: []uint32{1001},
				L7:             ExpectedHttpRule12,
			}},
		}, {
			Port:     9090,
			Protocol: envoy_config_core.SocketAddress_TCP,
			Rules: []*cilium.PortNetworkPolicyRule{{
				Precedence:     uint32(policyTypes.MaxAllowPrecedence + 1),
				RemotePolicies: []uint32{1002},
				L7:             ExpectedHttpRule12,
			}},
		}}, obtained)
	})

	t.Run("multi port wildcard selector becomes identity scoped", func(t *testing.T) {
		ep := newProxyUpdaterMock(t, 0)
		egressPortFunc := getEgressNamedPortsFunc(map[identity.NumericIdentity]uint16{
			1001: 8080,
			1002: 9090,
		})
		l4DirectionPolicy := &policy.L4DirectionPolicy{
			PortRules: policy.NewL4PolicyMapWithValues(map[string]*policy.L4Filter{
				"http/TCP": {
					PortName: "http",
					Protocol: api.ProtoTCP, U8Proto: u8proto.TCP,
					PerSelectorPolicies: policy.L7DataMap{
						wildcardCachedSelector: L7Rules12,
					},
				},
			}),
		}

		obtained := GetDirectionNetworkPolicy(ep, egressPortFunc, selectors, l4DirectionPolicy, true, false, false, "egress", "", xds.logger, xds.l7RulesTranslator)
		require.Equal(t, []*cilium.PortNetworkPolicy{{
			Port:     8080,
			Protocol: envoy_config_core.SocketAddress_TCP,
			Rules: []*cilium.PortNetworkPolicyRule{{
				Precedence:     uint32(policyTypes.MaxAllowPrecedence + 1),
				RemotePolicies: []uint32{1001},
				L7:             ExpectedHttpRule12,
			}},
		}, {
			Port:     9090,
			Protocol: envoy_config_core.SocketAddress_TCP,
			Rules: []*cilium.PortNetworkPolicyRule{{
				Precedence:     uint32(policyTypes.MaxAllowPrecedence + 1),
				RemotePolicies: []uint32{1002},
				L7:             ExpectedHttpRule12,
			}},
		}}, obtained)
	})

	t.Run("only identities with mapped ports are included", func(t *testing.T) {
		ep := newProxyUpdaterMock(t, 0)
		egressPortFunc := getEgressNamedPortsFunc(map[identity.NumericIdentity]uint16{
			1001: 8080,
		})
		l4DirectionPolicy := &policy.L4DirectionPolicy{
			PortRules: policy.NewL4PolicyMapWithValues(map[string]*policy.L4Filter{
				"http/TCP": {
					PortName: "http",
					Protocol: api.ProtoTCP, U8Proto: u8proto.TCP,
					PerSelectorPolicies: policy.L7DataMap{
						cachedSelector2: L7Rules1,
					},
				},
			}),
		}

		obtained := GetDirectionNetworkPolicy(ep, egressPortFunc, selectors, l4DirectionPolicy, true, false, false, "egress", "", xds.logger, xds.l7RulesTranslator)
		require.Equal(t, []*cilium.PortNetworkPolicy{{
			Port:     8080,
			Protocol: envoy_config_core.SocketAddress_TCP,
			Rules: []*cilium.PortNetworkPolicyRule{{
				Precedence:     uint32(policyTypes.MaxAllowPrecedence + 1),
				RemotePolicies: []uint32{1001},
				L7:             ExpectedHttpRule1,
			}},
		}}, obtained)
	})
}

func TestGetDirectionNetworkPolicyWildcardPass(t *testing.T) {
	xds := testXdsServer(t)
	selectors := testSelectorCache.GetSelectorSnapshot()

	t.Run("wildcard_pass_does_not_short_circuit_later_tiers", func(t *testing.T) {
		l4DirectionPolicy := &policy.L4DirectionPolicy{}
		*l4DirectionPolicy = policy.NewL4DirectionPolicyForTest(policy.NewL4PolicyMapWithValues(map[string]*policy.L4Filter{
			"0/TCP": {
				Tier:     0,
				Port:     0,
				Protocol: api.ProtoTCP, U8Proto: u8proto.TCP,
				PerSelectorPolicies: policy.L7DataMap{
					wildcardCachedSelector: {
						Priority: policyTypes.HighestPriority,
						Verdict:  types.Pass,
					},
				},
			},
			"443/TCP": {
				Tier:     1,
				Port:     443,
				Protocol: api.ProtoTCP, U8Proto: u8proto.TCP,
				PerSelectorPolicies: policy.L7DataMap{
					cachedSelector1: {
						Priority: policyTypes.Priority(0x100),
					},
				},
			},
		}), []types.Priority{0, 0x100})

		obtained := GetDirectionNetworkPolicy(ep, nil, selectors, l4DirectionPolicy, true, false, false, "ingress", "", xds.logger, xds.l7RulesTranslator)
		require.Equal(t, []*cilium.PortNetworkPolicy{{
			Port:     0,
			Protocol: envoy_config_core.SocketAddress_TCP,
			Rules: []*cilium.PortNetworkPolicyRule{{
				Precedence: uint32(policyTypes.HighestPriority.ToPassPrecedence()),
				Verdict: &cilium.PortNetworkPolicyRule_PassPrecedence{
					PassPrecedence: uint32(policyTypes.Priority(0xff).ToPassPrecedence()),
				},
			}},
		}, {
			Port:     443,
			Protocol: envoy_config_core.SocketAddress_TCP,
			Rules: []*cilium.PortNetworkPolicyRule{{
				Precedence:     uint32(policyTypes.Priority(0x100).ToAllowPrecedence()),
				RemotePolicies: []uint32{1001, 1002},
			}},
		}}, obtained)
	})

	t.Run("port_specific_pass_does_not_short_circuit_later_tiers", func(t *testing.T) {
		passPriority := policyTypes.HighestPriority
		denyPriority := policyTypes.Priority(1)
		baselinePriority := policyTypes.Priority(0x100)
		l4DirectionPolicy := &policy.L4DirectionPolicy{}
		*l4DirectionPolicy = policy.NewL4DirectionPolicyForTest(policy.NewL4PolicyMapWithValues(map[string]*policy.L4Filter{
			"normal-deny/TCP": {
				Tier:     0,
				Port:     0,
				Protocol: api.ProtoTCP, U8Proto: u8proto.TCP,
				PerSelectorPolicies: policy.L7DataMap{
					wildcardCachedSelector: {
						Priority: denyPriority,
						Verdict:  types.Deny,
					},
				},
			},
			"normal-pass-8080/TCP": {
				Tier:     0,
				Port:     8080,
				Protocol: api.ProtoTCP, U8Proto: u8proto.TCP,
				PerSelectorPolicies: policy.L7DataMap{
					cachedSelector1: {
						Priority: passPriority,
						Verdict:  types.Pass,
						L7Parser: policy.ParserTypeHTTP,
						L7Rules:  api.L7Rules{HTTP: []api.PortRuleHTTP{*PortRuleHTTP1}},
					},
				},
			},
			"baseline-allow-8080/TCP": {
				Tier:     1,
				Port:     8080,
				Protocol: api.ProtoTCP, U8Proto: u8proto.TCP,
				PerSelectorPolicies: policy.L7DataMap{
					cachedSelector1: {
						Priority: baselinePriority,
						L7Parser: policy.ParserTypeHTTP,
						L7Rules:  api.L7Rules{HTTP: []api.PortRuleHTTP{*PortRuleHTTP1}},
					},
				},
			},
		}), []types.Priority{0, baselinePriority})

		obtained := GetDirectionNetworkPolicy(ep, nil, selectors, l4DirectionPolicy, true, false, false, "ingress", "", xds.logger, xds.l7RulesTranslator)
		require.Equal(t, []*cilium.PortNetworkPolicy{{
			Port:     0,
			Protocol: envoy_config_core.SocketAddress_TCP,
			Rules: []*cilium.PortNetworkPolicyRule{{
				Precedence: uint32(denyPriority.ToDenyPrecedence()),
				Verdict:    DenyVerdict,
			}},
		}, {
			Port:     8080,
			Protocol: envoy_config_core.SocketAddress_TCP,
			Rules: []*cilium.PortNetworkPolicyRule{{
				Precedence: uint32(passPriority.ToPassPrecedence()),
				Verdict: &cilium.PortNetworkPolicyRule_PassPrecedence{
					PassPrecedence: uint32(policyTypes.Priority(0xff).ToPassPrecedence()),
				},
				RemotePolicies: []uint32{1001, 1002},
				L7:             ExpectedHttpRule1,
			}},
		}, {
			Port:     8080,
			Protocol: envoy_config_core.SocketAddress_TCP,
			Rules: []*cilium.PortNetworkPolicyRule{{
				Precedence:     uint32(baselinePriority.ToAllowPrecedence() + 1),
				RemotePolicies: []uint32{1001, 1002},
				L7:             ExpectedHttpRule1,
			}},
		}}, obtained)
	})

	t.Run("wildcard_pass_keeps_same_priority_port_rules", func(t *testing.T) {
		passPriority := policyTypes.HighestPriority
		l4DirectionPolicy := &policy.L4DirectionPolicy{}
		*l4DirectionPolicy = policy.NewL4DirectionPolicyForTest(policy.NewL4PolicyMapWithValues(map[string]*policy.L4Filter{
			"0/TCP": {
				Port:     0,
				Protocol: api.ProtoAny, U8Proto: u8proto.ANY,
				PerSelectorPolicies: policy.L7DataMap{
					wildcardCachedSelector: {
						Priority: passPriority,
						Verdict:  types.Pass,
					},
				},
			},
			"80/TCP": {
				Port:     80,
				Protocol: api.ProtoTCP, U8Proto: u8proto.TCP,
				PerSelectorPolicies: policy.L7DataMap{
					cachedSelector1: {
						Priority: passPriority,
					},
					cachedSelector2: {
						Priority: passPriority,
						Verdict:  types.Deny,
					},
				},
			},
		}), []types.Priority{0})

		obtained := GetDirectionNetworkPolicy(ep, nil, selectors, l4DirectionPolicy, true, false, false, "ingress", "", xds.logger, xds.l7RulesTranslator)
		require.Equal(t, []*cilium.PortNetworkPolicy{{
			Port:     0,
			Protocol: envoy_config_core.SocketAddress_TCP,
			Rules: []*cilium.PortNetworkPolicyRule{{
				Precedence: uint32(passPriority.ToPassPrecedence()),
				Verdict: &cilium.PortNetworkPolicyRule_PassPrecedence{
					PassPrecedence: uint32(policyTypes.LowestPriority.ToPassPrecedence()),
				},
			}},
		}, {
			Port:     80,
			Protocol: envoy_config_core.SocketAddress_TCP,
			Rules: []*cilium.PortNetworkPolicyRule{{
				Precedence:     uint32(passPriority.ToDenyPrecedence()),
				Verdict:        DenyVerdict,
				RemotePolicies: []uint32{1001, 1003},
			}, {
				Precedence:     uint32(passPriority.ToAllowPrecedence()),
				RemotePolicies: []uint32{1001, 1002},
			}},
		}}, obtained)
	})

	t.Run("wildcard_pass_suppresses_lower_priority_port_rules", func(t *testing.T) {
		passPriority := policyTypes.HighestPriority
		l4DirectionPolicy := &policy.L4DirectionPolicy{}
		*l4DirectionPolicy = policy.NewL4DirectionPolicyForTest(policy.NewL4PolicyMapWithValues(map[string]*policy.L4Filter{
			"0/TCP": {
				Port:     0,
				Protocol: api.ProtoAny,
				PerSelectorPolicies: policy.L7DataMap{
					wildcardCachedSelector: {
						Priority: passPriority,
						Verdict:  types.Pass,
					},
				},
			},
			"80/TCP": {
				Port:     80,
				Protocol: api.ProtoTCP, U8Proto: u8proto.TCP,
				PerSelectorPolicies: policy.L7DataMap{
					cachedSelector1: {
						Priority: passPriority + 1,
					},
					cachedSelector2: {
						Priority: passPriority + 2,
						Verdict:  types.Deny,
					},
				},
			},
		}), []types.Priority{0})

		obtained := GetDirectionNetworkPolicy(ep, nil, selectors, l4DirectionPolicy, true, false, false, "ingress", "", xds.logger, xds.l7RulesTranslator)
		require.Equal(t, []*cilium.PortNetworkPolicy{{
			Port:     0,
			Protocol: envoy_config_core.SocketAddress_TCP,
			Rules: []*cilium.PortNetworkPolicyRule{{
				Precedence: uint32(passPriority.ToPassPrecedence()),
				Verdict: &cilium.PortNetworkPolicyRule_PassPrecedence{
					PassPrecedence: uint32(policyTypes.LowestPriority.ToPassPrecedence()),
				},
			}},
		}}, obtained)
	})
}

func TestGetDirectionNetworkPolicyWildcardRedirect(t *testing.T) {
	xds := testXdsServer(t)
	selectors := testSelectorCache.GetSelectorSnapshot()

	const listener1ProxyPort = uint16(19001)
	redirectEP := &listenerProxyUpdaterMock{
		ProxyUpdaterMock: &test.ProxyUpdaterMock{
			Id:   ep.Id,
			Ipv4: ep.Ipv4,
			Ipv6: ep.Ipv6,
		},
		listenerProxyPorts: map[string]uint16{
			"listener1": listener1ProxyPort,
		},
	}

	testCases := []struct {
		name             string
		redirectProtocol api.L4Proto
		redirectPriority policyTypes.Priority
		port80Policy     *policy.PerSelectorPolicy
		expected         []*cilium.PortNetworkPolicy
	}{
		{
			name:             "tcp_same_priority_keeps_port_rule",
			redirectProtocol: api.ProtoTCP,
			redirectPriority: policyTypes.HighestPriority,
			port80Policy:     &policy.PerSelectorPolicy{Priority: policyTypes.HighestPriority},
			expected: []*cilium.PortNetworkPolicy{
				{
					Port:     0,
					Protocol: envoy_config_core.SocketAddress_TCP,
					Rules: []*cilium.PortNetworkPolicyRule{{
						Precedence: uint32(policyTypes.HighestPriority.ToPrecedenceWithListenerPriority(false, true, policy.ListenerPriorityCRD)),
						ProxyId:    uint32(listener1ProxyPort),
					}},
				},
				{
					Port:     80,
					Protocol: envoy_config_core.SocketAddress_TCP,
					Rules: []*cilium.PortNetworkPolicyRule{{
						Precedence:     uint32(policyTypes.HighestPriority.ToAllowPrecedence()),
						RemotePolicies: []uint32{1001, 1002},
					}},
				},
			},
		},
		{
			name:             "tcp_higher_priority_suppresses_port_rule",
			redirectProtocol: api.ProtoTCP,
			redirectPriority: policyTypes.HighestPriority,
			port80Policy:     &policy.PerSelectorPolicy{Priority: policyTypes.Priority(1)},
			expected: []*cilium.PortNetworkPolicy{
				{
					Port:     0,
					Protocol: envoy_config_core.SocketAddress_TCP,
					Rules: []*cilium.PortNetworkPolicyRule{{
						Precedence: uint32(policyTypes.HighestPriority.ToPrecedenceWithListenerPriority(false, true, policy.ListenerPriorityCRD)),
						ProxyId:    uint32(listener1ProxyPort),
					}},
				},
			},
		},
		{
			name:             "any_protocol_redirect_is_sent_to_envoy_as_tcp",
			redirectProtocol: api.ProtoAny,
			redirectPriority: policyTypes.HighestPriority,
			port80Policy:     &policy.PerSelectorPolicy{Priority: policyTypes.HighestPriority},
			expected: []*cilium.PortNetworkPolicy{
				{
					Port:     0,
					Protocol: envoy_config_core.SocketAddress_TCP,
					Rules: []*cilium.PortNetworkPolicyRule{{
						Precedence: uint32(policyTypes.HighestPriority.ToPrecedenceWithListenerPriority(false, true, policy.ListenerPriorityCRD)),
						ProxyId:    uint32(listener1ProxyPort),
					}},
				},
				{
					Port:     80,
					Protocol: envoy_config_core.SocketAddress_TCP,
					Rules: []*cilium.PortNetworkPolicyRule{{
						Precedence:     uint32(policyTypes.HighestPriority.ToAllowPrecedence()),
						RemotePolicies: []uint32{1001, 1002},
					}},
				},
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			redirectPolicy := &policy.PerSelectorPolicy{
				Priority:         tc.redirectPriority,
				L7Parser:         policy.ParserTypeCRD,
				Listener:         "listener1",
				ListenerPriority: policy.ListenerPriorityCRD,
			}

			u8p, err := u8proto.ParseProtocol(string(tc.redirectProtocol))
			require.NoError(t, err)

			l4DirectionPolicy := &policy.L4DirectionPolicy{
				PortRules: policy.NewL4PolicyMapWithValues(map[string]*policy.L4Filter{
					"0/" + string(tc.redirectProtocol): {
						Port:     0,
						Protocol: tc.redirectProtocol, U8Proto: u8p,
						PerSelectorPolicies: policy.L7DataMap{
							wildcardCachedSelector: redirectPolicy,
						},
					},
					"80/TCP": {
						Port:     80,
						Protocol: api.ProtoTCP, U8Proto: u8proto.TCP,
						PerSelectorPolicies: policy.L7DataMap{
							cachedSelector1: tc.port80Policy,
						},
					},
				}),
			}

			obtained := GetDirectionNetworkPolicy(redirectEP, nil, selectors, l4DirectionPolicy, true, false, false, "ingress", "", xds.logger, xds.l7RulesTranslator)
			require.Equal(t, tc.expected, obtained)
		})
	}
}

func TestCNPWildcardPortListenerRedirectToEnvoy(t *testing.T) {
	logger := hivetest.Logger(t)
	xds := testXdsServer(t)

	localIdentity := identity.NewIdentity(9001, labels.LabelArray{
		labels.NewLabel("id", "a", labels.LabelSourceK8s),
		labels.NewLabel(k8sConst.PodNamespaceLabel, "default", labels.LabelSourceK8s),
	}.Labels())

	idMgr := identitymanager.NewIDManager(logger)
	repo := policy.NewPolicyRepository(
		logger,
		cmtypes.DefaultClusterInfo,
		identity.IdentityMap{localIdentity.ID: localIdentity.Labels},
		nil,
		envoypolicy.NewEnvoyL7RulesTranslator(logger, certificatemanager.NewMockSecretManagerInline()),
		idMgr,
		testpolicy.NewPolicyMetricsNoop(),
	)
	idMgr.Subscribe(testpolicy.SelectorCacheObserver{Cache: repo.GetSubjectSelectorCache()})
	idMgr.Add(localIdentity)
	t.Cleanup(func() {
		idMgr.Remove(localIdentity)
	})

	cnpRule := &api.Rule{
		EndpointSelector: api.NewESFromLabels(labels.ParseSelectLabel("id=a")),
		Egress: []api.EgressRule{{
			EgressCommonRule: api.EgressCommonRule{
				ToEndpoints: []api.EndpointSelector{api.WildcardEndpointSelector},
			},
			ToPorts: []api.PortRule{{
				Ports: []api.PortProtocol{{
					Port:     "0",
					Protocol: api.ProtoAny,
				}},
				Listener: &api.Listener{
					EnvoyConfig: &api.EnvoyConfig{
						Kind: "CiliumEnvoyConfig",
						Name: "test-cec",
					},
					Name: "listener1",
				},
			}},
		}},
	}
	require.NoError(t, cnpRule.ValidateAndSanitize())
	repo.MustAddList(api.Rules{cnpRule})

	selPolicy, _, err := repo.ComputeSelectorPolicy(localIdentity)
	require.NoError(t, err)
	t.Cleanup(func() { selPolicy.Supersede() })

	const listenerProxyPort = uint16(19001)
	const qualifiedListener = "default/test-cec/listener1"
	redirectEP := &listenerProxyUpdaterMock{
		ProxyUpdaterMock: &test.ProxyUpdaterMock{
			Id:   ep.Id,
			Ipv4: ep.Ipv4,
			Ipv6: ep.Ipv6,
		},
		listenerProxyPorts: map[string]uint16{
			qualifiedListener: listenerProxyPort,
		},
	}

	epp := selPolicy.DistillPolicy(logger, redirectEP, nil)
	t.Cleanup(func() {
		epp.Detach(logger)
	})

	obtained := GetDirectionNetworkPolicy(
		redirectEP,
		nil,
		epp.GetPolicySelectors(),
		&epp.SelectorPolicy.L4Policy.Egress,
		true,
		false,
		false,
		"egress",
		"",
		xds.logger,
		xds.l7RulesTranslator,
	)

	require.Equal(t, []*cilium.PortNetworkPolicy{{
		Port:     0,
		Protocol: envoy_config_core.SocketAddress_TCP,
		Rules: []*cilium.PortNetworkPolicyRule{{
			Precedence: uint32(policyTypes.HighestPriority.ToPrecedenceWithListenerPriority(false, true, policy.ListenerPriorityCRD)),
			ProxyId:    uint32(listenerProxyPort),
		}},
	}}, obtained)
}

func TestGetNetworkPolicy(t *testing.T) {
	xds := testXdsServer(t)
	selectors := testSelectorCache.GetSelectorSnapshot()
	obtained := GetNetworkPolicy(ep, nil, selectors, []string{IPv4Addr}, L4Policy1, true, true, false, false, "", xds.logger, xds.l7RulesTranslator)
	expected := &cilium.NetworkPolicy{
		EndpointIps:            []string{IPv4Addr},
		EndpointId:             uint64(ep.GetID()),
		IngressPerPortPolicies: ExpectedPerPortPolicies12,
		EgressPerPortPolicies:  ExpectedPerPortPolicies1,
	}
	require.Equal(t, expected, obtained)
}

func TestGetNetworkPolicyWildcard(t *testing.T) {
	xds := testXdsServer(t)
	selectors := testSelectorCache.GetSelectorSnapshot()
	obtained := GetNetworkPolicy(ep, nil, selectors, []string{IPv4Addr}, L4Policy2, true, true, false, false, "", xds.logger, xds.l7RulesTranslator)
	expected := &cilium.NetworkPolicy{
		EndpointIps:            []string{IPv4Addr},
		EndpointId:             uint64(ep.GetID()),
		IngressPerPortPolicies: ExpectedPerPortPolicies12Wildcard,
		EgressPerPortPolicies:  ExpectedPerPortPolicies1,
	}
	require.Equal(t, expected, obtained)
}

func TestGetNetworkPolicyDeny(t *testing.T) {
	xds := testXdsServer(t)
	selectors := testSelectorCache.GetSelectorSnapshot()
	obtained := GetNetworkPolicy(ep, nil, selectors, []string{IPv4Addr}, L4Policy1RequiresV2, true, true, false, false, "", xds.logger, xds.l7RulesTranslator)
	expected := &cilium.NetworkPolicy{
		EndpointIps:            []string{IPv4Addr},
		EndpointId:             uint64(ep.GetID()),
		IngressPerPortPolicies: ExpectedPerPortPolicies12RequiresV2,
		EgressPerPortPolicies:  ExpectedPerPortPolicies1,
	}
	require.Equal(t, expected, obtained)
}

func TestGetNetworkPolicyWildcardDeny(t *testing.T) {
	xds := testXdsServer(t)
	selectors := testSelectorCache.GetSelectorSnapshot()
	obtained := GetNetworkPolicy(ep, nil, selectors, []string{IPv4Addr}, L4Policy1RequiresV2, true, true, false, false, "", xds.logger, xds.l7RulesTranslator)
	expected := &cilium.NetworkPolicy{
		EndpointIps:            []string{IPv4Addr},
		EndpointId:             uint64(ep.GetID()),
		IngressPerPortPolicies: ExpectedPerPortPolicies12RequiresV2,
		EgressPerPortPolicies:  ExpectedPerPortPolicies1,
	}
	require.Equal(t, expected, obtained)
}

func TestGetNetworkPolicyNil(t *testing.T) {
	xds := testXdsServer(t)
	selectors := testSelectorCache.GetSelectorSnapshot()
	obtained := GetNetworkPolicy(ep, nil, selectors, []string{IPv4Addr}, nil, true, true, false, false, "", xds.logger, xds.l7RulesTranslator)
	expected := &cilium.NetworkPolicy{
		EndpointIps:            []string{IPv4Addr},
		EndpointId:             uint64(ep.GetID()),
		IngressPerPortPolicies: nil,
		EgressPerPortPolicies:  nil,
	}
	require.Equal(t, expected, obtained)
}

func TestGetNetworkPolicyIngressNotEnforced(t *testing.T) {
	xds := testXdsServer(t)
	selectors := testSelectorCache.GetSelectorSnapshot()
	obtained := GetNetworkPolicy(ep, nil, selectors, []string{IPv4Addr}, L4Policy2, false, true, false, false, "", xds.logger, xds.l7RulesTranslator)
	expected := &cilium.NetworkPolicy{
		EndpointIps:            []string{IPv4Addr},
		EndpointId:             uint64(ep.GetID()),
		IngressPerPortPolicies: allowAllPortNetworkPolicy,
		EgressPerPortPolicies:  ExpectedPerPortPolicies1,
	}
	require.Equal(t, expected, obtained)
}

func TestGetNetworkPolicyEgressNotEnforced(t *testing.T) {
	xds := testXdsServer(t)
	selectors := testSelectorCache.GetSelectorSnapshot()
	obtained := GetNetworkPolicy(ep, nil, selectors, []string{IPv4Addr}, L4Policy1RequiresV2, true, false, false, false, "", xds.logger, xds.l7RulesTranslator)
	expected := &cilium.NetworkPolicy{
		EndpointIps:            []string{IPv4Addr},
		EndpointId:             uint64(ep.GetID()),
		IngressPerPortPolicies: ExpectedPerPortPolicies12RequiresV2,
		EgressPerPortPolicies:  allowAllPortNetworkPolicy,
	}
	require.Equal(t, expected, obtained)
}

var fullValuesTLSContext = &policy.TLSContext{
	TrustedCA:        "foo",
	CertificateChain: "certchain",
	PrivateKey:       "privatekey",
	Secret: k8sTypes.NamespacedName{
		Name:      "testsecret",
		Namespace: "testnamespace",
	},
}

var onlyTrustedCAOriginatingTLSContext = &policy.TLSContext{
	TrustedCA: "foo",
	Secret: k8sTypes.NamespacedName{
		Name:      "testsecret",
		Namespace: "testnamespace",
	},
}

var onlyTerminationDetailsTLSContext = &policy.TLSContext{
	CertificateChain: "certchain",
	PrivateKey:       "privatekey",
	Secret: k8sTypes.NamespacedName{
		Name:      "testsecret",
		Namespace: "testnamespace",
	},
}

var fullValuesTLSContextFromFile = &policy.TLSContext{
	TrustedCA:        "foo",
	CertificateChain: "certchain",
	PrivateKey:       "privatekey",
	FromFile:         true,
	Secret: k8sTypes.NamespacedName{
		Name:      "testsecret",
		Namespace: "testnamespace",
	},
}

var onlyTrustedCAOriginatingTLSContextFromFile = &policy.TLSContext{
	TrustedCA: "foo",
	FromFile:  true,
	Secret: k8sTypes.NamespacedName{
		Name:      "testsecret",
		Namespace: "testnamespace",
	},
}

var onlyTerminationDetailsTLSContextFromFile = &policy.TLSContext{
	CertificateChain: "certchain",
	PrivateKey:       "privatekey",
	FromFile:         true,
	Secret: k8sTypes.NamespacedName{
		Name:      "testsecret",
		Namespace: "testnamespace",
	},
}

// newL4PolicyTLSEgress is a small helper to reduce boilerplate.
func newL4PolicyTLSEgress(tls *policy.TLSContext) *policy.L4Policy {
	return &policy.L4Policy{
		Egress: policy.L4DirectionPolicy{PortRules: policy.NewL4PolicyMapWithValues(map[string]*policy.L4Filter{
			"443/TCP": {
				Port: 443, Protocol: api.ProtoTCP, U8Proto: u8proto.TCP,
				PerSelectorPolicies: policy.L7DataMap{
					cachedSelector1: &policy.PerSelectorPolicy{
						L7Parser:       "tls",
						OriginatingTLS: tls,
					},
				},
			},
		})},
	}
}

var L4PolicyTLSEgressFullValues = newL4PolicyTLSEgress(fullValuesTLSContext)

var L4PolicyTLSEgressFullValuesFromFile = newL4PolicyTLSEgress(fullValuesTLSContextFromFile)

var L4PolicyTLSEgressOnlyTrustedCA = newL4PolicyTLSEgress(onlyTrustedCAOriginatingTLSContext)

var L4PolicyTLSEgressOnlyTrustedCAFromFile = newL4PolicyTLSEgress(onlyTrustedCAOriginatingTLSContextFromFile)

func newEgressPortNetworkPolicyReturnVal(tls *cilium.TLSContext) []*cilium.PortNetworkPolicy {
	return []*cilium.PortNetworkPolicy{
		{
			Port:     443,
			Protocol: envoy_config_core.SocketAddress_TCP,
			Rules: []*cilium.PortNetworkPolicyRule{{
				Precedence:         uint32(policyTypes.MaxAllowPrecedence + 1),
				RemotePolicies:     []uint32{1001, 1002},
				UpstreamTlsContext: tls,
			}},
		},
	}
}

var ciliumTLSContextOnlyValidatingSDSDetails = &cilium.TLSContext{
	ValidationContextSdsSecret: syncnames.SyncedSDSSecretName("cilium-secrets", k8sTypes.NamespacedName{Namespace: "testnamespace", Name: "testsecret"}),
}

var ciliumTLSContextOnlySDSDetails = &cilium.TLSContext{
	TlsSdsSecret: syncnames.SyncedSDSSecretName("cilium-secrets", k8sTypes.NamespacedName{Namespace: "testnamespace", Name: "testsecret"}),
}

var ciliumTLSContextOnlyTrustedCa = &cilium.TLSContext{
	TrustedCa: "foo",
}

var ciliumTLSContextAllDetails = &cilium.TLSContext{
	TrustedCa:        "foo",
	CertificateChain: "certchain",
	PrivateKey:       "privatekey",
}

var ciliumTLSContextOnlyTerminationDetails = &cilium.TLSContext{
	CertificateChain: "certchain",
	PrivateKey:       "privatekey",
}

var ExpectedPerPortPoliciesTLSEgress = newEgressPortNetworkPolicyReturnVal(ciliumTLSContextOnlyValidatingSDSDetails)

var ExpectedPerPortPoliciesTLSEgressNoSync = newEgressPortNetworkPolicyReturnVal(ciliumTLSContextOnlyTrustedCa)

var ExpectedPerPortPoliciesTLSEgressNoSyncUseFullContext = newEgressPortNetworkPolicyReturnVal(ciliumTLSContextAllDetails)

func TestToEnvoyTLSContextTrustBundle(t *testing.T) {
	secret := k8sTypes.NamespacedName{Namespace: "testnamespace", Name: "testsecret"}
	bundle := k8sTypes.NamespacedName{Namespace: "testnamespace", Name: "testbundle"}

	mutual := &cilium.TLSContext{
		TlsSdsSecret:               syncnames.SyncedSDSSecretName("cilium-secrets", secret),
		ValidationContextSdsSecret: syncnames.SyncedSDSSecretName("cilium-secrets", bundle),
	}

	for _, tc := range []struct {
		name            string
		tls             *policy.TLSContext
		wantOriginating *cilium.TLSContext
		wantTerminating *cilium.TLSContext
	}{
		{
			name:            "without trust bundle",
			tls:             &policy.TLSContext{Secret: secret},
			wantOriginating: ciliumTLSContextOnlyValidatingSDSDetails,
			wantTerminating: ciliumTLSContextOnlySDSDetails,
		},
		{
			name:            "with Secret trust bundle",
			tls:             &policy.TLSContext{Secret: secret, TrustBundle: bundle},
			wantOriginating: mutual,
			wantTerminating: mutual,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.wantOriginating, toEnvoyOriginatingTLSContext(tc.tls, "cilium-secrets", true, false))
			require.Equal(t, tc.wantTerminating, toEnvoyTerminatingTLSContext(tc.tls, "cilium-secrets", true, false))
		})
	}
}

func newL4PolicyTLSIngress(tls *policy.TLSContext) *policy.L4Policy {
	return &policy.L4Policy{
		Ingress: policy.L4DirectionPolicy{PortRules: policy.NewL4PolicyMapWithValues(map[string]*policy.L4Filter{
			"443/TCP": {
				Port: 443, Protocol: api.ProtoTCP, U8Proto: u8proto.TCP,
				PerSelectorPolicies: policy.L7DataMap{
					cachedSelector1: &policy.PerSelectorPolicy{
						L7Parser:       "tls",
						TerminatingTLS: tls,
					},
				},
			},
		})},
	}
}

var L4PolicyTLSIngressFullValues = newL4PolicyTLSIngress(fullValuesTLSContext)

var L4PolicyTLSIngressFullValuesFromFile = newL4PolicyTLSIngress(fullValuesTLSContextFromFile)

var L4PolicyTLSIngressOnlyTerminationDetails = newL4PolicyTLSIngress(onlyTerminationDetailsTLSContext)

var L4PolicyTLSIngressOnlyTerminationDetailsFromFile = newL4PolicyTLSIngress(onlyTerminationDetailsTLSContextFromFile)

func newIngressPortNetworkPolicyReturnVal(tls *cilium.TLSContext) []*cilium.PortNetworkPolicy {
	return []*cilium.PortNetworkPolicy{
		{
			Port:     443,
			Protocol: envoy_config_core.SocketAddress_TCP,
			Rules: []*cilium.PortNetworkPolicyRule{{
				Precedence:           uint32(policyTypes.MaxAllowPrecedence + 1),
				RemotePolicies:       []uint32{1001, 1002},
				DownstreamTlsContext: tls,
			}},
		},
	}
}

var ExpectedPerPortPoliciesTLSIngress = newIngressPortNetworkPolicyReturnVal(ciliumTLSContextOnlySDSDetails)

var ExpectedPerPortPoliciesTLSIngressNoSync = newIngressPortNetworkPolicyReturnVal(ciliumTLSContextOnlyTerminationDetails)

var ExpectedPerPortPoliciesTLSIngressNoSyncUseFullContext = newIngressPortNetworkPolicyReturnVal(ciliumTLSContextAllDetails)

var L4PolicyTLSFullContext = &policy.L4Policy{
	Ingress: policy.L4DirectionPolicy{PortRules: policy.NewL4PolicyMapWithValues(map[string]*policy.L4Filter{
		"443/TCP": {
			Port: 443, Protocol: api.ProtoTCP, U8Proto: u8proto.TCP,
			PerSelectorPolicies: policy.L7DataMap{
				cachedSelector1: &policy.PerSelectorPolicy{
					L7Parser: "tls",
					TerminatingTLS: &policy.TLSContext{
						CertificateChain: "terminatingCertchain",
						PrivateKey:       "terminatingKey",
						TrustedCA:        "terminatingCA",
						Secret: k8sTypes.NamespacedName{
							Name:      "terminating-tls",
							Namespace: "tlsns",
						},
					},
					OriginatingTLS: &policy.TLSContext{
						CertificateChain: "originatingCertchain",
						PrivateKey:       "originatingKey",
						TrustedCA:        "originatingCA",
						Secret: k8sTypes.NamespacedName{
							Name:      "originating-tls",
							Namespace: "tlsns",
						},
					},
				},
			},
			Ingress: true,
		},
	})},
}

var ExpectedPerPortPoliciesTLSFullContext = []*cilium.PortNetworkPolicy{
	{
		Port:     443,
		Protocol: envoy_config_core.SocketAddress_TCP,
		Rules: []*cilium.PortNetworkPolicyRule{{
			Precedence:     uint32(policyTypes.MaxAllowPrecedence + 1),
			RemotePolicies: []uint32{1001, 1002},
			DownstreamTlsContext: &cilium.TLSContext{
				CertificateChain: "terminatingCertchain",
				PrivateKey:       "terminatingKey",
				TrustedCa:        "terminatingCA",
			},
			UpstreamTlsContext: &cilium.TLSContext{
				CertificateChain: "originatingCertchain",
				PrivateKey:       "originatingKey",
				TrustedCa:        "originatingCA",
			},
		}},
	},
}

var ExpectedPerPortPoliciesTLSNotFullContext = []*cilium.PortNetworkPolicy{
	{
		Port:     443,
		Protocol: envoy_config_core.SocketAddress_TCP,
		Rules: []*cilium.PortNetworkPolicyRule{{
			Precedence:     uint32(policyTypes.MaxAllowPrecedence + 1),
			RemotePolicies: []uint32{1001, 1002},
			DownstreamTlsContext: &cilium.TLSContext{
				CertificateChain: "terminatingCertchain",
				PrivateKey:       "terminatingKey",
			},
			UpstreamTlsContext: &cilium.TLSContext{
				TrustedCa: "originatingCA",
			},
		}},
	},
}

var ExpectedPerPortPoliciesBothWaysTLSSDS = []*cilium.PortNetworkPolicy{
	{
		Port:     443,
		Protocol: envoy_config_core.SocketAddress_TCP,
		Rules: []*cilium.PortNetworkPolicyRule{{
			Precedence:     uint32(policyTypes.MaxAllowPrecedence + 1),
			RemotePolicies: []uint32{1001, 1002},
			DownstreamTlsContext: &cilium.TLSContext{
				TlsSdsSecret: syncnames.SyncedSDSSecretName("cilium-secrets", k8sTypes.NamespacedName{Namespace: "tlsns", Name: "terminating-tls"}),
			},
			UpstreamTlsContext: &cilium.TLSContext{
				ValidationContextSdsSecret: syncnames.SyncedSDSSecretName("cilium-secrets", k8sTypes.NamespacedName{Namespace: "tlsns", Name: "originating-tls"}),
			},
		}},
	},
}

func TestGetNetworkPolicyTLSInterception(t *testing.T) {
	type args struct {
		inputPolicy            *policy.L4Policy
		useFullTLSContext      bool
		useSDS                 bool
		policySecretsNamespace string
	}

	tests := []struct {
		name        string
		args        args
		wantEgress  []*cilium.PortNetworkPolicy
		wantIngress []*cilium.PortNetworkPolicy
	}{
		{
			name: "Egress Originating TLS Fully Populated with secret sync",
			args: args{
				inputPolicy:            L4PolicyTLSEgressFullValues,
				useFullTLSContext:      false,
				useSDS:                 true,
				policySecretsNamespace: "cilium-secrets",
			},
			wantEgress:  ExpectedPerPortPoliciesTLSEgress,
			wantIngress: nil,
		},
		{
			name: "Egress Originating TLS Fully Populated, UseFullTLSContext, no sync",
			args: args{
				inputPolicy:            L4PolicyTLSEgressFullValues,
				useFullTLSContext:      true,
				useSDS:                 false,
				policySecretsNamespace: "",
			},
			wantEgress:  ExpectedPerPortPoliciesTLSEgressNoSyncUseFullContext,
			wantIngress: nil,
		},
		{
			name: "Egress Originating TLS Fully Populated, UseFullTLSContext, no sync, secretsNamespace",
			args: args{
				inputPolicy:            L4PolicyTLSEgressFullValues,
				useFullTLSContext:      true,
				useSDS:                 false,
				policySecretsNamespace: "cilium-secrets",
			},
			wantEgress:  ExpectedPerPortPoliciesTLSEgressNoSyncUseFullContext,
			wantIngress: nil,
		},
		{
			name: "Egress Originating TLS Fully Populated, no sync",
			args: args{
				inputPolicy:            L4PolicyTLSEgressFullValues,
				useFullTLSContext:      false,
				useSDS:                 false,
				policySecretsNamespace: "",
			},
			wantEgress:  ExpectedPerPortPoliciesTLSEgressNoSync,
			wantIngress: nil,
		},
		{
			name: "Egress Originating TLS Fully Populated, no sync, secretsNamespace",
			args: args{
				inputPolicy:            L4PolicyTLSEgressFullValues,
				useFullTLSContext:      false,
				useSDS:                 false,
				policySecretsNamespace: "cilium-secrets",
			},
			wantEgress:  ExpectedPerPortPoliciesTLSEgressNoSync,
			wantIngress: nil,
		},
		{
			name: "Egress Originating TLS Only TrustedCA with secret sync",
			args: args{
				inputPolicy:            L4PolicyTLSEgressOnlyTrustedCA,
				useFullTLSContext:      false,
				useSDS:                 true,
				policySecretsNamespace: "cilium-secrets",
			},
			wantEgress:  ExpectedPerPortPoliciesTLSEgress,
			wantIngress: nil,
		},
		{
			name: "Egress Originating TLS Only TrustedCA, UseFullTLSContext, no sync",
			args: args{
				inputPolicy:            L4PolicyTLSEgressOnlyTrustedCA,
				useFullTLSContext:      true,
				useSDS:                 false,
				policySecretsNamespace: "",
			},
			wantEgress:  ExpectedPerPortPoliciesTLSEgressNoSync,
			wantIngress: nil,
		},
		{
			name: "Egress Originating TLS Only TrustedCA, no sync",
			args: args{
				inputPolicy:            L4PolicyTLSEgressOnlyTrustedCA,
				useFullTLSContext:      false,
				useSDS:                 false,
				policySecretsNamespace: "",
			},
			wantEgress:  ExpectedPerPortPoliciesTLSEgressNoSync,
			wantIngress: nil,
		},
		{
			name: "Egress Originating TLS Only TrustedCA, UseFullTLSContext, no sync, secretsNamespace",
			args: args{
				inputPolicy:            L4PolicyTLSEgressOnlyTrustedCA,
				useFullTLSContext:      true,
				useSDS:                 false,
				policySecretsNamespace: "cilium-secrets",
			},
			wantEgress:  ExpectedPerPortPoliciesTLSEgressNoSync,
			wantIngress: nil,
		},
		{
			name: "Egress Originating TLS Only TrustedCA, no sync, secretsNamespace",
			args: args{
				inputPolicy:            L4PolicyTLSEgressOnlyTrustedCA,
				useFullTLSContext:      false,
				useSDS:                 false,
				policySecretsNamespace: "cilium-secrets",
			},
			wantEgress:  ExpectedPerPortPoliciesTLSEgressNoSync,
			wantIngress: nil,
		},
		{
			name: "Egress Originating TLS Fully Populated with secret sync, fromFile",
			args: args{
				inputPolicy:            L4PolicyTLSEgressFullValuesFromFile,
				useFullTLSContext:      false,
				useSDS:                 true,
				policySecretsNamespace: "cilium-secrets",
			},
			wantEgress:  ExpectedPerPortPoliciesTLSEgressNoSync,
			wantIngress: nil,
		},
		{
			name: "Egress Originating TLS Fully Populated, UseFullTLSContext, no sync, fromFile",
			args: args{
				inputPolicy:            L4PolicyTLSEgressFullValuesFromFile,
				useFullTLSContext:      true,
				useSDS:                 false,
				policySecretsNamespace: "",
			},
			wantEgress:  ExpectedPerPortPoliciesTLSEgressNoSyncUseFullContext,
			wantIngress: nil,
		},
		{
			name: "Egress Originating TLS Fully Populated, no sync, fromFile",
			args: args{
				inputPolicy:            L4PolicyTLSEgressFullValuesFromFile,
				useFullTLSContext:      false,
				useSDS:                 false,
				policySecretsNamespace: "",
			},
			wantEgress:  ExpectedPerPortPoliciesTLSEgressNoSync,
			wantIngress: nil,
		},
		{
			name: "Egress Originating TLS Only TrustedCA with secret sync, fromFile",
			args: args{
				inputPolicy:            L4PolicyTLSEgressOnlyTrustedCAFromFile,
				useFullTLSContext:      false,
				useSDS:                 true,
				policySecretsNamespace: "cilium-secrets",
			},
			wantEgress:  ExpectedPerPortPoliciesTLSEgressNoSync,
			wantIngress: nil,
		},
		{
			name: "Egress Originating TLS Only TrustedCA, UseFullTLSContext, no sync, fromFile",
			args: args{
				inputPolicy:            L4PolicyTLSEgressOnlyTrustedCAFromFile,
				useFullTLSContext:      true,
				useSDS:                 false,
				policySecretsNamespace: "",
			},
			wantEgress:  ExpectedPerPortPoliciesTLSEgressNoSync,
			wantIngress: nil,
		},
		{
			name: "Egress Originating TLS Only TrustedCA, no sync, fromFile",
			args: args{
				inputPolicy:            L4PolicyTLSEgressOnlyTrustedCAFromFile,
				useFullTLSContext:      false,
				useSDS:                 false,
				policySecretsNamespace: "",
			},
			wantEgress:  ExpectedPerPortPoliciesTLSEgressNoSync,
			wantIngress: nil,
		},
		{
			name: "Ingress Terminating TLS Fully Populated with secret sync",
			args: args{
				inputPolicy:            L4PolicyTLSIngressFullValues,
				useFullTLSContext:      false,
				useSDS:                 true,
				policySecretsNamespace: "cilium-secrets",
			},
			wantEgress:  nil,
			wantIngress: ExpectedPerPortPoliciesTLSIngress,
		},
		{
			name: "Ingress Terminating TLS Fully Populated, UseFullTLSContext, no sync",
			args: args{
				inputPolicy:            L4PolicyTLSIngressFullValues,
				useFullTLSContext:      true,
				useSDS:                 false,
				policySecretsNamespace: "",
			},
			wantEgress:  nil,
			wantIngress: ExpectedPerPortPoliciesTLSIngressNoSyncUseFullContext,
		},
		{
			name: "Ingress Terminating TLS Fully Populated, no sync",
			args: args{
				inputPolicy:            L4PolicyTLSIngressFullValues,
				useFullTLSContext:      false,
				useSDS:                 false,
				policySecretsNamespace: "",
			},
			wantEgress:  nil,
			wantIngress: ExpectedPerPortPoliciesTLSIngressNoSync,
		},
		{
			name: "Ingress Terminating TLS Fully Populated, UseFullTLSContext, no sync, secretsNamespace",
			args: args{
				inputPolicy:            L4PolicyTLSIngressFullValues,
				useFullTLSContext:      true,
				useSDS:                 false,
				policySecretsNamespace: "cilium-secrets",
			},
			wantEgress:  nil,
			wantIngress: ExpectedPerPortPoliciesTLSIngressNoSyncUseFullContext,
		},
		{
			name: "Ingress Terminating TLS Fully Populated, no sync, secretsNamespace",
			args: args{
				inputPolicy:            L4PolicyTLSIngressFullValues,
				useFullTLSContext:      false,
				useSDS:                 false,
				policySecretsNamespace: "cilium-secrets",
			},
			wantEgress:  nil,
			wantIngress: ExpectedPerPortPoliciesTLSIngressNoSync,
		},
		{
			name: "Ingress Terminating TLS Only Termination details with secret sync",
			args: args{
				inputPolicy:            L4PolicyTLSIngressOnlyTerminationDetails,
				useFullTLSContext:      false,
				useSDS:                 true,
				policySecretsNamespace: "cilium-secrets",
			},
			wantEgress:  nil,
			wantIngress: ExpectedPerPortPoliciesTLSIngress,
		},
		{
			name: "Ingress Terminating TLS Only Termination details, UseFullTLSContext, no sync",
			args: args{
				inputPolicy:            L4PolicyTLSIngressOnlyTerminationDetails,
				useFullTLSContext:      true,
				useSDS:                 false,
				policySecretsNamespace: "",
			},
			wantEgress:  nil,
			wantIngress: ExpectedPerPortPoliciesTLSIngressNoSync,
		},
		{
			name: "Ingress Terminating TLS Only Termination details, no sync",
			args: args{
				inputPolicy:            L4PolicyTLSIngressOnlyTerminationDetails,
				useFullTLSContext:      false,
				useSDS:                 false,
				policySecretsNamespace: "",
			},
			wantEgress:  nil,
			wantIngress: ExpectedPerPortPoliciesTLSIngressNoSync,
		},
		{
			name: "Ingress Terminating TLS Only Termination details, UseFullTLSContext, no sync, secretsNamespace",
			args: args{
				inputPolicy:            L4PolicyTLSIngressOnlyTerminationDetails,
				useFullTLSContext:      true,
				useSDS:                 false,
				policySecretsNamespace: "cilium-secrets",
			},
			wantEgress:  nil,
			wantIngress: ExpectedPerPortPoliciesTLSIngressNoSync,
		},
		{
			name: "Ingress Terminating TLS Only Termination details, no sync, secretsNamespace",
			args: args{
				inputPolicy:            L4PolicyTLSIngressOnlyTerminationDetails,
				useFullTLSContext:      false,
				useSDS:                 false,
				policySecretsNamespace: "cilium-secrets",
			},
			wantEgress:  nil,
			wantIngress: ExpectedPerPortPoliciesTLSIngressNoSync,
		},
		{
			name: "Ingress Terminating TLS Fully Populated with secret sync, fromFile",
			args: args{
				inputPolicy:            L4PolicyTLSIngressFullValuesFromFile,
				useFullTLSContext:      false,
				useSDS:                 true,
				policySecretsNamespace: "cilium-secrets",
			},
			wantEgress:  nil,
			wantIngress: ExpectedPerPortPoliciesTLSIngressNoSync,
		},
		{
			name: "Ingress Terminating TLS Fully Populated, UseFullTLSContext, no sync, fromFile",
			args: args{
				inputPolicy:            L4PolicyTLSIngressFullValuesFromFile,
				useFullTLSContext:      true,
				useSDS:                 false,
				policySecretsNamespace: "",
			},
			wantEgress:  nil,
			wantIngress: ExpectedPerPortPoliciesTLSIngressNoSyncUseFullContext,
		},
		{
			name: "Ingress Terminating TLS Fully Populated, no sync, fromFile",
			args: args{
				inputPolicy:            L4PolicyTLSIngressFullValuesFromFile,
				useFullTLSContext:      false,
				useSDS:                 false,
				policySecretsNamespace: "",
			},
			wantEgress:  nil,
			wantIngress: ExpectedPerPortPoliciesTLSIngressNoSync,
		},
		{
			name: "Ingress Terminating TLS Only Termination details with secret sync, fromFile",
			args: args{
				inputPolicy:            L4PolicyTLSIngressOnlyTerminationDetailsFromFile,
				useFullTLSContext:      false,
				useSDS:                 true,
				policySecretsNamespace: "cilium-secrets",
			},
			wantEgress:  nil,
			wantIngress: ExpectedPerPortPoliciesTLSIngressNoSync,
		},
		{
			name: "Ingress Terminating TLS Only Termination details, UseFullTLSContext, no sync, fromFile",
			args: args{
				inputPolicy:            L4PolicyTLSIngressOnlyTerminationDetailsFromFile,
				useFullTLSContext:      true,
				useSDS:                 false,
				policySecretsNamespace: "",
			},
			wantEgress:  nil,
			wantIngress: ExpectedPerPortPoliciesTLSIngressNoSync,
		},
		{
			name: "Ingress Terminating TLS Only Termination details, no sync, fromFile",
			args: args{
				inputPolicy:            L4PolicyTLSIngressOnlyTerminationDetailsFromFile,
				useFullTLSContext:      false,
				useSDS:                 false,
				policySecretsNamespace: "",
			},
			wantEgress:  nil,
			wantIngress: ExpectedPerPortPoliciesTLSIngressNoSync,
		},
		{
			name: "Both directions, full details, with sync",
			args: args{
				inputPolicy:            L4PolicyTLSFullContext,
				useFullTLSContext:      false,
				useSDS:                 true,
				policySecretsNamespace: "cilium-secrets",
			},
			wantEgress:  nil,
			wantIngress: ExpectedPerPortPoliciesBothWaysTLSSDS,
		},
		{
			name: "Both directions, full details, no sync",
			args: args{
				inputPolicy:            L4PolicyTLSFullContext,
				useFullTLSContext:      false,
				useSDS:                 false,
				policySecretsNamespace: "cilium-secrets",
			},
			wantEgress:  nil,
			wantIngress: ExpectedPerPortPoliciesTLSNotFullContext,
		},
		// These next two tests check what happens when no sync is enabled, and useFullTLSContext is either true or false
		// (i.e., don't implement buggy behaviour).
		// When useFullTLSContext is false, we correctly strip out the CA for a terminatingTLS/downstreamTls and the
		// cert/key on originatingTLS/upstreamTls. Leaving them in can result in incorrect behaviour from Envoy when using
		// Cilium L7 policy that's not done via SDS, see https://github.com/cilium/cilium/issues/31761 for
		// full details.
		//
		// When Secret Sync and SDS are in use, the use of the TlsSdsSecret and ValidationContextSdsSecret mean that
		// SDS is not susceptible to that bug.
		{
			name: "Both directions, full details, no sync",
			args: args{
				inputPolicy:            L4PolicyTLSFullContext,
				useFullTLSContext:      false,
				useSDS:                 false,
				policySecretsNamespace: "",
			},
			wantEgress:  nil,
			wantIngress: ExpectedPerPortPoliciesTLSNotFullContext,
		},
		{
			name: "Both directions, full details, no sync, usefullcontext",
			args: args{
				inputPolicy:            L4PolicyTLSFullContext,
				useFullTLSContext:      true,
				useSDS:                 false,
				policySecretsNamespace: "",
			},
			wantEgress:  nil,
			wantIngress: ExpectedPerPortPoliciesTLSFullContext,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			xds := testXdsServer(t)
			selectors := testSelectorCache.GetSelectorSnapshot()
			obtained := GetNetworkPolicy(ep, nil, selectors, []string{IPv4Addr}, tt.args.inputPolicy, true, true, tt.args.useFullTLSContext, tt.args.useSDS, tt.args.policySecretsNamespace, xds.logger, xds.l7RulesTranslator)
			expected := &cilium.NetworkPolicy{
				EndpointIps:            []string{IPv4Addr},
				EndpointId:             uint64(ep.GetID()),
				IngressPerPortPolicies: tt.wantIngress,
				EgressPerPortPolicies:  tt.wantEgress,
			}
			require.Equal(t, expected, obtained)
		})
	}
}

func Test_GetPublicListenerAddress(t *testing.T) {
	type args struct {
		port uint16
		ipv4 bool
		ipv6 bool
	}
	tests := []struct {
		name string
		args args
		want *envoy_config_core.Address
	}{
		{
			name: "IPv4 only",
			args: args{
				port: 80,
				ipv4: true,
				ipv6: false,
			},
			want: &envoy_config_core.Address{
				Address: &envoy_config_core.Address_SocketAddress{
					SocketAddress: &envoy_config_core.SocketAddress{
						Protocol:      envoy_config_core.SocketAddress_TCP,
						Address:       "0.0.0.0",
						PortSpecifier: &envoy_config_core.SocketAddress_PortValue{PortValue: uint32(80)},
					},
				},
			},
		},
		{
			name: "IPv6 only",
			args: args{
				port: 80,
				ipv4: false,
				ipv6: true,
			},
			want: &envoy_config_core.Address{
				Address: &envoy_config_core.Address_SocketAddress{
					SocketAddress: &envoy_config_core.SocketAddress{
						Protocol:      envoy_config_core.SocketAddress_TCP,
						Address:       "::",
						PortSpecifier: &envoy_config_core.SocketAddress_PortValue{PortValue: uint32(80)},
					},
				},
			},
		},
		{
			name: "IPv4 and IPv6",
			args: args{
				port: 80,
				ipv4: true,
				ipv6: true,
			},
			want: &envoy_config_core.Address{
				Address: &envoy_config_core.Address_SocketAddress{
					SocketAddress: &envoy_config_core.SocketAddress{
						Protocol:      envoy_config_core.SocketAddress_TCP,
						Address:       "::",
						PortSpecifier: &envoy_config_core.SocketAddress_PortValue{PortValue: uint32(80)},
						Ipv4Compat:    true,
					},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := GetPublicListenerAddress(tt.args.port, tt.args.ipv4, tt.args.ipv6)
			assert.Equal(t, tt.want, got)
		})
	}
}

func Test_GetLocalListenerAddresses(t *testing.T) {
	v4Local := &envoy_config_core.Address_SocketAddress{
		SocketAddress: &envoy_config_core.SocketAddress{
			Protocol:      envoy_config_core.SocketAddress_TCP,
			Address:       "127.0.0.1",
			PortSpecifier: &envoy_config_core.SocketAddress_PortValue{PortValue: uint32(80)},
		},
	}

	v6Local := &envoy_config_core.Address_SocketAddress{
		SocketAddress: &envoy_config_core.SocketAddress{
			Protocol:      envoy_config_core.SocketAddress_TCP,
			Address:       "::1",
			PortSpecifier: &envoy_config_core.SocketAddress_PortValue{PortValue: uint32(80)},
		},
	}
	type args struct {
		port uint16
		ipv4 bool
		ipv6 bool
	}
	tests := []struct {
		name           string
		args           args
		want           *envoy_config_core.Address
		wantAdditional []*envoy_config_listener.AdditionalAddress
	}{
		{
			name: "IPv4 only",
			args: args{
				port: 80,
				ipv4: true,
				ipv6: false,
			},
			want: &envoy_config_core.Address{
				Address: v4Local,
			},
		},
		{
			name: "IPv6 only",
			args: args{
				port: 80,
				ipv4: false,
				ipv6: true,
			},
			want: &envoy_config_core.Address{
				Address: v6Local,
			},
		},
		{
			name: "IPv4 and IPv6",
			args: args{
				port: 80,
				ipv4: true,
				ipv6: true,
			},
			want: &envoy_config_core.Address{
				Address: v4Local,
			},
			wantAdditional: []*envoy_config_listener.AdditionalAddress{{Address: &envoy_config_core.Address{Address: v6Local}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, gotAdditional := GetLocalListenerAddresses(tt.args.port, tt.args.ipv4, tt.args.ipv6)
			assert.Equal(t, tt.want, got)
			assert.Equal(t, tt.wantAdditional, gotAdditional)
		})
	}
}

func testListenerWithPorts(ports ...uint32) *envoy_config_listener.Listener {
	listener := &envoy_config_listener.Listener{Name: "listener"}
	for i, port := range ports {
		address := &envoy_config_core.Address{
			Address: &envoy_config_core.Address_SocketAddress{
				SocketAddress: &envoy_config_core.SocketAddress{
					Protocol: envoy_config_core.SocketAddress_TCP,
					Address:  "0.0.0.0",
					PortSpecifier: &envoy_config_core.SocketAddress_PortValue{
						PortValue: port,
					},
				},
			},
		}
		if i == 0 {
			listener.Address = address
		} else {
			listener.AdditionalAddresses = append(listener.AdditionalAddresses,
				&envoy_config_listener.AdditionalAddress{Address: address})
		}
	}
	return listener
}

func TestListenerAddressesEqual(t *testing.T) {
	tests := []struct {
		name string
		old  *envoy_config_listener.Listener
		new  *envoy_config_listener.Listener
		want bool
	}{
		{
			name: "unchanged addresses",
			old:  testListenerWithPorts(80, 443),
			new:  testListenerWithPorts(80, 443),
			want: true,
		},
		{
			name: "changed primary port",
			old:  testListenerWithPorts(80, 443),
			new:  testListenerWithPorts(8080, 443),
		},
		{
			name: "changed additional port",
			old:  testListenerWithPorts(80, 443),
			new:  testListenerWithPorts(80, 8443),
		},
		{
			name: "added additional address",
			old:  testListenerWithPorts(80),
			new:  testListenerWithPorts(80, 443),
		},
		{
			name: "removed additional address",
			old:  testListenerWithPorts(80, 443),
			new:  testListenerWithPorts(80),
		},
		{
			name: "reordered additional addresses",
			old:  testListenerWithPorts(80, 443, 8443),
			new:  testListenerWithPorts(80, 8443, 443),
			want: true,
		},
		{
			name: "different duplicate additional addresses",
			old:  testListenerWithPorts(80, 443, 443),
			new:  testListenerWithPorts(80, 443, 8443),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, listenerAddressesEqual(tt.old, tt.new))
		})
	}
}

type recordingAckingResourceMutator struct {
	operations []string
	upsertErrs []error
	upserts    int
}

func (m *recordingAckingResourceMutator) Upsert(
	_ string,
	resourceName string,
	_ proto.Message,
	_ []string,
	wg *completion.WaitGroup,
) xds.AckingResourceMutatorRevertFunc {
	m.operations = append(m.operations, "upsert "+resourceName)
	var err error
	if m.upserts < len(m.upsertErrs) {
		err = m.upsertErrs[m.upserts]
	}
	m.upserts++
	if wg != nil {
		wg.AddCompletion(nil).Complete(err)
	}
	return func() { m.operations = append(m.operations, "revert upsert "+resourceName) }
}

func (m *recordingAckingResourceMutator) UpsertWithNACKRemoval(typeURL, name string, resource proto.Message, nodes []string, wg *completion.WaitGroup) xds.AckingResourceMutatorRevertFunc {
	return m.Upsert(typeURL, name, resource, nodes, wg)
}

func (m *recordingAckingResourceMutator) Delete(
	_ string,
	resourceName string,
	_ []string,
	wg *completion.WaitGroup,
) xds.AckingResourceMutatorRevertFunc {
	m.operations = append(m.operations, "delete "+resourceName)
	if wg != nil {
		wg.AddCompletion(nil).Complete(nil)
	}
	return func() {}
}

func (*recordingAckingResourceMutator) CancelCompletions(string) {}

func TestLegacyXDSInitializesResourcesBeforeServing(t *testing.T) {
	_, restorer := promise.New[endpointstate.Restorer]()
	server := newXDSServer(hivetest.Logger(t), restorer, nil, newLocalEndpointStore(),
		xdsServerConfig{metrics: noopXDSMetrics{}}, certificatemanager.NewMockSecretManagerInline())
	initial := xds.NewResources()
	initial.Listeners["listener"] = testListenerWithPorts(8080)
	initial.Clusters["cluster"] = &envoy_config_cluster.Cluster{Name: "cluster"}

	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	require.NoError(t, server.UpdateEnvoyResources(ctx, xds.NewResources(), initial, nil))
	for _, typeURL := range []string{ClusterTypeURL, ListenerTypeURL} {
		resources := server.resourceConfig[typeURL].Source.GetResources(typeURL, 0, nil)
		require.Len(t, resources.VersionedResources, 1)
	}
}

func TestUpdateEnvoyResourcesRecreatesListenerOnAddressChange(t *testing.T) {
	rejection := &xds.ProxyError{Err: xds.ErrNackReceived, Detail: "invalid listener"}
	tests := []struct {
		name          string
		oldPorts      []uint32
		newPorts      []uint32
		operations    []string
		upsertErrs    []error
		extraListener bool
		wantErr       error
	}{
		{
			name:       "unchanged addresses are updated in place",
			oldPorts:   []uint32{80, 443},
			newPorts:   []uint32{80, 443},
			operations: []string{"upsert listener"},
		},
		{
			name:       "changed primary port preserves delete before update",
			oldPorts:   []uint32{80, 443},
			newPorts:   []uint32{8080, 443},
			operations: []string{"delete listener", "upsert listener"},
		},
		{
			name:       "changed additional address is deleted before update",
			oldPorts:   []uint32{80, 443},
			newPorts:   []uint32{80, 8443},
			operations: []string{"delete listener", "upsert listener"},
		},
		{
			name:       "transient bind failure is retried after address change",
			oldPorts:   []uint32{80, 443},
			newPorts:   []uint32{80, 8443},
			operations: []string{"delete listener", "upsert listener", "revert upsert listener", "upsert listener"},
			upsertErrs: []error{&xds.ProxyError{
				Err: xds.ErrNackReceived, Detail: "cannot bind '0.0.0.0:80': Address already in use",
			}},
		},
		{
			name:          "partial listener success still reverts the whole update",
			oldPorts:      []uint32{80},
			newPorts:      []uint32{8080},
			extraListener: true,
			upsertErrs:    []error{nil, rejection},
			wantErr:       rejection,
			operations:    []string{"delete listener", "upsert listener", "upsert listener2", "revert upsert listener", "revert upsert listener2"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mutator := &recordingAckingResourceMutator{upsertErrs: tt.upsertErrs}
			server := &xdsServer{
				logger:               hivetest.Logger(t),
				listenerMutator:      mutator,
				networkPolicyMutator: mutator,
				npdsListeners:        make(npdsListenersTracker),
			}
			oldResources := xds.NewResources()
			oldResources.Listeners["listener"] = testListenerWithPorts(tt.oldPorts...)
			newResources := xds.NewResources()
			newResources.Listeners["listener"] = testListenerWithPorts(tt.newPorts...)
			if tt.extraListener {
				listener := testListenerWithPorts(8081)
				listener.Name = "listener2"
				newResources.Listeners[listener.Name] = listener
			}

			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			require.ErrorIs(t, server.UpdateEnvoyResources(ctx, oldResources, newResources, nil), tt.wantErr)
			if tt.extraListener {
				// Listener map iteration determines which of the two upserts fails.
				assert.ElementsMatch(t, tt.operations, mutator.operations)
			} else {
				assert.Equal(t, tt.operations, mutator.operations)
			}
		})
	}
}

func TestLegacyDeleteEnvoyResources(t *testing.T) {
	for _, tt := range []struct {
		name string
		wait bool
	}{
		{name: "without a WaitGroup"},
		{name: "caller waits for ACK", wait: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				server := newTestXDSServer(t)
				listener := testListenerWithPorts(8080)
				server.upsertListener(listener.Name, listener, nil)
				lds := server.resourceConfig[ListenerTypeURL]
				require.Len(t, lds.Source.GetResources(ListenerTypeURL, 0, nil).VersionedResources, 1)

				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				var wg *completion.WaitGroup
				if tt.wait {
					wg = completion.NewWaitGroup(ctx)
					defer wg.Cancel()
				}
				resources := xds.Resources{Listeners: map[string]*envoy_config_listener.Listener{listener.Name: listener}}
				require.NoError(t, server.DeleteEnvoyResources(ctx, resources, wg))
				require.NoError(t, ctx.Err())

				if wg != nil {
					done := make(chan error, 1)
					go func() { done <- wg.Wait() }()
					synctest.Wait()
					select {
					case err := <-done:
						t.Fatalf("Wait returned before the LDS ACK: %v", err)
					default:
					}

					version := lds.Source.GetResources(ListenerTypeURL, 0, nil).Version
					lds.AckObserver.HandleResourceVersionAck("127.0.0.1", version, version, false, "", ListenerTypeURL, nil)
					require.NoError(t, <-done)
				}
				require.Empty(t, lds.Source.GetResources(ListenerTypeURL, 0, nil).VersionedResources)
			})
		})
	}
}

func testXdsServer(t *testing.T) *xdsServer {
	logger := hivetest.Logger(t)
	return &xdsServer{
		logger:            logger,
		l7RulesTranslator: envoypolicy.NewEnvoyL7RulesTranslator(logger, nil),
	}
}

func TestUpdateNetworkPolicyRevertKeepsLocalEndpointStoreAfterStaleDuplicateRemoval(t *testing.T) {
	currentEP := &listenerProxyUpdaterMock{ProxyUpdaterMock: &test.ProxyUpdaterMock{
		Id:   2766,
		Ipv4: "10.0.0.159",
		Ipv6: "fd00:10:244::ab0e",
	}}
	repo, localIdentity, currentEPP := newTestEndpointPolicy(t, currentEP)
	xds := newTestXDSServer(t)

	err, revertible := xds.UpdateNetworkPolicy(t.Context(), currentEP, currentEPP, nil)
	require.NoError(t, err)
	require.NotNil(t, revertible)
	revertible.Finalize()

	staleEP := &listenerProxyUpdaterMock{ProxyUpdaterMock: &test.ProxyUpdaterMock{
		Id:   500,
		Ipv4: currentEP.Ipv4,
		Ipv6: "fd00:10:244::500",
	}}
	staleResourceName := strconv.FormatUint(staleEP.GetID(), 10)
	_, updated, _ := xds.networkPolicyCache.Upsert(NetworkPolicyTypeURL, staleResourceName, &cilium.NetworkPolicy{})
	require.True(t, updated)
	stalePolicyNames := staleEP.GetPolicyNames()
	xds.localEndpointStore.setLocalEndpoint(staleEP, stalePolicyNames)
	xds.localEndpointStore.setLocalEndpoint(staleEP, stalePolicyNames)
	localEP := xds.localEndpointStore.getLocalEndpoint(staleEP.Ipv6)
	require.NotNil(t, localEP)
	require.Equal(t, staleEP.GetID(), localEP.GetID())

	refreshedCurrentEPP := distillEndpointPolicy(t, repo, localIdentity, currentEP)
	err, revertible = xds.UpdateNetworkPolicy(t.Context(), currentEP, refreshedCurrentEPP, nil)
	require.NoError(t, err)
	require.NotNil(t, revertible)

	localEP = xds.localEndpointStore.getLocalEndpoint(currentEP.Ipv4)
	require.NotNil(t, localEP)
	require.Equal(t, currentEP.GetID(), localEP.GetID())
	localEP = xds.localEndpointStore.getLocalEndpoint(currentEP.Ipv6)
	require.NotNil(t, localEP)
	require.Equal(t, currentEP.GetID(), localEP.GetID())
	require.Nil(t, xds.localEndpointStore.getLocalEndpoint(staleEP.Ipv6))

	require.NoError(t, revertible.Revert())

	localEP = xds.localEndpointStore.getLocalEndpoint(currentEP.Ipv4)
	require.NotNil(t, localEP)
	require.Equal(t, currentEP.GetID(), localEP.GetID())
	localEP = xds.localEndpointStore.getLocalEndpoint(currentEP.Ipv6)
	require.NotNil(t, localEP)
	require.Equal(t, currentEP.GetID(), localEP.GetID())
	require.Nil(t, xds.localEndpointStore.getLocalEndpoint(staleEP.Ipv6))

	stalePolicy := xds.networkPolicyCache.Lookup(NetworkPolicyTypeURL, staleResourceName)
	require.Nil(t, stalePolicy)
}

func TestUpdateNetworkPolicyLegacyRollback(t *testing.T) {
	for _, tt := range []struct {
		name    string
		initial bool
		later   string
	}{
		{name: "insert"},
		{name: "update", initial: true},
		{name: "superseded insert", later: "update"},
		{name: "superseded update", initial: true, later: "update"},
		{name: "deleted insert", later: "delete"},
		{name: "deleted update", initial: true, later: "delete"},
		{name: "recreated policy", initial: true, later: "recreate"},
		{name: "unrelated endpoint", initial: true, later: "unrelated"},
		{name: "unchanged update", initial: true, later: "unchanged"},
		{name: "policy changed back", initial: true, later: "changed-back"},
		{name: "reverted later update", initial: true, later: "reverted"},
		{name: "protocol version bump", initial: true, later: "resync"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			server := newTestXDSServer(t)
			ep := &testableEndpointUpdater{id: 3639, ipv4: "10.240.46.99"}
			if tt.initial {
				err, rollback := server.UpdateNetworkPolicy(t.Context(), ep, policy.NewEndpointPolicyForTest(types.MockSelectorSnapshot()), nil)
				require.NoError(t, err)
				rollback.Finalize()
			}
			previous := server.networkPolicyCache.Lookup(NetworkPolicyTypeURL, "3639")
			updated := policy.NewEndpointPolicyForTest(types.MockSelectorSnapshot())
			updated.SelectorPolicy.IngressPolicyEnabled = true
			err, rollback := server.UpdateNetworkPolicy(t.Context(), ep, updated, nil)
			require.NoError(t, err)
			require.NotNil(t, rollback)
			current := server.networkPolicyCache.Lookup(NetworkPolicyTypeURL, "3639")
			require.False(t, proto.Equal(previous, current))

			expected := previous
			var unrelatedPolicy proto.Message
			switch tt.later {
			case "update", "changed-back", "reverted":
				newer := policy.NewEndpointPolicyForTest(types.MockSelectorSnapshot())
				newer.SelectorPolicy.EgressPolicyEnabled = true
				err, laterRollback := server.UpdateNetworkPolicy(t.Context(), ep, newer, nil)
				require.NoError(t, err)
				if tt.later == "reverted" {
					require.NoError(t, laterRollback.Revert())
					break
				}
				laterRollback.Finalize()
				if tt.later == "changed-back" {
					err, laterRollback = server.UpdateNetworkPolicy(t.Context(), ep, updated, nil)
					require.NoError(t, err)
					laterRollback.Finalize()
				}
				expected = server.networkPolicyCache.Lookup(NetworkPolicyTypeURL, "3639")
			case "delete", "recreate":
				server.RemoveNetworkPolicy(t.Context(), ep)
				expected = nil
				if tt.later == "recreate" {
					err, laterRollback := server.UpdateNetworkPolicy(t.Context(), ep, updated, nil)
					require.NoError(t, err)
					laterRollback.Finalize()
					expected = current
				}
			case "unrelated":
				other := &testableEndpointUpdater{id: 1040, ipv4: "10.240.46.100"}
				err, laterRollback := server.UpdateNetworkPolicy(t.Context(), other, updated, nil)
				require.NoError(t, err)
				laterRollback.Finalize()
				unrelatedPolicy = server.networkPolicyCache.Lookup(NetworkPolicyTypeURL, "1040")
			case "unchanged":
				err, laterRollback := server.UpdateNetworkPolicy(t.Context(), ep, updated, nil)
				require.NoError(t, err)
				laterRollback.Finalize()
			case "resync":
				version, _ := server.networkPolicyCache.VersionState()
				server.networkPolicyCache.EnsureVersion(NetworkPolicyTypeURL, version+1)
			}

			require.NoError(t, rollback.Revert())
			require.True(t, proto.Equal(expected, server.networkPolicyCache.Lookup(NetworkPolicyTypeURL, "3639")))
			if unrelatedPolicy != nil {
				require.True(t, proto.Equal(unrelatedPolicy, server.networkPolicyCache.Lookup(NetworkPolicyTypeURL, "1040")))
			}
			if tt.later == "delete" {
				replacement := &testableEndpointUpdater{id: 1040, ipv4: ep.ipv4}
				err, replacementRollback := server.UpdateNetworkPolicy(t.Context(), replacement, updated, nil)
				require.NoError(t, err)
				replacementRollback.Finalize()
				response := server.networkPolicyCache.GetResources(NetworkPolicyTypeURL, 0, nil)
				require.Len(t, response.VersionedResources, 1)
				require.Equal(t, uint64(1040), response.VersionedResources[0].Resource.(*cilium.NetworkPolicy).EndpointId)
			}
		})
	}
}

func TestUpdateNetworkPolicyLegacyACKUsesNodeIP(t *testing.T) {
	currentEP := &listenerProxyUpdaterMock{ProxyUpdaterMock: &test.ProxyUpdaterMock{
		Id:   2766,
		Ipv4: "10.0.0.159",
		Ipv6: "fd00:10:244::ab0e",
	}}
	_, _, currentEPP := newTestEndpointPolicy(t, currentEP)
	xdsServer := newTestXDSServer(t)
	_ = xdsServer.npdsListeners.Add("test-proxy-listener")

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	wg := completion.NewWaitGroup(ctx)

	err, revertible := xdsServer.UpdateNetworkPolicy(ctx, currentEP, currentEPP, wg)
	require.NoError(t, err)
	require.NotNil(t, revertible)

	acker, ok := xdsServer.networkPolicyMutator.(*xds.AckingResourceMutatorWrapper)
	require.True(t, ok)
	resourceName := strconv.FormatUint(currentEP.GetID(), 10)
	resources := xdsServer.networkPolicyCache.GetResources(NetworkPolicyTypeURL, 0, nil)
	acker.HandleResourceVersionAck("127.0.0.1", resources.Version, resources.Version, false, "", NetworkPolicyTypeURL, []string{resourceName})

	require.NoError(t, wg.Wait())
	revertible.Finalize()
}

func newTestEndpointPolicy(t *testing.T, ep *listenerProxyUpdaterMock) (*policy.Repository, *identity.Identity, *policy.EndpointPolicy) {
	logger := hivetest.Logger(t)
	localIdentity := identity.NewIdentity(9001, labels.LabelArray{
		labels.NewLabel("id", "a", labels.LabelSourceK8s),
		labels.NewLabel(k8sConst.PodNamespaceLabel, "default", labels.LabelSourceK8s),
	}.Labels())

	idMgr := identitymanager.NewIDManager(logger)
	repo := policy.NewPolicyRepository(
		logger,
		cmtypes.DefaultClusterInfo,
		identity.IdentityMap{localIdentity.ID: localIdentity.Labels},
		nil,
		envoypolicy.NewEnvoyL7RulesTranslator(logger, certificatemanager.NewMockSecretManagerInline()),
		idMgr,
		testpolicy.NewPolicyMetricsNoop(),
	)
	idMgr.Subscribe(testpolicy.SelectorCacheObserver{Cache: repo.GetSubjectSelectorCache()})
	idMgr.Add(localIdentity)
	t.Cleanup(func() {
		idMgr.Remove(localIdentity)
	})

	rule := &api.Rule{
		EndpointSelector: api.NewESFromLabels(labels.ParseSelectLabel("id=a")),
		Egress: []api.EgressRule{{
			EgressCommonRule: api.EgressCommonRule{
				ToEndpoints: []api.EndpointSelector{api.WildcardEndpointSelector},
			},
		}},
	}
	require.NoError(t, rule.ValidateAndSanitize())
	repo.MustAddList(api.Rules{rule})

	return repo, localIdentity, distillEndpointPolicy(t, repo, localIdentity, ep)
}

func distillEndpointPolicy(t *testing.T, repo *policy.Repository, localIdentity *identity.Identity, ep *listenerProxyUpdaterMock) *policy.EndpointPolicy {
	logger := hivetest.Logger(t)
	selPolicy, _, err := repo.ComputeSelectorPolicy(localIdentity)
	require.NoError(t, err)
	t.Cleanup(func() { selPolicy.Supersede() })

	epp := selPolicy.DistillPolicy(logger, ep, nil)
	t.Cleanup(func() {
		epp.Detach(logger)
	})
	return epp
}

func newTestXDSServer(t *testing.T) *xdsServer {
	logger := hivetest.Logger(t)
	xds := newXDSServer(
		logger,
		nil,
		nil,
		newLocalEndpointStore(),
		xdsServerConfig{metrics: noopXDSMetrics{}},
		certificatemanager.NewMockSecretManagerInline(),
	)
	xds.l7RulesTranslator = envoypolicy.NewEnvoyL7RulesTranslator(logger, nil)
	return xds
}

func TestLegacyDiagnosticListenerNACK(t *testing.T) {
	for _, tt := range []struct {
		name string
		add  func(*xdsServer, context.Context, uint16, *completion.WaitGroup)
	}{
		{name: adminListenerName, add: (*xdsServer).AddAdminListener},
		{name: metricsListenerName, add: (*xdsServer).AddMetricsListener},
	} {
		t.Run(tt.name, func(t *testing.T) {
			server := newTestXDSServer(t)
			tt.add(server, t.Context(), 9000, nil)
			acker := server.listenerMutator.(*xds.AckingResourceMutatorWrapper)
			cached := server.resourceConfig[ListenerTypeURL].Source.GetResources(ListenerTypeURL, 0, nil)
			require.Len(t, cached.VersionedResources, 1)
			acker.HandleResourceVersionAck("127.0.0.1", 0, cached.Version, true, "bind failed", ListenerTypeURL, []string{tt.name})
			require.Empty(t, server.resourceConfig[ListenerTypeURL].Source.GetResources(ListenerTypeURL, 0, nil).VersionedResources)
		})
	}
}
