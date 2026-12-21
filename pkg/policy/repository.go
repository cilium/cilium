// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package policy

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"

	"github.com/cilium/hive/script"
	cilium "github.com/cilium/proxy/go/cilium/api"
	"github.com/davecgh/go-spew/spew"
	"github.com/spf13/pflag"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/sets"

	"github.com/cilium/cilium/api/v1/models"
	cmtypes "github.com/cilium/cilium/pkg/clustermesh/types"
	"github.com/cilium/cilium/pkg/container/set"
	"github.com/cilium/cilium/pkg/crypto/certificatemanager"
	envoypolicy "github.com/cilium/cilium/pkg/envoy/policy"
	"github.com/cilium/cilium/pkg/identity"
	"github.com/cilium/cilium/pkg/identity/identitymanager"
	ipcachetypes "github.com/cilium/cilium/pkg/ipcache/types"
	k8sConst "github.com/cilium/cilium/pkg/k8s/apis/cilium.io"
	v2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	"github.com/cilium/cilium/pkg/labels"
	"github.com/cilium/cilium/pkg/lock"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/metrics"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/policy/api"
	"github.com/cilium/cilium/pkg/policy/types"
	"github.com/cilium/cilium/pkg/policy/utils"
)

type PolicyRepository interface {
	GetEnvoyHTTPRules(l7Rules *api.L7Rules, ns string) (*cilium.HttpNetworkPolicyRules, bool)

	// ComputeSelectorPolicy resolves the SelectorPolicy for the given
	// identity at the repository's current revision. The returned policy is
	// already attached to the SelectorCache. The caller must detach it when
	// no longer needed.
	ComputeSelectorPolicy(id *identity.Identity) (SelectorPolicy, uint64, error)

	GetRevision() uint64
	GetRulesList() *models.Policy
	GetClusterInfo() cmtypes.ClusterInfo
	GetSelectorCache() *SelectorCache
	GetSubjectSelectorCache() *SelectorCache
	Iterate(f func(rule *types.PolicyEntry))
	ReplaceByResource(rules types.PolicyEntries, resource ipcachetypes.ResourceID) (affectedIDs *set.Set[identity.NumericIdentity], rev uint64, oldRevCnt int)
	Search() (types.PolicyEntries, uint64)

	// UpdateIdentities updates the set of identities in the subject
	// selectorcache, which ComputeSelectorPolicy reads. Must be called before it.
	UpdateIdentities(added, deleted identity.IdentityMap)

	SetNamedPortsGetter(namedPortsGetter NamedPortsGetter)
}

// Repository is a list of policy rules which in combination form the security
// policy. A policy repository can be
type Repository struct {
	logger      *slog.Logger
	clusterInfo cmtypes.ClusterInfo
	// mutex protects the whole policy tree
	mutex lock.RWMutex

	rules            map[ruleKey]*rule
	rulesByNamespace map[string]sets.Set[ruleKey]
	rulesByResource  map[ipcachetypes.ResourceID]map[ruleKey]*rule

	// We will need a way to synthesize a rule key for rules without a resource;
	// This is only used for testing.
	nextID uint

	// revision is the revision of the policy repository. It will be
	// incremented whenever the policy repository is changed.
	// Always positive (>0).
	revision atomic.Uint64

	// selectorCache tracks the selectors used in the policies
	// resolved from the repository by alive endpoints.
	selectorCache *SelectorCache

	// subjectSelectorCache tracks the selectors used by policies
	// to select what endpoints they apply to
	subjectSelectorCache *SelectorCache

	certManager certificatemanager.CertificateManager

	metricsManager    types.PolicyMetrics
	l7RulesTranslator envoypolicy.EnvoyL7RulesTranslator

	// Getter for egress named ports
	namedPortsGetter NamedPortsGetter
}

func (p *Repository) GetEnvoyHTTPRules(l7Rules *api.L7Rules, ns string) (*cilium.HttpNetworkPolicyRules, bool) {
	return p.l7RulesTranslator.GetEnvoyHTTPRules(l7Rules, ns)
}

// GetSelectorCache() returns the selector cache used by the Repository
func (p *Repository) GetSelectorCache() *SelectorCache {
	return p.selectorCache
}

// GetClusterInfo returns the local cluster configuration used by the repository.
func (p *Repository) GetClusterInfo() cmtypes.ClusterInfo {
	return p.clusterInfo
}

// GetSubjectSelectorCache returns the selector cache used by the Repository for indexing policies
func (p *Repository) GetSubjectSelectorCache() *SelectorCache {
	return p.subjectSelectorCache
}

// NewPolicyRepository creates a new policy repository.
func NewPolicyRepository(
	logger *slog.Logger,
	clusterInfo cmtypes.ClusterInfo,
	initialIDs identity.IdentityMap,
	certManager certificatemanager.CertificateManager,
	l7RulesTranslator envoypolicy.EnvoyL7RulesTranslator,
	idmgr identitymanager.IDManager,
	metricsManager types.PolicyMetrics,
) *Repository {
	selectorCache := NewSelectorCache(logger, initialIDs)
	subjectSelectorCache := NewSelectorCache(logger, nil)
	repo := &Repository{
		logger:               logger,
		rules:                make(map[ruleKey]*rule),
		clusterInfo:          clusterInfo,
		rulesByNamespace:     make(map[string]sets.Set[ruleKey]),
		rulesByResource:      make(map[ipcachetypes.ResourceID]map[ruleKey]*rule),
		selectorCache:        selectorCache,
		subjectSelectorCache: subjectSelectorCache,
		certManager:          certManager,
		metricsManager:       metricsManager,
		l7RulesTranslator:    l7RulesTranslator,
	}
	repo.revision.Store(1)
	return repo
}

// SetNamedPortsGetter must be called after NewPolicyRepository and before the repository is used.
// This is late-bound to avoid making policy/cell construct the repository with IPCache, as IPCache
// depends on the repository for identity updates.
func (p *Repository) SetNamedPortsGetter(namedPortsGetter NamedPortsGetter) {
	p.namedPortsGetter = namedPortsGetter
}

// UpdateIdentities updates the set of identities in the subject
// selectorcache, which ComputeSelectorPolicy reads. Must be called before it.
func (p *Repository) UpdateIdentities(added, deleted identity.IdentityMap) {
	p.subjectSelectorCache.UpdateIdentities(added, deleted, &sync.WaitGroup{})
}

func (p *Repository) Search() (types.PolicyEntries, uint64) {
	p.mutex.RLock()
	defer p.mutex.RUnlock()
	return p.searchRLocked(), p.GetRevision()
}

// searchRLocked searches the policy repository for rules which match the
// specified labels and will return an array of all rules which matched.
func (p *Repository) searchRLocked() types.PolicyEntries {
	result := make(types.PolicyEntries, 0, len(p.rules))

	for _, r := range p.rules {
		result = append(result, &r.PolicyEntry)

	}

	return result
}

// addListLocked inserts a rule into the policy repository with the repository already locked
// Expects that the entire rule list has already been sanitized.
//
// Only used by unit tests, but by multiple packages.
func (p *Repository) addListLocked(entries types.PolicyEntries) (ruleSlice, uint64) {
	newRules := make(ruleSlice, 0, len(entries))
	for _, r := range entries {
		newRule := p.newRule(*r, ruleKey{idx: p.nextID})
		newRules = append(newRules, newRule)
		p.insert(newRule)
		p.nextID++
	}

	return newRules, p.BumpRevision()
}

func (p *Repository) insert(r *rule) {
	p.rules[r.key] = r
	namespace := r.key.resource.Namespace()
	if _, ok := p.rulesByNamespace[namespace]; !ok {
		p.rulesByNamespace[namespace] = sets.New[ruleKey]()
	}
	p.rulesByNamespace[namespace].Insert(r.key)
	rid := r.key.resource
	if len(rid) > 0 {
		if p.rulesByResource[rid] == nil {
			p.rulesByResource[rid] = map[ruleKey]*rule{}
		}
		p.rulesByResource[rid][r.key] = r
	}

	if p.metricsManager != nil {
		p.metricsManager.AddRule(r.PolicyEntry)
		metrics.Policy.Inc()
	}
}

func (p *Repository) del(key ruleKey) {
	r := p.rules[key]
	if r == nil {
		return
	}
	delete(p.rules, key)
	namespace := r.key.resource.Namespace()
	p.rulesByNamespace[namespace].Delete(key)
	if len(p.rulesByNamespace[namespace]) == 0 {
		delete(p.rulesByNamespace, namespace)
	}

	rid := key.resource
	if len(rid) > 0 && p.rulesByResource[rid] != nil {
		delete(p.rulesByResource[rid], key)
		if len(p.rulesByResource[rid]) == 0 {
			delete(p.rulesByResource, rid)
		}
	}
	if p.metricsManager != nil {
		p.metricsManager.DelRule(r.PolicyEntry)
		metrics.Policy.Dec()
	}
}

// newRule allocates a CachedSelector for a given rule.
func (p *Repository) newRule(policyEntry types.PolicyEntry, key ruleKey) *rule {
	r := &rule{
		PolicyEntry: policyEntry,
		key:         key,
	}
	css, _ := p.subjectSelectorCache.AddSelectors(r, r.Subject)
	r.subjectSelector = css[0]
	return r
}

// releaseRule releases the cached selector for a given rul
func (p *Repository) releaseRule(r *rule) {
	if r.subjectSelector != nil {
		p.subjectSelectorCache.RemoveSelector(r.subjectSelector, r)
	}
}

// MustAddList inserts a rule into the policy repository. It is used for
// unit-testing purposes only. Panics if the rule is invalid
func (p *Repository) MustAddList(rules api.Rules) (ruleSlice, uint64) {
	for i := range rules {
		if err := rules[i].ValidateAndSanitize(); err != nil {
			panic(err)
		}
	}
	return p.MustAddPolicyEntries(utils.RulesToPolicyEntries(rules))
}

// MustAddList inserts a PolicyEntry into the policy repository. It is used for
// unit-testing purposes only.
func (p *Repository) MustAddPolicyEntries(entries types.PolicyEntries) (ruleSlice, uint64) {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	return p.addListLocked(entries)
}

// Iterate iterates the policy repository, calling f for each rule. It is safe
// to execute Iterate concurrently.
func (p *Repository) Iterate(f func(rule *types.PolicyEntry)) {
	p.mutex.RWMutex.Lock()
	defer p.mutex.RWMutex.Unlock()
	for _, r := range p.rules {
		f(&r.PolicyEntry)
	}
}

// JSONMarshalRules returns a slice of policy rules as string in JSON
// representation
func JSONMarshalRules(rules types.PolicyEntries) string {
	b, err := json.MarshalIndent(rules, "", "  ")
	if err != nil {
		return err.Error()
	}
	return string(b)
}

// GetRevision returns the revision of the policy repository
func (p *Repository) GetRevision() uint64 {
	return p.revision.Load()
}

// BumpRevision allows forcing policy regeneration. Only tests call it from
// outside this package.
// Outside of the policy importer, use Updater.RecomputeAll instead, which
// recomputes all identities at the bumped revision. The importer only advances
// policies from the revision it starts at, so a policy not recomputed at a
// bumped revision is never made current at a later one, and regenerations of
// its endpoints wait for it.
func (p *Repository) BumpRevision() uint64 {
	if p.metricsManager != nil {
		metrics.PolicyRevision.Inc()
	}
	return p.revision.Add(1)
}

// GetRulesList returns the current policy
func (p *Repository) GetRulesList() *models.Policy {
	p.mutex.RLock()
	defer p.mutex.RUnlock()

	ruleList := p.searchRLocked()

	return &models.Policy{
		Revision: int64(p.GetRevision()),
		Policy:   JSONMarshalRules(ruleList),
	}
}

// resolvePolicyLocked returns the selectorPolicy for the provided
// identity from the set of rules in the repository.  If the policy
// cannot be generated due to conflicts at L4 or L7, returns an error.
//
// Must be performed while holding the Repository lock.
func (p *Repository) resolvePolicyLocked(securityIdentity *identity.Identity) (*selectorPolicy, error) {
	// First obtain whether policy applies in both traffic directions, as well
	// as list of rules which actually select this endpoint. This allows us
	// to not have to iterate through the entire rule list multiple times and
	// perform the matching decision again when computing policy for each
	// protocol layer, which is quite costly in terms of performance.
	ingressEnabled, egressEnabled,
		hasIngressDefaultDeny, hasEgressDefaultDeny,
		rulesIngress, rulesEgress := p.computePolicyEnforcementAndRules(securityIdentity)

	sc := p.GetSelectorCache()

	calculatedPolicy := &selectorPolicy{
		Revision:             p.GetRevision(),
		clusterInfo:          p.clusterInfo,
		SelectorCache:        sc,
		namedPortsGetter:     p.namedPortsGetter,
		L4Policy:             NewL4Policy(p.GetRevision()),
		IngressPolicyEnabled: ingressEnabled,
		EgressPolicyEnabled:  egressEnabled,
	}

	policyCtx := policyContext{
		repo:               p,
		ns:                 securityIdentity.Labels.Get(labels.LabelSourceK8sKeyPrefix + k8sConst.PodNamespaceLabel),
		defaultDenyIngress: hasIngressDefaultDeny,
		defaultDenyEgress:  hasEgressDefaultDeny,
		traceEnabled:       option.Config.TracingEnabled(),
		logger:             p.logger.With(logfields.Identity, securityIdentity.ID),
	}

	if ingressEnabled {
		policyCtx.PolicyTrace("resolving ingress policy")
		newL4IngressPolicy, err := rulesIngress.resolveL4Policy(&policyCtx)
		calculatedPolicy.L4Policy.Ingress = newL4IngressPolicy
		if err != nil {
			calculatedPolicy.Detach()
			return nil, err
		}
	}

	if egressEnabled {
		policyCtx.PolicyTrace("resolving egress policy")
		newL4EgressPolicy, err := rulesEgress.resolveL4Policy(&policyCtx)
		calculatedPolicy.L4Policy.Egress = newL4EgressPolicy
		if err != nil {
			calculatedPolicy.Detach()
			return nil, err
		}
	}

	// Register FQDN selectors here only once resolveL4Policy calls above have
	// succeeded. This is to avoid walking back the FQDN selectors that were
	// registered upon an error from resolveL4Policy.
	sc.registerFQDNSelectors(&calculatedPolicy.L4Policy)

	// Make the calculated policy ready for incremental updates
	calculatedPolicy.Attach(&policyCtx)

	// Commit selector changes
	sc.Commit()

	return calculatedPolicy, nil
}

// computePolicyEnforcementAndRules returns whether policy applies at ingress or ingress
// for the given security identity, as well as a sorted list of any rules which select
// the set of labels of the given security identity.
//
// Must be called with repo mutex held for reading.
func (p *Repository) computePolicyEnforcementAndRules(securityIdentity *identity.Identity) (
	hasIngress, hasEgress,
	hasIngressDefaultDeny, hasEgressDefaultDeny bool,
	rulesIngress, rulesEgress ruleSlice,
) {
	lbls := securityIdentity.Labels

	// Check if policy enforcement should be enabled at the daemon level.
	if securityIdentity.ID == identity.ReservedIdentityHost && !option.Config.EnableHostFirewall {
		return false, false, false, false, nil, nil
	}

	policyMode := GetPolicyEnabled()
	// If policy enforcement isn't enabled, we do not enable policy
	// enforcement for the endpoint. We don't care about returning any
	// rules that match.
	if policyMode == option.NeverEnforce {
		return false, false, false, false, nil, nil
	}

	rulesIngress = []*rule{}
	rulesEgress = []*rule{}

	var hasIngressNormalDefaultDeny, hasEgressNormalDefaultDeny bool
	var hasIngressNormalPass, hasEgressNormalPass bool

	processKey := func(rKey ruleKey) {
		r := p.rules[rKey]
		if r.matchesSubject(securityIdentity) {
			if r.Ingress {
				if r.DefaultDeny {
					hasIngressDefaultDeny = true
					if r.Tier == types.Normal {
						hasIngressNormalDefaultDeny = true
					}
				}
				if r.Tier == types.Normal && r.Verdict == types.Pass {
					hasIngressNormalPass = true
				}
				rulesIngress = append(rulesIngress, r)
			} else {
				if r.DefaultDeny {
					hasEgressDefaultDeny = true
					if r.Tier == types.Normal {
						hasEgressNormalDefaultDeny = true
					}
				}
				if r.Tier == types.Normal && r.Verdict == types.Pass {
					hasEgressNormalPass = true
				}
				rulesEgress = append(rulesEgress, r)
			}
		}
	}
	// Match cluster-wide rules
	for rKey := range p.rulesByNamespace[""] {
		processKey(rKey)
	}

	// Match namespace-specific rules and determine the default policy for each direction.
	//
	// By default, endpoints have no policy and all traffic is allowed.
	// If any rules select the endpoint, then the endpoint switches to a
	// default-deny mode (same as traffic being enabled), per-direction.
	//
	// Rules, however, can optionally be configured to not enable default deny mode.
	// If no rules enable default-deny, then all traffic is allowed except that
	// explicitly denied by a Deny rule.
	//
	// There are three possible cases _per direction_:
	// 1: No rules are present,
	// 2: At least one default-deny rule is present. Then, policy is enabled
	// 3: Only non-default-deny rules are present. Then, policy is enabled, but we must
	//    insert an additional allow-all rule. We must do this, even if all traffic is
	//    allowed, because rules may have additional effects such as enabling L7 proxy.
	//    The wildcard rule is inserted to the last tier and priority.
	namespace, _ := lbls.LookupLabel(&podNamespaceLabel)
	if namespace != "" {
		for rKey := range p.rulesByNamespace[namespace] {
			processKey(rKey)
		}
	}

	// A Normal-tier default-deny policy (NP/CNP/CCNP) makes a final decision for
	// selected endpoints in that direction, so lower Baseline-tier rules must not apply,
	// unless a Normal-tier rule passes traffic on to the Baseline tier.
	if hasIngressNormalDefaultDeny && !hasIngressNormalPass {
		rulesIngress = slices.DeleteFunc(rulesIngress, func(r *rule) bool {
			return r.Tier == types.Baseline
		})
	}
	if hasEgressNormalDefaultDeny && !hasEgressNormalPass {
		rulesEgress = slices.DeleteFunc(rulesEgress, func(r *rule) bool {
			return r.Tier == types.Baseline
		})
	}

	hasIngressPassVerdict := slices.ContainsFunc(rulesIngress, func(r *rule) bool { return r.Verdict == types.Pass })
	hasEgressPassVerdict := slices.ContainsFunc(rulesEgress, func(r *rule) bool { return r.Verdict == types.Pass })

	// sort rules (in place) by priority
	rulesIngress.sort()
	rulesEgress.sort()

	hasIngress = len(rulesIngress) > 0
	hasEgress = len(rulesEgress) > 0

	// If policy enforcement is enabled for the daemon, then it has to be
	// enabled for the endpoint.
	// If the endpoint has the reserved:init label, i.e. if it has not yet
	// received any labels, always enforce policy (default deny).
	if policyMode == option.AlwaysEnforce || lbls.HasInitLabel() {
		hasIngress = true
		hasEgress = true
		hasIngressDefaultDeny = true
		hasEgressDefaultDeny = true
	}

	// Insert a wildcard rule if there are any ingress rules
	if len(rulesIngress) > 0 {
		if !hasIngressDefaultDeny {
			rulesIngress = rulesIngress.addDefaultRule(securityIdentity, types.WildcardSelectors, LabelsAllowAnyIngress, types.Allow)
			p.logger.Debug("Only default-allow policies, synthesizing ingress wildcard-allow rule",
				logfields.Identity, securityIdentity,
			)
		} else {
			// insert localhost allow for k8s if the policy subject is not the host
			if option.Config.AlwaysAllowLocalhost() && securityIdentity.ID != identity.ReservedIdentityHost {
				rulesIngress = rulesIngress.addDefaultRule(securityIdentity, types.HostSelectors, LabelsLocalHostIngress, types.Allow)
				p.logger.Debug("Localhost allowed for k8s, synthesizing ingress host-allow rule",
					logfields.Identity, securityIdentity,
				)
			}
			if hasIngressPassVerdict {
				// Explicit default deny is only needed for PASS verdict compatibility
				rulesIngress = rulesIngress.addDefaultRule(securityIdentity, types.WildcardSelectors, LabelsDenyAnyIngress, types.Deny)
				p.logger.Debug("Only default-deny policies, synthesizing ingress wildcard-deny rule",
					logfields.Identity, securityIdentity,
				)
			}
		}
	}

	// Same for egress -- synthesize a wildcard rule
	if len(rulesEgress) > 0 {
		if !hasEgressDefaultDeny {
			rulesEgress = rulesEgress.addDefaultRule(securityIdentity, types.WildcardSelectors, LabelsAllowAnyEgress, types.Allow)
			p.logger.Debug("Only default-allow policies, synthesizing egress wildcard-allow rule",
				logfields.Identity, securityIdentity,
			)
		} else if hasEgressPassVerdict {
			// Explicit default deny is only needed for PASS verdict compatibility
			rulesEgress = rulesEgress.addDefaultRule(securityIdentity, types.WildcardSelectors, LabelsDenyAnyEgress, types.Deny)
			p.logger.Debug("Only default-deny policies, synthesizing egress wildcard-deny rule",
				logfields.Identity, securityIdentity,
			)
		}
	}

	return
}

// addDefaultRule appends a default policy tier wildcard rule that only selects the given subject
// identity.
func (rules ruleSlice) addDefaultRule(subject *identity.Identity, peers types.Selectors, lbls labels.LabelArray, verdict types.Verdict) ruleSlice {
	var priority float64
	lastRule := rules[len(rules)-1]
	if lastRule.Tier == types.DefaultPolicy {
		priority = lastRule.Priority + 1
	}
	ingress := lastRule.Ingress

	return append(rules, &rule{
		PolicyEntry: types.PolicyEntry{
			Tier:     types.DefaultPolicy,
			Priority: priority,
			Verdict:  verdict,
			Ingress:  ingress,
			Subject:  types.NewLabelSelectorFromLabels(subject.Labels.LabelArray()...),
			L3:       peers,
			Labels:   lbls,
		},
	})
}

// ComputeSelectorPolicy resolves the SelectorPolicy for the given identity at
// the repository's current revision. The returned policy is already attached
// to the SelectorCache. The caller must detach it when no longer needed.
func (r *Repository) ComputeSelectorPolicy(id *identity.Identity) (SelectorPolicy, uint64, error) {
	r.mutex.RLock()
	defer r.mutex.RUnlock()

	sp, err := r.resolvePolicyLocked(id)
	if err != nil {
		return nil, 0, err
	}
	return sp, r.GetRevision(), nil
}

// ReplaceByResource replaces all rules by resource, returning the complete set of affected endpoints.
func (p *Repository) ReplaceByResource(rules types.PolicyEntries, resource ipcachetypes.ResourceID) (affectedIDs *set.Set[identity.NumericIdentity], rev uint64, oldRuleCnt int) {
	if len(resource) == 0 {
		// This should never ever be hit, as the caller should have already validated the resource.
		// Out of paranoia, do nothing.
		p.logger.Error("Attempt to replace rules by resource with an empty resource.")
		return
	}

	p.mutex.Lock()
	defer p.mutex.Unlock()

	affectedIDs = &set.Set[identity.NumericIdentity]{}
	oldRules := maps.Clone(p.rulesByResource[resource]) // need to clone as `p.del()` mutates this

	for key, oldRule := range oldRules {
		for _, subj := range oldRule.getSubjects() {
			affectedIDs.Insert(subj)
		}
		p.del(key)
	}

	if len(rules) > 0 {
		p.rulesByResource[resource] = make(map[ruleKey]*rule, len(rules))
		for i, r := range rules {
			newRule := p.newRule(*r, ruleKey{resource: resource, idx: uint(i)})
			p.insert(newRule)

			for _, subj := range newRule.getSubjects() {
				affectedIDs.Insert(subj)
			}
		}
	}

	// Now that selectors have been allocated for new rules,
	// we may release the old ones.
	for _, r := range oldRules {
		p.releaseRule(r)
	}

	return affectedIDs, p.BumpRevision(), len(oldRules)
}

// RepositoryScriptCmds returns the policyrepo script commands. decode turns a
// manifest into an object. It is a parameter so that this package does not
// import the k8s test helpers.
func RepositoryScriptCmds(p *Repository, decode func([]byte) (runtime.Object, error)) map[string]script.Cmd {
	return map[string]script.Cmd{
		"policyrepo/list": script.Command(
			script.CmdUsage{
				Summary: "List all policies in the policy repository",
			},
			func(s *script.State, args ...string) (script.WaitFunc, error) {
				return func(s *script.State) (stdout string, stderr string, err error) {
					policies := p.GetRulesList()
					return string(policies.Policy), "", nil
				}, nil
			},
		),
		"policyrepo/selectorcache": script.Command(
			script.CmdUsage{
				Summary: "Dump the selector cache model",
				Flags: func(fs *pflag.FlagSet) {
					fs.Bool("subject", false, "Dump the subject selector cache instead of the peer selector cache")
				},
			},
			func(s *script.State, args ...string) (script.WaitFunc, error) {
				subject, err := s.Flags.GetBool("subject")
				if err != nil {
					return nil, err
				}
				return func(s *script.State) (stdout string, stderr string, err error) {
					sc := p.GetSelectorCache()
					if subject {
						sc = p.GetSubjectSelectorCache()
					}
					return spew.Sprint(sc.GetModel()), "", nil
				}, nil
			},
		),
		"policyrepo/add": script.Command(
			script.CmdUsage{
				Summary: "Add a policy to the policy repository",
				Args:    "'policy'",
			},
			func(s *script.State, args ...string) (script.WaitFunc, error) {
				if len(args) != 1 {
					return nil, fmt.Errorf("expected one arg but got %v, see usage details", len(args))
				}
				return func(s *script.State) (stdout string, stderr string, err error) {
					file := args[0]

					b, err := os.ReadFile(s.Path(file))
					if err != nil {
						b, err = os.ReadFile(file)
					}
					if err != nil {
						return "", "", fmt.Errorf("failed to read %s: %w", file, err)
					}
					obj, err := decode(b)
					if err != nil {
						return "", "", fmt.Errorf("decode: %w", err)
					}
					objMeta, err := meta.Accessor(obj)
					if err != nil {
						return "", "", fmt.Errorf("accessor: %w", err)
					}

					var (
						rules api.Rules
						rev   uint64
					)
					if objMeta.GetNamespace() == "" {
						ccnp := obj.(*v2.CiliumClusterwideNetworkPolicy)
						rules, err = ccnp.Parse(p.logger, "")
						if err != nil {
							return "", "", fmt.Errorf("ccnp parse: %w", err)
						}
					} else {
						cnp := obj.(*v2.CiliumNetworkPolicy)
						rules, err = cnp.Parse(p.logger, "")
						if err != nil {
							return "", "", fmt.Errorf("cnp parse: %w", err)
						}
					}
					_, rev = p.MustAddList(rules)
					return fmt.Sprintf("Added rules, revision=%d\n", rev), "", nil
				}, nil
			},
		),
		"policyrepo/bump-revision": script.Command(
			script.CmdUsage{
				Summary: "Bump revision of the policy repository",
			},
			func(s *script.State, args ...string) (script.WaitFunc, error) {
				return func(s *script.State) (stdout string, stderr string, err error) {
					return "Bumped revision to " + strconv.FormatUint(p.BumpRevision(), 10) + "\n", "", nil
				}, nil
			},
		),
	}
}

// Snapshot returns a repository that is "disconnected" from the rest of the daemon.
// It includes a static snapshot of the selectorcache and an empty policy cache.
//
// It has all existing rules and identities.
func (p *Repository) Snapshot(logger *slog.Logger, cm certificatemanager.CertificateManager, rt envoypolicy.EnvoyL7RulesTranslator) (*Repository, identity.IdentityMap) {
	p.mutex.RLock()
	defer p.mutex.RUnlock()

	ids := p.selectorCache.getIdentities()

	out := NewPolicyRepository(
		logger,
		p.clusterInfo,
		ids,
		cm,
		rt,
		identitymanager.NewIDManager(logger),
		nil, // disable metrics
	)
	out.namedPortsGetter = p.namedPortsGetter

	// Insert all rules in to the new policy repository.
	//
	// These need to be inserted as if they were coming externally, so selectors
	// will be allocated in the new selectorcache.
	for k, r := range p.rules {
		newRule := out.newRule(r.PolicyEntry, k)
		out.insert(newRule)
	}

	return out, ids
}

// ResolvePolicy directly calculates policy. This should only used be for debug or test code.
func (p *Repository) ResolvePolicy(securityIdentity *identity.Identity) (SelectorPolicy, error) {
	p.mutex.RLock()
	defer p.mutex.RUnlock()

	return p.resolvePolicyLocked(securityIdentity)
}
