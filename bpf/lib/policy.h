/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/* Copyright Authors of Cilium */

#pragma once

#include <linux/icmp.h>
#include <linux/icmpv6.h>

#include "common.h"
#include "dbg.h"
#include "drop_reasons.h"
#include "identity.h"

DECLARE_CONFIG(bool, allow_icmp_frag_needed,
	       "Allow ICMP_FRAG_NEEDED messages when applying Network Policy")
DECLARE_CONFIG(bool, enable_icmp_rule, "Apply Network Policy for ICMP packets")
DECLARE_CONFIG(bool, enable_policy_accounting,
	       "Maintain packet and byte counters for every policy entry")
DECLARE_CONFIG(bool, enable_policy_audit_mode,
	       "Enable audit mode for policies")

#ifndef EFFECTIVE_EP_ID
#define EFFECTIVE_EP_ID 0
#endif

enum {
	POLICY_INGRESS = 1,
	POLICY_EGRESS = 2,
};

enum {
	POLICY_MATCH_NONE = 0,
	POLICY_MATCH_L3_ONLY = 1,
	POLICY_MATCH_L3_L4 = 2,
	POLICY_MATCH_L4_ONLY = 3,
	POLICY_MATCH_ALL = 4,
	POLICY_MATCH_L3_PROTO = 5,
	POLICY_MATCH_PROTO_ONLY = 6,
};

/*
 * Longest-prefix match map lookup only matches the number of bits from the
 * beginning of the key stored in the map indicated by the 'lpm_key' field in
 * the same stored map key, not including the 'lpm_key' field itself. Note that
 * the 'lpm_key' value passed in the lookup function argument needs to be a
 * "full prefix" (POLICY_FULL_PREFIX defined below).
 *
 * Since we need to be able to wildcard 'sec_label' independently on 'protocol'
 * and 'dport' fields, we'll need to do that explicitly with a separate lookup
 * where 'sec_label' is zero. For the 'protocol' and 'port' we can use the
 * longest-prefix match by placing them at the end ot the key in this specific
 * order, as we want to be able to wildcard those fields in a specific pattern:
 * 'protocol' can only be wildcarded if dport is also fully wildcarded.
 * 'protocol' is never partially wildcarded, so it is either fully wildcarded or
 * not wildcarded at all. 'dport' can be partially wildcarded, but only when
 * 'protocol' is fully specified. This follows the logic that the destination
 * port is a property of a transport protocol and can not be specified without
 * also specifying the protocol.
 */
struct policy_key {
	struct bpf_lpm_trie_key lpm_key;
	__u32		sec_label;
	__u8		egress:1,
			pad:7;
	__u8		protocol; /* can be wildcarded if 'dport' is fully wildcarded */
	__be16		dport; /* can be wildcarded with CIDR-like prefix */
};

/* POLICY_FULL_PREFIX gets full prefix length of policy_key */
#define POLICY_FULL_PREFIX	(8 * (sizeof(struct policy_key) \
				      - sizeof(struct bpf_lpm_trie_key)))

struct policy_entry {
	__be16		proxy_port;
	__u8		deny:1,
			reserved:2, /* bits used in Cilium 1.16, keep unused for Cilium 1.17 */
			lpm_prefix_length:5; /* map key protocol and dport prefix length */
	__u8		reserved_auth_type:7,
			reserved_has_explicit_auth_type:1;
	__u32		precedence;
	__u32		cookie;
};

/*
 * LPM_FULL_PREFIX_BITS is the maximum length in 'lpm_prefix_length' when none of the protocol or
 * dport bits in the key are wildcarded.
 */
#define LPM_PROTO_PREFIX_BITS 8                             /* protocol specified */
#define LPM_FULL_PREFIX_BITS (LPM_PROTO_PREFIX_BITS + 16)   /* protocol and dport specified */

/* Highest possible precedence */
#define MAX_PRECEDENCE (~0U)

/*
 * policy_stats_key has the same layout as policy_key, apart from the first four bytes.
 */
struct policy_stats_key {
	__u16		endpoint_id;
	__u8		pad1;
	__u8		prefix_len;
	__u32		sec_label;
	__u8		egress:1,
			pad:7;
	__u8		protocol; /* can be wildcarded if 'dport' is fully wildcarded */
	__be16		dport; /* can be wildcarded with CIDR-like prefix */
};

struct policy_stats_value {
	__u64		packets;
	__u64		bytes;
};

/* Global policy stats map */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_PERCPU_HASH);
	__type(key, struct policy_stats_key);
	__type(value, struct policy_stats_value);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__uint(max_entries, 200);
	__uint(map_flags, BPF_F_NO_COMMON_LRU);
} cilium_policystats __section_maps_btf;

static __always_inline void
__policy_account(__u32 remote_id, __u8 egress, __u8 proto, __be16 dport, __u8 lpm_prefix_length,
		 __u64 bytes)
{
	struct policy_stats_value *value;
	struct policy_stats_key stats_key = {
		.endpoint_id = EFFECTIVE_EP_ID,
		.pad1 = 0,
		.prefix_len = lpm_prefix_length,
		.sec_label = remote_id,
		.egress = egress,
		.pad = 0,
	};

	/*
	 * Must compute the wildcarded protocol and port for the policy stats map key.
	 * If bpf lookup ever returned the key of the matching entry we would not need
	 * to do this.
	 */
	if (lpm_prefix_length <= LPM_PROTO_PREFIX_BITS) {
		if (lpm_prefix_length < LPM_PROTO_PREFIX_BITS) {
			/* Protocol is not partially maskable */
			proto = 0;
		}
		dport = 0;
	} else if (lpm_prefix_length < LPM_FULL_PREFIX_BITS) {
		dport &= bpf_htons((__u16)(0xffff << (LPM_FULL_PREFIX_BITS - lpm_prefix_length)));
	}
	stats_key.protocol = proto;
	stats_key.dport = dport;

	value = map_lookup_elem(&cilium_policystats, &stats_key);

	if (value) {
		value->packets++;
		value->bytes += bytes;
	} else {
		struct policy_stats_value newval = { 1, bytes };

		map_update_elem(&cilium_policystats, &stats_key, &newval, BPF_NOEXIST);
	}
}

/* Per-endpoint policy enforcement map */
struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__type(key, struct policy_key);
	__type(value, struct policy_entry);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__uint(max_entries, 16384);
	__uint(map_flags, BPF_F_NO_PREALLOC | BPF_F_RDONLY_PROG_COND);
} cilium_policy __section_maps_btf;

#define SHARED_POLICY_FULL_PREFIX 96

struct shared_policy_key {
	struct bpf_lpm_trie_key lpm_key;  /* Must be first */
	__u32 rule_set_id;                /* Identifies the rule set (for sharing) */
	__u32 sec_label;                  /* Remote identity (0 for L4-only) */
	__u8  egress;                     /* Direction: 0=ingress, 1=egress */
	__u8  protocol;                   /* L4 protocol (can be LPM wildcarded) */
	__be16 dport;                     /* Destination port (can be LPM wildcarded) */
} __packed;

/* Shared policy map lookup maps Rule Set ID + Packet Details -> policy_entry.
 * max_entries is overridden by the agent at load time; keep a small default
 * here for BPF tests.
 */
struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__type(key, struct shared_policy_key);
	__type(value, struct policy_entry);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__uint(max_entries, 1024);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} cilium_policy_shared __section_maps_btf;

/* Overlay map maps Endpoint ID -> Rule Set ID.
 * max_entries is overridden by the agent at load time; keep a small default
 * here for BPF tests.
 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, __u32);
	__type(value, __u32);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__uint(max_entries, 256);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} cilium_policy_overlay __section_maps_btf;

/* Look up 'key' in the endpoint's policy.
 *
 * Without the shared policy map, look it up in the per-endpoint policy map.
 *
 * With the shared policy map, look it up in cilium_policy_shared with 'skey', which the
 * caller filled in from the endpoint's overlay entry and the L4 fields of 'key'. Only the
 * remote identity changes between the lookups, so only that is copied here.
 *
 * Both maps store the same policy_entry values with the same L4 LPM semantics, so callers
 * apply the exact same selection logic to the result.
 */
static __always_inline const struct policy_entry *
__policy_lookup(const struct policy_key *key, struct shared_policy_key *skey)
{
	/* Only refer to the per-endpoint map if shared mode is disabled so that
	 * we do not hold on to the per-endpoint map in shared mode
	 */
	if (!CONFIG(enable_shared_policy))
		return map_lookup_elem(&cilium_policy, key);

	skey->sec_label = key->sec_label;

	return map_lookup_elem(&cilium_policy_shared, skey);
}

/* Return a verdict for the chosen 'policy'. Always called with non-NULL 'policy'. */
static __always_inline int
__policy_check(const struct policy_entry *policy, __u16 *proxy_port, __u32 *cookie)
{
	*cookie = policy->cookie;

	if (unlikely(policy->deny))
		return DROP_POLICY_DENY;

	/* The chosen 'policy' has higher precedence or if on the same precedence it has more
	 * specific L4 match, or if also the L4 are equally specific, then the chosen policy has
	 * an L3 match, which is considered to be more specific.
	 * If precedence is the same, then by definition either both have a proxy
	 * redirect or neither has one, so we do not need to check if the other policy has a proxy
	 * redirect or not.
	 */
	*proxy_port = policy->proxy_port;

	return CTX_ACT_OK;
}

static __always_inline int
policy_can_access(const struct __ctx_buff *ctx, __u32 local_id,
		  __u32 remote_id, __u16 ethertype, __be16 dport, __u8 proto,
		  int off, int dir, bool is_untracked_fragment,
		  __u8 *match_type, __u16 *proxy_port, __u32 *cookie)
{
	/*
	 * Perform two policy lookups:
	 * - with the specific ID, and
	 * - with the aggregated (wildcard) ID.
	 * Select the entry with the highest precedence or longest match.
	 */

	const struct policy_entry *policy = NULL; /* The possible policy entry with specific ID */
	const struct policy_entry *agg_policy = NULL; /* The policy entry with the aggregated ID */
	struct policy_key key = {
		.lpm_key = { POLICY_FULL_PREFIX, {} }, /* always look up with unwildcarded data */
		.sec_label = remote_id,
		.egress = !dir,
		.pad = 0,
		.protocol = proto,
		.dport = dport,
	};
	/* Lookup key for cilium_policy_shared. It is packed, so align it for the
	 * 8-byte stores of memset() below.
	 */
	struct shared_policy_key skey __align_stack_8;
	__u8 p_len;

	if (CONFIG(allow_icmp_frag_needed) || CONFIG(enable_icmp_rule)) {
		switch (ethertype) {
		case ETH_P_IP:
			if (proto == IPPROTO_ICMP) {
				struct icmphdr icmphdr __align_stack_8;

				if (ctx_load_bytes(ctx, off, &icmphdr, sizeof(icmphdr)) < 0)
					return DROP_INVALID;

				if (CONFIG(allow_icmp_frag_needed)) {
					if (icmphdr.type == ICMP_DEST_UNREACH &&
					    icmphdr.code == ICMP_FRAG_NEEDED) {
						*proxy_port = 0;
						return CTX_ACT_OK;
					}
				}

				if (CONFIG(enable_icmp_rule))
					key.dport = bpf_u8_to_be16(icmphdr.type);
			}
			break;
		case ETH_P_IPV6:
			if (proto == IPPROTO_ICMPV6) {
				struct icmp6hdr icmp6hdr __align_stack_8;

				if (ctx_load_bytes(ctx, off, &icmp6hdr,
						   sizeof(icmp6hdr)) < 0)
					return DROP_INVALID;

				if (CONFIG(allow_icmp_frag_needed) &&
				    icmp6hdr.icmp6_type == ICMPV6_PKT_TOOBIG) {
					*proxy_port = 0;
					return CTX_ACT_OK;
				}

				if (CONFIG(enable_icmp_rule))
					key.dport = bpf_u8_to_be16(icmp6hdr.icmp6_type);
			}
			break;
		default:
			break;
		}
	}

	/* Policy match precedence when both specific and aggregated lookups
	 * find a matching policy:
	 *
	 * 1. Policy with the higher precedence value is selected. This
	 *    includes giving precedence to deny over allow, proxy redirect
	 *    over non-proxy redirect, and proxy port priority.
	 * 2. The entry with longer prefix length is selected out of the two
	 *    entries with the same precedence.
	 * 3. Otherwise the allow entry with non-aggregate ID is chosen.
	 */

	/* Note: Untracked fragments always have zero ports in the tuple so
	 * they can only match entries that have fully wildcarded ports.
	 */

	/* With the shared policy map enabled, the endpoint's entries are stored in
	 * cilium_policy_shared under the rule set given by its overlay entry.
	 * Endpoints without an overlay entry have no policy entries.
	 *
	 * The shared key is filled in once here rather than in __policy_lookup(), so
	 * that no extra value has to stay in a register across the lookups. More
	 * register pressure here makes the compiler spill 32-bit values to the
	 * stack, which older verifiers (e.g. on RHEL 8.10) don't track.
	 */
	if (CONFIG(enable_shared_policy)) {
		__u32 ep_id = EFFECTIVE_EP_ID;
		const __u32 *rule_set_id;

		rule_set_id = map_lookup_elem(&cilium_policy_overlay, &ep_id);
		if (!rule_set_id)
			goto no_policy;

		/* Zero the whole key so that padding is initialized for the verifier. */
		memset(&skey, 0, sizeof(skey));
		skey.lpm_key.prefixlen = SHARED_POLICY_FULL_PREFIX;
		skey.rule_set_id = *rule_set_id;
		skey.egress = key.egress;
		skey.protocol = key.protocol;
		skey.dport = key.dport;
	}

	/* Specific lookup: an exact match on L3 identity and LPM match on
	 * L4 proto and port.
	 */
	policy = __policy_lookup(&key, &skey);

	/* Specific-ID policy can be chosen without the 2nd lookup if it has the
	 * highest possible precedence value (which implies that it is a deny).
	 */
	if (likely(policy && policy->precedence == MAX_PRECEDENCE)) {
		agg_policy = NULL;
		goto check_policy;
	}

	/* Aggregate lookup: an aggregate match on L3 identity and
	 * LPM match on L4 proto and port.
	 */
	key.sec_label = aggregate_for_identity(remote_id);
	if (likely(key.sec_label != remote_id))
		agg_policy = __policy_lookup(&key, &skey);

	/* fallback: we have no policy, but the aggregated ID was not 0.
	 * Try an ID-0 lookup too.
	 */
	if (unlikely(!agg_policy && !policy && key.sec_label != 0)) {
		key.sec_label = 0;
		agg_policy = __policy_lookup(&key, &skey);
	}

	/* The found aggregate policy is chosen if:
	 * - only aggregate policy was found, or if both policies are found, and:
	 * 1. It has higher precedence value, or
	 * 2. Precedence is equal (which implies both are denys or both are allows) and
	 *    aggregate policy has longer LPM prefix length than the specific-id policy
	 */
	if (agg_policy &&
	    (!policy ||
	     agg_policy->precedence > policy->precedence ||
	     (agg_policy->precedence == policy->precedence &&
	      agg_policy->lpm_prefix_length > policy->lpm_prefix_length)))
		goto check_agg_policy;

	/* 4. Otherwise select specific policy if found. */
	if (likely(policy))
		goto check_policy;

no_policy:
	if (is_untracked_fragment)
		return DROP_FRAG_NOSUPPORT;

	return DROP_POLICY;

check_policy:
	cilium_dbg3(ctx, DBG_L4_CREATE, remote_id, local_id, dport << 16 | proto);
	p_len = policy->lpm_prefix_length;
	if (CONFIG(enable_policy_accounting))
		__policy_account(remote_id, key.egress, proto, dport, p_len, ctx_full_len(ctx));

	*match_type =
		p_len > LPM_PROTO_PREFIX_BITS ? POLICY_MATCH_L3_L4 :	/* 1. id/proto/port */
		p_len > 0 ? POLICY_MATCH_L3_PROTO :			/* 3. id/proto/ANY */
		POLICY_MATCH_L3_ONLY;					/* 5. id/ANY/ANY */
	return __policy_check(policy, proxy_port, cookie);

check_agg_policy:
	p_len = agg_policy->lpm_prefix_length;
	if (CONFIG(enable_policy_accounting))
		__policy_account(key.sec_label, key.egress, proto, dport, p_len, ctx_full_len(ctx));

	*match_type =
		p_len == 0 ? POLICY_MATCH_ALL :					/* 6. ANY/ANY/ANY */
		p_len <= LPM_PROTO_PREFIX_BITS ? POLICY_MATCH_PROTO_ONLY :	/* 4. ANY/proto/ANY */
		POLICY_MATCH_L4_ONLY;						/* 2. ANY/proto/port */
	return __policy_check(agg_policy, proxy_port, cookie);
}

/**
 * Determine whether the policy allows this traffic on ingress.
 * @arg ctx		Packet to allow or deny
 * @arg src_id		Source security identity for this packet
 * @arg dst_id		Destination security identity for this packet
 * @arg ethertype	Ethertype of this packet
 * @arg dport		Destination port of this packet
 * @arg proto		L3 Protocol of this packet
 * @arg l4_off		Offset to L4 header of this packet
 * @arg is_untracked_fragment	True if packet is a TCP/UDP datagram fragment
 *				AND IPv4 fragment tracking is disabled
 * @arg match_type		Pointer to store layers used for policy match
 * @arg proxy_port	Pointer to store port for proxy redirect
 * @arg cookie		Pointer to store policy log cookie, if any
 *
 * Returns:
 *   - Positive integer indicating the proxy_port to handle this traffic
 *   - CTX_ACT_OK if the policy allows this traffic based only on labels/L3/L4
 *   - Negative error code if the packet should be dropped
 */
static __always_inline int
policy_can_ingress(const struct __ctx_buff *ctx, __u32 src_id, __u32 dst_id,
		   __u16 ethertype, __be16 dport, __u8 proto, int l4_off,
		   bool is_untracked_fragment, __u8 *match_type, __u8 *audited,
		   __u16 *proxy_port, __u32 *cookie)
{
	int ret;

	ret = policy_can_access(ctx, dst_id, src_id, ethertype, dport,
				proto, l4_off, CT_INGRESS, is_untracked_fragment,
				match_type, proxy_port, cookie);
	if (ret >= CTX_ACT_OK)
		return ret;

	cilium_dbg(ctx, DBG_POLICY_DENIED, src_id, dst_id);

	*audited = 0;
	if (CONFIG(enable_policy_audit_mode) && IS_ERR(ret)) {
		ret = CTX_ACT_OK;
		*audited = 1;
	}

	return ret;
}

static __always_inline int policy_can_ingress6(const struct __ctx_buff *ctx,
					       const struct ipv6_ct_tuple *tuple,
					       int l4_off, bool is_untracked_fragment,
					       __u32 src_id, __u32 dst_id,
					       __u8 *match_type, __u8 *audited,
					       __u16 *proxy_port, __u32 *cookie)
{
	return policy_can_ingress(ctx, src_id, dst_id, ETH_P_IPV6, tuple->dport,
				 tuple->nexthdr, l4_off, is_untracked_fragment,
				 match_type, audited, proxy_port, cookie);
}

static __always_inline int policy_can_ingress4(const struct __ctx_buff *ctx,
					       const struct ipv4_ct_tuple *tuple,
					       int l4_off, bool is_untracked_fragment,
					       __u32 src_id, __u32 dst_id,
					       __u8 *match_type, __u8 *audited,
					       __u16 *proxy_port, __u32 *cookie)
{
	return policy_can_ingress(ctx, src_id, dst_id, ETH_P_IP, tuple->dport,
				 tuple->nexthdr, l4_off, is_untracked_fragment,
				 match_type, audited, proxy_port, cookie);
}

static __always_inline bool is_encap(__be16 dport, __u8 proto)
{
	return proto == IPPROTO_UDP && dport == bpf_htons(CONFIG(tunnel_port));
}

static __always_inline int
policy_can_egress(const struct __ctx_buff *ctx, __u32 src_id, __u32 dst_id,
		  __u16 ethertype, __be16 dport, __u8 proto, int l4_off, __u8 *match_type,
		  __u8 *audited, __u16 *proxy_port, __u32 *cookie)
{
	int ret;

	if (HAVE_ENCAP && src_id != HOST_ID && is_encap(dport, proto))
		return DROP_ENCAP_PROHIBITED;

	ret = policy_can_access(ctx, src_id, dst_id, ethertype, dport,
				proto, l4_off, CT_EGRESS, false, match_type,
				proxy_port, cookie);
	if (ret >= 0)
		return ret;
	cilium_dbg(ctx, DBG_POLICY_DENIED, src_id, dst_id);
	*audited = 0;
	if (CONFIG(enable_policy_audit_mode) && IS_ERR(ret)) {
		ret = CTX_ACT_OK;
		*audited = 1;
	}
	return ret;
}

static __always_inline int policy_can_egress6(const struct __ctx_buff *ctx,
					      const struct ipv6_ct_tuple *tuple,
					      int l4_off, __u32 src_id, __u32 dst_id,
					      __u8 *match_type, __u8 *audited,
					      __u16 *proxy_port, __u32 *cookie)
{
	return policy_can_egress(ctx, src_id, dst_id, ETH_P_IPV6, tuple->dport,
				 tuple->nexthdr, l4_off, match_type, audited,
				 proxy_port, cookie);
}

static __always_inline int policy_can_egress4(const struct __ctx_buff *ctx,
					      const struct ipv4_ct_tuple *tuple,
					      int l4_off, __u32 src_id, __u32 dst_id,
					      __u8 *match_type, __u8 *audited,
					      __u16 *proxy_port, __u32 *cookie)
{
	return policy_can_egress(ctx, src_id, dst_id, ETH_P_IP, tuple->dport,
				 tuple->nexthdr, l4_off, match_type, audited,
				 proxy_port, cookie);
}
