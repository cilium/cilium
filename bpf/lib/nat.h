/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/* Copyright Authors of Cilium */

/* Simple NAT engine in BPF. */
#pragma once

#include <linux/icmp.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/ip.h>
#include <linux/icmpv6.h>
#include <linux/ipv6.h>

#include "bpf/compiler.h"

#include "auxvars.h"
#include "common.h"
#include "conntrack.h"
#include "conntrack_map.h"
#include "csum.h"
#include "drop_reasons.h"
#include "egress_gateway.h"
#include "eps.h"
#include "icmp.h"
#include "icmp6.h"
#include "lpm.h"
#include "nat_46x64.h"
#include "node.h"
#include "signal.h"
#include "subnet.h"
#include "trace.h"

/* Nodeport NAT minimum port value */
#define NODEPORT_PORT_MIN_NAT CONFIG(nodeport_port_max) + 1
/* Nodeport NAT maximum port value */
#ifndef NODEPORT_PORT_MAX_NAT
#define NODEPORT_PORT_MAX_NAT 65535
#endif

DECLARE_CONFIG(union v4addr, nat_ipv4_masquerade, "Masquerade address for IPv4 traffic")
DECLARE_CONFIG(union v6addr, nat_ipv6_masquerade, "Masquerade address for IPv6 traffic")
DECLARE_CONFIG(bool, enable_remote_node_masquerade, "Masquerade traffic to remote nodes")
DECLARE_CONFIG(__u16, ephemeral_min, "Ephemeral port range minimum")
#define SNAT_COLLISION_RETRIES_MAX 32
DECLARE_CONFIG(__u16, snat_collision_retries, "Number of times to retry SNAT")
ASSIGN_CONFIG(__u16, snat_collision_retries, SNAT_COLLISION_RETRIES_MAX)

enum  nat_dir {
	NAT_DIR_EGRESS  = TUPLE_F_OUT,
	NAT_DIR_INGRESS = TUPLE_F_IN,
} __packed;

struct nat_entry {
	__u64 created;
	/* needs_ct is set whenever we want to NAT a connection that may not be
	 * tracked, for example in the egress gateway case with a non-local pod
	 * or in the case of host-local connections.
	 *
	 * ct_stats_skip is set when the host firewall already accounts the
	 * connection in the CT stats, see snat_host_ct_tracked().
	 */
	__u64	needs_ct: 1,
		ct_stats_skip: 1;	/* Only two bits used. */
	__u64 pad1;		/* Future use. */
	__u64 pad2;		/* Future use. */
};

#define SNAT_SIGNAL_THRES		(CONFIG(snat_collision_retries) / 2)

static __always_inline __u16
nat_min_egress()
{
	if (NODEPORT_ENABLED)
		return NODEPORT_PORT_MIN_NAT;
	return CONFIG(ephemeral_min);
}

static __always_inline bool
is_port_in_nat_range(__u16 sport)
{
	bool in_nat_range = sport >= NODEPORT_PORT_MIN_NAT &&
			    sport <= NODEPORT_PORT_MAX_NAT;

	if (CONFIG(nodeport_port_max_nat_ext))
		in_nat_range |= sport >= CONFIG(nodeport_port_min_nat_ext) &&
				sport <= CONFIG(nodeport_port_max_nat_ext);

	return in_nat_range;
}

/* Clamp a port to the range [start, end].
 *
 * Introduces a slight bias.
 *
 * Adapted from "Integer Multiplication (Biased)" in https://www.pcg-random.org/posts/bounded-rands.html
 */
static __always_inline __u16 __snat_clamp_port_range(__u16 start, __u16 end,
						     __u16 val)
{
	/* Account for closed interval. */
	__u32 n = (__u32)(end - start) + 1;
	__u32 m = (__u32)(val) * n;

	return start + (m >> 16);
}

/* Retain a port if it is in range [start, end], otherwise generate a random one.
 *
 * The randomly generated port will have a slight bias.
 */
static __always_inline __maybe_unused __u16
__snat_try_keep_port(__u16 start, __u16 end, __u16 val)
{
	return val >= start && val <= end ? val :
	       __snat_clamp_port_range(start, end, (__u16)get_prandom_u32());
}

static __always_inline __maybe_unused void *
__snat_lookup(const void *map, const void *tuple)
{
	return map_lookup_elem(map, tuple);
}

static __always_inline __maybe_unused int
__snat_create(const void *map, const void *tuple, const void *state, bool noexist)
{
	return map_update_elem(map, tuple, state, noexist ? BPF_NOEXIST : BPF_ANY);
}

static __always_inline __maybe_unused int
__snat_delete(const void *map, const void *tuple)
{
	return map_delete_elem(map, tuple);
}

struct ipv4_nat_entry {
	struct nat_entry common;
	union {
		struct lb4_reverse_nat nat_info;
		struct {
			__be32 to_saddr;
			__be16 to_sport;
		};
		struct {
			__be32 to_daddr;
			__be16 to_dport;
		};
	};
};

struct ipv4_nat_target {
	__be32 addr;
	__u16 min_port; /* host endianness */
	__u16 max_port; /* host endianness */
	bool from_local_endpoint;
	bool egress_gateway; /* NAT is needed because of an egress gateway policy */
	__u32 cluster_id;
	bool needs_ct;
	bool ct_stats_skip; /* CT stats are already accounted */
	__u32 ifindex; /* Obtained from EGW policy */
	__u32 tbid;
};

static __always_inline void
swap_nat_port_range_ipv4(struct ipv4_nat_target *target)
{
	if (target->min_port == NODEPORT_PORT_MIN_NAT) {
		target->min_port = CONFIG(nodeport_port_min_nat_ext);
		target->max_port = CONFIG(nodeport_port_max_nat_ext);
	} else {
		target->min_port = NODEPORT_PORT_MIN_NAT;
		target->max_port = NODEPORT_PORT_MAX_NAT;
	}
}

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__type(key, struct ipv4_ct_tuple);
	__type(value, struct ipv4_nat_entry);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__uint(max_entries, 524288);
} cilium_snat_v4_external __section_maps_btf;

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, __u32);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__uint(max_entries, SNAT_COLLISION_RETRIES_MAX + 1);
} cilium_snat_v4_alloc_retries __section_maps_btf;

struct per_cluster_snat_mapping_ipv4_inner_map {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__type(key, struct ipv4_ct_tuple);
	__type(value, struct ipv4_nat_entry);
	__uint(max_entries, 524288);
#ifndef BPF_TEST
};
#else
} per_cluster_snat_mapping_ipv4_1 __section_maps_btf,
per_cluster_snat_mapping_ipv4_2 __section_maps_btf;
#endif

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
	__type(key, __u32);
	__type(value, __u32);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__uint(max_entries, 256);
	__array(values, struct per_cluster_snat_mapping_ipv4_inner_map);
	#ifndef BPF_TEST
} cilium_per_cluster_snat_v4_external __section_maps_btf;
#else
} cilium_per_cluster_snat_v4_external __section_maps_btf = {
	.values = {
		[1] = &per_cluster_snat_mapping_ipv4_1,
		[2] = &per_cluster_snat_mapping_ipv4_2,
	},
};
#endif

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__type(key, struct lpm_v4_key);
	__type(value, struct lpm_val);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__uint(max_entries, 16384);
	__uint(map_flags, BPF_F_NO_PREALLOC | BPF_F_RDONLY_PROG_COND);
} cilium_ipmasq_v4 __section_maps_btf;

static __always_inline void *
get_cluster_snat_map_v4(__u32 cluster_id)
{
	if (ENABLE_CLUSTER_AWARE_ADDRESSING && ENABLE_INTER_CLUSTER_SNAT && cluster_id != 0 &&
	    cluster_id != CONFIG(cluster_id))
		return map_lookup_elem(&cilium_per_cluster_snat_v4_external, &cluster_id);
	return &cilium_snat_v4_external;
}

static __always_inline
struct ipv4_nat_entry *snat_v4_lookup(const struct ipv4_ct_tuple *tuple)
{
	return __snat_lookup(&cilium_snat_v4_external, tuple);
}

static __always_inline void
set_v4_rtuple(const struct ipv4_ct_tuple *otuple,
	      const struct ipv4_nat_entry *ostate,
	      struct ipv4_ct_tuple *rtuple)
{
	rtuple->flags = TUPLE_F_IN;
	rtuple->nexthdr = otuple->nexthdr;
	rtuple->saddr = otuple->daddr;
	rtuple->daddr = ostate->to_saddr;
	rtuple->sport = otuple->dport;
	rtuple->dport = ostate->to_sport;
}

static __always_inline int snat_v4_new_mapping(const struct __ctx_buff *ctx,
					       const void *map,
					       const struct ipv4_ct_tuple *otuple,
					       struct ipv4_nat_entry *ostate,
					       const struct ipv4_nat_target *target,
					       bool needs_ct, __s8 *ext_err)
{
	struct ipv4_ct_tuple rtuple = {};
	struct ipv4_nat_entry rstate;
	__u32 *retries_hist;
	__u32 retries;
	int ret;
	__u16 port;

	memset(&rstate, 0, sizeof(rstate));
	memset(ostate, 0, sizeof(*ostate));

	rstate.to_daddr = otuple->saddr;
	rstate.to_dport = otuple->sport;

	ostate->to_saddr = target->addr;
	/* .to_sport is selected below */

	/* This tuple matches reply traffic for the SNATed connection: */
	set_v4_rtuple(otuple, ostate, &rtuple);
	/* .dport is selected below */

	/* Host flows (source address == SNAT address) are only tracked to
	 * reserve their port, so keep it if it lies in any NAT range. Other
	 * flows keep their port only if it lies in [min_port, max_port].
	 */
	port = bpf_ntohs(otuple->sport);
	if (!CONFIG(nodeport_port_max_nat_ext) ||
	    otuple->saddr != target->addr || !is_port_in_nat_range(port))
		port = __snat_try_keep_port(target->min_port,
					    target->max_port, port);

	ostate->common.needs_ct = needs_ct;
	ostate->common.ct_stats_skip = target->ct_stats_skip;
	rstate.common.needs_ct = needs_ct;
	rstate.common.ct_stats_skip = target->ct_stats_skip;
	rstate.common.created = bpf_mono_now();

#pragma unroll
	for (retries = 0; retries < SNAT_COLLISION_RETRIES_MAX; retries++) {
		if (retries >= CONFIG(snat_collision_retries))
			break;

		rtuple.dport = bpf_htons(port);

		/* Try to create a RevSNAT entry. */
		if (__snat_create(map, &rtuple, &rstate, true) == 0)
			goto create_nat_entry;

		port = __snat_clamp_port_range(target->min_port,
					       target->max_port,
					       retries ? port + 1 :
					       (__u16)get_prandom_u32());
	}

	retries_hist = map_lookup_elem(&cilium_snat_v4_alloc_retries, &(__u32){retries});
	if (retries_hist)
		++*retries_hist;

	/* Loop completed without finding a free port: */
	ret = DROP_NAT_NO_MAPPING;
	goto out;

create_nat_entry:
	retries_hist = map_lookup_elem(&cilium_snat_v4_alloc_retries, &(__u32){retries});
	if (retries_hist)
		++*retries_hist;

	ostate->to_sport = rtuple.dport;
	ostate->common.created = rstate.common.created;

	/* Create the SNAT entry. We just created the RevSNAT entry. */
	ret = __snat_create(map, otuple, ostate, false);
	if (ret < 0) {
		map_delete_elem(map, &rtuple); /* rollback */
		if (ext_err)
			*ext_err = (__s8)ret;
		ret = DROP_NAT_NO_MAPPING;
	}

out:
	/* We struggled to find a free port. Trigger GC in the agent to
	 * free up any ports that are held by expired connections.
	 */
	if (retries > SNAT_SIGNAL_THRES)
		send_signal_nat_fill_up(ctx, SIGNAL_PROTO_V4);

	return ret;
}

DEFINE_AUX(struct ipv4_nat_entry, snat_v4_nhm_nat_entry);
DEFINE_AUX(struct ipv4_ct_tuple, snat_v4_nhm_tuple);

/* With HostFirewall, bpf_host already tracks connections of host IPs and
 * accounts them in the CT stats. The SNAT CT lookups hit the very same CT
 * entry, so skip the accounting there to avoid counting each packet twice.
 *
 * The decision is taken when the NAT entry is created (see
 * snat_host_ct_tracked()) and stored in nat_entry, so that RevSNAT can honor
 * it without any lookup. It also applies to RevSNAT in XDP, as the packet then
 * goes through HostFirewall in bpf_host.
 */
static __always_inline bool
snat_host_ct_tracked(void)
{
#if defined(IS_BPF_HOST)
	return CONFIG(enable_host_firewall);
#else
	return false;
#endif
}

static __always_inline __u32
snat_ct_cluster_id(bool ct_stats_skip __maybe_unused)
{
#if defined(IS_BPF_HOST) || defined(IS_BPF_XDP)
	if (ct_stats_skip)
		return CT_STATS_SKIP;
#endif

	return CT_STATS_LOCAL;
}

static __always_inline int
snat_v4_nat_handle_mapping(const struct __ctx_buff *ctx,
			   const struct ipv4_ct_tuple *tuple,
			   fraginfo_t fraginfo,
			   struct ipv4_nat_entry **state,
			   __u32 off,
			   const struct ipv4_nat_target *target,
			   struct trace_ctx *trace,
			   __s8 *ext_err)
{
	bool needs_ct = target->needs_ct;
	void *map;

	map = get_cluster_snat_map_v4(target->cluster_id);
	if (!map)
		return DROP_SNAT_NO_MAP_FOUND;

	*state = __snat_lookup(map, tuple);

	if (needs_ct) {
<<<<<<< HEAD
		struct ipv4_ct_tuple *tuple_snat = AUX_REUSE(snat_v4_nhm_tuple);
=======
		struct ipv4_ct_tuple tuple_snat;
		__u32 cluster_id;
>>>>>>> 9d5eee05db (bpf: don't double-account host connections tracked by SNAT and HostFW)
		int ret;

		memcpy(tuple_snat, tuple, sizeof(*tuple_snat));
		/* Lookup with SCOPE_FORWARD. Ports are already in correct layout: */
		ipv4_ct_tuple_swap_addrs(tuple_snat);

<<<<<<< HEAD
		ret = ct_lazy_lookup4(get_ct_map4(tuple_snat), tuple_snat, ctx,
=======
<<<<<<< HEAD
		ret = ct_lazy_lookup4(get_ct_map4(&tuple_snat), &tuple_snat, ctx,
=======
		cluster_id = snat_ct_cluster_id(target->ct_stats_skip);

		ret = ct_lazy_lookup4(get_ct_map4(&tuple_snat), cluster_id,
				      &tuple_snat, ctx,
>>>>>>> cae68a1380 (bpf: don't double-account host connections tracked by SNAT and HostFW)
>>>>>>> 9d5eee05db (bpf: don't double-account host connections tracked by SNAT and HostFW)
				      fraginfo, off, CT_EGRESS, SCOPE_FORWARD,
				      CT_ENTRY_ANY, NULL, &trace->monitor);
		if (ret < 0)
			return ret;

		trace->reason = (enum trace_reason)ret;
		if (ret == CT_NEW) {
<<<<<<< HEAD
			ret = ct_create4(get_ct_map4(tuple_snat), NULL,
					 tuple_snat, ctx, CT_EGRESS,
=======
<<<<<<< HEAD
			ret = ct_create4(get_ct_map4(&tuple_snat), NULL,
=======
			ret = ct_create4(get_ct_map4(&tuple_snat), cluster_id, NULL,
>>>>>>> cae68a1380 (bpf: don't double-account host connections tracked by SNAT and HostFW)
					 &tuple_snat, ctx, CT_EGRESS,
>>>>>>> 9d5eee05db (bpf: don't double-account host connections tracked by SNAT and HostFW)
					 NULL, ext_err);
			if (IS_ERR(ret))
				return ret;
		}
	}

	if (*state) {
		int ret;
		struct ipv4_ct_tuple *rtuple = AUX(snat_v4_nhm_tuple);

		set_v4_rtuple(tuple, *state, rtuple);
		if (target->addr == (*state)->to_saddr &&
		    needs_ct == (*state)->common.needs_ct &&
		    target->ct_stats_skip == (*state)->common.ct_stats_skip) {
			/* Check for the reverse SNAT entry. If it is missing (e.g. due to LRU
			 * eviction), it must be restored before returning.
			 */
			struct ipv4_nat_entry *rstate = AUX(snat_v4_nhm_nat_entry);
			struct ipv4_nat_entry *lookup_result;

			lookup_result = __snat_lookup(map, rtuple);
			if (!lookup_result) {
<<<<<<< HEAD
				rstate->to_daddr = tuple->saddr;
				rstate->to_dport = tuple->sport;
				rstate->common.needs_ct = needs_ct;
				rstate->common.created = bpf_mono_now();
				ret = __snat_create(map, rtuple, rstate, false);
=======
				memset(&rstate, 0, sizeof(rstate));
				rstate.to_daddr = tuple->saddr;
				rstate.to_dport = tuple->sport;
				rstate.common.needs_ct = needs_ct;
				rstate.common.ct_stats_skip = target->ct_stats_skip;
				rstate.common.created = bpf_mono_now();
				ret = __snat_create(map, &rtuple, &rstate, false);
>>>>>>> 9d5eee05db (bpf: don't double-account host connections tracked by SNAT and HostFW)
				if (ret < 0) {
					if (ext_err)
						*ext_err = (__s8)ret;
					return DROP_NAT_NO_MAPPING;
				}
			}
			barrier_data(*state);
			return 0;
		}

		/* Recreate the SNAT and RevSNAT entries if the source IP is stale.
		 * Otherwise, the packet will be erroneously SNATed with the stale
		 * source IP.
		 */
		ret = __snat_delete(map, tuple);
		if (IS_ERR(ret))
			return ret;

		*state = __snat_lookup(map, rtuple);
		if (*state)
			/* snat_v4_new_mapping will create new RevSNAT entry even if deleting
			 * the old RevSNAT entry fails. We would leave it behind though.
			 */
			__snat_delete(map, rtuple);
	}

	*state = AUX_REUSE(snat_v4_nhm_nat_entry);
	return snat_v4_new_mapping(ctx, map, tuple, *state, target, needs_ct, ext_err);
}

static __always_inline int
snat_v4_rev_nat_handle_mapping(const struct __ctx_buff *ctx,
			       const struct ipv4_ct_tuple *tuple,
			       fraginfo_t fraginfo,
			       struct ipv4_nat_entry **state,
			       __u32 off,
			       const struct ipv4_nat_target *target,
			       struct trace_ctx *trace)
{
	void *map;

	map = get_cluster_snat_map_v4(target->cluster_id);
	if (!map)
		return DROP_SNAT_NO_MAP_FOUND;

	*state = __snat_lookup(map, tuple);

	if (*state) {
		struct ipv4_nat_entry *lookup_result;
		struct ipv4_nat_entry ostate;
		struct ipv4_ct_tuple otuple = {};
		int ret;

		/* Check for the original SNAT entry. If it is missing (e.g. due to LRU
		 * eviction), it must be restored before returning.
		 */
		otuple.saddr = (*state)->to_daddr;
		otuple.sport = (*state)->to_dport;
		otuple.daddr = tuple->saddr;
		otuple.dport = tuple->sport;
		otuple.nexthdr = tuple->nexthdr;
		otuple.flags = TUPLE_F_OUT;

		lookup_result = __snat_lookup(map, &otuple);
		if (!lookup_result) {
			memset(&ostate, 0, sizeof(ostate));
			ostate.to_saddr = tuple->daddr;
			ostate.to_sport = tuple->dport;
			ostate.common.needs_ct = (*state)->common.needs_ct;
			ostate.common.ct_stats_skip = (*state)->common.ct_stats_skip;
			ostate.common.created = bpf_mono_now();

			ret = __snat_create(map, &otuple, &ostate, false);
			if (ret < 0)
				return DROP_NAT_NO_MAPPING;
		}
	}

	if (*state && (*state)->common.needs_ct) {
		struct ipv4_ct_tuple tuple_revsnat __align_stack_8;
		int ret;

		memcpy(&tuple_revsnat, tuple, sizeof(tuple_revsnat));
		tuple_revsnat.daddr = (*state)->to_daddr;
		tuple_revsnat.dport = (*state)->to_dport;

		/* CT expects a tuple with the source and destination ports reversed,
		 * while NAT uses normal tuples that match packet headers.
		 */
		ipv4_ct_tuple_swap_ports(&tuple_revsnat);

<<<<<<< HEAD
		ret = ct_lazy_lookup4(get_ct_map4(&tuple_revsnat), &tuple_revsnat, ctx,
=======
		ret = ct_lazy_lookup4(get_ct_map4(&tuple_revsnat),
				      snat_ct_cluster_id((*state)->common.ct_stats_skip),
				      &tuple_revsnat, ctx,
>>>>>>> cae68a1380 (bpf: don't double-account host connections tracked by SNAT and HostFW)
				      fraginfo, off, CT_INGRESS, SCOPE_REVERSE,
				      CT_ENTRY_ANY, NULL, &trace->monitor);
		if (ret < 0)
			return ret;

		trace->reason = (enum trace_reason)ret;
	}

	if (*state)
		return 0;

	return DROP_NAT_NO_MAPPING;
}

static __always_inline int
snat_v4_rewrite_headers(struct __ctx_buff *ctx, __u8 nexthdr, int l3_off,
			bool has_l4_header, int l4_off,
			__be32 old_addr, __be32 new_addr, __u16 addr_off,
			__be16 old_port, __be16 new_port, __u16 port_off,
			__wsum l4_csum_diff_from_inner)
{
	__wsum sum;
	int err;

	/* No change needed: */
	if (old_addr == new_addr && old_port == new_port && !l4_csum_diff_from_inner)
		return 0;

	err = ipv4_l3_rewrite_addr(ctx, l3_off, addr_off, old_addr, new_addr, &sum);
	if (err < 0)
		return err;

	if (has_l4_header)
		return l4_rewrite_port_and_csum(ctx, nexthdr, l4_off, port_off,
						old_port, new_port, sum,
						l4_csum_diff_from_inner);

	return 0;
}

static __always_inline __wsum
snat_v4_calc_icmp_error_csum_diff(__be32 old_addr, __be32 new_addr,
				  __be16 old_port, __be16 new_port,
				  bool inner_has_l4_csum)
{
	__wsum sum = 0;

	if (inner_has_l4_csum) {
		/* Calculate diff value for checksum.
		 * Reflect the change in the inner L4 checksum caused by the pseudo-address update
		 * into diff_for_csum.
		 * All the other changes in inner packet cancel each other out.
		 */
		if (old_addr != new_addr)
			sum = csum_diff(&new_addr, 4, &old_addr, 4, 0);
	} else {
		/* Calculate diff value for checksum.
		 * If the inner L4 header does not include the L4 checksum,
		 * only the port is modified within the inner L4 header.
		 */
		if (old_port != new_port) {
			__be32 old_port32 = (__be32)old_port;
			__be32 new_port32 = (__be32)new_port;

			sum = csum_diff(&old_port32, 4, &new_port32, 4, 0);
		}
	}

	return sum;
}

static __always_inline bool
snat_v4_nat_can_skip(const struct ipv4_nat_target *target,
		     const struct ipv4_ct_tuple *tuple)
{
	__u16 sport = bpf_ntohs(tuple->sport);
	if (ENABLE_EGRESS_GATEWAY_COMMON && is_defined(IS_BPF_HOST) &&
	    target->egress_gateway)
		return false;

	return (!target->from_local_endpoint && !is_port_in_nat_range(sport));
}

static __always_inline bool
snat_v4_rev_nat_can_skip(const struct ipv4_nat_target *target, const struct ipv4_ct_tuple *tuple)
{
	__u16 dport = bpf_ntohs(tuple->dport);

	return dport < target->min_port || dport > target->max_port;
}

static __always_inline void snat_v4_init_tuple(const struct iphdr *ip4,
					       enum nat_dir dir,
					       struct ipv4_ct_tuple *tuple)
{
	tuple->nexthdr = ip4->protocol;
	tuple->daddr = ip4->daddr;
	tuple->saddr = ip4->saddr;
	tuple->flags = dir;
}

/* Store struct ipv4_ct_tuple and struct ipv4_nat_target objects in maps to
 * optimize stack usage.
 */
struct snat_v4_args {
	struct ipv4_ct_tuple tuple;
	struct ipv4_nat_target target;
};

DEFINE_AUX(struct snat_v4_args, snat_v4_args);

#if defined(IS_BPF_HOST)

/* The function contains a core logic for deciding whether an egressing packet
 * has to be SNAT-ed, filling the relevant state in the target parameter if
 * that's the case.
 *
 * The function will set:
 * - target->addr to the SNAT IP address
 * - target->from_local_endpoint to true if the packet is sent from a local endpoint
 * - target->egress_gateway to true if the packet should be SNAT-ed because of
 *   an egress gateway policy
 *
 * On success, the function returns NAT_NEEDED if the packet should be SNAT-ed,
 * or NAT_PUNT_TO_STACK if it should not. On failure, it returns a negative
 * error code (distinct from NAT_PUNT_TO_STACK).
 */
static __always_inline int
__snat_v4_needs_masquerade(struct __ctx_buff *ctx, struct ipv4_ct_tuple *tuple,
			   struct iphdr *ip4, fraginfo_t fraginfo, int l4_off,
			   struct ipv4_nat_target *target)
{
	const struct endpoint_info *local_ep;
	const struct remote_endpoint_info *remote_ep;
	bool from_host;

	local_ep = __lookup_ip4_endpoint(tuple->saddr);
	from_host = (ctx->mark & MARK_MAGIC_HOST_MASK) == MARK_MAGIC_HOST ||
		    (local_ep && (local_ep->flags & ENDPOINT_F_HOST));

	/* Check if this packet belongs to reply traffic coming from a
	 * local endpoint.
	 *
	 * If local_ep is NULL, it means there's no endpoint running on the
	 * node which matches the packet source IP, which means we can
	 * skip the CT lookup since this cannot be reply traffic.
	 */
	if (local_ep && !from_host) {
		int err;

		target->from_local_endpoint = true;

		err = ct_extract_ports4(ctx, ip4, fraginfo, l4_off,
					CT_EGRESS, tuple);
		switch (err) {
		case 0:
			/* If the packet is a reply it means that outside has
			 * initiated the connection, so no need to SNAT the
			 * reply.
			 */
			if (ct_is_reply4(get_ct_map4(tuple), tuple))
				return NAT_PUNT_TO_STACK;

			/* SNAT code has its own port extraction logic: */
			tuple->dport = 0;
			tuple->sport = 0;

			break;
		case DROP_CT_UNKNOWN_PROTO:
			/* tolerate L4 protocols not supported by CT: */
			break;
		default:
			return err;
		}
	}

	/* Check if the packet matches an egress NAT policy and so needs to be SNAT'ed.
	 *
	 * This check must happen before the IPv4 SNAT exclusion check below.
	 * The destination may be in the SNAT exclusion CIDR but regardless of
	 * that we always want to SNAT a packet if it's matched by an egress NAT policy.
	 */
	if (ENABLE_EGRESS_GATEWAY_COMMON &&
	    egress_gw_snat_needed_hook(ctx, tuple->saddr, tuple->daddr, &target->addr,
				       &target->ifindex, from_host)) {
		if (target->addr == EGRESS_GATEWAY_NO_EGRESS_IP)
			return DROP_NO_EGRESS_IP;

		target->egress_gateway = true;
		/* If the endpoint is local, then the connection is already tracked. */
		if (from_host || !local_ep)
			target->needs_ct = true;

		if (!from_host && local_ep && local_ep->rt_info)
			target->tbid = local_ep->rt_info;

		return NAT_NEEDED;
	}

	/* To prevent aliasing with masqueraded connections,
	 * we need to track all host connections that use config
	 * nat_ipv4_masquerade.
	 *
	 * This either reserves the source port (so that it's not used
	 * for masquerading), or port-SNATs the host connection (if the sport
	 * is already in use for a masqueraded connection).
	 */
	if (tuple->saddr == CONFIG(nat_ipv4_masquerade).be32) {
		target->addr = CONFIG(nat_ipv4_masquerade).be32;
		target->needs_ct = true;
		target->ct_stats_skip = snat_host_ct_tracked();

		return NAT_NEEDED;
	}

	/* Do not MASQ if a dst IP belongs to a pods CIDR
	 * (ipv4-native-routing-cidr if specified, otherwise local pod CIDR).
	 */
	if (CONFIG(ipv4_snat_exclusion).enabled &&
	    ipv4_is_in_subnet(tuple->daddr,
			      CONFIG(ipv4_snat_exclusion).dst_addr.be32,
			      CONFIG(ipv4_snat_exclusion).bits))
		return NAT_PUNT_TO_STACK;

	/* Do not SNAT if this is a localhost endpoint or
	 * endpoint explicitly disallows it (normally multi-pool IPAM endpoints)
	 */
	if (local_ep && (local_ep->flags & ENDPOINT_MASK_SKIP_MASQ_V4))
		return NAT_PUNT_TO_STACK;

	/* Do not SNAT if dst belongs to any ip-masq-agent subnet. */
	if (CONFIG(enable_ip_masq_agent_ipv4)) {
		struct lpm_v4_key pfx;

		pfx.lpm.prefixlen = 32;
		pfx.addr = tuple->daddr;

		if (map_lookup_elem(&cilium_ipmasq_v4, &pfx))
			return NAT_PUNT_TO_STACK;
	}

	/* Masquerading for pod-to-remote-node traffic depends on the
	 * datapath configuration (native vs overlay routing):
	 */
	remote_ep = lookup_ip4_remote_endpoint(tuple->daddr, 0);
	if (remote_ep && identity_is_remote_node(remote_ep->sec_identity)) {
		/* Always SNAT packets to remote node external IPs if the enable-remote-node-masquerade
		 * flag is set to true. This is a feature flag that can be enabled in BPF masquerading
		 * mode.
		 */
		if (CONFIG(enable_remote_node_masquerade) == true &&
		    !is_internal_node_ip(tuple->daddr)) {
			target->addr = CONFIG(nat_ipv4_masquerade).be32;
			return NAT_NEEDED;
		}
		/* Don't masquerade in native-routing mode: */
		if (!CONFIG(enable_tunnel_mode))
			return NAT_PUNT_TO_STACK;

		/* In overlay routing mode, pod-to-remote-node traffic
		 * typically doesn't get transported via the overlay
		 * network (https://github.com/cilium/cilium/issues/12624).
		 *
		 * Therefore such packet has to be masqueraded.
		 * Otherwise it might be dropped
		 * either by underlying network (e.g. AWS drops
		 * packets by default from unknown subnets) or
		 * by the remote node if its native dev's
		 * rp_filter=1.
		 */

		/* In hybrid routing mode, skip SNAT for traffic within the same
		 * subnet group. These packets are natively routed and don't need
		 * masquerading.
		 */
		if (CONFIG(hybrid_routing_enabled) &&
		    is_subnet_same_id4(tuple->saddr, tuple->daddr))
			return NAT_PUNT_TO_STACK;

		if (remote_ep->flag_skip_tunnel)
			return NAT_PUNT_TO_STACK;
	}

	if (local_ep) {
		target->addr = CONFIG(nat_ipv4_masquerade).be32;
		return NAT_NEEDED;
	}

	return NAT_PUNT_TO_STACK;
}

__noinline __weak int
snat_v4_needs_masquerade(struct __ctx_buff *ctx, fraginfo_t fraginfo, int l4_off)
{
	struct snat_v4_args *args = AUX_REUSE(snat_v4_args);
	void *data, *data_end;
	struct iphdr *ip4;

	if (!revalidate_data(ctx, &data, &data_end, &ip4))
		return DROP_INVALID;

	return __snat_v4_needs_masquerade(ctx, &args->tuple, ip4, fraginfo,
					  l4_off, &args->target);
}

#endif /* IS_BPF_HOST */

static __always_inline __maybe_unused int
snat_v4_nat_handle_icmp_error(struct __ctx_buff *ctx, __u64 off,
			      struct ipv4_nat_entry **state,
			      __wsum *outer_csum_diff)
{
	__u32 inner_l3_off = (__u32)(off + sizeof(struct icmphdr));
	struct ipv4_ct_tuple tuple = {};
	struct iphdr iphdr;
	__u16 port_off;
	__u32 inner_l4_off;
	__u8 type;
	int ret;
	bool icmp_has_inner_l4_csum = true;
	bool is_inner_l4_csum_enabled = true;
	__u32 total_inner_len = (__u32)ctx_full_len(ctx) - inner_l3_off;

	/* According to the RFC 5508, any networking equipment that is
	 * responding with an ICMP Error packet should embed the original
	 * packet in its response.
	 */
	if (ctx_load_bytes(ctx, inner_l3_off, &iphdr, sizeof(iphdr)) < 0)
		return DROP_INVALID;
	/* From the embedded IP headers we should be able to determine
	 * corresponding protocol, IP src/dst of the packet sent to resolve
	 * the NAT session.
	 */
	tuple.nexthdr = iphdr.protocol;
	tuple.saddr = iphdr.daddr;
	tuple.daddr = iphdr.saddr;
	tuple.flags = NAT_DIR_EGRESS;

	inner_l4_off = inner_l3_off + ipv4_hdrlen(&iphdr);
	switch (tuple.nexthdr) {
	case IPPROTO_SCTP:
		if (!CONFIG(enable_sctp))
			goto unsup_proto;
		fallthrough;
	case IPPROTO_TCP:
	case IPPROTO_UDP:
		if (!ipfrag_has_l4_header(ipfrag_encode_ipv4(&iphdr)) ||
		    l4_load_ports(ctx, inner_l4_off, &tuple.dport) < 0)
			return DROP_INVALID;

		port_off = TCP_DPORT_OFF;
		break;
	case IPPROTO_ICMP:
		if (icmp_load_type(ctx, inner_l4_off, &type) < 0)
			return DROP_INVALID;

		switch (type) {
		case ICMP_ECHO:
			return NAT_PUNT_TO_STACK;
		case ICMP_ECHOREPLY:
			port_off = offsetof(struct icmphdr, un.echo.id);
			break;
		default:
			return DROP_UNKNOWN_ICMP4_CODE;
		}

		if (l4_load_port(ctx, inner_l4_off + port_off, &tuple.sport) < 0)
			return DROP_INVALID;
		break;
	default:
unsup_proto:
		return DROP_UNKNOWN_L4;
	}

	*state = snat_v4_lookup(&tuple);
	if (!*state)
		return NAT_PUNT_TO_STACK;

	/* Check if the inner L4 header has checksum */
	if (tuple.nexthdr == IPPROTO_TCP &&
	    total_inner_len < ipv4_hdrlen(&iphdr) + TCP_CSUM_OFF + TCP_CSUM_SIZE)
		icmp_has_inner_l4_csum = false;

	/* For UDP, a checksum value of zero means that no checksum */
	if (tuple.nexthdr == IPPROTO_UDP) {
		__be16 l4_csum_be = 0;

		if (udp_load_csum(ctx, inner_l4_off, &l4_csum_be) < 0)
			return DROP_INVALID;
		if (l4_csum_be == 0)
			is_inner_l4_csum_enabled = false;
	}

	/* Calculate the diff for the outer ICMP checksum. */
	if (tuple.nexthdr == IPPROTO_ICMP || tuple.nexthdr == IPPROTO_SCTP)
		*outer_csum_diff = 0;
	else
		*outer_csum_diff = snat_v4_calc_icmp_error_csum_diff(tuple.saddr,
								     (*state)->to_saddr,
								     tuple.sport,
								     (*state)->to_sport,
								     icmp_has_inner_l4_csum &&
								     is_inner_l4_csum_enabled);

	/* We found SNAT entry to NAT embedded packet. The destination addr
	 * should be NATed according to the entry.
	 */
	ret = snat_v4_rewrite_headers(ctx, tuple.nexthdr, inner_l3_off, true, inner_l4_off,
				      tuple.saddr, (*state)->to_saddr, IPV4_DADDR_OFF,
				      tuple.sport, (*state)->to_sport, port_off, 0);
	/* Failing to update the inner L4 checksum is not fatal if the header
	 * is incomplete.
	 */
	if (!icmp_has_inner_l4_csum && ret == DROP_CSUM_L4)
		ret = 0;

	return ret;
}

static __always_inline int
__snat_v4_nat(struct __ctx_buff *ctx, struct ipv4_ct_tuple *tuple,
	      struct ipv4_nat_entry *state, fraginfo_t fraginfo,
	      int l4_off, bool update_tuple, const struct ipv4_nat_target *target,
	      __u16 port_off, __wsum outer_csum_diff,
	      struct trace_ctx *trace, __s8 *ext_err)
{
	__be16 to_sport = 0;
	int ret;

	if (!state) {
		ret = snat_v4_nat_handle_mapping(ctx, tuple, fraginfo, &state,
						 l4_off, target, trace, ext_err);
		if (ret < 0)
			return ret;

		/* ICMP error message passes valid state, retains
		 * old_port == new_port == 0, and thus skips port rewrite.
		 */
		to_sport = state->to_sport;
	}

	ret = snat_v4_rewrite_headers(ctx, tuple->nexthdr, ETH_HLEN,
				      ipfrag_has_l4_header(fraginfo), l4_off,
				      tuple->saddr, state->to_saddr, IPV4_SADDR_OFF,
				      tuple->sport, to_sport, port_off, outer_csum_diff);

	if (update_tuple) {
		tuple->saddr = state->to_saddr;
		tuple->sport = state->to_sport;
	}

	return ret;
}

static __always_inline __maybe_unused int
snat_v4_nat(struct __ctx_buff *ctx, struct ipv4_ct_tuple *tuple,
	    struct iphdr *ip4, fraginfo_t fraginfo,
	    int off, struct ipv4_nat_target *target,
	    struct trace_ctx *trace, __s8 *ext_err)
{
	struct ipv4_nat_entry *state = NULL;
	__wsum outer_csum_diff = 0;
	__u16 port_off = 0;
	int ret;

	build_bug_on(sizeof(struct ipv4_nat_entry) > 64);

	switch (tuple->nexthdr) {
	case IPPROTO_SCTP:
		if (!CONFIG(enable_sctp))
			goto unsup_proto;
		fallthrough;
	case IPPROTO_TCP:
	case IPPROTO_UDP:
		/* If we don't track fragments, packets without an L4 header
		 * can't be NATed. Even though the first fragment always has an
		 * L4 header, NATing it in this situation is useless, because
		 * the following fragments won't be able to pass the NAT.
		 */
		if (!CONFIG(enable_ipv4_fragments) && ipfrag_is_fragment(fraginfo))
			return DROP_FRAG_NOSUPPORT;

		ret = ipv4_load_l4_ports(ctx, ip4, fraginfo, off,
					 CT_EGRESS, &tuple->dport);
		if (ret < 0)
			return ret;

		ipv4_ct_tuple_swap_ports(tuple);
		port_off = TCP_SPORT_OFF;

		if (snat_v4_nat_can_skip(target, tuple))
			return NAT_PUNT_TO_STACK;

		break;
	case IPPROTO_ICMP: {
		struct icmphdr icmphdr __align_stack_8;

		if (!CONFIG(enable_masquerade_ipv4) && !ENABLE_INTER_CLUSTER_SNAT)
			return NAT_PUNT_TO_STACK;

		/* Fragmented ECHO packets are not supported currently. Drop all
		 * fragments, because letting the first fragment pass would be
		 * useless anyway.
		 * ICMP error packets are not supposed to be fragmented.
		 */
		if (unlikely(ipfrag_is_fragment(fraginfo)))
			return DROP_INVALID;
		if (ctx_load_bytes(ctx, off, &icmphdr, sizeof(icmphdr)) < 0)
			return DROP_INVALID;

		switch (icmphdr.type) {
		case ICMP_ECHO:
			tuple->dport = 0;
			tuple->sport = icmphdr.un.echo.id;
			port_off = offsetof(struct icmphdr, un.echo.id);
			/* Don't clamp the ID field: */
			target->min_port = 0;
			target->max_port = UINT16_MAX;

			break;
		case ICMP_ECHOREPLY:
		case ICMP_REDIRECT:
			return NAT_PUNT_TO_STACK;
		case ICMP_DEST_UNREACH:
			if (icmphdr.code > NR_ICMP_UNREACH)
				return DROP_UNKNOWN_ICMP4_CODE;

			goto nat_icmp_v4;
		case ICMP_TIME_EXCEEDED:
			switch (icmphdr.code) {
			case ICMP_EXC_TTL:
			case ICMP_EXC_FRAGTIME:
				break;
			default:
				return DROP_UNKNOWN_ICMP4_CODE;
			}

nat_icmp_v4:
			ret = snat_v4_nat_handle_icmp_error(ctx, off, &state,
							    &outer_csum_diff);
			if (IS_ERR(ret))
				return ret;

			break;
		default:
			return DROP_NAT_UNSUPP_PROTO;
		}
		break;
	}
	default:
unsup_proto:
		return NAT_PUNT_TO_STACK;
	};

	return __snat_v4_nat(ctx, tuple, state, fraginfo, off, false, target,
			     port_off, outer_csum_diff, trace, ext_err);
}

static __always_inline __maybe_unused int
snat_v4_rev_nat_handle_icmp_error(struct __ctx_buff *ctx,
				  __u64 inner_l3_off,
				  struct ipv4_nat_entry **state,
				  __wsum *outer_csum_diff)
{
	struct ipv4_ct_tuple tuple = {};
	struct iphdr iphdr;
	__u16 port_off;
	__u32 inner_l4_off;
	__u8 type;
	bool icmp_has_inner_l4_csum = true;
	bool is_inner_l4_csum_enabled = true;
	int ret;
	__u32 total_inner_len = (__u32)(ctx_full_len(ctx) - inner_l3_off);

	/* According to the RFC 5508, any networking equipment that is
	 * responding with an ICMP Error packet should embed the original
	 * packet in its response.
	 */

	if (ctx_load_bytes(ctx, (__u32)inner_l3_off, &iphdr, sizeof(iphdr)) < 0)
		return DROP_INVALID;

	/* From the embedded IP headers we should be able to determine
	 * corresponding protocol, IP src/dst of the packet sent to resolve the
	 * NAT session.
	 */
	tuple.nexthdr = iphdr.protocol;
	tuple.saddr = iphdr.daddr;
	tuple.daddr = iphdr.saddr;
	tuple.flags = NAT_DIR_INGRESS;

	inner_l4_off = (__u32)(inner_l3_off + ipv4_hdrlen(&iphdr));
	switch (tuple.nexthdr) {
	case IPPROTO_SCTP:
		if (!CONFIG(enable_sctp))
			goto unsup_proto;
		fallthrough;
	case IPPROTO_TCP:
	case IPPROTO_UDP:
		if (!ipfrag_has_l4_header(ipfrag_encode_ipv4(&iphdr)) ||
		    l4_load_ports(ctx, inner_l4_off, &tuple.dport) < 0)
			return DROP_INVALID;

		port_off = TCP_SPORT_OFF;
		break;
	case IPPROTO_ICMP:
		if (icmp_load_type(ctx, inner_l4_off, &type) < 0)
			return DROP_INVALID;

		switch (type) {
		case ICMP_ECHO:
			port_off = offsetof(struct icmphdr, un.echo.id);
			break;
		case ICMP_ECHOREPLY:
			return NAT_PUNT_TO_STACK;
		default:
			return DROP_UNKNOWN_ICMP4_CODE;
		}

		if (l4_load_port(ctx, inner_l4_off + port_off, &tuple.dport) < 0)
			return DROP_INVALID;
		break;
	default:
unsup_proto:
		return NAT_PUNT_TO_STACK;
	}

	*state = snat_v4_lookup(&tuple);
	if (!*state)
		return NAT_PUNT_TO_STACK;

	/* Check if the inner L4 header has checksum */
	if (tuple.nexthdr == IPPROTO_TCP &&
	    total_inner_len < ipv4_hdrlen(&iphdr) + TCP_CSUM_OFF + TCP_CSUM_SIZE)
		icmp_has_inner_l4_csum = false;

	/* For UDP, a checksum value of zero means that no checksum */
	if (tuple.nexthdr == IPPROTO_UDP) {
		__be16 l4_csum_be = 0;

		if (udp_load_csum(ctx, inner_l4_off, &l4_csum_be) < 0)
			return DROP_INVALID;
		if (l4_csum_be == 0)
			is_inner_l4_csum_enabled = false;
	}

	/* Calculate the diff for the outer ICMP checksum. */
	if (tuple.nexthdr == IPPROTO_ICMP || tuple.nexthdr == IPPROTO_SCTP)
		*outer_csum_diff = 0;
	else
		*outer_csum_diff = snat_v4_calc_icmp_error_csum_diff(tuple.daddr,
								     (*state)->to_daddr,
								     tuple.dport,
								     (*state)->to_dport,
								     icmp_has_inner_l4_csum &&
								     is_inner_l4_csum_enabled);

	/* The embedded packet was SNATed on egress. Reverse it again: */
	ret = snat_v4_rewrite_headers(ctx, tuple.nexthdr, (int)inner_l3_off,
				      true, inner_l4_off,
				      tuple.daddr, (*state)->to_daddr, IPV4_SADDR_OFF,
				      tuple.dport, (*state)->to_dport, port_off, 0);
	/* Failing to update the inner L4 checksum is not fatal if the header
	 * is incomplete.
	 */
	if (!icmp_has_inner_l4_csum && ret == DROP_CSUM_L4)
		ret = 0;
	return ret;
}

static __always_inline __maybe_unused int
snat_v4_rev_nat(struct __ctx_buff *ctx, const struct ipv4_nat_target *target,
		struct trace_ctx *trace)
{
	struct ipv4_nat_entry *state = NULL;
	struct ipv4_ct_tuple tuple __align_stack_8 = {};
	void *data, *data_end;
	struct iphdr *ip4;
	fraginfo_t fraginfo;
	__be16 to_dport = 0;
	__u16 port_off = 0;
	__wsum outer_csum_diff = 0;
	__u64 off;
	int ret;

	build_bug_on(sizeof(struct ipv4_nat_entry) > 64);

	if (!revalidate_data(ctx, &data, &data_end, &ip4))
		return DROP_INVALID;

	fraginfo = ipfrag_encode_ipv4(ip4);

	snat_v4_init_tuple(ip4, NAT_DIR_INGRESS, &tuple);

	off = ((void *)ip4 - data) + ipv4_hdrlen(ip4);
	switch (tuple.nexthdr) {
	case IPPROTO_SCTP:
		if (!CONFIG(enable_sctp))
			goto unsup_proto;
		fallthrough;
	case IPPROTO_TCP:
	case IPPROTO_UDP:
		ret = ipv4_load_l4_ports(ctx, ip4, fraginfo, (int)off,
					 CT_INGRESS, &tuple.dport);
		if (ret < 0)
			return ret;

		ipv4_ct_tuple_swap_ports(&tuple);
		port_off = TCP_DPORT_OFF;

		if (snat_v4_rev_nat_can_skip(target, &tuple))
			return NAT_PUNT_TO_STACK;

		break;
	case IPPROTO_ICMP: {
		struct icmphdr icmphdr __align_stack_8;
		__u64 inner_l3_off;

		if (!CONFIG(enable_masquerade_ipv4) && !ENABLE_INTER_CLUSTER_SNAT)
			return NAT_PUNT_TO_STACK;

		/* Fragmented ECHOREPLY packets are not supported currently.
		 * Drop all fragments, because letting the first fragment pass
		 * would be useless anyway.
		 * ICMP error packets are not supposed to be fragmented.
		 */
		if (unlikely(ipfrag_is_fragment(fraginfo)))
			return DROP_INVALID;
		if (ctx_load_bytes(ctx, (__u32)off, &icmphdr, sizeof(icmphdr)) < 0)
			return DROP_INVALID;

		switch (icmphdr.type) {
		case ICMP_ECHOREPLY:
			tuple.dport = icmphdr.un.echo.id;
			tuple.sport = 0;
			port_off = offsetof(struct icmphdr, un.echo.id);
			break;
		case ICMP_DEST_UNREACH:
			if (icmphdr.code > NR_ICMP_UNREACH)
				return NAT_PUNT_TO_STACK;

			goto rev_nat_icmp_v4;
		case ICMP_TIME_EXCEEDED:
			switch (icmphdr.code) {
			case ICMP_EXC_TTL:
			case ICMP_EXC_FRAGTIME:
				break;
			default:
				return NAT_PUNT_TO_STACK;
			}

rev_nat_icmp_v4:
			inner_l3_off = off + sizeof(struct icmphdr);

			ret = snat_v4_rev_nat_handle_icmp_error(ctx, inner_l3_off, &state,
								&outer_csum_diff);
			if (IS_ERR(ret))
				return ret;

			goto rewrite;
		default:
			return NAT_PUNT_TO_STACK;
		}
		break;
	}
	default:
unsup_proto:
		return NAT_PUNT_TO_STACK;
	};

	ret = snat_v4_rev_nat_handle_mapping(ctx, &tuple, fraginfo, &state,
					     (__u32)off, target, trace);
	if (ret < 0)
		return ret;

	/* Skip port rewrite for ICMP_DEST_UNREACH by passing old_port == new_port == 0. */
	to_dport = state->to_dport;

rewrite: __maybe_unused
	return snat_v4_rewrite_headers(ctx, tuple.nexthdr, ETH_HLEN,
				       ipfrag_has_l4_header(fraginfo), (int)off,
				       tuple.daddr, state->to_daddr, IPV4_DADDR_OFF,
				       tuple.dport, to_dport, port_off,
				       outer_csum_diff);
}

struct ipv6_nat_entry {
	struct nat_entry common;
	union {
		struct lb6_reverse_nat nat_info;
		struct {
			union v6addr to_saddr;
			__be16       to_sport;
		};
		struct {
			union v6addr to_daddr;
			__be16       to_dport;
		};
	};
};

struct ipv6_nat_target {
	union v6addr addr;
	__u16 min_port; /* host endianness */
	__u16 max_port; /* host endianness */
	bool from_local_endpoint;
	bool needs_ct;
	bool ct_stats_skip; /* CT stats are already accounted by the host firewall */
	bool egress_gateway; /* NAT is needed because of an egress gateway policy */
	__u32 ifindex; /* Obtained from EGW policy */
	__u32 tbid;
};

static __always_inline void
swap_nat_port_range_ipv6(struct ipv6_nat_target *target)
{
	if (target->min_port == NODEPORT_PORT_MIN_NAT) {
		target->min_port = CONFIG(nodeport_port_min_nat_ext);
		target->max_port = CONFIG(nodeport_port_max_nat_ext);
	} else {
		target->min_port = NODEPORT_PORT_MIN_NAT;
		target->max_port = NODEPORT_PORT_MAX_NAT;
	}
}

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__type(key, struct ipv6_ct_tuple);
	__type(value, struct ipv6_nat_entry);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__uint(max_entries, 524288);
} cilium_snat_v6_external __section_maps_btf;

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, __u32);
	__uint(max_entries, SNAT_COLLISION_RETRIES_MAX + 1);
} cilium_snat_v6_alloc_retries __section_maps_btf;

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
	__type(key, __u32);
	__type(value, __u32);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__uint(max_entries, 256);
	__array(values, struct {
		__uint(type, BPF_MAP_TYPE_LRU_HASH);
		__type(key, struct ipv6_ct_tuple);
		__type(value, struct ipv6_nat_entry);
		__uint(max_entries, 524288);
	});
} cilium_per_cluster_snat_v6_external __section_maps_btf;

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__type(key, struct lpm_v6_key);
	__type(value, struct lpm_val);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__uint(max_entries, 16384);
	__uint(map_flags, BPF_F_NO_PREALLOC | BPF_F_RDONLY_PROG_COND);
} cilium_ipmasq_v6 __section_maps_btf;

static __always_inline void *
get_cluster_snat_map_v6(__u32 cluster_id)
{
	if (ENABLE_CLUSTER_AWARE_ADDRESSING && ENABLE_INTER_CLUSTER_SNAT && cluster_id != 0 &&
	    cluster_id != CONFIG(cluster_id))
		return map_lookup_elem(&cilium_per_cluster_snat_v6_external, &cluster_id);
	return &cilium_snat_v6_external;
}

static __always_inline
struct ipv6_nat_entry *snat_v6_lookup(const struct ipv6_ct_tuple *tuple)
{
	return __snat_lookup(&cilium_snat_v6_external, tuple);
}

static __always_inline void
set_v6_rtuple(const struct ipv6_ct_tuple *otuple,
	      const struct ipv6_nat_entry *ostate,
	      struct ipv6_ct_tuple *rtuple)
{
	rtuple->flags = TUPLE_F_IN;
	rtuple->nexthdr = otuple->nexthdr;
	rtuple->saddr = otuple->daddr;
	rtuple->daddr = ostate->to_saddr;
	rtuple->sport = otuple->dport;
	rtuple->dport = ostate->to_sport;
}

DEFINE_AUX(struct ipv6_ct_tuple, new_mapping_tuple);
DEFINE_AUX(struct ipv6_nat_entry, new_mapping_rstate);

static __always_inline int snat_v6_new_mapping(const struct __ctx_buff *ctx,
					       const struct ipv6_ct_tuple *otuple,
					       struct ipv6_nat_entry *ostate,
					       const struct ipv6_nat_target *target,
					       bool needs_ct, __s8 *ext_err)
{
	struct ipv6_ct_tuple *rtuple = AUX(new_mapping_tuple);
	struct ipv6_nat_entry *rstate = AUX(new_mapping_rstate);
	__u32 *retries_hist;
	__u32 retries;
	int ret;
	__u16 port;

	memset(ostate, 0, sizeof(*ostate));

	rstate->to_daddr = otuple->saddr;
	rstate->to_dport = otuple->sport;

	ostate->to_saddr = target->addr;
	/* .to_sport is selected below */

	set_v6_rtuple(otuple, ostate, rtuple);
	/* .dport is selected below */

	/* Host flows (source address == SNAT address) are only tracked to
	 * reserve their port, so keep it if it lies in any NAT range. Other
	 * flows keep their port only if it lies in [min_port, max_port].
	 */
	port = bpf_ntohs(otuple->sport);
	if (!CONFIG(nodeport_port_max_nat_ext) ||
	    !ipv6_addr_equals(&otuple->saddr, &target->addr) ||
	    !is_port_in_nat_range(port))
		port = __snat_try_keep_port(target->min_port,
					    target->max_port, port);

	ostate->common.needs_ct = needs_ct;
	ostate->common.ct_stats_skip = target->ct_stats_skip;
	rstate->common.needs_ct = needs_ct;
	rstate->common.ct_stats_skip = target->ct_stats_skip;
	rstate->common.created = bpf_mono_now();

#pragma unroll
	for (retries = 0; retries < SNAT_COLLISION_RETRIES_MAX; retries++) {
		if (retries >= CONFIG(snat_collision_retries))
			break;
		rtuple->dport = bpf_htons(port);

		if (__snat_create(&cilium_snat_v6_external, rtuple, rstate, true) == 0)
			goto create_nat_entry;

		port = __snat_clamp_port_range(target->min_port,
					       target->max_port,
					       retries ? port + 1 :
					       (__u16)get_prandom_u32());
	}

	retries_hist = map_lookup_elem(&cilium_snat_v6_alloc_retries, &(__u32){retries});
	if (retries_hist)
		++*retries_hist;

	ret = DROP_NAT_NO_MAPPING;
	goto out;

create_nat_entry:
	retries_hist = map_lookup_elem(&cilium_snat_v6_alloc_retries, &(__u32){retries});
	if (retries_hist)
		++*retries_hist;

	ostate->to_sport = rtuple->dport;
	ostate->common.created = rstate->common.created;

	ret = __snat_create(&cilium_snat_v6_external, otuple, ostate, false);
	if (ret < 0) {
		map_delete_elem(&cilium_snat_v6_external, rtuple); /* rollback */
		if (ext_err)
			*ext_err = (__s8)ret;
		ret = DROP_NAT_NO_MAPPING;
	}

out:
	if (retries > SNAT_SIGNAL_THRES)
		send_signal_nat_fill_up(ctx, SIGNAL_PROTO_V6);

	return ret;
}

DEFINE_AUX(struct ipv6_nat_entry, snat_v6_nhm_nat_entry);
DEFINE_AUX(struct ipv6_ct_tuple, snat_v6_nhm_tuple);

static __always_inline int
snat_v6_nat_handle_mapping(const struct __ctx_buff *ctx,
			   const struct ipv6_ct_tuple *tuple,
			   fraginfo_t fraginfo,
			   struct ipv6_nat_entry **state,
			   __u32 off,
			   const struct ipv6_nat_target *target,
			   struct trace_ctx *trace,
			   __s8 *ext_err)
{
	bool needs_ct = target->needs_ct;

	*state = snat_v6_lookup(tuple);

	if (needs_ct) {
<<<<<<< HEAD
		struct ipv6_ct_tuple *tuple_snat = AUX_REUSE(snat_v6_nhm_tuple);
=======
		struct ipv6_ct_tuple *tuple_snat = AUX(snat_v6_nhm_tuple);
		__u32 cluster_id;
>>>>>>> 9d5eee05db (bpf: don't double-account host connections tracked by SNAT and HostFW)
		int ret;

		memcpy(tuple_snat, tuple, sizeof(*tuple_snat));
		/* Lookup with SCOPE_FORWARD. Ports are already in correct layout: */
		ipv6_ct_tuple_swap_addrs(tuple_snat);

<<<<<<< HEAD
		ret = ct_lazy_lookup6(get_ct_map6(tuple_snat), tuple_snat, ctx,
=======
		cluster_id = snat_ct_cluster_id(target->ct_stats_skip);

		ret = ct_lazy_lookup6(get_ct_map6(tuple_snat),
				      cluster_id,
				      tuple_snat, ctx,
>>>>>>> cae68a1380 (bpf: don't double-account host connections tracked by SNAT and HostFW)
				      fraginfo, off, CT_EGRESS, SCOPE_FORWARD,
				      CT_ENTRY_ANY, NULL, &trace->monitor);
		if (ret < 0)
			return ret;

		trace->reason = (enum trace_reason)ret;
		if (ret == CT_NEW) {
<<<<<<< HEAD
			ret = ct_create6(get_ct_map6(tuple_snat), NULL,
=======
			ret = ct_create6(get_ct_map6(tuple_snat),
					 cluster_id, NULL,
>>>>>>> cae68a1380 (bpf: don't double-account host connections tracked by SNAT and HostFW)
					 tuple_snat, ctx, CT_EGRESS,
					 NULL, ext_err);
			if (IS_ERR(ret))
				return ret;
		}
	}

	if (*state) {
		int ret;
		struct ipv6_ct_tuple *rtuple = AUX(snat_v6_nhm_tuple);

		set_v6_rtuple(tuple, *state, rtuple);
		if (ipv6_addr_equals(&target->addr, &(*state)->to_saddr) &&
		    needs_ct == (*state)->common.needs_ct &&
		    target->ct_stats_skip == (*state)->common.ct_stats_skip) {
			/* Check for the reverse SNAT entry. If it is missing (e.g. due to LRU
			 * eviction), it must be restored before returning.
			 */
			struct ipv6_nat_entry *lookup_result;

			lookup_result = snat_v6_lookup(rtuple);
			if (!lookup_result) {
				struct ipv6_nat_entry *rstate = AUX(snat_v6_nhm_nat_entry);

				rstate->to_daddr = tuple->saddr;
				rstate->to_dport = tuple->sport;
				rstate->common.needs_ct = needs_ct;
				rstate->common.ct_stats_skip = target->ct_stats_skip;
				rstate->common.created = bpf_mono_now();
				ret = __snat_create(&cilium_snat_v6_external, rtuple, rstate,
						    false);
				if (ret < 0) {
					if (ext_err)
						*ext_err = (__s8)ret;
					return DROP_NAT_NO_MAPPING;
				}
			}
			barrier_data(*state);
			return 0;
		}

		/* See comment in snat_v4_nat_handle_mapping */
		ret = __snat_delete(&cilium_snat_v6_external, tuple);
		if (IS_ERR(ret))
			return ret;

		*state = snat_v6_lookup(rtuple);
		if (*state)
			__snat_delete(&cilium_snat_v6_external, rtuple);
	}

	*state = AUX_REUSE(snat_v6_nhm_nat_entry);
	return snat_v6_new_mapping(ctx, tuple, *state, target, needs_ct, ext_err);
}

static __always_inline int
snat_v6_rev_nat_handle_mapping(const struct __ctx_buff *ctx,
			       const struct ipv6_ct_tuple *tuple,
			       fraginfo_t fraginfo,
			       struct ipv6_nat_entry **state,
			       __u32 off,
			       struct trace_ctx *trace)
{
	*state = snat_v6_lookup(tuple);

	if (*state) {
		struct ipv6_nat_entry *lookup_result;
		struct ipv6_nat_entry ostate;
		struct ipv6_ct_tuple otuple = {};
		int ret;

		/* Check for the original SNAT entry. If it is missing (e.g. due to LRU
		 * eviction), it must be restored before returning.
		 */
		otuple.saddr = (*state)->to_daddr;
		otuple.sport = (*state)->to_dport;
		otuple.daddr = tuple->saddr;
		otuple.dport = tuple->sport;
		otuple.nexthdr = tuple->nexthdr;
		otuple.flags = TUPLE_F_OUT;

		lookup_result = snat_v6_lookup(&otuple);
		if (!lookup_result) {
			memset(&ostate, 0, sizeof(ostate));
			ostate.to_saddr = tuple->daddr;
			ostate.to_sport = tuple->dport;
			ostate.common.needs_ct = (*state)->common.needs_ct;
			ostate.common.ct_stats_skip = (*state)->common.ct_stats_skip;
			ostate.common.created = bpf_mono_now();

			ret = __snat_create(&cilium_snat_v6_external, &otuple, &ostate, false);
			if (ret < 0)
				return DROP_NAT_NO_MAPPING;
		}
	}

	if (*state && (*state)->common.needs_ct) {
		struct ipv6_ct_tuple tuple_revsnat;
		int ret;

		memcpy(&tuple_revsnat, tuple, sizeof(tuple_revsnat));
		ipv6_addr_copy(&tuple_revsnat.daddr, &(*state)->to_daddr);
		tuple_revsnat.dport = (*state)->to_dport;

		/* CT expects a tuple with the source and destination ports reversed,
		 * while NAT uses normal tuples that match packet headers.
		 */
		ipv6_ct_tuple_swap_ports(&tuple_revsnat);

<<<<<<< HEAD
		ret = ct_lazy_lookup6(get_ct_map6(&tuple_revsnat), &tuple_revsnat, ctx,
=======
		ret = ct_lazy_lookup6(get_ct_map6(&tuple_revsnat),
				      snat_ct_cluster_id((*state)->common.ct_stats_skip),
				      &tuple_revsnat, ctx,
>>>>>>> cae68a1380 (bpf: don't double-account host connections tracked by SNAT and HostFW)
				      fraginfo, off, CT_INGRESS, SCOPE_REVERSE,
				      CT_ENTRY_ANY, NULL, &trace->monitor);
		if (ret < 0)
			return ret;

		trace->reason = (enum trace_reason)ret;
	}

	if (*state)
		return 0;

	return DROP_NAT_NO_MAPPING;
}

static __always_inline int
snat_v6_rewrite_headers(struct __ctx_buff *ctx, __u8 nexthdr, int l3_off,
			bool has_l4_header, int l4_off,
			const union v6addr *old_addr,
			const union v6addr *new_addr, __u16 addr_off,
			__be16 old_port, __be16 new_port, __u16 port_off,
			__wsum l4_csum_diff_from_inner)
{
	__wsum sum;
	int err;

	/* No change needed: */
	if (ipv6_addr_equals(old_addr, new_addr) && old_port == new_port &&
	    !l4_csum_diff_from_inner)
		return 0;

	err = ipv6_l3_rewrite_addr(ctx, l3_off, addr_off, old_addr, new_addr, &sum);
	if (err < 0)
		return err;

	if (has_l4_header) {
		err = l4_rewrite_port_and_csum(ctx, nexthdr, l4_off, port_off,
					       old_port, new_port, sum, 0);
		if (err < 0)
			return err;

		/* Apply the diff for the embedded packet of an ICMPv6 error to
		 * the outer ICMPv6 checksum. Only set when nexthdr is ICMPv6.
		 */
		if (l4_csum_diff_from_inner &&
		    l4_csum_replace(ctx, l4_off + offsetof(struct icmp6hdr, icmp6_cksum),
				    0, l4_csum_diff_from_inner, 0) < 0)
			return DROP_CSUM_L4;
	}

	return 0;
}

/* TCP, UDP and ICMPv6 checksums cover the IPv6 pseudo-header, so their
 * checksum update cancels the embedded address change from the outer ICMPv6
 * checksum's perspective. SCTP CRC32c does not, so propagate that address
 * change to the outer checksum.
 */
static __always_inline __wsum
snat_v6_calc_icmp_error_csum_diff(__u8 nexthdr,
				  const union v6addr *old_addr,
				  const union v6addr *new_addr)
{
	if (CONFIG(enable_sctp) && nexthdr == IPPROTO_SCTP)
		return csum_diff(old_addr, 16, new_addr, 16, 0);

	return 0;
}

static __always_inline bool
snat_v6_nat_can_skip(const struct ipv6_nat_target *target,
		     const struct ipv6_ct_tuple *tuple)
{
	__u16 sport = bpf_ntohs(tuple->sport);

	if (ENABLE_EGRESS_GATEWAY_COMMON && is_defined(IS_BPF_HOST) &&
	    target->egress_gateway)
		return false;

	return (!target->from_local_endpoint && !is_port_in_nat_range(sport));
}

static __always_inline bool
snat_v6_rev_nat_can_skip(const struct ipv6_nat_target *target, const struct ipv6_ct_tuple *tuple)
{
	__u16 dport = bpf_ntohs(tuple->dport);

	return dport < target->min_port || dport > target->max_port;
}

static __always_inline void snat_v6_init_tuple(const struct ipv6hdr *ip6,
					       enum nat_dir dir,
					       struct ipv6_ct_tuple *tuple)
{
	ipv6_addr_copy(&tuple->daddr, (union v6addr *)&ip6->daddr);
	ipv6_addr_copy(&tuple->saddr, (union v6addr *)&ip6->saddr);
	tuple->flags = dir;
}

static __always_inline int
__snat_v6_needs_masquerade(struct __ctx_buff *ctx, struct ipv6_ct_tuple *tuple,
			   fraginfo_t fraginfo, int l4_off,
			   struct ipv6_nat_target *target)
{
	union v6addr masq_addr = CONFIG(nat_ipv6_masquerade);
	const struct remote_endpoint_info *remote_ep;
	const struct endpoint_info *local_ep;
	void *data, *data_end;
	struct ipv6hdr *ip6;

	if (ipv6_addr_equals(&tuple->saddr, &masq_addr)) {
		ipv6_addr_copy(&target->addr, &masq_addr);
		target->needs_ct = true;
		target->ct_stats_skip = snat_host_ct_tracked();

		return NAT_NEEDED;
	}

	if (!revalidate_data(ctx, &data, &data_end, &ip6))
		return DROP_INVALID;

	local_ep = __lookup_ip6_endpoint(&tuple->saddr);

	if (local_ep) {
		int err;

		target->from_local_endpoint = true;

		err = ct_extract_ports6(ctx, ip6, fraginfo, l4_off,
					CT_EGRESS, tuple);
		switch (err) {
		case 0:
			if (ct_is_reply6(get_ct_map6(tuple), tuple))
				return NAT_PUNT_TO_STACK;

			/* SNAT code has its own port extraction logic: */
			tuple->dport = 0;
			tuple->sport = 0;

			break;
		case DROP_CT_UNKNOWN_PROTO:
			/* tolerate L4 protocols not supported by CT: */
			break;
		default:
			return err;
		}
	}

/* Check if the packet matches an egress NAT policy and so needs to be SNAT'ed. */
	if (ENABLE_EGRESS_GATEWAY_COMMON &&
	    egress_gw_snat_needed_hook_v6(&tuple->saddr, &tuple->daddr, &target->addr,
					  &target->ifindex)) {
		if (ipv6_addr_equals(&target->addr, &EGRESS_GATEWAY_NO_EGRESS_IP_V6))
			return DROP_NO_EGRESS_IP;

		target->egress_gateway = true;
		/* If the endpoint is local, then the connection is already tracked. */
		if (!local_ep)
			target->needs_ct = true;

		if (local_ep && local_ep->rt_info)
			target->tbid = local_ep->rt_info;

		return NAT_NEEDED;
	}

	if (CONFIG(ipv6_snat_exclusion).enabled) {
		union v6addr excl_cidr = CONFIG(ipv6_snat_exclusion).dst_addr;
		union v6addr excl_cidr_mask = CONFIG(ipv6_snat_exclusion).dst_mask;

		if (ipv6_addr_in_net(&tuple->daddr, &excl_cidr, &excl_cidr_mask))
			return NAT_PUNT_TO_STACK;
	}

	/* Do not SNAT if this is a localhost endpoint or
	 * endpoint explicitly disallows it (normally multi-pool IPAM endpoints)
	 */
	if (local_ep && (local_ep->flags & ENDPOINT_MASK_SKIP_MASQ_V6))
		return NAT_PUNT_TO_STACK;

	if (CONFIG(enable_ip_masq_agent_ipv6)) {
		struct lpm_v6_key pfx __align_stack_8;

		pfx.lpm.prefixlen = sizeof(pfx.addr) * 8;
		ipv6_addr_copy_unaligned((union v6addr *)&pfx.addr, &tuple->daddr);

		if (map_lookup_elem(&cilium_ipmasq_v6, &pfx))
			return NAT_PUNT_TO_STACK;
	}

	remote_ep = lookup_ip6_remote_endpoint(&tuple->daddr, 0);
	if (remote_ep && identity_is_remote_node(remote_ep->sec_identity)) {
		if (CONFIG(enable_remote_node_masquerade) &&
		    !is_internal_node_ip6(&tuple->daddr)) {
			ipv6_addr_copy(&target->addr, &masq_addr);
			return NAT_NEEDED;
		}
		if (!CONFIG(enable_tunnel_mode))
			return NAT_PUNT_TO_STACK;

		/* In hybrid routing mode, skip SNAT for traffic within the same
		 * subnet group. These packets are natively routed and don't need
		 * masquerading.
		 */
		if (CONFIG(hybrid_routing_enabled) &&
		    is_subnet_same_id6(&tuple->saddr, &tuple->daddr))
			return NAT_PUNT_TO_STACK;

		if (remote_ep->flag_skip_tunnel)
			return NAT_PUNT_TO_STACK;
	}

	if (local_ep) {
		ipv6_addr_copy(&target->addr, &masq_addr);
		return NAT_NEEDED;
	}

	return NAT_PUNT_TO_STACK;
}

/* Store struct ipv6_ct_tuple and struct ipv6_nat_target objects in maps to
 * optimize stack usage.
 */
struct snat_v6_args {
	struct ipv6_ct_tuple tuple;
	struct ipv6_nat_target target;
	struct trace_ctx trace;
};

DEFINE_AUX(struct snat_v6_args, snat_v6_args);

__noinline __weak int
snat_v6_needs_masquerade(struct __ctx_buff *ctx __maybe_unused,
			 fraginfo_t fraginfo __maybe_unused,
			 int l4_off __maybe_unused)
{
	struct snat_v6_args *args = AUX_REUSE(snat_v6_args);

	return __snat_v6_needs_masquerade(ctx, &args->tuple, fraginfo, l4_off, &args->target);
}

static __always_inline __maybe_unused int
snat_v6_nat_handle_icmp_error(struct __ctx_buff *ctx, __u64 off,
			      struct ipv6_nat_entry **state,
			      __wsum *outer_csum_diff)
{
	__u32 inner_l3_off = (__u32)(off + sizeof(struct icmp6hdr));
	struct ipv6_ct_tuple tuple = {};
	fraginfo_t fraginfo = 0;
	__u16 port_off;
	__u32 inner_l4_off;
	int hdrlen;
	__u8 type;

	/* From the embedded IP headers we should be able to determine
	 * corresponding protocol, IP src/dst of the packet sent to resolve
	 * the NAT session.
	 */
	if (ctx_load_bytes(ctx, inner_l3_off + offsetof(struct ipv6hdr, nexthdr),
			   &tuple.nexthdr, sizeof(tuple.nexthdr)) < 0)
		return DROP_INVALID;

	if (ctx_load_bytes(ctx, inner_l3_off + offsetof(struct ipv6hdr, saddr),
			   &tuple.daddr, 2 * sizeof(tuple.saddr)) < 0)
		return DROP_INVALID;

	tuple.flags = NAT_DIR_EGRESS;

	hdrlen = ipv6_hdrlen_offset(ctx, inner_l3_off, &tuple.nexthdr, &fraginfo);
	if (hdrlen < 0)
		return hdrlen;

	inner_l4_off = inner_l3_off + hdrlen;

	switch (tuple.nexthdr) {
	case IPPROTO_SCTP:
		if (!CONFIG(enable_sctp))
			goto unsup_proto;
		fallthrough;
	case IPPROTO_TCP:
	case IPPROTO_UDP:
		if (!ipfrag_has_l4_header(fraginfo) ||
		    l4_load_ports(ctx, inner_l4_off, &tuple.dport) < 0)
			return DROP_INVALID;

		port_off = TCP_DPORT_OFF;
		break;
	case IPPROTO_ICMPV6:
		if (icmp6_load_type(ctx, inner_l4_off, &type) < 0)
			return DROP_INVALID;

		switch (type) {
		case ICMPV6_ECHO_REQUEST:
			return NAT_PUNT_TO_STACK;
		case ICMPV6_ECHO_REPLY:
			port_off = offsetof(struct icmp6hdr, icmp6_dataun.u_echo.identifier);
			break;
		default:
			return DROP_UNKNOWN_ICMP6_CODE;
		}

		if (l4_load_port(ctx, inner_l4_off + port_off, &tuple.sport) < 0)
			return DROP_INVALID;
		break;
	default:
unsup_proto:
		return DROP_UNKNOWN_L4;
	}

	*state = snat_v6_lookup(&tuple);
	if (!*state)
		return NAT_PUNT_TO_STACK;

	/* Calculate the diff for the outer ICMPv6 checksum. */
	*outer_csum_diff = snat_v6_calc_icmp_error_csum_diff(tuple.nexthdr, &tuple.saddr,
							     &(*state)->to_saddr);

	/* The embedded packet was RevSNATed on ingress. Reverse it again: */
	return snat_v6_rewrite_headers(ctx, tuple.nexthdr, inner_l3_off, true, inner_l4_off,
				       &tuple.saddr, &(*state)->to_saddr, IPV6_DADDR_OFF,
				       tuple.sport, (*state)->to_sport, port_off, 0);
}

static __always_inline int
__snat_v6_nat(struct __ctx_buff *ctx, struct ipv6_ct_tuple *tuple,
	      struct ipv6_nat_entry *state, fraginfo_t fraginfo,
	      int l4_off, bool update_tuple, const struct ipv6_nat_target *target,
	      __u16 port_off, __wsum outer_csum_diff,
	      struct trace_ctx *trace, __s8 *ext_err)
{
	__be16 to_sport = 0;
	int ret;

	if (!state) {
		ret = snat_v6_nat_handle_mapping(ctx, tuple, fraginfo, &state,
						 l4_off, target, trace, ext_err);
		if (ret < 0)
			return ret;
		/* GH-40991: Verifier workaround for RHEL8.6 kernel: */
		if (!state)
			return DROP_NAT_NO_MAPPING;

		/* ICMPv6 error message passes valid state, retains
		 * old_port == new_port == 0, and thus skips port rewrite.
		 */
		to_sport = state->to_sport;
	}

	ret = snat_v6_rewrite_headers(ctx, tuple->nexthdr, ETH_HLEN,
				      ipfrag_has_l4_header(fraginfo), l4_off,
				      &tuple->saddr, &state->to_saddr, IPV6_SADDR_OFF,
				      tuple->sport, to_sport, port_off, outer_csum_diff);

	if (update_tuple) {
		ipv6_addr_copy(&tuple->saddr, &state->to_saddr);
		tuple->sport = state->to_sport;
	}

	return ret;
}

__noinline __weak int
snat_v6_nat(struct __ctx_buff *ctx, fraginfo_t fraginfo, int off, __s8 *ext_err)
{
	struct ipv6_nat_entry *state = NULL;
	struct snat_v6_args *args = AUX_REUSE(snat_v6_args);
	void *data, *data_end;
	struct ipv6hdr *ip6;
	__wsum outer_csum_diff = 0;
	__u16 port_off = 0;
	int ret;

	build_bug_on(sizeof(struct ipv6_nat_entry) > 64);

	if (!revalidate_data(ctx, &data, &data_end, &ip6))
		return DROP_INVALID;

	switch (args->tuple.nexthdr) {
	case IPPROTO_SCTP:
		if (!CONFIG(enable_sctp))
			goto unsup_proto;
		fallthrough;
	case IPPROTO_TCP:
	case IPPROTO_UDP:
		/* If we don't track fragments, packets without an L4 header
		 * can't be NATed. Even though the first fragment always has an
		 * L4 header, NATing it in this situation is useless, because
		 * the following fragments won't be able to pass the NAT.
		 */
		if (!CONFIG(enable_ipv6_fragments) && ipfrag_is_fragment(fraginfo))
			return DROP_FRAG_NOSUPPORT;

		ret = ipv6_load_l4_ports(ctx, ip6, fraginfo, off,
					 CT_EGRESS, &args->tuple.dport);
		if (ret < 0)
			return ret;

		ipv6_ct_tuple_swap_ports(&args->tuple);
		port_off = TCP_SPORT_OFF;

		if (snat_v6_nat_can_skip(&args->target, &args->tuple))
			return NAT_PUNT_TO_STACK;

		break;
	case IPPROTO_ICMPV6: {
		struct icmp6hdr icmp6hdr __align_stack_8;

		if (!CONFIG(enable_masquerade_ipv6))
			return NAT_PUNT_TO_STACK;

		if (ipfrag_is_fragment(fraginfo))
			return DROP_INVALID;

		if (ctx_load_bytes(ctx, off, &icmp6hdr, sizeof(icmp6hdr)) < 0)
			return DROP_INVALID;

		switch (icmp6hdr.icmp6_type) {
		case ICMPV6_ECHO_REPLY:
		case ICMPV6_REDIRECT:
		case ICMP6_RS_MSG_TYPE:
		case ICMP6_RA_MSG_TYPE:
		case ICMP6_NS_MSG_TYPE:
		case ICMP6_NA_MSG_TYPE:
			return NAT_PUNT_TO_STACK;
		case ICMPV6_ECHO_REQUEST:
			args->tuple.dport = 0;
			args->tuple.sport = icmp6hdr.icmp6_dataun.u_echo.identifier;
			port_off = offsetof(struct icmp6hdr,
					    icmp6_dataun.u_echo.identifier);
			/* Don't clamp the ID field: */
			args->target.min_port = 0;
			args->target.max_port = UINT16_MAX;

			break;
		case ICMPV6_DEST_UNREACH:
			if (icmp6hdr.icmp6_code > ICMPV6_REJECT_ROUTE)
				return DROP_UNKNOWN_ICMP6_CODE;

			goto nat_icmp_v6;
		case ICMPV6_PKT_TOOBIG:
			goto nat_icmp_v6;
		case ICMPV6_TIME_EXCEED:
			switch (icmp6hdr.icmp6_code) {
			case ICMPV6_EXC_HOPLIMIT:
			case ICMPV6_EXC_FRAGTIME:
				break;
			default:
				return DROP_UNKNOWN_ICMP6_CODE;
			}

nat_icmp_v6:
			ret = snat_v6_nat_handle_icmp_error(ctx, off, &state,
							    &outer_csum_diff);
			if (IS_ERR(ret))
				return ret;

			break;
		default:
			return DROP_NAT_UNSUPP_PROTO;
		}
		break;
	}
	default:
unsup_proto:
		return NAT_PUNT_TO_STACK;
	};

	return __snat_v6_nat(ctx, &args->tuple, state, fraginfo, off, false, &args->target,
			     port_off, outer_csum_diff, &args->trace, ext_err);
}

static __always_inline __maybe_unused int
snat_v6_rev_nat_handle_icmp_pkt_toobig(struct __ctx_buff *ctx,
				       __u32 inner_l3_off,
				       struct ipv6_nat_entry **state,
				       __wsum *outer_csum_diff)
{
	struct ipv6_ct_tuple tuple = {};
	fraginfo_t fraginfo = 0;
	__u16 port_off;
	__u32 inner_l4_off;
	__u8 type;
	int hdrlen;

	/* From the embedded IP headers we should be able
	 * to determine corresponding protocol, IP src/dst
	 * of the packet sent to resolve the NAT session.
	 */
	if (ctx_load_bytes(ctx, inner_l3_off + offsetof(struct ipv6hdr, nexthdr),
			   &tuple.nexthdr, sizeof(tuple.nexthdr)) < 0)
		return DROP_INVALID;

	if (ctx_load_bytes(ctx, inner_l3_off + offsetof(struct ipv6hdr, saddr),
			   &tuple.daddr, 2 * sizeof(tuple.saddr)) < 0)
		return DROP_INVALID;

	tuple.flags = NAT_DIR_INGRESS;

	/* Force tuple to be on the stack, a fix for a odd compiler bug
	 * where the above assignment would be optimized to be reads
	 * from the ctx->data pointer instead.
	 */
	asm volatile ("" ::"r"(&tuple));

	hdrlen = ipv6_hdrlen_offset(ctx, inner_l3_off, &tuple.nexthdr, &fraginfo);
	if (hdrlen < 0)
		return hdrlen;

	inner_l4_off = inner_l3_off + hdrlen;

	switch (tuple.nexthdr) {
	case IPPROTO_SCTP:
		if (!CONFIG(enable_sctp))
			goto unsup_proto;
		fallthrough;
	case IPPROTO_TCP:
	case IPPROTO_UDP:
		if (!ipfrag_has_l4_header(fraginfo) ||
		    l4_load_ports(ctx, inner_l4_off, &tuple.dport) < 0)
			return DROP_INVALID;

		port_off = TCP_SPORT_OFF;
		break;
	case IPPROTO_ICMPV6:
		/* No reasons to see a packet different than
		 * ICMPV6_ECHO_REQUEST.
		 */
		if (icmp6_load_type(ctx, inner_l4_off, &type) < 0 ||
		    type != ICMPV6_ECHO_REQUEST)
			return DROP_INVALID;

		port_off = offsetof(struct icmp6hdr,
				    icmp6_dataun.u_echo.identifier);

		if (l4_load_port(ctx, inner_l4_off + port_off, &tuple.dport) < 0)
			return DROP_INVALID;
		break;
	default:
unsup_proto:
		return NAT_PUNT_TO_STACK;
	}

	*state = snat_v6_lookup(&tuple);
	if (!*state)
		return NAT_PUNT_TO_STACK;

	/* Calculate the diff for the outer ICMPv6 checksum. */
	*outer_csum_diff = snat_v6_calc_icmp_error_csum_diff(tuple.nexthdr, &tuple.daddr,
							     &(*state)->to_daddr);

	/* The embedded packet was SNATed on egress. Reverse it again: */
	return snat_v6_rewrite_headers(ctx, tuple.nexthdr, inner_l3_off, true, inner_l4_off,
				       &tuple.daddr, &(*state)->to_daddr, IPV6_SADDR_OFF,
				       tuple.dport, (*state)->to_dport, port_off, 0);
}

static __always_inline __maybe_unused int
snat_v6_rev_nat(struct __ctx_buff *ctx, const struct ipv6_nat_target *target,
		struct trace_ctx *trace)
{
	struct ipv6_nat_entry *state = NULL;
	struct ipv6_ct_tuple tuple = {};
	fraginfo_t fraginfo = 0;
	void *data, *data_end;
	struct ipv6hdr *ip6;
	__wsum outer_csum_diff = 0;
	__be16 to_dport = 0;
	__u16 port_off = 0;
	int ret, hdrlen;
	__u32 off;

	build_bug_on(sizeof(struct ipv6_nat_entry) > 64);

	if (!revalidate_data(ctx, &data, &data_end, &ip6))
		return DROP_INVALID;

	tuple.nexthdr = ip6->nexthdr;
	hdrlen = ipv6_hdrlen_with_fraginfo(ctx, &tuple.nexthdr, &fraginfo);
	if (hdrlen < 0)
		return hdrlen;

	snat_v6_init_tuple(ip6, NAT_DIR_INGRESS, &tuple);

	off = (__u32)(((void *)ip6 - data) + hdrlen);
	switch (tuple.nexthdr) {
	case IPPROTO_SCTP:
		if (!CONFIG(enable_sctp))
			goto unsup_proto;
		fallthrough;
	case IPPROTO_TCP:
	case IPPROTO_UDP:
		ret = ipv6_load_l4_ports(ctx, ip6, fraginfo, (int)off,
					 CT_INGRESS, &tuple.dport);
		if (ret < 0)
			return ret;

		ipv6_ct_tuple_swap_ports(&tuple);
		port_off = TCP_DPORT_OFF;

		if (snat_v6_rev_nat_can_skip(target, &tuple))
			return NAT_PUNT_TO_STACK;

		break;
	case IPPROTO_ICMPV6: {
		struct icmp6hdr icmp6hdr __align_stack_8;
		__u32 inner_l3_off;

		if (!CONFIG(enable_masquerade_ipv6))
			return NAT_PUNT_TO_STACK;

		if (ipfrag_is_fragment(fraginfo))
			return DROP_INVALID;
		if (ctx_load_bytes(ctx, off, &icmp6hdr, sizeof(icmp6hdr)) < 0)
			return DROP_INVALID;

		switch (icmp6hdr.icmp6_type) {
		case ICMPV6_ECHO_REPLY:
			tuple.dport = icmp6hdr.icmp6_dataun.u_echo.identifier;
			tuple.sport = 0;
			port_off = offsetof(struct icmp6hdr,
					    icmp6_dataun.u_echo.identifier);
			break;
		case ICMPV6_PKT_TOOBIG:
			/* In a PKT_TOOBIG message the instigating packet is
			 * included following the ICMPV6 header.
			 * ICMPV6_PKT_TOOBIG does not include identifer and
			 * sequence in its headers.
			 */
			inner_l3_off = off + sizeof(struct icmp6hdr);

			ret = snat_v6_rev_nat_handle_icmp_pkt_toobig(ctx,
								     inner_l3_off,
								     &state,
								     &outer_csum_diff);
			if (IS_ERR(ret))
				return ret;

			goto rewrite;
		default:
			return NAT_PUNT_TO_STACK;
		}
		break;
	}
	default:
unsup_proto:
		return NAT_PUNT_TO_STACK;
	};

	ret = snat_v6_rev_nat_handle_mapping(ctx, &tuple, fraginfo, &state, off, trace);
	if (ret < 0)
		return ret;

	/* Skip port rewrite for ICMPV6_PKT_TOOBIG by passing old_port == new_port == 0. */
	to_dport = state->to_dport;

rewrite: __maybe_unused
	return snat_v6_rewrite_headers(ctx, tuple.nexthdr, ETH_HLEN,
				       ipfrag_has_l4_header(fraginfo), off,
				       &tuple.daddr, &state->to_daddr, IPV6_DADDR_OFF,
				       tuple.dport, to_dport, port_off, outer_csum_diff);
}

static __always_inline int
snat_remap_rfc6052(struct __ctx_buff *ctx, const struct iphdr *ip4, int l3_off)
{
	union v6addr src6, dst6;

	build_v4_in_v6_rfc6052(&src6, ip4->saddr);
	build_v4_in_v6(&dst6, ip4->daddr);
	return ipv4_to_ipv6(ctx, l3_off, &src6, &dst6);
}

static __always_inline bool
__snat_v6_has_v4_complete(struct ipv6_ct_tuple *tuple6,
			  const struct ipv4_ct_tuple *tuple4)
{
	build_v4_in_v6(&tuple6->daddr, tuple4->daddr);
	tuple6->nexthdr = tuple4->nexthdr;
	/* tuple4 has ports in swapped order: */
	tuple6->sport = tuple4->dport;
	tuple6->dport = tuple4->sport;
	tuple6->flags = NAT_DIR_INGRESS;
	return snat_v6_lookup(tuple6);
}

static __always_inline bool
snat_v6_has_v4_match_rfc6052(const struct ipv4_ct_tuple *tuple4)
{
	struct ipv6_ct_tuple tuple6;

	memset(&tuple6, 0, sizeof(tuple6));
	build_v4_in_v6_rfc6052(&tuple6.saddr, tuple4->saddr);
	return __snat_v6_has_v4_complete(&tuple6, tuple4);
}

static __always_inline bool
snat_v6_has_v4_match(const struct ipv4_ct_tuple *tuple4)
{
	if (!CONFIG(enable_ipv6) || !NODEPORT_ENABLED)
		return false;

	struct ipv6_ct_tuple tuple6;

	memset(&tuple6, 0, sizeof(tuple6));
	build_v4_in_v6(&tuple6.saddr, tuple4->saddr);
	return __snat_v6_has_v4_complete(&tuple6, tuple4);
}
