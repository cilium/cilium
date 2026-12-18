/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/* Copyright Authors of Cilium */

#pragma once

#include <linux/icmpv6.h>
#include <linux/icmp.h>

#include <bpf/config/node.h>

#include "common.h"
#include "drop_reasons.h"
#include "utils.h"
#include "ipv4.h"
#include "ipv6.h"
#include "dbg.h"
#include "l4.h"
#include "ipfrag.h"
#include "auxvars.h"
#include "conntrack_stats.h"

/* Traffic is allowed/dropped based on user-defined policies. */
DECLARE_CONFIG(bool, enable_extended_ip_protocols, "Pass traffic with extended IP protocols")

enum ct_action {
	ACTION_UNSPEC,
	ACTION_CREATE,
	ACTION_CLOSE,
};

enum ct_scope {
	SCOPE_FORWARD,
	SCOPE_REVERSE,
	SCOPE_BIDIR,
};

enum ct_entry_type {
	CT_ENTRY_ANY		= 0,
	CT_ENTRY_NODEPORT	= (1 << 0),
	CT_ENTRY_DSR		= (1 << 1),
	CT_ENTRY_SVC		= (1 << 2),
};

struct ct_state {
	union v6addr nat_addr;
	__be16 nat_port;
	__u16 rev_nat_index;
	__u16 loopback:1,
	      node_port:1,
	      dsr_internal:1,   /* DSR is k8s service related, cluster internal */
	      syn:1,		/* Is a TCP SYN */
	      proxy_redirect:1,	/* Connection is redirected to a proxy */
	      from_l7lb:1,	/* Connection is originated from an L7 LB proxy */
	      reserved1:1,	/* reserved, not used in production anywhere */
	      from_tunnel:1,	/* Connection is from tunnel */
	      closing:1,
	      need_dsr_info:1,
	      reserved:6;
	__u32 src_sec_id;
	__u32 backend_id;	/* Backend ID in lb4_backends */
};

static __always_inline bool ct_state_is_from_l7lb(const struct ct_state *ct_state)
{
	return CONFIG(enable_l7_lb) && ct_state->from_l7lb;
}

struct ct_buffer4 {
	struct ipv4_ct_tuple tuple;
	struct ct_state ct_state;
	__u32 monitor;
	int ret;
	int l4_off;
};

struct ct_buffer6 {
	struct ipv6_ct_tuple tuple;
	struct ct_state ct_state;
	__u32 monitor;
	int ret;
	int l4_off;
	fraginfo_t fraginfo;
};

struct ct_entry {
	union {
		/* For CT_EGRESS entry: */
		union v6addr nat_addr;
		/* For CT_SERVICE entry: */
		struct {
			__u64 reserved0;	/* unused since v1.16 */
			__u64 backend_id;
		};
	};
	__u64 packets;
	__u64 bytes;
	__u32 lifetime;
	__u16 rx_closing:1,
	      tx_closing:1,
	      need_dsr_info:1,
	      lb_loopback:1,
	      seen_non_syn:1,
	      node_port:1,
	      proxy_redirect:1,	/* Connection is redirected to a proxy */
	      dsr_internal:1,	/* DSR is k8s service related, cluster internal */
	      from_l7lb:1,	/* Connection is originated from an L7 LB proxy */
	      reserved2:1,	/* unused since v1.14 */
	      from_tunnel:1,	/* Connection is over tunnel */
	      reserved3:5;
	__u16 rev_nat_index;
	__be16 nat_port;	/* For CT_EGRESS entry. */

	/* *x_flags_seen represents the OR of all TCP flags seen for the
	 * transmit/receive direction of this entry.
	 */
	__u8  tx_flags_seen;
	__u8  rx_flags_seen;

	__u32 src_sec_id; /* Used from userspace proxies, do not change offset! */

	/* last_*x_report is a timestamp of the last time a monitor
	 * notification was sent for the transmit/receive direction.
	 */
	__u32 last_tx_report;
	__u32 last_rx_report;
};

static __always_inline enum ct_action ct_tcp_select_action(union tcp_flags flags)
{
	if (unlikely(flags.value & (TCP_FLAG_RST | TCP_FLAG_FIN)))
		return ACTION_CLOSE;

	if (unlikely(tcp_is_syn(flags)))
		return ACTION_CREATE;

	return ACTION_UNSPEC;
}

static __always_inline bool ct_entry_seen_both_syns(const struct ct_entry *entry)
{
	bool rx_syn = entry->rx_flags_seen & TCP_FLAG_SYN;
	bool tx_syn = entry->tx_flags_seen & TCP_FLAG_SYN;

	return rx_syn && tx_syn;
}

/**
 * Update the CT timeout and TCP flags for the specified entry.
 *
 * We track the OR'd accumulation of seen tcp flags in the entry, and the
 * last time that a notification was sent. Multiple CPUs may enter this
 * function with packets for the same connection, in which case it is possible
 * for the CPUs to race to update the entry. In such a case, the critical
 * update section may be entered in quick succession, leading to multiple
 * updates of the entry and returning true for each CPU. The BPF architecture
 * guarantees that entire 8-bit or 32-bit values will be set within the entry,
 * so although the CPUs may race, the worst result is that multiple executions
 * of this function return non-zero for the same connection within short
 * succession, leading to multiple trace notifications being sent when one
 * might otherwise expect such notifications to be aggregated.
 *
 * Returns how many bytes of the packet should be monitored:
 * - Zero if this flow was recently monitored.
 * - Non-zero if this flow has not been monitored recently.
 */
static __always_inline __u32 __ct_update_timeout(struct ct_entry *entry,
						 __u32 lifetime, enum ct_dir dir,
						 union tcp_flags flags,
						 __u8 report_mask)
{
	__u32 now = (__u32)bpf_mono_now();
	__u8 accumulated_flags;
	__u8 seen_flags = flags.lower_bits & report_mask;
	__u32 last_report;

	WRITE_ONCE(entry->lifetime, now + lifetime);

	if (dir == CT_INGRESS) {
		accumulated_flags = READ_ONCE(entry->rx_flags_seen);
		last_report = READ_ONCE(entry->last_rx_report);
	} else {
		accumulated_flags = READ_ONCE(entry->tx_flags_seen);
		last_report = READ_ONCE(entry->last_tx_report);
	}
	seen_flags |= accumulated_flags;

	/* It's possible for multiple CPUs to execute the branch statement here
	 * one after another, before the first CPU is able to execute the entry
	 * modifications within this branch. This is somewhat unlikely because
	 * packets for the same connection are typically steered towards the
	 * same CPU, but is possible in theory.
	 *
	 * If the branch is taken by multiple CPUs because of '*last_report',
	 * then this merely causes multiple notifications to be sent after
	 * the report interval rather than a single notification. '*last_report'
	 * will be updated by all CPUs and subsequent checks should not take
	 * this branch until the next report interval. As such, the trace
	 * aggregation that uses the result of this function may reduce the
	 * number of packets per interval to a small integer value (max N_CPUS)
	 * rather than 1 notification per packet throughout the interval.
	 *
	 * Similar behaviour may happen with tcp_flags. The worst case race
	 * here would be that two or more CPUs argue over which flags have been
	 * seen and overwrite each other, with each CPU interleaving different
	 * values for which flags were seen. In practice, realistic connections
	 * are likely to progressively set SYN, ACK, then much later perhaps
	 * FIN and/or RST. Furthermore, unless such a traffic pattern were
	 * constantly received, this should self-correct as the stored
	 * tcp_flags is an OR'd set of flags and each time the above code is
	 * executed, it pulls the latest set of accumulated flags. Therefore
	 * even in the worst case such a conflict is likely only to cause a
	 * small number of additional notifications, which is still likely to
	 * be significantly less under this monitor aggregation mode than would
	 * otherwise be sent if the monitor aggregation level is set to none
	 * (ie, sending a notification for every packet).
	 */
	if (last_report + bpf_sec_to_mono(CONFIG(monitor_report_interval)) < now ||
	    accumulated_flags != seen_flags) {
		/* verifier workaround: we don't use reference here. */
		if (dir == CT_INGRESS) {
			WRITE_ONCE(entry->rx_flags_seen, seen_flags);
			WRITE_ONCE(entry->last_rx_report, now);
		} else {
			WRITE_ONCE(entry->tx_flags_seen, seen_flags);
			WRITE_ONCE(entry->last_tx_report, now);
		}
		return TRACE_PAYLOAD_LEN;
	}
	return 0;
}

/**
 * Update the CT timeouts for the specified entry.
 *
 * If the report interval has elapsed since the last update, updates the
 * last_updated timestamp and returns true. Otherwise returns false.
 */
static __always_inline __u32 ct_update_timeout(struct ct_entry *entry,
					       bool tcp, enum ct_dir dir,
					       union tcp_flags seen_flags)
{
	__u32 lifetime = dir == CT_SERVICE ?
			 bpf_sec_to_mono(CONFIG(ct_timeouts).service_lifetime_non_tcp) :
			 bpf_sec_to_mono(CONFIG(ct_timeouts).connection_lifetime_non_tcp);
	bool syn = seen_flags.value & TCP_FLAG_SYN;

	if (tcp) {
		entry->seen_non_syn |= !syn;
		if (entry->seen_non_syn) {
			lifetime = dir == CT_SERVICE ?
				   bpf_sec_to_mono(CONFIG(ct_timeouts).service_lifetime_tcp) :
				   bpf_sec_to_mono(CONFIG(ct_timeouts).connection_lifetime_tcp);
		} else {
			lifetime = bpf_sec_to_mono(CONFIG(ct_timeouts).syn_timeout);
		}
	}

	return __ct_update_timeout(entry, lifetime, dir, seen_flags,
				   CONFIG(monitor_report_flags));
}

static __always_inline void
ct_lookup_fill_state(struct ct_state *state, const struct ct_entry *entry,
		     enum ct_dir dir)
{
	state->rev_nat_index = entry->rev_nat_index;
	if (dir == CT_SERVICE) {
		state->backend_id = (__u32)entry->backend_id;
		state->need_dsr_info = entry->need_dsr_info;
	} else if (dir == CT_INGRESS || dir == CT_EGRESS) {
#ifdef USE_LOOPBACK_LB
		state->loopback = entry->lb_loopback;
#endif
		state->node_port = entry->node_port;
		state->dsr_internal = entry->dsr_internal;
		state->proxy_redirect = entry->proxy_redirect;
		state->from_l7lb = entry->from_l7lb;
		state->from_tunnel = entry->from_tunnel;
		ipv6_addr_copy(&state->nat_addr, &entry->nat_addr);
		state->nat_port = entry->nat_port;
	}
}

static __always_inline void ct_reset_seen_flags(struct ct_entry *entry)
{
	entry->rx_flags_seen = 0;
	entry->tx_flags_seen = 0;
}

static __always_inline void ct_reset_closing(struct ct_entry *entry)
{
	entry->rx_closing = 0;
	entry->tx_closing = 0;
}

static __always_inline bool ct_entry_alive(const struct ct_entry *entry)
{
	return !entry->rx_closing || !entry->tx_closing;
}

static __always_inline bool ct_entry_closing(const struct ct_entry *entry)
{
	return entry->tx_closing || entry->rx_closing;
}

static __always_inline bool
ct_entry_expired_rebalance(const struct ct_entry *entry)
{
	__u32 wait_time = bpf_sec_to_mono(CONFIG(ct_timeouts).service_close_rebalance);

	/* This doesn't check last_rx_report because we don't see closing
	 * in RX direction for CT_SERVICE.
	 */
	return READ_ONCE(entry->last_tx_report) + wait_time <= bpf_mono_now();
}

static __always_inline bool
ct_entry_matches_types(const struct ct_entry *entry __maybe_unused,
		       __u32 ct_entry_types, const struct ct_state *state)
{
	if (ct_entry_types == CT_ENTRY_ANY)
		return true;

	/* Only match CT entries that were created for the expected service: */
	if ((ct_entry_types & CT_ENTRY_SVC) &&
	    entry->rev_nat_index == state->rev_nat_index)
		return true;

	if (!NODEPORT_ENABLED)
		return false;

	if ((ct_entry_types & CT_ENTRY_NODEPORT) &&
	    entry->node_port && entry->rev_nat_index) {
		if (!state || !state->rev_nat_index)
			return true;

		/* Only match CT entries that were created for the expected service: */
		if (entry->rev_nat_index == state->rev_nat_index)
			return true;
	}

	if (CONFIG(dsr_cfg).enable && (ct_entry_types & CT_ENTRY_DSR) &&
	    entry->dsr_internal)
		return true;

	return false;
}

/**
 * Returns CT_NEW or CT_ESTABLISHED.
 * 'ct_state', if not nullptr, will be filled in only if CT_ESTABLISHED is returned.
 */
static __always_inline enum ct_status
<<<<<<< HEAD
__ct_lookup(const void *map, const struct __ctx_buff *ctx, const void *tuple,
	    enum ct_action action, enum ct_dir dir, __u32 ct_entry_types,
	    struct ct_state *ct_state, bool is_ipv6, bool is_tcp,
=======
__ct_lookup(const void *map, __u32 cluster_id, const struct __ctx_buff *ctx,
	    const void *tuple, bool is_ipv6, enum ct_action action, enum ct_dir dir,
	    __u32 ct_entry_types, struct ct_state *ct_state, bool is_tcp,
>>>>>>> 528277144e (bpf: add the per-cluster CT stats maps)
	    union tcp_flags seen_flags, __u32 *monitor)
{
	bool syn = seen_flags.value & TCP_FLAG_SYN;
	struct ct_entry *entry;

	entry = map_lookup_elem(map, tuple);
	if (entry) {
		if (!ct_entry_matches_types(entry, ct_entry_types, ct_state))
			goto ct_new;

		cilium_dbg(ctx, DBG_CT_MATCH, entry->lifetime, entry->rev_nat_index);
		if (dir == CT_SERVICE && syn &&
		    ct_entry_closing(entry) &&
		    ct_entry_expired_rebalance(entry))
			goto ct_new;

		if (ct_entry_alive(entry))
			*monitor = ct_update_timeout(entry, is_tcp, dir, seen_flags);

		if (CONFIG(enable_conntrack_accounting)) {
			__sync_fetch_and_add(&entry->packets, 1);
			__sync_fetch_and_add(&entry->bytes, ctx_full_len(ctx));
		}

<<<<<<< HEAD
		ct_stats_update(tuple, is_ipv6, is_tcp, ctx_full_len(ctx), dir);
=======
		ct_stats_update(is_ipv6, is_tcp, cluster_id, tuple, ctx_full_len(ctx), dir);
>>>>>>> 528277144e (bpf: add the per-cluster CT stats maps)

		switch (action) {
		case ACTION_CREATE:
			if (unlikely(ct_entry_closing(entry))) {
				ct_reset_closing(entry);
				ct_reset_seen_flags(entry);
				entry->seen_non_syn = false;

				*monitor = ct_update_timeout(entry, is_tcp, dir, seen_flags);

				/* Return CT_NEW so that the caller creates a new entry instead of
				 * updating the old one. (For policy drops the old entry remains.)
				 */
				return CT_NEW;
			}
			break;

		case ACTION_CLOSE:
			switch (dir) {
			case CT_SERVICE:
				/* We only see the forward direction. Close both
				 * directions to make the ct_entry_alive() check
				 * below behave as expected.
				 */
				entry->rx_closing = 1;
				entry->tx_closing = 1;
				break;
			default:
				/* If we got an RST and have not seen both SYNs,
				 * terminate the connection.
				 */
				if (!ct_entry_seen_both_syns(entry) &&
				    (seen_flags.value & TCP_FLAG_RST)) {
					entry->rx_closing = 1;
					entry->tx_closing = 1;
				} else if (dir == CT_INGRESS) {
					entry->rx_closing = 1;
				} else {
					entry->tx_closing = 1;
				}
			}
			if (ct_state)
				ct_state->closing = 1;

			*monitor = TRACE_PAYLOAD_LEN;
			if (ct_entry_alive(entry))
				break;
			__ct_update_timeout(entry,
					    bpf_sec_to_mono(CONFIG(ct_timeouts).close_timeout),
					    dir, seen_flags, CONFIG(monitor_report_flags));
			break;
		default:
			break;
		}

		/* Fill ct_state after all potential CT_NEW returns. */
		if (ct_state)
			ct_lookup_fill_state(ct_state, entry, dir);

		return CT_ESTABLISHED;
	}

ct_new: __maybe_unused;
	*monitor = TRACE_PAYLOAD_LEN;
	return CT_NEW;
}

static __always_inline __u8
ct_lookup_select_tuple_type(enum ct_dir dir, enum ct_scope scope)
{
	if (dir == CT_SERVICE)
		return TUPLE_F_SERVICE;

	switch (scope) {
	case SCOPE_FORWARD:
		return (dir == CT_EGRESS) ? TUPLE_F_OUT : TUPLE_F_IN;
	case SCOPE_BIDIR:
		/* Due to policy requirements, RELATED or REPLY state takes
		 * precedence over ESTABLISHED. So lookup in reverse direction first:
		 */
	case SCOPE_REVERSE:
		return (dir == CT_EGRESS) ? TUPLE_F_IN : TUPLE_F_OUT;
	}
}

/* The function determines whether an egress flow identified by the given
 * tuple is a reply.
 *
 * The datapath creates a CT entry with addresses in a reverse order. If a
 * connection to a pod is initiated from outside the cluster, the CT entry is:
 *     TUPLE_F_IN: pod_addr:world_port -> world_addr:pod_port
 * The tuple in the egress context in datapath is created with addresses in the
 * correct order, but with ports reversed:
 *     TUPLE_F_OUT: pod_addr:world_port -> world_addr:pod_port
 *
 * The only difference between these tuples is flags. Therefore, in the egress
 * context, this function may be used to check whether the packet corresponds to
 * an existing world->cluster connection.
 */
#define DEFINE_FUNC_CT_IS_REPLY(FAMILY)						\
static __always_inline bool							\
ct_is_reply ## FAMILY(const void *map,						\
		      struct ipv ## FAMILY ## _ct_tuple *tuple)			\
{										\
	__u8 flags = tuple->flags;						\
	bool is_reply = false;							\
										\
	tuple->flags = TUPLE_F_IN;						\
										\
	if (map_lookup_elem(map, tuple))					\
		is_reply = true;						\
										\
	/* restore initial flags */						\
	tuple->flags = flags;							\
										\
	return is_reply;							\
}

static __always_inline int
ipv6_extract_tuple(const struct __ctx_buff *ctx, struct ipv6_ct_tuple *tuple)
{
	fraginfo_t fraginfo = 0;
	void *data, *data_end;
	struct ipv6hdr *ip6;
	int ret;

	if (!revalidate_data(ctx, &data, &data_end, &ip6))
		return DROP_INVALID;

	tuple->nexthdr = ip6->nexthdr;
	ipv6_addr_copy(&tuple->daddr, (union v6addr *)&ip6->daddr);
	ipv6_addr_copy(&tuple->saddr, (union v6addr *)&ip6->saddr);

	ret = ipv6_hdrlen_with_fraginfo(ctx, &tuple->nexthdr, &fraginfo);
	if (ret < 0)
		return ret;

	if (unlikely(tuple->nexthdr != IPPROTO_TCP &&
		     (!CONFIG(enable_sctp) || tuple->nexthdr != IPPROTO_SCTP) &&
		     tuple->nexthdr != IPPROTO_UDP))
		return DROP_CT_UNKNOWN_PROTO;

	return ipv6_load_l4_ports(ctx, ip6, fraginfo, ETH_HLEN + ret,
				  CT_EGRESS, &tuple->dport);
}

static __always_inline void ct_flip_tuple_dir6(struct ipv6_ct_tuple *tuple)
{
	if (tuple->flags & TUPLE_F_IN)
		tuple->flags &= ~TUPLE_F_IN;
	else
		tuple->flags |= TUPLE_F_IN;
}

static __always_inline void
ipv6_ct_tuple_swap_addrs(struct ipv6_ct_tuple *tuple)
{
	union v6addr tmp_addr = {};

	ipv6_addr_copy(&tmp_addr, &tuple->saddr);
	ipv6_addr_copy(&tuple->saddr, &tuple->daddr);
	ipv6_addr_copy(&tuple->daddr, &tmp_addr);
}

static __always_inline void
ipv6_ct_tuple_swap_ports(struct ipv6_ct_tuple *tuple)
{
	__be16 tmp;

	/* Conntrack code uses tuples that have source and destination ports in
	 * the reversed order. Other code, such as BPF helpers and NAT, requires
	 * normal tuples that match the actual packet contents. This function
	 * converts between these two formats.
	 */
	tmp = tuple->sport;
	tuple->sport = tuple->dport;
	tuple->dport = tmp;
}

static __always_inline void
__ipv6_ct_tuple_reverse(struct ipv6_ct_tuple *tuple)
{
	ipv6_ct_tuple_swap_addrs(tuple);
	ipv6_ct_tuple_swap_ports(tuple);
}

static __always_inline void
ipv6_ct_tuple_reverse(struct ipv6_ct_tuple *tuple)
{
	__ipv6_ct_tuple_reverse(tuple);
	ct_flip_tuple_dir6(tuple);
}

static __always_inline int
ct_extract_ports6(const struct __ctx_buff *ctx, const struct ipv6hdr *ip6, fraginfo_t fraginfo,
		  int off, enum ct_dir dir, struct ipv6_ct_tuple *tuple)
{
	switch (tuple->nexthdr) {
	case IPPROTO_ICMPV6: {
		__be16 identifier = 0;
		__u8 type;

		/* Fragmented ECHO packets are not supported currently. Drop all
		 * fragments, because letting the first fragment pass would be
		 * useless anyway.
		 * ICMP error packets are not supposed to be fragmented.
		 */
		if (unlikely(ipfrag_is_fragment(fraginfo)))
			return DROP_INVALID;

		if (ctx_load_bytes(ctx, off, &type, 1) < 0)
			return DROP_CT_INVALID_HDR;
		if ((type == ICMPV6_ECHO_REQUEST || type == ICMPV6_ECHO_REPLY) &&
		    ctx_load_bytes(ctx, off + offsetof(struct icmp6hdr,
						       icmp6_dataun.u_echo.identifier),
				    &identifier, 2) < 0)
			return DROP_CT_INVALID_HDR;

		tuple->sport = 0;
		tuple->dport = 0;

		switch (type) {
		case ICMPV6_PKT_TOOBIG:
			update_metrics(ctx_full_len(ctx), ct_to_metrics_dir(dir),
				       REASON_MTU_ERROR_MSG);
			fallthrough;
		case ICMPV6_DEST_UNREACH:
		case ICMPV6_TIME_EXCEED:
		case ICMPV6_PARAMPROB:
			tuple->flags |= TUPLE_F_RELATED;
			break;

		case ICMPV6_ECHO_REPLY:
			tuple->sport = identifier;
			break;

		case ICMPV6_ECHO_REQUEST:
			tuple->dport = identifier;
			fallthrough;
		default:
			break;
		}
		break;
	}

	/* TCP, UDP, and SCTP all have the ports at the same location */
	case IPPROTO_SCTP:
		if (!CONFIG(enable_sctp))
			goto unsup_proto;
		fallthrough;
	case IPPROTO_TCP:
	case IPPROTO_UDP:
		/* load sport + dport into tuple */
		return ipv6_load_l4_ports(ctx, ip6, fraginfo, off,
					  dir, &tuple->dport);
	default:
unsup_proto:
		tuple->sport = 0;
		tuple->dport = 0;
		/* See comment in ct_extract_ports4. */
		if (CONFIG(enable_extended_ip_protocols))
			break;
		/* Unsupported L4 protocol */
		return DROP_CT_UNKNOWN_PROTO;
	}

	return 0;
}

/* This defines the ct_is_reply6 function. */
DEFINE_FUNC_CT_IS_REPLY(6)

static __always_inline int
__ct_lookup6(const void *map, __u32 cluster_id, struct ipv6_ct_tuple *tuple,
	     const struct __ctx_buff *ctx, fraginfo_t fraginfo, int l4_off,
	     enum ct_dir dir, enum ct_scope scope, __u32 ct_entry_types,
	     struct ct_state *ct_state, __u32 *monitor)
{
	bool is_tcp = tuple->nexthdr == IPPROTO_TCP;
	union tcp_flags tcp_flags = { .value = 0 };
	enum ct_action action;
	enum ct_status ret;

	if (CONFIG(enable_ipv6_fragments) && ipfrag_is_fragment(fraginfo))
		update_metrics(ctx_full_len(ctx), ct_to_metrics_dir(dir), REASON_FRAG_PACKET);

	if (is_tcp && ipfrag_has_l4_header(fraginfo)) {
		if (l4_load_tcp_flags(ctx, l4_off, &tcp_flags) < 0)
			return DROP_CT_INVALID_HDR;

		action = ct_tcp_select_action(tcp_flags);

		if (ct_state && dir == CT_SERVICE && tcp_is_syn(tcp_flags))
			ct_state->syn = true;
	} else {
		action = ACTION_UNSPEC;
	}

	cilium_dbg3(ctx, DBG_CT_LOOKUP6_1, (__u32)tuple->saddr.p4, (__u32)tuple->daddr.p4,
		    (bpf_ntohs(tuple->sport) << 16) | bpf_ntohs(tuple->dport));
	cilium_dbg3(ctx, DBG_CT_LOOKUP6_2, (tuple->nexthdr << 8) | tuple->flags,
		    dir, scope);

	switch (scope) {
	case SCOPE_REVERSE:
	case SCOPE_BIDIR:
		/* Lookup in the reverse direction first: */
<<<<<<< HEAD
		ret = __ct_lookup(map, ctx, tuple, action, dir,
				  ct_entry_types, ct_state, true, is_tcp, tcp_flags, monitor);
=======
		ret = __ct_lookup(map, cluster_id, ctx, tuple, true, action, dir,
				  ct_entry_types, ct_state, is_tcp, tcp_flags,
				  monitor);
>>>>>>> 528277144e (bpf: add the per-cluster CT stats maps)
		if (ret != CT_NEW) {
			if (unlikely(tuple->flags & TUPLE_F_RELATED))
				ret = CT_RELATED;
			else
				ret = CT_REPLY;
			goto out;
		}

		if (scope != SCOPE_BIDIR)
			goto out;

		/* now lookup in forward direction: */
		ipv6_ct_tuple_reverse(tuple);
		fallthrough;
	case SCOPE_FORWARD:
<<<<<<< HEAD
		ret = __ct_lookup(map, ctx, tuple, action, dir,
				  ct_entry_types, ct_state, true, is_tcp, tcp_flags, monitor);
=======
		ret = __ct_lookup(map, cluster_id, ctx, tuple, true, action, dir,
				  ct_entry_types, ct_state, is_tcp, tcp_flags,
				  monitor);
>>>>>>> 528277144e (bpf: add the per-cluster CT stats maps)
	}

out:
	cilium_dbg(ctx, DBG_CT_VERDICT, ret,
		   ct_state ? ct_state->rev_nat_index : 0);
	return ret;
}

/* An IPv6 version of ct_lazy_lookup4. */
static __always_inline int
ct_lazy_lookup6(const void *map, __u32 cluster_id, struct ipv6_ct_tuple *tuple,
		const struct __ctx_buff *ctx, fraginfo_t fraginfo, int l4_off,
		enum ct_dir dir, enum ct_scope scope, __u32 ct_entry_types,
		struct ct_state *ct_state, __u32 *monitor)
{
	tuple->flags = ct_lookup_select_tuple_type(dir, scope);

	return __ct_lookup6(map, cluster_id, tuple, ctx, fraginfo, l4_off, dir,
			    scope, ct_entry_types, ct_state, monitor);
}

/* Offset must point to IPv6 */
static __always_inline int ct_lookup6(const void *map,
				      __u32 cluster_id,
				      struct ipv6_ct_tuple *tuple,
				      const struct __ctx_buff *ctx, const struct ipv6hdr *ip6,
				      fraginfo_t fraginfo, int l4_off,
				      enum ct_dir dir, enum ct_scope scope,
				      struct ct_state *ct_state,
				      __u32 *monitor)
{
	int ret;

	tuple->flags = ct_lookup_select_tuple_type(dir, scope);

	ret = ct_extract_ports6(ctx, ip6, fraginfo, l4_off, dir, tuple);
	if (ret < 0)
		return ret;

	if (scope == SCOPE_FORWARD)
		__ipv6_ct_tuple_reverse(tuple);

	return __ct_lookup6(map, cluster_id, tuple, ctx, fraginfo, l4_off, dir,
			    scope, CT_ENTRY_ANY, ct_state, monitor);
}

static __always_inline int
ipv4_extract_tuple(const struct __ctx_buff *ctx, struct ipv4_ct_tuple *tuple)
{
	void *data, *data_end;
	struct iphdr *ip4;
	fraginfo_t fraginfo;

	if (!revalidate_data(ctx, &data, &data_end, &ip4))
		return DROP_INVALID;

	fraginfo = ipfrag_encode_ipv4(ip4);

	tuple->nexthdr = ip4->protocol;

	if (unlikely(tuple->nexthdr != IPPROTO_TCP &&
		     (!CONFIG(enable_sctp) || tuple->nexthdr != IPPROTO_SCTP) &&
		     tuple->nexthdr != IPPROTO_UDP))
		return DROP_CT_UNKNOWN_PROTO;

	tuple->daddr = ip4->daddr;
	tuple->saddr = ip4->saddr;

	return ipv4_load_l4_ports(ctx, ip4, fraginfo, ETH_HLEN + ipv4_hdrlen(ip4),
				  CT_EGRESS, &tuple->dport);
}

static __always_inline void ct_flip_tuple_dir4(struct ipv4_ct_tuple *tuple)
{
	if (tuple->flags & TUPLE_F_IN)
		tuple->flags &= ~TUPLE_F_IN;
	else
		tuple->flags |= TUPLE_F_IN;
}

static __always_inline void
ipv4_ct_tuple_swap_addrs(struct ipv4_ct_tuple *tuple)
{
	__be32 tmp_addr = tuple->saddr;

	tuple->saddr = tuple->daddr;
	tuple->daddr = tmp_addr;
}

static __always_inline void
ipv4_ct_tuple_swap_ports(struct ipv4_ct_tuple *tuple)
{
	__be16 tmp;

	/* Conntrack code uses tuples that have source and destination ports in
	 * the reversed order. Other code, such as BPF helpers and NAT, requires
	 * normal tuples that match the actual packet contents. This function
	 * converts between these two formats.
	 */
	tmp = tuple->sport;
	tuple->sport = tuple->dport;
	tuple->dport = tmp;
}

static __always_inline void
__ipv4_ct_tuple_reverse(struct ipv4_ct_tuple *tuple)
{
	ipv4_ct_tuple_swap_addrs(tuple);
	ipv4_ct_tuple_swap_ports(tuple);
}

static __always_inline void
ipv4_ct_tuple_reverse(struct ipv4_ct_tuple *tuple)
{
	__ipv4_ct_tuple_reverse(tuple);
	ct_flip_tuple_dir4(tuple);
}

static __always_inline int
ct_extract_ports4(const struct __ctx_buff *ctx, const struct iphdr *ip4, fraginfo_t fraginfo,
		  int off, enum ct_dir dir, struct ipv4_ct_tuple *tuple)
{
	switch (tuple->nexthdr) {
	case IPPROTO_ICMP: {
		__be16 identifier = 0;
		struct {
			__u8 type;
			__u8 code;
		} hdr;

		/* Fragmented ECHO packets are not supported currently. Drop all
		 * fragments, because letting the first fragment pass would be
		 * useless anyway.
		 * ICMP error packets are not supposed to be fragmented.
		 */
		if (unlikely(ipfrag_is_fragment(fraginfo)))
			return DROP_INVALID;

		if (ctx_load_bytes(ctx, off, &hdr, 2) < 0)
			return DROP_CT_INVALID_HDR;
		if ((hdr.type == ICMP_ECHO || hdr.type == ICMP_ECHOREPLY) &&
		    ctx_load_bytes(ctx, off + offsetof(struct icmphdr, un.echo.id),
				   &identifier, 2) < 0)
			return DROP_CT_INVALID_HDR;

		tuple->sport = 0;
		tuple->dport = 0;

		switch (hdr.type) {
		case ICMP_DEST_UNREACH:
			if (hdr.code == ICMP_FRAG_NEEDED)
				update_metrics(ctx_full_len(ctx),
					       ct_to_metrics_dir(dir),
					       REASON_MTU_ERROR_MSG);
			fallthrough;
		case ICMP_TIME_EXCEEDED:
		case ICMP_PARAMETERPROB:
			tuple->flags |= TUPLE_F_RELATED;
			break;
		case ICMP_ECHOREPLY:
			tuple->sport = identifier;
			break;
		case ICMP_ECHO:
			tuple->dport = identifier;
			fallthrough;
		default:
			break;
		}
		break;
	}

	/* TCP, UDP, and SCTP all have the ports at the same location */
	case IPPROTO_SCTP:
		if (!CONFIG(enable_sctp))
			goto unsup_proto;
		fallthrough;
	case IPPROTO_TCP:
	case IPPROTO_UDP:
		return ipv4_load_l4_ports(ctx, ip4, fraginfo, off,
					  dir, &tuple->dport);
	default:
unsup_proto:
		tuple->sport = 0;
		tuple->dport = 0;
		/* Traffic is allowed/dropped based on user-defined policies. */
		if (CONFIG(enable_extended_ip_protocols))
			break;
		/* Unsupported L4 protocol */
		return DROP_CT_UNKNOWN_PROTO;
	}

	return 0;
}

/* This defines the ct_is_reply4 function. */
DEFINE_FUNC_CT_IS_REPLY(4)

static __always_inline int
__ct_lookup4(const void *map, __u32 cluster_id, struct ipv4_ct_tuple *tuple,
	     const struct __ctx_buff *ctx, fraginfo_t fraginfo, int l4_off,
	     enum ct_dir dir, enum ct_scope scope, __u32 ct_entry_types,
	     struct ct_state *ct_state, __u32 *monitor)
{
	bool is_tcp = tuple->nexthdr == IPPROTO_TCP;
	union tcp_flags tcp_flags = { .value = 0 };
	enum ct_action action;
	enum ct_status ret;

	if (CONFIG(enable_ipv4_fragments) && ipfrag_is_fragment(fraginfo))
		update_metrics(ctx_full_len(ctx), ct_to_metrics_dir(dir), REASON_FRAG_PACKET);

	if (is_tcp && ipfrag_has_l4_header(fraginfo)) {
		if (l4_load_tcp_flags(ctx, l4_off, &tcp_flags) < 0)
			return DROP_CT_INVALID_HDR;

		action = ct_tcp_select_action(tcp_flags);

		if (ct_state && dir == CT_SERVICE && tcp_is_syn(tcp_flags))
			ct_state->syn = true;
	} else {
		action = ACTION_UNSPEC;
	}

#ifndef QUIET_CT
	cilium_dbg3(ctx, DBG_CT_LOOKUP4_1, tuple->saddr, tuple->daddr,
		    (bpf_ntohs(tuple->sport) << 16) | bpf_ntohs(tuple->dport));
	cilium_dbg3(ctx, DBG_CT_LOOKUP4_2, (tuple->nexthdr << 8) | tuple->flags,
		    dir, scope);
#endif

	switch (scope) {
	case SCOPE_REVERSE:
	case SCOPE_BIDIR:
		/* Lookup in the reverse direction first: */
<<<<<<< HEAD
		ret = __ct_lookup(map, ctx, tuple, action, dir,
				  ct_entry_types, ct_state, false, is_tcp, tcp_flags, monitor);
=======
		ret = __ct_lookup(map, cluster_id, ctx, tuple, false, action, dir,
				  ct_entry_types, ct_state, is_tcp, tcp_flags,
				  monitor);
>>>>>>> 528277144e (bpf: add the per-cluster CT stats maps)
		if (ret != CT_NEW) {
			if (unlikely(tuple->flags & TUPLE_F_RELATED))
				ret = CT_RELATED;
			else
				ret = CT_REPLY;
			goto out;
		}

		if (scope != SCOPE_BIDIR)
			goto out;

		/* now lookup in forward direction: */
		ipv4_ct_tuple_reverse(tuple);
		fallthrough;
	case SCOPE_FORWARD:
<<<<<<< HEAD
		ret = __ct_lookup(map, ctx, tuple, action, dir,
				  ct_entry_types, ct_state, false, is_tcp, tcp_flags, monitor);
=======
		ret = __ct_lookup(map, cluster_id, ctx, tuple, false, action, dir,
				  ct_entry_types, ct_state, is_tcp, tcp_flags, monitor);
>>>>>>> 528277144e (bpf: add the per-cluster CT stats maps)
	}

out:
	cilium_dbg(ctx, DBG_CT_VERDICT, ret,
		   ct_state ? ct_state->rev_nat_index : 0);
	return ret;
}

/** Lookup a CT entry for a fully populated CT tuple
 * @arg map		CT map
 * @arg cluster_id	Cluster ID of the CT stats maps (CT_STATS_LOCAL for
 *			the global ones), or CT_STATS_SKIP for no accounting
 * @arg tuple		CT tuple (with populated L4 ports)
 * @arg ctx		packet
 * @arg fraginfo	fragment info encoded by ipfrag_encode_ipv4()
 * @arg l4_off		offset to L4 header
 * @arg dir		lookup direction
 * @arg scope		CT scope. For SCOPE_FORWARD, the tuple also needs to
 *			be in forward layout.
 * @arg ct_entry_types	a mask of CT_ENTRY_* values that selects the expected
 *			entry type(s)
 * @arg ct_state	returned CT entry information (or NULL if none required)
 * @arg monitor		monitor feedback for trace aggregation
 *
 * This differs from ct_lookup4(), as here we expect that the CT tuple has its
 * L4 ports populated.
 *
 * Note that certain ICMP types are not supported by this function (see cases
 * where ct_extract_ports4 sets tuple->flags), because it overwrites
 * tuple->flags, but this works well in LB and NAT flows that don't pass these
 * ICMP types to ct_lazy_lookup4.
 */
static __always_inline int
ct_lazy_lookup4(const void *map, __u32 cluster_id, struct ipv4_ct_tuple *tuple,
		const struct __ctx_buff *ctx, fraginfo_t fraginfo, int l4_off,
		enum ct_dir dir, enum ct_scope scope, __u32 ct_entry_types,
		struct ct_state *ct_state, __u32 *monitor)
{
	tuple->flags = ct_lookup_select_tuple_type(dir, scope);

	return __ct_lookup4(map, cluster_id, tuple, ctx, fraginfo, l4_off, dir,
			    scope, ct_entry_types, ct_state, monitor);
}

/* Offset must point to IPv4 header */
static __always_inline int ct_lookup4(const void *map,
				      __u32 cluster_id,
				      struct ipv4_ct_tuple *tuple,
				      const struct __ctx_buff *ctx, const struct iphdr *ip4,
				      int off, enum ct_dir dir, enum ct_scope scope,
				      struct ct_state *ct_state, __u32 *monitor)
{
	fraginfo_t fraginfo;
	int ret;

	fraginfo = ipfrag_encode_ipv4(ip4);

	tuple->flags = ct_lookup_select_tuple_type(dir, scope);

	ret = ct_extract_ports4(ctx, ip4, fraginfo, off, dir, tuple);
	if (ret < 0)
		return ret;

	if (scope == SCOPE_FORWARD)
		__ipv4_ct_tuple_reverse(tuple);

	return __ct_lookup4(map, cluster_id, tuple, ctx, fraginfo, off, dir,
			    scope, CT_ENTRY_ANY, ct_state, monitor);
}

static __always_inline void
ct_create_fill_entry(struct ct_entry *entry, const struct ct_state *state,
		     enum ct_dir dir)
{
	entry->rev_nat_index = state->rev_nat_index;
	entry->src_sec_id = state->src_sec_id;

	if (dir == CT_SERVICE) {
		entry->backend_id = state->backend_id;
	} else if (dir == CT_INGRESS || dir == CT_EGRESS) {
#ifdef USE_LOOPBACK_LB
		entry->lb_loopback = state->loopback;
#endif
		ipv6_addr_copy(&entry->nat_addr, &state->nat_addr);
		entry->nat_port = state->nat_port;
		entry->node_port = state->node_port;
		entry->dsr_internal = state->dsr_internal;
		entry->from_tunnel = state->from_tunnel;
		/* Note if this is a proxy connection so that replies can be redirected
		 * back to the proxy.
		 */
		entry->proxy_redirect = state->proxy_redirect;
		entry->from_l7lb = state->from_l7lb;
	}
}

DEFINE_AUX(struct ct_entry, ct_create6_entry);
DEFINE_AUX(struct ipv6_ct_tuple, ct_create6_tuple);

/* Offset must point to IPv6 */
static __always_inline int ct_create6(const void *map_main,
				      __u32 cluster_id,
				      const void *map_related,
				      const struct ipv6_ct_tuple *tuple,
				      const struct __ctx_buff *ctx, const enum ct_dir dir,
				      const struct ct_state *ct_state, __s8 *ext_err)
{
	/* Create entry in original direction */
	struct ct_entry *entry = AUX(ct_create6_entry);
	bool is_tcp = tuple->nexthdr == IPPROTO_TCP;
	union tcp_flags seen_flags = { .value = 0 };
	int err;

	if (ct_state)
		ct_create_fill_entry(entry, ct_state, dir);

	seen_flags.value |= is_tcp ? TCP_FLAG_SYN : 0;
	ct_update_timeout(entry, is_tcp, dir, seen_flags);

	cilium_dbg3(ctx, DBG_CT_CREATED6, entry->rev_nat_index,
		    entry->src_sec_id, 0);

	if (map_related) {
		/* Create an ICMPv6 entry to relate errors */
		struct ipv6_ct_tuple *icmp_tuple = AUX(ct_create6_tuple);

		*icmp_tuple = (struct ipv6_ct_tuple) {
			.nexthdr = IPPROTO_ICMPV6,
			.sport = 0,
			.dport = 0,
			.flags = tuple->flags | TUPLE_F_RELATED,
		};

		ipv6_addr_copy(&icmp_tuple->daddr, &tuple->daddr);
		ipv6_addr_copy(&icmp_tuple->saddr, &tuple->saddr);

		err = map_update_elem(map_related, icmp_tuple, entry, 0);
		if (unlikely(err < 0))
			goto drop_err;
	}

	if (CONFIG(enable_conntrack_accounting)) {
		entry->packets = 1;
		entry->bytes = ctx_full_len(ctx);
	}

	err = map_update_elem(map_main, tuple, entry, 0);
	if (unlikely(err < 0))
		goto drop_err;

<<<<<<< HEAD
	ct_stats_create(tuple, true, is_tcp, ctx_full_len(ctx), dir);
=======
	ct_stats_create(true, is_tcp, cluster_id, tuple, ctx_full_len(ctx), dir);
>>>>>>> 528277144e (bpf: add the per-cluster CT stats maps)

	return 0;

drop_err:
	if (ext_err)
		*ext_err = (__s8)err;
	return DROP_CT_CREATE_FAILED;
}

DEFINE_AUX(struct ct_entry, ct_create4_entry);
DEFINE_AUX(struct ipv4_ct_tuple, ct_create4_tuple);

static __always_inline int ct_create4(const void *map_main,
				      __u32 cluster_id,
				      const void *map_related,
				      const struct ipv4_ct_tuple *tuple,
				      const struct __ctx_buff *ctx, const enum ct_dir dir,
				      const struct ct_state *ct_state,
				      __s8 *ext_err)
{
	/* Create entry in original direction */
	struct ct_entry *entry = AUX(ct_create4_entry);
	bool is_tcp = tuple->nexthdr == IPPROTO_TCP;
	union tcp_flags seen_flags = { .value = 0 };
	int err;

	if (ct_state)
		ct_create_fill_entry(entry, ct_state, dir);

	seen_flags.value |= is_tcp ? TCP_FLAG_SYN : 0;
	ct_update_timeout(entry, is_tcp, dir, seen_flags);

	cilium_dbg3(ctx, DBG_CT_CREATED4, entry->rev_nat_index,
		    entry->src_sec_id, 0);

	if (map_related) {
		/* Create an ICMP entry to relate errors */
		struct ipv4_ct_tuple *icmp_tuple = AUX(ct_create4_tuple);

		*icmp_tuple = (struct ipv4_ct_tuple) {
			.daddr = tuple->daddr,
			.saddr = tuple->saddr,
			.nexthdr = IPPROTO_ICMP,
			.sport = 0,
			.dport = 0,
			.flags = tuple->flags | TUPLE_F_RELATED,
		};

		err = map_update_elem(map_related, icmp_tuple, entry, 0);
		if (unlikely(err < 0))
			goto drop_err;
	}

	if (CONFIG(enable_conntrack_accounting)) {
		entry->packets = 1;
		entry->bytes = ctx_full_len(ctx);
	}

	/* Previous map update succeeded, we could delete it in case
	 * the below throws an error, but we might as well just let
	 * it time out.
	 */
	err = map_update_elem(map_main, tuple, entry, 0);
	if (unlikely(err < 0))
		goto drop_err;

<<<<<<< HEAD
	ct_stats_create(tuple, false, is_tcp, ctx_full_len(ctx), dir);
=======
	ct_stats_create(false, is_tcp, cluster_id, tuple, ctx_full_len(ctx), dir);
>>>>>>> 528277144e (bpf: add the per-cluster CT stats maps)

	return 0;

drop_err:
	if (ext_err)
		*ext_err = (__s8)err;
	return DROP_CT_CREATE_FAILED;
}

#ifdef USE_LOOPBACK_LB
static __always_inline bool
ct_has_loopback_egress_entry4(const void *map, struct ipv4_ct_tuple *tuple)
{
	__u8 flags = tuple->flags;
	const struct ct_entry *entry;

	tuple->flags = TUPLE_F_OUT;
	entry = map_lookup_elem(map, tuple);
	tuple->flags = flags;

	return entry && entry->lb_loopback;
}

static __always_inline bool
ct_has_loopback_egress_entry6(const void *map, struct ipv6_ct_tuple *tuple)
{
	__u8 flags = tuple->flags;
	const struct ct_entry *entry;

	tuple->flags = TUPLE_F_OUT;
	entry = map_lookup_elem(map, tuple);
	tuple->flags = flags;

	return entry && entry->lb_loopback;
}
#endif

static __always_inline bool
ct_has_egress_entry4(const void *map, struct ipv4_ct_tuple *tuple)
{
	__u8 flags = tuple->flags;
	const struct ct_entry *entry;

	tuple->flags = TUPLE_F_OUT;
	entry = map_lookup_elem(map, tuple);
	tuple->flags = flags;

	return entry;
}

static __always_inline bool
ct_has_egress_entry6(const void *map, struct ipv6_ct_tuple *tuple)
{
	__u8 flags = tuple->flags;
	const struct ct_entry *entry;

	tuple->flags = TUPLE_F_OUT;
	entry = map_lookup_elem(map, tuple);
	tuple->flags = flags;

	return entry;
}

/* Entries redirected to the L7 proxy do not count. */
static __always_inline bool
ct_has_live_ingress_entry4(const void *map, struct ipv4_ct_tuple *tuple)
{
	__u8 flags = tuple->flags;
	const struct ct_entry *entry;

	tuple->flags = TUPLE_F_IN;
	entry = map_lookup_elem(map, tuple);
	tuple->flags = flags;

	return entry && ct_entry_alive(entry) && !entry->proxy_redirect;
}

static __always_inline bool
ct_has_live_ingress_entry6(const void *map, struct ipv6_ct_tuple *tuple)
{
	__u8 flags = tuple->flags;
	const struct ct_entry *entry;

	tuple->flags = TUPLE_F_IN;
	entry = map_lookup_elem(map, tuple);
	tuple->flags = flags;

	return entry && ct_entry_alive(entry) && !entry->proxy_redirect;
}

static __always_inline bool
__ct_has_nodeport_egress_entry(const struct ct_entry *entry,
			       __u16 *rev_nat_index, bool check_dsr)
{
	/* A fully-closed egress entry belongs to a terminated connection.
	 * When the same CT_EGRESS tuple is reused by a new, non-service
	 * flow(eg. a direct client-to-backend connection), driving reverse
	 * NAT from the stale entry would incorrectly rewrite the new flow's
	 * replies to the old service/hostPort frontend and break the
	 * connection. Skip processing nodeport egress CT entry corresponding
	 * to a closed connection.
	 */
	if (!ct_entry_alive(entry))
		return false;

	if (entry->node_port) {
		if (rev_nat_index)
			*rev_nat_index = entry->rev_nat_index;
		return true;
	}

	return check_dsr && entry->dsr_internal;
}

static __always_inline const struct ct_entry *
ct_get_nodeport_egress_entry4(const void *map,
			      struct ipv4_ct_tuple *ingress_tuple)
{
	__u8 prev_flags = ingress_tuple->flags;
	const struct ct_entry *entry;

	ingress_tuple->flags = TUPLE_F_OUT;
	entry = map_lookup_elem(map, ingress_tuple);
	ingress_tuple->flags = prev_flags;

	return entry;
}

/* The function tries to determine whether the flow identified by the given
 * CT_INGRESS tuple belongs to a NodePort traffic (i.e., outside client => N/S
 * LB => local backend).
 *
 * When the client send the NodePort request, the NodePort BPF
 * (nodeport_lb{4,6}()) creates the CT_EGRESS entry for the
 * (saddr=client,daddr=backend) tuple. So, to derive whether the reply packet
 * backend => client belongs to the LB flow we can query the CT_EGRESS entry.
 */
static __always_inline bool
ct_has_nodeport_egress_entry4(const void *map,
			      struct ipv4_ct_tuple *ingress_tuple,
			      __u16 *rev_nat_index, bool check_dsr)
{
	const struct ct_entry *entry;

	entry = ct_get_nodeport_egress_entry4(map, ingress_tuple);
	if (!entry)
		return false;

	return __ct_has_nodeport_egress_entry(entry, rev_nat_index, check_dsr);
}

static __always_inline bool
ct_has_dsr_egress_entry4(const void *map, struct ipv4_ct_tuple *ingress_tuple)
{
	__u8 prev_flags = ingress_tuple->flags;
	const struct ct_entry *entry;

	ingress_tuple->flags = TUPLE_F_OUT;
	entry = map_lookup_elem(map, ingress_tuple);
	ingress_tuple->flags = prev_flags;

	if (entry)
		return entry->dsr_internal;

	return 0;
}

static __always_inline const struct ct_entry *
ct_get_nodeport_egress_entry6(const void *map,
			      struct ipv6_ct_tuple *ingress_tuple)
{
	__u8 prev_flags = ingress_tuple->flags;
	const struct ct_entry *entry;

	ingress_tuple->flags = TUPLE_F_OUT;
	entry = map_lookup_elem(map, ingress_tuple);
	ingress_tuple->flags = prev_flags;

	return entry;
}

static __always_inline bool
ct_has_nodeport_egress_entry6(const void *map,
			      struct ipv6_ct_tuple *ingress_tuple,
			      __u16 *rev_nat_index, bool check_dsr)
{
	const struct ct_entry *entry;

	entry = ct_get_nodeport_egress_entry6(map, ingress_tuple);
	if (!entry)
		return false;

	return __ct_has_nodeport_egress_entry(entry, rev_nat_index, check_dsr);
}

static __always_inline bool
ct_has_dsr_egress_entry6(const void *map, struct ipv6_ct_tuple *ingress_tuple)
{
	__u8 prev_flags = ingress_tuple->flags;
	const struct ct_entry *entry;

	ingress_tuple->flags = TUPLE_F_OUT;
	entry = map_lookup_elem(map, ingress_tuple);
	ingress_tuple->flags = prev_flags;

	if (entry)
		return entry->dsr_internal;

	return 0;
}

static __always_inline void
ct_update_svc_entry(const void *map, const void *tuple,
		    __u32 backend_id, __u16 rev_nat_index)
{
	struct ct_entry *entry;

	entry = map_lookup_elem(map, tuple);
	if (!entry)
		return;

	entry->backend_id = backend_id;
	entry->rev_nat_index = rev_nat_index;
}

static __always_inline void
ct_update_dsr(const void *map, const void *tuple, const bool dsr)
{
	struct ct_entry *entry;

	entry = map_lookup_elem(map, tuple);
	if (!entry)
		return;

	entry->dsr_internal = dsr;
}

static __always_inline void
ct_update_need_dsr_info(const void *map, const void *tuple, const bool need_dsr_info)
{
	struct ct_entry *entry;

	entry = map_lookup_elem(map, tuple);
	if (!entry)
		return;

	entry->need_dsr_info = need_dsr_info;
}
