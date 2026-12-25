/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/* Copyright Authors of Cilium */

#pragma once

#include "auxvars.h"
#include "drop.h"
#include "edt.h"
#include "encap.h"
#include "eps.h"
#include "fib.h"
#include "identity.h"
#include "l3.h"
#include "lb.h"
#include "nat.h"
#include "nat_46x64.h"
#include "overloadable.h"
#include "tailcall.h"
#include "trace.h"

/* nodeport.h defines these after it includes this header. */
static __always_inline int
nodeport_add_tunnel_encap(struct __ctx_buff *ctx, __u32 src_ip, __be16 src_port,
			  const struct remote_endpoint_info *info,
			  __u32 src_sec_identity,
			  enum trace_reason ct_reason, __u32 monitor,
			  int *ifindex, __be16 proto);
static __always_inline
int nodeport_rev_dnat_ingress_ipv6(struct __ctx_buff *ctx,
				   struct trace_ctx *trace, __s8 *ext_err);
static __always_inline int
nodeport_rev_dnat_ipv4(struct __ctx_buff *ctx, struct trace_ctx *trace,
		       __s8 *ext_err);

DEFINE_AUX(struct bpf_fib_lookup_padded, nodeport_fib_params);

/* Evaluate the input values for detecting compilation errors.
 * Just blindly substituting this macro with the CTX_ACT_OK
 * kills the C compile-time check against the input values
 * (e.g. it can pass type mismatching, it can pass undefined
 * variables, etc.). This whole block is evaluated to CTX_ACT_OK.
 */
#define nodeport_nat_egress_ipv4_hook(ctx, ip4, info, tuple, l4_off, ext_err) \
({ \
	struct __ctx_buff *_ctx __maybe_unused = ctx; \
	struct iphdr *_ip4 __maybe_unused = ip4; \
	__u32 _info __maybe_unused = info; \
	struct ipv4_ct_tuple *_tuple __maybe_unused = tuple; \
	int _l4_off __maybe_unused = l4_off; \
	__s8 *_ext_err __maybe_unused = ext_err; \
	CTX_ACT_OK; \
})

static __always_inline __maybe_unused
void select_nat_port_range_ipv6(struct ipv6_nat_target *target)
{
	if (CONFIG(nodeport_port_max_nat_ext) &&
	    (get_prandom_u32() & 0x1)) {
		target->min_port = CONFIG(nodeport_port_min_nat_ext);
		target->max_port = CONFIG(nodeport_port_max_nat_ext);
	} else {
		target->min_port = NODEPORT_PORT_MIN_NAT;
		target->max_port = NODEPORT_PORT_MAX_NAT;
	}
}

#ifndef SKIP_NODEPORT_PROGS
__declare_tail(CILIUM_CALL_IPV6_NODEPORT_NAT_INGRESS)
static __always_inline
int tail_nodeport_nat_ingress_ipv6(struct __ctx_buff *ctx)
{
	struct ipv6_nat_target target = {
		.min_port = NODEPORT_PORT_MIN_NAT,
		.max_port = NODEPORT_PORT_MAX_NAT,
	};
	struct trace_ctx trace = {
		.reason = TRACE_REASON_CT_REPLY,
		.monitor = TRACE_PAYLOAD_LEN,
	};
	__u32 src_id = ctx_load_meta(ctx, CB_SRC_LABEL);
	__s8 ext_err = 0;
	int ret;

	ret = snat_v6_rev_nat(ctx, &target, &trace);
	if (CONFIG(nodeport_port_max_nat_ext) && ret == NAT_PUNT_TO_STACK) {
		swap_nat_port_range_ipv6(&target);
		ret = snat_v6_rev_nat(ctx, &target, &trace);
	}
	if (IS_ERR(ret)) {
		if (ret == NAT_PUNT_TO_STACK ||
		    /* DROP_NAT_NO_MAPPING is unwanted behavior in a
		     * rev-SNAT context. Let's continue to passing it
		     * up to the host and revisiting this later if
		     * needed.
		     */
		    ret == DROP_NAT_NO_MAPPING) {
			/* In case of no mapping, recircle back to
			 * main path. SNAT is very expensive in terms
			 * of instructions and
			 * complexity. Consequently, this is done
			 * inside a tail call here (because we don't
			 * have BPF to BPF calls).
			 */
			goto recircle;
		}
		goto drop_err;
	}

	ctx_snat_done_set(ctx);

	if (!CONFIG(dsr_cfg).enable || CONFIG(dsr_cfg).enable_by_user ||
	    (ENABLE_EGRESS_GATEWAY_COMMON &&
	     (is_defined(IS_BPF_XDP) || is_defined(IS_BPF_HOST)))) {
		if ((CONFIG(enable_host_firewall) && is_defined(IS_BPF_HOST)) ||
		    is_defined(IS_BPF_XDP))
			ret = tail_call_internal(ctx, CILIUM_CALL_IPV6_NODEPORT_REVNAT_INGRESS,
						 &ext_err);
		else
			ret = nodeport_rev_dnat_ingress_ipv6(ctx, &trace, &ext_err);

		if (IS_ERR(ret))
			goto drop_err;

		if (ret == CTX_ACT_OK)
			goto recircle;

		edt_set_aggregate(ctx, 0);
		return ret;
	}

recircle:
	ctx_skip_nodeport_set(ctx);
	ret = tail_call_internal(ctx, CILIUM_CALL_IPV6_FROM_NETDEV, &ext_err);

drop_err:
	return send_drop_notify_error_ext(ctx, src_id, ret, ext_err, METRIC_INGRESS);
}
#endif /* !SKIP_NODEPORT_PROGS */

#ifndef SKIP_NODEPORT_PROGS
__declare_tail(CILIUM_CALL_IPV6_NODEPORT_NAT_EGRESS)
static __always_inline
int tail_nodeport_nat_egress_ipv6(struct __ctx_buff *ctx)
{
	const bool nat_46x64 = nat46x64_cb_xlate(ctx);
	struct bpf_fib_lookup_padded *fib_params = AUX(nodeport_fib_params);
	struct ipv6_nat_target target = {
		.addr = CONFIG(ipv6_direct_routing),
	};
	struct ipv6_ct_tuple tuple __align_stack_8 = {};
	struct trace_ctx trace = {
		.reason = (enum trace_reason)CT_NEW,
		.monitor = TRACE_PAYLOAD_LEN,
	};
	struct ipv6_nat_entry *state = NULL;
	int ret, l4_off, oif = 0;
	fraginfo_t fraginfo = 0;
	void *data, *data_end;
	struct ipv6hdr *ip6;
	__s8 ext_err = 0;
	const struct remote_endpoint_info *info = NULL;
	union v6addr *dst;

	if (nat_46x64)
		build_v4_in_v6(&target.addr, CONFIG(ipv4_direct_routing).be32);

	select_nat_port_range_ipv6(&target);

	if (!revalidate_data(ctx, &data, &data_end, &ip6)) {
		ret = DROP_INVALID;
		goto drop_err;
	}

	tuple.nexthdr = ip6->nexthdr;
	ret = ipv6_hdrlen_with_fraginfo(ctx, &tuple.nexthdr, &fraginfo);
	if (ret < 0)
		return ret;

	l4_off = ETH_HLEN + ret;

	if (CONFIG(enable_tunnel_mode)) {
		dst = (union v6addr *)&ip6->daddr;
		info = lookup_ip6_remote_endpoint(dst, 0);
		if (info && info->flag_has_tunnel_ep && !info->flag_skip_tunnel) {
			target.addr = CONFIG(router_ipv6);
			/* skip over the source SNAT lookup if we know we'll be using
			 * the GATEWAY as source
			 */
			goto skip_source_lookup;
		}
	}

	/* If the kernel supports source IP resolution, use this to
	 * dynamically set the SNAT target address.
	 *
	 * Additionally, if we entered here as nat_46x64 ip6->daddr is a
	 * IPv4 mapped IPv6 address and fib lookup for this likely will not
	 * succeed.
	 */
	if (CONFIG(enable_nodeport_source_lookup) && !nat_46x64)
		/* no-op if failure, no need for capturing results */
		fib_lookup_src_v6(ctx, (struct in6_addr *)&target.addr,
				  &ip6->daddr);

skip_source_lookup:
	ret = lb6_extract_tuple(ctx, ip6, fraginfo, l4_off, &tuple);
	if (IS_ERR(ret))
		goto drop_err;

	ipv6_ct_tuple_swap_ports(&tuple);
	tuple.flags = TUPLE_F_OUT;

	ret = ipv6_l3(ctx, ETH_HLEN, NULL, NULL, METRIC_EGRESS);
	if (unlikely(ret != CTX_ACT_OK))
		goto drop_err;

	ret = __snat_v6_nat(ctx, &tuple, state, fraginfo, l4_off, true,
			    &target, TCP_SPORT_OFF, 0, &trace, &ext_err);
	if (CONFIG(nodeport_port_max_nat_ext) &&
	    ret == DROP_NAT_NO_MAPPING) {
		swap_nat_port_range_ipv6(&target);
		ret = __snat_v6_nat(ctx, &tuple, state, fraginfo, l4_off, true,
				    &target, TCP_SPORT_OFF, 0, &trace, &ext_err);
	}
	if (IS_ERR(ret))
		goto drop_err;

	ctx_snat_done_set(ctx);

	if (CONFIG(enable_tunnel_mode) &&
	    info && info->flag_has_tunnel_ep && !info->flag_skip_tunnel) {
		__be16 src_port;

		src_port = tunnel_gen_src_port_v6(&tuple);

		ret = nodeport_add_tunnel_encap(ctx,
						CONFIG(ipv4_direct_routing).be32,
						src_port,
						info,
						world_ipv6_id(),
						trace.reason,
						trace.monitor,
						&oif,
						bpf_htons(ETH_P_IPV6));
		if (IS_ERR(ret))
			goto drop_err;

		if (ret == CTX_ACT_REDIRECT && oif)
			return ctx_redirect(ctx, oif, 0);

		goto fib_ipv4;
	}

	if (!revalidate_data(ctx, &data, &data_end, &ip6)) {
		ret = DROP_INVALID;
		goto drop_err;
	}
	if (nat_46x64) {
		struct iphdr *ip4;

		ret = lb6_to_lb4(ctx, ip6);
		if (ret < 0)
			goto drop_err;

fib_ipv4:
		if (!revalidate_data(ctx, &data, &data_end, &ip4)) {
			ret = DROP_INVALID;
			goto drop_err;
		}
		fib_params->l.ipv4_src = ip4->saddr;
		fib_params->l.ipv4_dst = ip4->daddr;
		fib_params->l.family = AF_INET;
		ret = fib_set_l4_v4(ctx, ETH_HLEN, ip4, fib_params);
		if (ret < 0)
			goto drop_err;
	} else {
		ipv6_addr_copy((union v6addr *)&fib_params->l.ipv6_src,
			       (union v6addr *)&ip6->saddr);
		ipv6_addr_copy((union v6addr *)&fib_params->l.ipv6_dst,
			       (union v6addr *)&ip6->daddr);
		fib_params->l.flowinfo = ipv6_flowinfo(ip6);
		ret = fib_set_l4_v6(ctx, ETH_HLEN, ip6, fib_params);
		if (ret < 0)
			goto drop_err;
		fib_params->l.family = AF_INET6;
	}

	fib_params->l.ifindex = ctx_get_ifindex(ctx);
	ret = fib_redirect(ctx, true, fib_params, false, &ext_err, &oif);
	if (fib_ok(ret))
		return ret;
drop_err:
	return send_drop_notify_error_ext(ctx, UNKNOWN_ID, ret, ext_err,
					  METRIC_EGRESS);
}
#endif /* !SKIP_NODEPORT_PROGS */

static __always_inline __maybe_unused
void select_nat_port_range_ipv4(struct ipv4_nat_target *target)
{
	if (CONFIG(nodeport_port_max_nat_ext) &&
	    (get_prandom_u32() & 0x1)) {
		target->min_port = CONFIG(nodeport_port_min_nat_ext);
		target->max_port = CONFIG(nodeport_port_max_nat_ext);
	} else {
		target->min_port = NODEPORT_PORT_MIN_NAT;
		target->max_port = NODEPORT_PORT_MAX_NAT;
	}
}

#ifndef SKIP_NODEPORT_PROGS
__declare_tail(CILIUM_CALL_IPV4_NODEPORT_NAT_INGRESS)
static __always_inline
int tail_nodeport_nat_ingress_ipv4(struct __ctx_buff *ctx)
{
	struct ipv4_nat_target target = {
		.min_port = NODEPORT_PORT_MIN_NAT,
		.max_port = NODEPORT_PORT_MAX_NAT,
	};
	struct trace_ctx trace = {
		.reason = TRACE_REASON_UNKNOWN,
		.monitor = TRACE_PAYLOAD_LEN,
	};
	__u32 src_id = ctx_load_meta(ctx, CB_SRC_LABEL);
	__s8 ext_err = 0;
	int ret;

	ret = snat_v4_rev_nat(ctx, &target, &trace);
	if (CONFIG(nodeport_port_max_nat_ext) && ret == NAT_PUNT_TO_STACK) {
		swap_nat_port_range_ipv4(&target);
		ret = snat_v4_rev_nat(ctx, &target, &trace);
	}
	if (IS_ERR(ret)) {
		if (ret == NAT_PUNT_TO_STACK ||
		    /* DROP_NAT_NO_MAPPING is unwanted behavior in a
		     * rev-SNAT context. Let's continue to passing it up
		     * to the host and revisiting this later if
		     * needed.
		     */
		    ret == DROP_NAT_NO_MAPPING) {
			/* In case of no mapping, recircle back to
			 * main path. SNAT is very expensive in terms
			 * of instructions and
			 * complexity. Consequently, this is done
			 * inside a tail call here (because we don't
			 * have BPF to BPF calls).
			 */
			goto recircle;
		}
		goto drop_err;
	}

	ctx_snat_done_set(ctx);

	/* At this point we know that a reverse SNAT mapping exists.
	 * Otherwise, we would have tail-called back to
	 * CALL_IPV4_FROM_NETDEV in the code above.
	 */
	if (!CONFIG(dsr_cfg).enable || CONFIG(dsr_cfg).enable_by_user ||
	    (ENABLE_EGRESS_GATEWAY_COMMON &&
	     (is_defined(IS_BPF_XDP) || is_defined(IS_BPF_HOST)))) {
		/* If we're not in full DSR mode, reply traffic from remote backends
		 * might pass back through the LB node and requires revDNAT.
		 *
		 * Also let nodeport_rev_dnat_ipv4() redirect EgressGW
		 * reply traffic into tunnel (see there for details).
		 */
		if ((CONFIG(enable_host_firewall) && is_defined(IS_BPF_HOST)) ||
		    is_defined(IS_BPF_XDP))
			ret = tail_call_internal(ctx, CILIUM_CALL_IPV4_NODEPORT_REVNAT, &ext_err);
		else
			ret = nodeport_rev_dnat_ipv4(ctx, &trace, &ext_err);

		if (IS_ERR(ret))
			goto drop_err;

		/* No redirect needed: */
		if (ret == CTX_ACT_OK)
			goto recircle;

		/* Redirected to egress interface: */
		edt_set_aggregate(ctx, 0);
		return ret;
	}

recircle:
	ctx_skip_nodeport_set(ctx);
	ret = tail_call_internal(ctx, CILIUM_CALL_IPV4_FROM_NETDEV, &ext_err);

drop_err:
	return send_drop_notify_error_ext(ctx, src_id, ret, ext_err,
					  METRIC_INGRESS);
}
#endif /* !SKIP_NODEPORT_PROGS */

#ifndef SKIP_NODEPORT_PROGS
__declare_tail(CILIUM_CALL_IPV4_NODEPORT_NAT_EGRESS)
static __always_inline
int tail_nodeport_nat_egress_ipv4(struct __ctx_buff *ctx)
{
	struct bpf_fib_lookup_padded *fib_params = AUX(nodeport_fib_params);
	struct ipv4_nat_target target = {
		.addr = CONFIG(ipv4_direct_routing).be32,
	};
	struct ipv4_ct_tuple tuple = {};
	struct trace_ctx trace = {
		.reason = (enum trace_reason)CT_NEW,
		.monitor = TRACE_PAYLOAD_LEN,
	};
	struct ipv4_nat_entry *state = NULL;
	int ret, l4_off, oif = 0;
	void *data, *data_end;
	struct iphdr *ip4;
	fraginfo_t fraginfo;
	__s8 ext_err = 0;
	__u32 dst_sec_identity __maybe_unused = 0;
	__u32 src_sec_identity = ctx_load_meta(ctx, CB_SRC_LABEL);
	__u8 cluster_id __maybe_unused = (__u8)ctx_load_meta(ctx, CB_CLUSTER_ID_EGRESS);
	const struct remote_endpoint_info *info = NULL;
	__be32 tunnel_endpoint = 0;

	select_nat_port_range_ipv4(&target);

	if (!revalidate_data(ctx, &data, &data_end, &ip4)) {
		ret = DROP_INVALID;
		goto drop_err;
	}

	fraginfo = ipfrag_encode_ipv4(ip4);
	l4_off = ETH_HLEN + ipv4_hdrlen(ip4);

	if (CONFIG(enable_tunnel_mode)) {
		info = lookup_ip4_remote_endpoint(ip4->daddr, cluster_id);
		if (info && info->flag_has_tunnel_ep && !info->flag_skip_tunnel) {
			tunnel_endpoint = info->tunnel_endpoint.ip4.be32;
			dst_sec_identity = info->sec_identity;

			target.addr = CONFIG(router_ipv4).be32;
			if (ENABLE_CLUSTER_AWARE_ADDRESSING && ENABLE_INTER_CLUSTER_SNAT &&
			    cluster_id && cluster_id != CONFIG(cluster_id))
				target.addr = CONFIG(ipv4_inter_cluster_snat).be32;
			/* skip over the source SNAT lookup if we know we'll be using
			 * the GATEWAY as source
			 */
			goto skip_source_lookup;
		}
	}

	/* If the kernel supports source IP resolution, use this to
	 * dynamically set the SNAT target address.
	 */
	if (CONFIG(enable_nodeport_source_lookup))
		/* no-op if failure, no need for capturing results */
		fib_lookup_src_v4(ctx, &target.addr, ip4->daddr);

skip_source_lookup:
	ret = lb4_extract_tuple(ctx, ip4, fraginfo, l4_off, &tuple);
	if (IS_ERR(ret))
		goto drop_err;

	/* Extracted ports are in flipped order, but SNAT wants them to
	 * match the packet header:
	 */
	ipv4_ct_tuple_swap_ports(&tuple);
	tuple.flags = TUPLE_F_OUT;

	ret = nodeport_nat_egress_ipv4_hook(ctx, ip4, dst_sec_identity, &tuple, l4_off, &ext_err);
	if (ret != CTX_ACT_OK)
		return ret;

	ret = ipv4_l3(ctx, ETH_HLEN, NULL, NULL, ip4);
	if (unlikely(ret != CTX_ACT_OK))
		goto drop_err;

	ret = __snat_v4_nat(ctx, &tuple, state, fraginfo, l4_off, true,
			    &target, TCP_SPORT_OFF, 0, &trace, &ext_err);
	if (CONFIG(nodeport_port_max_nat_ext) &&
	    ret == DROP_NAT_NO_MAPPING) {
		swap_nat_port_range_ipv4(&target);
		ret = __snat_v4_nat(ctx, &tuple, state, fraginfo, l4_off, true,
				    &target, TCP_SPORT_OFF, 0, &trace, &ext_err);
	}
	if (IS_ERR(ret))
		goto drop_err;

	/* This is also needed for from-overlay, to avoid a second SNAT by
	 * to-overlay or to-netdev.
	 */
	ctx_snat_done_set(ctx);

	if (CONFIG(enable_tunnel_mode) && info && tunnel_endpoint) {
		__be16 src_port;

		src_port = tunnel_gen_src_port_v4(&tuple);

		/* The request came from outside, so we need to
		 * set the security id in the tunnel header to WORLD_ID.
		 * Otherwise, the remote node will assume, that the
		 * request originated from a cluster node which will
		 * bypass any netpol which disallows LB requests from
		 * outside.
		 */
		ret = nodeport_add_tunnel_encap(ctx,
						CONFIG(ipv4_direct_routing).be32,
						src_port,
						info,
						src_sec_identity,
						trace.reason,
						trace.monitor,
						&oif,
						bpf_htons(ETH_P_IP));
		if (IS_ERR(ret))
			goto drop_err;

		if (ret == CTX_ACT_REDIRECT && oif)
			return ctx_redirect(ctx, oif, 0);
	}

	if (!revalidate_data(ctx, &data, &data_end, &ip4)) {
		ret = DROP_INVALID;
		goto drop_err;
	}

	fib_params->l.family = AF_INET;
	fib_params->l.ifindex = ctx_get_ifindex(ctx);
	fib_params->l.ipv4_src = ip4->saddr;
	fib_params->l.ipv4_dst = ip4->daddr;
	/* Populate L4 flow fields for ECMP multipath hashing. Use
	 * post-SNAT addresses and ports for consistent hashing with
	 * the return path.
	 */
	ret = fib_set_l4_v4(ctx, ETH_HLEN, ip4, fib_params);
	if (ret < 0)
		goto drop_err;

	ret = fib_redirect(ctx, true, fib_params, false, &ext_err, &oif);
	if (fib_ok(ret))
		return ret;
drop_err:
	return send_drop_notify_error_ext(ctx, UNKNOWN_ID, ret, ext_err,
					  METRIC_EGRESS);
}
#endif /* !SKIP_NODEPORT_PROGS */
