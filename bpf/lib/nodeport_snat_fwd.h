/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/* Copyright Authors of Cilium */

#pragma once

#include "auxvars.h"
#include "drop.h"
#include "nodeport.h"
#include "nodeport_snat.h"

#if defined(IS_BPF_OVERLAY)
#define NODEPORT_OBS_POINT_EGRESS      TRACE_TO_OVERLAY
#elif defined(IS_BPF_WIREGUARD)
#define NODEPORT_OBS_POINT_EGRESS      TRACE_TO_CRYPTO
#elif defined(IS_BPF_HOST)
#define NODEPORT_OBS_POINT_EGRESS      TRACE_TO_NETWORK
#else
#error "nodeport_egress.h only supports inclusion from bpf_host, bpf_overlay, or bpf_wireguard"
#endif

static __always_inline bool
nodeport_has_nat_conflict_ipv6(const struct __ctx_buff *ctx __maybe_unused,
			       const struct ipv6hdr *ip6 __maybe_unused,
			       struct ipv6_nat_target *target __maybe_unused)
{
	union v6addr router_ip = CONFIG(router_ipv6);

	if (CONFIG(enable_tunnel_mode) && is_defined(IS_BPF_OVERLAY) &&
	    ipv6_addr_equals((union v6addr *)&ip6->saddr, &router_ip)) {
		ipv6_addr_copy(&target->addr, &router_ip);
		target->needs_ct = true;

		return true;
	}

#if defined(IS_BPF_HOST)
	__u32 magic = ctx->mark & MARK_MAGIC_HOST_MASK;
	const struct endpoint_info *ep = __lookup_ip6_endpoint((union v6addr *)&ip6->saddr);
	/* Detect if this is traffic generated from a local process or a
	 * pod with host networking, including egress proxy traffic.
	 *
	 * If it is we want to either reserve the port to avoid conflicting
	 * with pod egress NAT translation or translate if the source port is
	 * already reserved.
	 */
	if (magic == MARK_MAGIC_HOST || (ep && (ep->flags & ENDPOINT_F_HOST))) {
		ipv6_addr_copy(&target->addr, (union v6addr *)&ip6->saddr);
		target->needs_ct = true;
		return true;
	}
#endif

	return false;
}

static __always_inline int nodeport_snat_fwd_ipv6(struct __ctx_buff *ctx,
						  union v6addr *saddr,
						  __s8 *ext_err, struct snat_v6_args *args)
{
	int hdrlen, l4_off, ret = NAT_PUNT_TO_STACK;
	fraginfo_t fraginfo = 0;
	void *data, *data_end;
	struct ipv6hdr *ip6;

	select_nat_port_range_ipv6(&args->target);

	if (!revalidate_data(ctx, &data, &data_end, &ip6))
		return DROP_INVALID;

	args->tuple.nexthdr = ip6->nexthdr;
	hdrlen = ipv6_hdrlen_with_fraginfo(ctx, &args->tuple.nexthdr, &fraginfo);
	if (hdrlen < 0)
		return hdrlen;

	snat_v6_init_tuple(ip6, NAT_DIR_EGRESS, &args->tuple);
	l4_off = ETH_HLEN + hdrlen;

	if (lb_is_svc_proto(args->tuple.nexthdr) &&
	    nodeport_has_nat_conflict_ipv6(ctx, ip6, &args->target))
		goto apply_snat;

	if (is_defined(IS_BPF_HOST) && CONFIG(enable_masquerade_ipv6))
		ret = snat_v6_needs_masquerade(ctx, fraginfo, l4_off);
	if (IS_ERR(ret))
		goto out;

	if (ENABLE_EGRESS_GATEWAY_COMMON && is_defined(IS_BPF_HOST) &&
	    args->target.egress_gateway) {
		if (ctx_egw_done(ctx))
			goto apply_snat;

		/* Stay on the desired egress interface: */
		if (args->target.ifindex && args->target.ifindex == CONFIG(interface_ifindex))
			goto apply_snat;

		/* Send packet to the correct egress interface, and SNAT it there. */
		ret = egress_gw_fib_lookup_and_redirect_v6(ctx, &args->target.addr,
							   &args->tuple.daddr, args->target.ifindex,
							   args->target.tbid, ext_err);
		if (ret != CTX_ACT_OK)
			return ret;
	}

apply_snat:
	ipv6_addr_copy(saddr, &args->tuple.saddr);
	ret = snat_v6_nat(ctx, fraginfo, l4_off, ext_err);
	if (CONFIG(nodeport_port_max_nat_ext) &&
	    ret == DROP_NAT_NO_MAPPING) {
		swap_nat_port_range_ipv6(&args->target);
		ret = snat_v6_nat(ctx, fraginfo, l4_off, ext_err);
	}
	if (IS_ERR(ret))
		goto out;

	/* See the equivalent v4 path for comment */
	if (is_defined(IS_BPF_HOST))
		ctx_snat_done_set(ctx);

out:
	if (ret == NAT_PUNT_TO_STACK)
		ret = CTX_ACT_OK;

	return ret;
}

DEFINE_AUX(union v6addr, snat_fwd_saddr);

#ifndef SKIP_NODEPORT_PROGS
__declare_tail(CILIUM_CALL_IPV6_NODEPORT_SNAT_FWD)
int tail_handle_snat_fwd_ipv6(struct __ctx_buff *ctx)
{
	__u32 src_id = ctx_load_and_clear_meta(ctx, CB_SRC_LABEL);
	union v6addr *saddr = AUX(snat_fwd_saddr);
	int ret;
	__s8 ext_err = 0;
	struct snat_v6_args *args = AUX(snat_v6_args);

	args->trace = (struct trace_ctx){
		.reason = TRACE_REASON_UNKNOWN,
		.monitor = 0,
	};

	ret = nodeport_snat_fwd_ipv6(ctx, saddr, &ext_err, args);
	if (IS_ERR(ret))
		return send_drop_notify_error_ext(ctx, src_id, ret, ext_err, METRIC_EGRESS);

	/* Don't emit a trace event if the packet has been redirected to another
	 * interface.
	 * This can happen for egress gateway traffic that needs to egress from
	 * the interface to which the egress IP is assigned to.
	 */
	if (ret == CTX_ACT_OK)
		send_trace_notify6(ctx, NODEPORT_OBS_POINT_EGRESS, src_id, UNKNOWN_ID,
				   saddr, TRACE_EP_ID_UNKNOWN, CONFIG(interface_ifindex),
				   args->trace.reason, args->trace.monitor);

	return ret;
}
#endif /* !SKIP_NODEPORT_PROGS */

static __always_inline bool
nodeport_has_nat_conflict_ipv4(const struct __ctx_buff *ctx __maybe_unused,
			       const struct iphdr *ip4 __maybe_unused,
			       struct ipv4_nat_target *target __maybe_unused)
{
	if (CONFIG(enable_tunnel_mode) && is_defined(IS_BPF_OVERLAY) &&
	    ip4->saddr == CONFIG(router_ipv4).be32) {
		target->addr = ip4->saddr;
		target->needs_ct = true;

		return true;
	}

#if defined(IS_BPF_HOST)
	__u32 magic = ctx->mark & MARK_MAGIC_HOST_MASK;
	const struct endpoint_info *ep = __lookup_ip4_endpoint(ip4->saddr);
	/* Detect if this is traffic generated from a local process or a
	 * pod with host networking, including egress proxy traffic.
	 *
	 * If it is we want to either reserve the port to avoid conflicting
	 * with pod egress NAT translation or translate if the source port is
	 * already reserved.
	 */
	if (magic == MARK_MAGIC_HOST || (ep && (ep->flags & ENDPOINT_F_HOST))) {
		target->addr = ip4->saddr;
		target->needs_ct = true;
		return true;
	}
#endif

	return false;
}

static __always_inline int nodeport_snat_fwd_ipv4(struct __ctx_buff *ctx,
						  __u32 cluster_id,
						  __be32 *saddr,
						  struct trace_ctx *trace,
						  __s8 *ext_err)
{
	struct snat_v4_args *args;
	void *data, *data_end;
	struct iphdr *ip4;
	fraginfo_t fraginfo;
	int l4_off, ret;

	if (!revalidate_data(ctx, &data, &data_end, &ip4))
		return DROP_INVALID;

	fraginfo = ipfrag_encode_ipv4(ip4);

	args = AUX(snat_v4_args);
	select_nat_port_range_ipv4(&args->target);
	if (ENABLE_CLUSTER_AWARE_ADDRESSING && ENABLE_INTER_CLUSTER_SNAT)
		args->target.cluster_id = cluster_id;

	snat_v4_init_tuple(ip4, NAT_DIR_EGRESS, &args->tuple);
	l4_off = ETH_HLEN + ipv4_hdrlen(ip4);

	if (is_defined(IS_BPF_HOST) && CONFIG(enable_masquerade_ipv4)) {
		const struct endpoint_info *ep;

		ep = __lookup_ip4_endpoint(ip4->saddr);
		if (ep && ep->parent_ifindex && ep->parent_ifindex != CONFIG(interface_ifindex)) {
			/* This packet came from an endpoint with a parent interface and
			 * it is currently not egressing on its parent interface.
			 * Check if its a reply packet, if it is, redirect it to the
			 * parent interface.
			 */
			ret = ct_extract_ports4(ctx, ip4, fraginfo, l4_off,
						CT_EGRESS, &args->tuple);
			if (ret < 0 && ret != DROP_CT_UNKNOWN_PROTO)
				return ret;

			if (ret != DROP_CT_UNKNOWN_PROTO &&
			    ct_is_reply4(get_ct_map4(&args->tuple), &args->tuple))
				return redirect_neigh(ep->parent_ifindex, NULL, 0, 0);
		}
	}

	if (lb_is_svc_proto(args->tuple.nexthdr) &&
	    nodeport_has_nat_conflict_ipv4(ctx, ip4, &args->target))
		goto apply_snat;

	ret = NAT_PUNT_TO_STACK;
	if (ENABLE_CLUSTER_AWARE_ADDRESSING && ENABLE_INTER_CLUSTER_SNAT &&
	    CONFIG(enable_tunnel_mode) && is_defined(IS_BPF_OVERLAY) &&
	    args->target.cluster_id != 0 &&
	    args->target.cluster_id != CONFIG(cluster_id)) {
		args->target.addr = CONFIG(ipv4_inter_cluster_snat).be32;
		args->target.from_local_endpoint = true;

		ret = NAT_NEEDED;
	}

#if defined(IS_BPF_HOST)
	if (CONFIG(enable_masquerade_ipv4))
		ret = snat_v4_needs_masquerade(ctx, fraginfo, l4_off);
#endif /* IS_BPF_HOST */
	if (IS_ERR(ret))
		goto out;

	if (ENABLE_EGRESS_GATEWAY_COMMON && is_defined(IS_BPF_HOST) &&
	    args->target.egress_gateway) {
		/* from-overlay has already picked the correct egress interface: */
		if (ctx_egw_done(ctx))
			goto apply_snat;

		/* Stay on the desired egress interface: */
		if (args->target.ifindex && args->target.ifindex == CONFIG(interface_ifindex))
			goto apply_snat;

		/* Send packet to the correct egress interface, and SNAT it there. */
		ret = egress_gw_fib_lookup_and_redirect(ctx, args->target.addr,
							args->tuple.daddr, args->target.ifindex,
							args->target.tbid, ext_err);
		if (ret != CTX_ACT_OK)
			return ret;

		if (!revalidate_data(ctx, &data, &data_end, &ip4))
			return DROP_INVALID;
	}

apply_snat:
	*saddr = args->tuple.saddr;
	ret = snat_v4_nat(ctx, &args->tuple, ip4, fraginfo, l4_off,
			  &args->target, trace, ext_err);
	if (CONFIG(nodeport_port_max_nat_ext) &&
	    ret == DROP_NAT_NO_MAPPING) {
		swap_nat_port_range_ipv4(&args->target);
		ret = snat_v4_nat(ctx, &args->tuple, ip4, fraginfo, l4_off,
				  &args->target, trace, ext_err);
	}
	if (IS_ERR(ret))
		goto out;

	/* If multiple netdevs process an outgoing packet, then this packets will
	 * be handled multiple times by the "to-netdev" section. This can lead
	 * to multiple SNATs. To prevent from that, set the SNAT done flag.
	 *
	 * XDP doesn't need the flag (there's no egress prog that would utilize it),
	 * and for overlay traffic it makes no difference whether the inner packet
	 * was SNATed.
	 */
	if (is_defined(IS_BPF_HOST))
		ctx_snat_done_set(ctx);

out:
	if (ret == NAT_PUNT_TO_STACK)
		ret = CTX_ACT_OK;

	return ret;
}

#ifndef SKIP_NODEPORT_PROGS
__declare_tail(CILIUM_CALL_IPV4_NODEPORT_SNAT_FWD)
int tail_handle_snat_fwd_ipv4(struct __ctx_buff *ctx)
{
	__u32 src_id = ctx_load_and_clear_meta(ctx, CB_SRC_LABEL);
	__u32 cluster_id = ctx_load_and_clear_meta(ctx, CB_CLUSTER_ID_EGRESS);
	struct trace_ctx trace = {
		.reason = TRACE_REASON_UNKNOWN,
		.monitor = 0,
	};
	__be32 saddr = 0;
	int ret;
	__s8 ext_err = 0;

	ret = nodeport_snat_fwd_ipv4(ctx, cluster_id, &saddr, &trace, &ext_err);
	if (IS_ERR(ret))
		return send_drop_notify_error_ext(ctx, src_id, ret, ext_err, METRIC_EGRESS);

	/* Don't emit a trace event if the packet has been redirected to another
	 * interface.
	 * This can happen for egress gateway traffic that needs to egress from
	 * the interface to which the egress IP is assigned to.
	 */
	if (ret == CTX_ACT_OK)
		send_trace_notify4(ctx, NODEPORT_OBS_POINT_EGRESS, src_id, UNKNOWN_ID,
				   saddr, TRACE_EP_ID_UNKNOWN, CONFIG(interface_ifindex),
				   trace.reason, trace.monitor);

	return ret;
}
#endif /* !SKIP_NODEPORT_PROGS */
