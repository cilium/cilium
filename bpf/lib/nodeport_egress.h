/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/* Copyright Authors of Cilium */

#pragma once

#include "auxvars.h"
#include "drop.h"
#include "nodeport.h"
#include "nodeport_snat_fwd.h"

static __always_inline int
nodeport_rev_dnat_fwd_ipv6(struct __ctx_buff *ctx, bool *snat_done,
			   bool revdnat_only __maybe_unused,
			   struct trace_ctx *trace, __s8 *ext_err __maybe_unused)
{
	struct bpf_fib_lookup_padded fib_params __maybe_unused = {};
	struct lb6_reverse_nat nat_info __align_stack_8;
	struct ipv6_ct_tuple tuple __align_stack_8 = {};
	fraginfo_t fraginfo = 0;
	void *data, *data_end;
	struct ipv6hdr *ip6;
	__u32 monitor = 0;
	int ret, l4_off;

	if (!revalidate_data(ctx, &data, &data_end, &ip6))
		return DROP_INVALID;

	tuple.nexthdr = ip6->nexthdr;
	ret = ipv6_hdrlen_with_fraginfo(ctx, &tuple.nexthdr, &fraginfo);
	if (ret < 0)
		return ret;

	l4_off = ETH_HLEN + ret;

	ret = lb6_extract_tuple(ctx, ip6, fraginfo, l4_off, &tuple);
	if (ret < 0) {
		if (ret == DROP_UNSUPP_SERVICE_PROTO || ret == DROP_UNKNOWN_L4)
			return CTX_ACT_OK;
		return ret;
	}

	if (!nodeport_rev_dnat_get_info_ipv6(ctx, &tuple, &nat_info))
		return CTX_ACT_OK;

#if defined(IS_BPF_HOST)
	if (revdnat_only)
		goto skip_fib;

	fib_params.l.family = AF_INET6;
	fib_params.l.ifindex = ctx_get_ifindex(ctx);
	ipv6_addr_copy((union v6addr *)fib_params.l.ipv6_src,
		       &nat_info.address);
	ipv6_addr_copy((union v6addr *)fib_params.l.ipv6_dst,
		       &tuple.daddr);

	ret = nodeport_fib_lookup_and_redirect(ctx, &fib_params, ext_err);
	if (ret != CTX_ACT_OK)
		return ret;

skip_fib:
#endif

	ret = ct_lazy_lookup6(get_ct_map6(&tuple), &tuple, ctx, fraginfo,
			      l4_off, CT_INGRESS, SCOPE_REVERSE,
			      CT_ENTRY_NODEPORT | CT_ENTRY_DSR,
			      NULL, &monitor);
	if (ret == CT_REPLY) {
		trace->reason = TRACE_REASON_CT_REPLY;
		trace->monitor = monitor;

		ret = __lb6_rev_nat(ctx, l4_off, &tuple, &nat_info,
				    ipfrag_has_l4_header(fraginfo), false);
		if (IS_ERR(ret))
			return ret;

		*snat_done = true;
	}

	return CTX_ACT_OK;
}

static __always_inline int
__handle_nat_fwd_ipv6(struct __ctx_buff *ctx, __u32 src_id __maybe_unused,
		      bool revdnat_only, struct trace_ctx *trace, __s8 *ext_err)
{
	bool snat_done = false;
	int ret;

	ret = nodeport_rev_dnat_fwd_ipv6(ctx, &snat_done, revdnat_only, trace, ext_err);
	if (ret != CTX_ACT_OK || revdnat_only)
		return ret;

	if (!CONFIG(dsr_cfg).enable || CONFIG(dsr_cfg).enable_by_user ||
	    CONFIG(enable_masquerade_ipv6)) {
		if (!snat_done) {
			ctx_store_meta(ctx, CB_SRC_LABEL, src_id);
			ret = tail_call_internal(ctx,
						 CILIUM_CALL_IPV6_NODEPORT_SNAT_FWD,
						 ext_err);
		}
	}

	if (is_defined(IS_BPF_HOST) && snat_done)
		ctx_snat_done_set(ctx);

	return ret;
}

static __always_inline int
handle_nat_fwd_ipv6(struct __ctx_buff *ctx, __u32 cb_nat_flags,
		    __u32 src_id, struct trace_ctx *trace, __s8 *ext_err)
{
	bool revdnat_only = cb_nat_flags & CB_NAT_FLAGS_REVDNAT_ONLY;

	return __handle_nat_fwd_ipv6(ctx, src_id, revdnat_only, trace, ext_err);
}

#ifndef SKIP_NODEPORT_PROGS
__declare_tail(CILIUM_CALL_IPV6_NODEPORT_NAT_FWD)
static __always_inline
int tail_handle_nat_fwd_ipv6(struct __ctx_buff *ctx)
{
	__u32 cb_nat_flags = ctx_load_and_clear_meta(ctx, CB_NAT_FLAGS);
	__u32 src_id = ctx_load_and_clear_meta(ctx, CB_SRC_LABEL);
	struct trace_ctx trace = {
		.reason = TRACE_REASON_UNKNOWN,
		.monitor = 0,
	};
	int ret;
	__s8 ext_err = 0;

	ret = handle_nat_fwd_ipv6(ctx, cb_nat_flags, src_id, &trace, &ext_err);
	if (IS_ERR(ret))
		return send_drop_notify_error_ext(ctx, src_id, ret, ext_err, METRIC_EGRESS);

	if (ret == CTX_ACT_OK)
		send_trace_notify(ctx, NODEPORT_OBS_POINT_EGRESS, src_id, UNKNOWN_ID,
				  TRACE_EP_ID_UNKNOWN, CONFIG(interface_ifindex),
				  trace.reason, trace.monitor, bpf_htons(ETH_P_IPV6));

	return ret;
}
#endif /* !SKIP_NODEPORT_PROGS */

static __always_inline int
nodeport_rev_dnat_fwd_ipv4(struct __ctx_buff *ctx, bool *snat_done,
			   bool revdnat_only __maybe_unused,
			   struct trace_ctx *trace, __s8 *ext_err __maybe_unused)
{
	struct bpf_fib_lookup_padded fib_params __maybe_unused = {};
	int ret, l3_off = ETH_HLEN, l4_off, inner_l3_off = 0;
	struct lb4_reverse_nat nat_info;
	struct ipv4_ct_tuple tuple = {};
	struct ct_state ct_state = {};
	void *data, *data_end;
	struct iphdr *ip4;
	fraginfo_t fraginfo;
	__u32 monitor = 0;
	bool is_icmp_error = false;

	if (!revalidate_data(ctx, &data, &data_end, &ip4))
		return DROP_INVALID;

	fraginfo = ipfrag_encode_ipv4(ip4);
	l4_off = ETH_HLEN + ipv4_hdrlen(ip4);

	ret = lb4_extract_tuple(ctx, ip4, fraginfo, l4_off, &tuple);
	if (ret < 0) {
		/* If it's not a SVC protocol, we don't need to check for RevDNAT: */
		if (ret == DROP_UNSUPP_SERVICE_PROTO) {
			ret = lb4_extract_icmp4_error_tuple(ctx, ip4, l4_off,
							    &tuple, &inner_l3_off);
			if (ret == CTX_ACT_OK)
				is_icmp_error = true;
		}
		if (ret == DROP_UNSUPP_SERVICE_PROTO || ret == DROP_UNKNOWN_L4)
			return CTX_ACT_OK;
		if (ret < 0)
			return ret;
	}

	if (!nodeport_rev_dnat_get_info_ipv4(ctx, &tuple, &nat_info))
		return CTX_ACT_OK;

#if defined(IS_BPF_HOST)
	if (revdnat_only)
		goto skip_fib;

	/* Perform FIB lookup with post-RevDNAT src IP, and redirect
	 * packet to the correct egress interface:
	 */
	fib_params.l.family = AF_INET;
	fib_params.l.ifindex = ctx_get_ifindex(ctx);
	fib_params.l.ipv4_src = nat_info.address;
	fib_params.l.ipv4_dst = tuple.daddr;

	ret = nodeport_fib_lookup_and_redirect(ctx, &fib_params, ext_err);
	if (ret != CTX_ACT_OK)
		return ret;

skip_fib:
#endif

	/* Cache is_fragment in advance, nodeport_fib_lookup_and_redirect may invalidate ip4. */
	if (is_icmp_error)
		ret = ct_lazy_lookup4_icmp_error(get_ct_map4(&tuple), &tuple, ctx, fraginfo,
						 l4_off, CT_INGRESS, SCOPE_REVERSE,
						 CT_ENTRY_NODEPORT | CT_ENTRY_DSR,
						 &ct_state, &monitor);
	else
		ret = ct_lazy_lookup4(get_ct_map4(&tuple), &tuple, ctx, fraginfo,
				      l4_off, CT_INGRESS, SCOPE_REVERSE,
				      CT_ENTRY_NODEPORT | CT_ENTRY_DSR,
				      &ct_state, &monitor);

	/* nodeport_rev_dnat_get_info_ipv4() just checked that such a
	 * CT entry exists:
	 */
	if (ret == CT_REPLY) {
		trace->reason = TRACE_REASON_CT_REPLY;
		trace->monitor = monitor;
		if (!is_icmp_error) {
			ret = __lb4_rev_nat(ctx, l3_off, l4_off, &tuple,
					    &nat_info, false, ipfrag_has_l4_header(fraginfo));
		} else {
			/* nodeport_fib_lookup_and_redirect() above may have
			 * invalidated ip4; re-fetch it before dereferencing.
			 */
			if (!revalidate_data(ctx, &data, &data_end, &ip4))
				return DROP_INVALID;
			ret = lb4_rev_nat_icmp4_error(ctx, l3_off, inner_l3_off,
						      &nat_info, ip4);
		}
		if (IS_ERR(ret))
			return ret;

		*snat_done = true;
	}

	return CTX_ACT_OK;
}

static __always_inline int
__handle_nat_fwd_ipv4(struct __ctx_buff *ctx, __u32 cluster_id __maybe_unused,
		      __u32 src_id __maybe_unused, bool revdnat_only,
			  struct trace_ctx *trace, __s8 *ext_err)
{
	bool snat_done = false;
	int ret;

	ret = nodeport_rev_dnat_fwd_ipv4(ctx, &snat_done, revdnat_only, trace, ext_err);
	if (ret != CTX_ACT_OK || revdnat_only)
		return ret;

	if ((!CONFIG(dsr_cfg).enable || CONFIG(dsr_cfg).enable_by_user ||
	     CONFIG(enable_masquerade_ipv4) ||
	     (ENABLE_CLUSTER_AWARE_ADDRESSING && ENABLE_INTER_CLUSTER_SNAT)) && !snat_done) {
		ctx_store_meta(ctx, CB_CLUSTER_ID_EGRESS, cluster_id);
		ctx_store_meta(ctx, CB_SRC_LABEL, src_id);
		ret = tail_call_internal(ctx, CILIUM_CALL_IPV4_NODEPORT_SNAT_FWD, ext_err);
    }

	if (is_defined(IS_BPF_HOST) && snat_done)
		ctx_snat_done_set(ctx);

	return ret;
}

static __always_inline int
handle_nat_fwd_ipv4(struct __ctx_buff *ctx, __u32 cb_nat_flags, __u32 cluster_id,
		    __u32 src_id, struct trace_ctx *trace, __s8 *ext_err)
{
	bool revdnat_only = cb_nat_flags & CB_NAT_FLAGS_REVDNAT_ONLY;

	return __handle_nat_fwd_ipv4(ctx, cluster_id, src_id, revdnat_only, trace, ext_err);
}

#ifndef SKIP_NODEPORT_PROGS
__declare_tail(CILIUM_CALL_IPV4_NODEPORT_NAT_FWD)
static __always_inline
int tail_handle_nat_fwd_ipv4(struct __ctx_buff *ctx)
{
	__u32 cb_nat_flags = ctx_load_and_clear_meta(ctx, CB_NAT_FLAGS);
	__u32 cluster_id = ctx_load_and_clear_meta(ctx, CB_CLUSTER_ID_EGRESS);
	__u32 src_id = ctx_load_and_clear_meta(ctx, CB_SRC_LABEL);
	struct trace_ctx trace = {
		.reason = TRACE_REASON_UNKNOWN,
		.monitor = 0,
	};
	int ret;
	__s8 ext_err = 0;

	ret = handle_nat_fwd_ipv4(ctx, cb_nat_flags, cluster_id, src_id, &trace, &ext_err);
	if (IS_ERR(ret))
		return send_drop_notify_error_ext(ctx, src_id, ret, ext_err, METRIC_EGRESS);

	if (ret == CTX_ACT_OK)
		send_trace_notify(ctx, NODEPORT_OBS_POINT_EGRESS, src_id, UNKNOWN_ID,
				  TRACE_EP_ID_UNKNOWN, CONFIG(interface_ifindex),
				  trace.reason, trace.monitor, bpf_htons(ETH_P_IP));

	return ret;
}
#endif /* !SKIP_NODEPORT_PROGS */

static __always_inline int
lb_handle_health(struct __ctx_buff *ctx __maybe_unused, __be16 proto)
{
	void *data __maybe_unused, *data_end __maybe_unused;
	__sock_cookie key __maybe_unused;
	int ret __maybe_unused;

	if (ctx->tc_index & TC_INDEX_F_SKIP_HEALTH_CHECK)
		return CTX_ACT_OK;

	switch (proto) {
	case bpf_htons(ETH_P_IP): {
		struct lb4_health *val;
		int flags = 0;

		if (!CONFIG(enable_ipv4) || CONFIG(dsr_cfg).dispatch_mode != DSR_DISPATCH_IPIP)
			return CTX_ACT_OK;

		key = get_socket_cookie(ctx);
		val = map_lookup_elem(&cilium_lb4_health, &key);
		if (!val)
			return CTX_ACT_OK;

		if (__lookup_ip4_endpoint(val->peer.address)) {
			union macaddr mac = {};

			if (eth_store_daddr(ctx, (__u8 *)&mac, 0) < 0)
				return DROP_WRITE_ERROR;
			flags = BPF_F_INGRESS;
		} else {
			ret = dsr_set_ipip4_dev(ctx, val->peer.address, 0);
			if (ret != 0)
				return ret;
			ctx->tc_index |= TC_INDEX_F_SKIP_HEALTH_CHECK;
		}

		return ctx_redirect(ctx, CONFIG(encap4_ifindex), flags);
	}
	case bpf_htons(ETH_P_IPV6): {
		struct lb6_health *val;
		int flags = 0;

		if (!CONFIG(enable_ipv6))
			return CTX_ACT_OK;

		if (CONFIG(dsr_cfg).dispatch_mode != DSR_DISPATCH_IPIP)
			return CTX_ACT_OK;

		key = get_socket_cookie(ctx);
		val = map_lookup_elem(&cilium_lb6_health, &key);
		if (!val)
			return CTX_ACT_OK;

		if (__lookup_ip6_endpoint(&val->peer.address)) {
			union macaddr mac = {};

			if (eth_store_daddr(ctx, (__u8 *)&mac, 0) < 0)
				return DROP_WRITE_ERROR;
			flags = BPF_F_INGRESS;
		} else {
			ret = dsr_set_ipip6_dev(ctx, &val->peer.address, 0);
			if (ret != 0)
				return ret;
			ctx->tc_index |= TC_INDEX_F_SKIP_HEALTH_CHECK;
		}

		return ctx_redirect(ctx, CONFIG(encap6_ifindex), flags);
	}
	default:
		return CTX_ACT_OK;
	}
}

/* handle_nat_fwd() handles revDNAT, fib_lookup_redirect, and bpf_snat for
 * nodeport. If revdnat_only is set to true, fib_lookup and bpf_snat are
 * skipped. The typical use case of handle_nat_fwd(revdnat_only=true) is for
 * handling reply traffic that requires revDNAT prior to wireguard/IPsec
 * encryption.
 */
static __always_inline int
handle_nat_fwd(struct __ctx_buff *ctx, __u32 cluster_id, __u32 src_id,
	       __be16 proto, bool revdnat_only, struct trace_ctx *trace __maybe_unused,
		   __s8 *ext_err __maybe_unused)
{
	bool use_tailcall = (CONFIG(enable_ipv4) && CONFIG(enable_ipv6)) ||
			    (CONFIG(enable_host_firewall) && is_defined(IS_BPF_HOST)) ||
			    (ENABLE_CLUSTER_AWARE_ADDRESSING && ENABLE_INTER_CLUSTER_SNAT) ||
			    (ENABLE_EGRESS_GATEWAY_COMMON && is_defined(IS_BPF_HOST));
	int ret = CTX_ACT_OK;
	__u32 cb_nat_flags = 0;

	if (revdnat_only)
		cb_nat_flags |= CB_NAT_FLAGS_REVDNAT_ONLY;

	if (use_tailcall) {
		ctx_store_meta(ctx, CB_NAT_FLAGS, cb_nat_flags);
		ctx_store_meta(ctx, CB_CLUSTER_ID_EGRESS, cluster_id);
		ctx_store_meta(ctx, CB_SRC_LABEL, src_id);
	}

	switch (proto) {
	case bpf_htons(ETH_P_IP):
		if (CONFIG(enable_ipv4)) {
			if (use_tailcall)
				ret = tail_call_internal(ctx, CILIUM_CALL_IPV4_NODEPORT_NAT_FWD,
							 ext_err);
			else
				ret = handle_nat_fwd_ipv4(ctx, cb_nat_flags, cluster_id, src_id,
							  trace, ext_err);
		}
		break;
	case bpf_htons(ETH_P_IPV6):
		if (CONFIG(enable_ipv6)) {
			if (use_tailcall)
				ret = tail_call_internal(ctx, CILIUM_CALL_IPV6_NODEPORT_NAT_FWD,
							 ext_err);
			else
				ret = handle_nat_fwd_ipv6(ctx, cb_nat_flags, src_id,
							  trace, ext_err);
		}
		break;
	default:
		break;
	}
	return ret;
}
