/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/* Copyright Authors of Cilium */

#pragma once

#include "common.h"
#include "config.h"
#include "dbg.h"
#include "eps.h"
#include "hash.h"
#include "trace.h"
#include "vtep.h"
#include "qos.h"

static __always_inline int
__encap_with_nodeid(struct __ctx_buff *ctx, __u32 src_ip, __be16 src_port,
		    const struct remote_endpoint_info *info, __u32 seclabel,
		    __u32 dstid, __u32 vni, __u8 tos, void *opt, __u32 opt_len,
		    enum trace_reason ct_reason, __u32 monitor, int *ifindex,
		    __be16 proto)
{
	/* When encapsulating, a packet originating from the local host is
	 * being considered as a packet from a remote node as it is being
	 * received.
	 */
	if (seclabel == HOST_ID)
		seclabel = LOCAL_NODE_ID;

#if __ctx_is == __ctx_skb
	*ifindex = CONFIG(encap_ifindex);
#else
	*ifindex = 0;
#endif

	send_trace_notify(ctx, TRACE_TO_OVERLAY, seclabel, dstid, TRACE_EP_ID_UNKNOWN,
			  *ifindex, ct_reason, monitor, proto);

	if (info->flag_ipv6_tunnel_ep)
		return ctx_set_encap_info6(ctx, &info->tunnel_endpoint.ip6,
					   seclabel, tos, opt, opt_len);

	cilium_dbg(ctx, DBG_ENCAP, info->tunnel_endpoint.ip4.be32, seclabel);

	return ctx_set_encap_info4(ctx, src_ip, src_port,
				   info->tunnel_endpoint.ip4.be32,
				   seclabel, vni, tos, opt, opt_len);
}

static __always_inline int
__encap_and_redirect_with_nodeid(struct __ctx_buff *ctx,
				 const struct remote_endpoint_info *info,
				 __u32 seclabel, __u32 dstid, __u32 vni,
				 const struct trace_ctx *trace, __be16 proto)
{
	int ifindex;
	int ret = 0;

	__u8 tos = 0;

#if __ctx_is == __ctx_skb
	/* Copy the DSCP that the source endpoint marked (or that the
	 * application set) to the outer header, so that the underlay sees it.
	 */
	tos = qos_inner_tos(ctx, proto);
#endif

	ret = __encap_with_nodeid(ctx, 0, 0, info, seclabel,
				  dstid, vni, tos, NULL, 0, trace->reason,
				  trace->monitor, &ifindex, proto);
	if (ret != CTX_ACT_REDIRECT)
		return ret;

	return ctx_redirect(ctx, ifindex, 0);
}

/* encap_and_redirect_with_nodeid returns CTX_ACT_REDIRECT on successful
 * redirect to tunnel device. On error returns a DROP_* reason.
 */
static __always_inline int
encap_and_redirect_with_nodeid(struct __ctx_buff *ctx,
			       const struct remote_endpoint_info *info,
			       __u32 seclabel, __u32 dstid,
			       const struct trace_ctx *trace,
			       __be16 proto)
{
	return __encap_and_redirect_with_nodeid(ctx, info, seclabel, dstid,
						NOT_VTEP_DST, trace, proto);
}

/* encap_and_redirect_lxc returns CTX_ACT_REDIRECT on successful redirect, and
 * a DROP_* reason on error.
 */
static __always_inline int
encap_and_redirect_lxc(struct __ctx_buff *ctx, const struct remote_endpoint_info *info,
		       __u32 seclabel, __u32 dstid, const struct trace_ctx *trace, __be16 proto)
{
	return encap_and_redirect_with_nodeid(ctx, info, seclabel, dstid, trace, proto);
}

static __always_inline __be16
tunnel_gen_src_port_v4(struct ipv4_ct_tuple *tuple __maybe_unused)
{
#if __ctx_is == __ctx_xdp
	__be32 hash = hash_from_tuple_v4(tuple);

	return (hash >> 16)  ^ (__be16)hash;
#else
	return 0;
#endif
}

static __always_inline __be16
tunnel_gen_src_port_v6(struct ipv6_ct_tuple *tuple __maybe_unused)
{
#if __ctx_is == __ctx_xdp
	__be32 hash = hash_from_tuple_v6(tuple);

	return (hash >> 16)  ^ (__be16)hash;
#else
	return 0;
#endif
}

static __always_inline int
get_tunnel_key(struct __ctx_buff *ctx, struct bpf_tunnel_key *key)
{
	__u32 key_size = TUNNEL_KEY_WITHOUT_SRC_IP;
	int ret;

	if (CONFIG(enable_ipv4)) {
		ret = ctx_get_tunnel_key(ctx, key, key_size, 0);
		if (!ret)
			return ret;
	}
	if (CONFIG(enable_ipv6)) {
		ret = ctx_get_tunnel_key(ctx, key, key_size, BPF_F_TUNINFO_IPV6);
		if (!ret)
			return ret;
	}

	return DROP_NO_TUNNEL_KEY;
}
