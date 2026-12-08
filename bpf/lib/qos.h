/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/* Copyright Authors of Cilium */

#pragma once

#include <bpf/ctx/ctx.h>
#include <bpf/config/node.h>

#include "common.h"
#include "ipv4.h"
#include "ipv6.h"

/* Network QoS: per-endpoint markings, written by the agent from the
 * CiliumQoSPolicy resources that select the endpoint's pod.
 */

#define QOS_DSCP_SHIFT	2
#define QOS_DSCP_MASK	0xfc
#define QOS_ECN_MASK	0x03

/* qos_ep_info.flags */
#define QOS_EP_F_DSCP	(1 << 0)	/* dscp is set */

struct qos_ep_key {
	__u32		ep_id;
};

struct qos_ep_info {
	__u8		dscp;
	__u8		flags;
	__u8		pad[6];
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct qos_ep_key);
	__type(value, struct qos_ep_info);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__uint(max_entries, 65535);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} cilium_qos_ep __section_maps_btf;

#if __ctx_is == __ctx_skb

static __always_inline const struct qos_ep_info *
qos_ep_lookup(__u32 ep_id)
{
	struct qos_ep_key key = { .ep_id = ep_id };

	return map_lookup_elem(&cilium_qos_ep, &key);
}

/* qos_set_dscp4 sets the DSCP of the IPv4 header at l3_off, keeping the ECN
 * bits, and updates the header checksum. Packet pointers are invalidated.
 */
static __always_inline int
qos_set_dscp4(struct __ctx_buff *ctx, int l3_off, __u8 dscp)
{
	/* version/ihl and tos form the first 16-bit word of the header. Load
	 * and store the whole word so that the checksum update does not depend
	 * on host byte order.
	 */
	union {
		__u8	b[2];
		__u16	w;
	} old, new;

	if (ctx_load_bytes(ctx, l3_off, &old, sizeof(old)) < 0)
		return DROP_INVALID;

	new.b[0] = old.b[0];
	new.b[1] = (__u8)(dscp << QOS_DSCP_SHIFT) | (old.b[1] & QOS_ECN_MASK);
	if (new.w == old.w)
		return 0;

	if (ctx_store_bytes(ctx, l3_off, &new, sizeof(new), 0) < 0)
		return DROP_WRITE_ERROR;
	if (ipv4_csum_update_by_value(ctx, l3_off, old.w, new.w,
				      sizeof(new.w)) < 0)
		return DROP_CSUM_L3;

	return 0;
}

/* qos_set_dscp6 sets the DSCP of the IPv6 header at l3_off, keeping the ECN
 * bits. The traffic class spans the low nibble of the first byte and the high
 * nibble of the second. Packet pointers are invalidated.
 */
static __always_inline int
qos_set_dscp6(struct __ctx_buff *ctx, int l3_off, __u8 dscp)
{
	__u8 old[2], new[2], tclass;

	if (ctx_load_bytes(ctx, l3_off, old, sizeof(old)) < 0)
		return DROP_INVALID;

	tclass = (__u8)((old[0] << 4) | (old[1] >> 4));
	tclass = (__u8)(dscp << QOS_DSCP_SHIFT) | (tclass & QOS_ECN_MASK);

	new[0] = (old[0] & 0xf0) | (tclass >> 4);
	new[1] = (__u8)(tclass << 4) | (old[1] & 0x0f);
	if (new[0] == old[0] && new[1] == old[1])
		return 0;

	/* IPv6 has no header checksum, and the traffic class is not part of
	 * the L4 pseudo-header. Only skb->csum needs updating.
	 */
	if (ctx_store_bytes(ctx, l3_off, new, sizeof(new),
			    BPF_F_RECOMPUTE_CSUM) < 0)
		return DROP_WRITE_ERROR;

	return 0;
}

/* qos_mark_egress applies the markings of endpoint ep_id to a packet it
 * sends. It is a no-op unless QoS is enabled and the endpoint has a marking.
 * Packet pointers are invalidated if the packet was modified.
 */
static __always_inline int
qos_mark_egress(struct __ctx_buff *ctx, __be16 proto, __u32 ep_id)
{
	const struct qos_ep_info *info;

	if (!CONFIG(enable_qos))
		return 0;

	info = qos_ep_lookup(ep_id);
	if (!info || !(info->flags & QOS_EP_F_DSCP))
		return 0;

	switch (proto) {
	case bpf_htons(ETH_P_IP):
		return qos_set_dscp4(ctx, ETH_HLEN, info->dscp);
	case bpf_htons(ETH_P_IPV6):
		return qos_set_dscp6(ctx, ETH_HLEN, info->dscp);
	default:
		return 0;
	}
}

/* qos_inner_tos returns the DSCP of the packet's own IP header, shifted into
 * the position of a ToS/traffic class byte with the ECN bits cleared, for use
 * as the outer ToS when encapsulating. The kernel tunnel drivers copy ECN from
 * the inner header themselves. Returns 0 when QoS is disabled.
 */
static __always_inline __u8
qos_inner_tos(struct __ctx_buff *ctx, __be16 proto)
{
	__u8 b[2];

	if (!CONFIG(enable_qos))
		return 0;

	if (ctx_load_bytes(ctx, ETH_HLEN, b, sizeof(b)) < 0)
		return 0;

	switch (proto) {
	case bpf_htons(ETH_P_IP):
		return b[1] & QOS_DSCP_MASK;
	case bpf_htons(ETH_P_IPV6):
		return (__u8)((b[0] << 4) | (b[1] >> 4)) & QOS_DSCP_MASK;
	default:
		return 0;
	}
}

#endif /* __ctx_is == __ctx_skb */
