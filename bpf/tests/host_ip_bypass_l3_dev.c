// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Cilium */

/* IP bypass on a native device without L2 header. */

#include <bpf/ctx/skb.h>
#include "common.h"
#include "pktgen.h"
#include "scapy.h"

#define ETH_HLEN		0
#define ENABLE_IPV6		1

#define BYPASS_IP		v4_node_two
#define BYPASS_IP6		((union v6addr *)v6_node_two)

#include "lib/bpf_host.h"

ASSIGN_CONFIG(bool, enable_ipv4, true)
ASSIGN_CONFIG(bool, enable_ipv6, true)
ASSIGN_CONFIG(bool, enable_ip_bypass, true)

#include "lib/clear.h"
#include "lib/ip_bypass.h"

/* packets defined in ./scapy/host_ip_bypass_pkt_defs.py */
const __u8 ip_bypass_egress_v4[] = {
	SCAPY_BUF_BYTES(ip_bypass_egress_v4)
};

const __u8 ip_bypass_egress_v6[] = {
	SCAPY_BUF_BYTES(ip_bypass_egress_v6)
};

const __u8 ip_bypass_ingress_v4[] = {
	SCAPY_BUF_BYTES(ip_bypass_ingress_v4)
};

const __u8 ip_bypass_ingress_v6[] = {
	SCAPY_BUF_BYTES(ip_bypass_ingress_v6)
};

const __u8 ip_bypass_egress_l3_v4[] = {
	SCAPY_BUF_BYTES(ip_bypass_egress_l3_v4)
};

const __u8 ip_bypass_egress_l3_v6[] = {
	SCAPY_BUF_BYTES(ip_bypass_egress_l3_v6)
};

const __u8 ip_bypass_ingress_l3_v4[] = {
	SCAPY_BUF_BYTES(ip_bypass_ingress_l3_v4)
};

const __u8 ip_bypass_ingress_l3_v6[] = {
	SCAPY_BUF_BYTES(ip_bypass_ingress_l3_v6)
};

static __always_inline int
push_packet(struct __ctx_buff *ctx, const __u8 *buf, const int len)
{
	struct pktgen builder;

	pktgen__init(&builder, ctx);
	if (!scapy_push_data(&builder, buf, len))
		return TEST_ERROR;
	pktgen__finish(&builder);

	return 0;
}

/* PKTGEN cannot build an L3 skb, so the L2 header is stripped here, as in
 * tc_nodeport_l3_dev.h.
 */
static __always_inline int l3_setup(struct __ctx_buff *ctx, bool v4, bool ingress)
{
	void *data = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;

	clear_map(&cilium_metrics);
	if (v4)
		ip_bypass_v4_add_entry(BYPASS_IP);
	else
		ip_bypass_v6_add_entry(BYPASS_IP6);

	if (data + __ETH_HLEN + __ETH_HLEN <= data_end)
		memcpy(data, data + __ETH_HLEN, __ETH_HLEN);
	skb_adjust_room(ctx, -__ETH_HLEN, BPF_ADJ_ROOM_MAC, BPF_F_ADJ_ROOM_FIXED_GSO);

	if (ingress)
		return netdev_receive_packet(ctx);
	return netdev_send_packet(ctx);
}

static __always_inline int
l3_check(const struct __ctx_buff *ctx, bool v4, bool ingress)
{
	void *data = (void *)(long)ctx_data(ctx);
	void *data_end = (void *)(long)ctx->data_end;
	__u32 *status_code = data;
	struct metrics_key key = {
		.reason = ingress ? REASON_PLAINTEXT : REASON_FORWARDED,
		.dir = ingress ? METRIC_INGRESS : METRIC_EGRESS,
	};

	test_init();

	if ((void *)(status_code + 1) > data_end)
		test_fatal("status code out of bounds");
	assert(*status_code == CTX_ACT_OK);

	if (ingress && v4) {
		ASSERT_CTX_BUF_OFF("ingress_l3_v4_unchanged", "IP", ctx, sizeof(__u32),
				   ip_bypass_ingress_l3_v4, sizeof(ip_bypass_ingress_l3_v4));
	} else if (ingress) {
		ASSERT_CTX_BUF_OFF("ingress_l3_v6_unchanged", "IPv6", ctx, sizeof(__u32),
				   ip_bypass_ingress_l3_v6, sizeof(ip_bypass_ingress_l3_v6));
	} else if (v4) {
		ASSERT_CTX_BUF_OFF("egress_l3_v4_unchanged", "IP", ctx, sizeof(__u32),
				   ip_bypass_egress_l3_v4, sizeof(ip_bypass_egress_l3_v4));
	} else {
		ASSERT_CTX_BUF_OFF("egress_l3_v6_unchanged", "IPv6", ctx, sizeof(__u32),
				   ip_bypass_egress_l3_v6, sizeof(ip_bypass_egress_l3_v6));
	}
	assert_metrics_count(key, 0);

	test_finish();
}

PKTGEN(PROG_TYPE, "ingress_v4_l3_dev")
int ingress_v4_l3_dev_pktgen(struct __ctx_buff *ctx)
{
	return push_packet(ctx, ip_bypass_ingress_v4, sizeof(ip_bypass_ingress_v4));
}

SETUP(PROG_TYPE, "ingress_v4_l3_dev")
int ingress_v4_l3_dev_setup(struct __ctx_buff *ctx)
{
	return l3_setup(ctx, true, true);
}

CHECK(PROG_TYPE, "ingress_v4_l3_dev")
int ingress_v4_l3_dev_check(const struct __ctx_buff *ctx)
{
	return l3_check(ctx, true, true);
}

PKTGEN(PROG_TYPE, "ingress_v6_l3_dev")
int ingress_v6_l3_dev_pktgen(struct __ctx_buff *ctx)
{
	return push_packet(ctx, ip_bypass_ingress_v6, sizeof(ip_bypass_ingress_v6));
}

SETUP(PROG_TYPE, "ingress_v6_l3_dev")
int ingress_v6_l3_dev_setup(struct __ctx_buff *ctx)
{
	return l3_setup(ctx, false, true);
}

CHECK(PROG_TYPE, "ingress_v6_l3_dev")
int ingress_v6_l3_dev_check(const struct __ctx_buff *ctx)
{
	return l3_check(ctx, false, true);
}

PKTGEN(PROG_TYPE, "egress_v4_l3_dev")
int egress_v4_l3_dev_pktgen(struct __ctx_buff *ctx)
{
	return push_packet(ctx, ip_bypass_egress_v4, sizeof(ip_bypass_egress_v4));
}

SETUP(PROG_TYPE, "egress_v4_l3_dev")
int egress_v4_l3_dev_setup(struct __ctx_buff *ctx)
{
	return l3_setup(ctx, true, false);
}

CHECK(PROG_TYPE, "egress_v4_l3_dev")
int egress_v4_l3_dev_check(const struct __ctx_buff *ctx)
{
	return l3_check(ctx, true, false);
}

PKTGEN(PROG_TYPE, "egress_v6_l3_dev")
int egress_v6_l3_dev_pktgen(struct __ctx_buff *ctx)
{
	return push_packet(ctx, ip_bypass_egress_v6, sizeof(ip_bypass_egress_v6));
}

SETUP(PROG_TYPE, "egress_v6_l3_dev")
int egress_v6_l3_dev_setup(struct __ctx_buff *ctx)
{
	return l3_setup(ctx, false, false);
}

CHECK(PROG_TYPE, "egress_v6_l3_dev")
int egress_v6_l3_dev_check(const struct __ctx_buff *ctx)
{
	return l3_check(ctx, false, false);
}
