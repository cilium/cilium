// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Cilium */

/* IP bypass with the host firewall. BYPASS_IP is a host address, and host
 * policy denies all traffic.
 */

#include <bpf/ctx/skb.h>
#include "common.h"
#include "pktgen.h"
#include "scapy.h"

#define BYPASS_IP		v4_node_two
#define PEER_IP			v4_ext_one

#define BYPASS_PORT		tcp_svc_one
#define PEER_PORT		tcp_src_one

#include "lib/bpf_host.h"

ASSIGN_CONFIG(bool, enable_ipv4, true)
ASSIGN_CONFIG(bool, enable_host_firewall, true)
ASSIGN_CONFIG(bool, enable_ip_bypass, true)

#include "lib/clear.h"
#include "lib/ip_bypass.h"
#include "lib/ipcache.h"
#include "lib/policy.h"

/* packets defined in ./scapy/host_ip_bypass_pkt_defs.py */
const __u8 ip_bypass_egress_v4[] = {
	SCAPY_BUF_BYTES(ip_bypass_egress_v4)
};

const __u8 ip_bypass_ingress_v4[] = {
	SCAPY_BUF_BYTES(ip_bypass_ingress_v4)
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

static __always_inline void hostfw_setup(bool listed)
{
	clear_map(&cilium_ip_bypass_v4);
	clear_map(&cilium_metrics);
	clear_map(&cilium_ct4_global);

	if (listed)
		ip_bypass_v4_add_entry(BYPASS_IP);
	ipcache_v4_add_world_entry();
	ipcache_v4_add_entry(BYPASS_IP, 0, HOST_ID, 0, 0);
	policy_add_egress_deny_all_entry();
	policy_add_ingress_deny_all_entry();
}

/* Listed packets pass without a CT entry, others are dropped by policy. */
static __always_inline int
hostfw_check(const struct __ctx_buff *ctx, bool listed, bool ingress)
{
	void *data = (void *)(long)ctx_data(ctx);
	void *data_end = (void *)(long)ctx->data_end;
	__u32 *status_code = data;
	struct ipv4_ct_tuple tuple = {
		.daddr = ingress ? PEER_IP : BYPASS_IP,
		.saddr = ingress ? BYPASS_IP : PEER_IP,
		.dport = ingress ? BYPASS_PORT : PEER_PORT,
		.sport = ingress ? PEER_PORT : BYPASS_PORT,
		.nexthdr = IPPROTO_TCP,
		.flags = ingress ? TUPLE_F_IN : TUPLE_F_OUT,
	};
	struct metrics_key key = {
		.reason = (__u8)-DROP_POLICY_DENY,
		.dir = ingress ? METRIC_INGRESS : METRIC_EGRESS,
	};

	test_init();

	if ((void *)(status_code + 1) > data_end)
		test_fatal("status code out of bounds");

	if (listed) {
		assert(*status_code == CTX_ACT_OK);
		assert(!map_lookup_elem(&cilium_ct4_global, &tuple));
	} else {
		assert(*status_code == CTX_ACT_DROP);
		assert_metrics_count(key, 1);
	}

	policy_delete_egress_all_entry();
	policy_delete_ingress_all_entry();

	test_finish();
}

/* Host traffic from BYPASS_IP skips the host firewall. */
PKTGEN(PROG_TYPE, "egress_v4_src_listed")
int egress_v4_src_listed_pktgen(struct __ctx_buff *ctx)
{
	return push_packet(ctx, ip_bypass_egress_v4, sizeof(ip_bypass_egress_v4));
}

SETUP(PROG_TYPE, "egress_v4_src_listed")
int egress_v4_src_listed_setup(struct __ctx_buff *ctx)
{
	hostfw_setup(true);
	set_identity_mark(ctx, 0, MARK_MAGIC_HOST);
	return netdev_send_packet(ctx);
}

CHECK(PROG_TYPE, "egress_v4_src_listed")
int egress_v4_src_listed_check(const struct __ctx_buff *ctx)
{
	return hostfw_check(ctx, true, false);
}

PKTGEN(PROG_TYPE, "egress_v4_not_listed")
int egress_v4_not_listed_pktgen(struct __ctx_buff *ctx)
{
	return push_packet(ctx, ip_bypass_egress_v4, sizeof(ip_bypass_egress_v4));
}

SETUP(PROG_TYPE, "egress_v4_not_listed")
int egress_v4_not_listed_setup(struct __ctx_buff *ctx)
{
	hostfw_setup(false);
	set_identity_mark(ctx, 0, MARK_MAGIC_HOST);
	return netdev_send_packet(ctx);
}

CHECK(PROG_TYPE, "egress_v4_not_listed")
int egress_v4_not_listed_check(const struct __ctx_buff *ctx)
{
	return hostfw_check(ctx, false, false);
}

/* Packets to BYPASS_IP skip the host firewall. */
PKTGEN(PROG_TYPE, "ingress_v4_dst_listed")
int ingress_v4_dst_listed_pktgen(struct __ctx_buff *ctx)
{
	return push_packet(ctx, ip_bypass_ingress_v4, sizeof(ip_bypass_ingress_v4));
}

SETUP(PROG_TYPE, "ingress_v4_dst_listed")
int ingress_v4_dst_listed_setup(struct __ctx_buff *ctx)
{
	hostfw_setup(true);
	return netdev_receive_packet(ctx);
}

CHECK(PROG_TYPE, "ingress_v4_dst_listed")
int ingress_v4_dst_listed_check(const struct __ctx_buff *ctx)
{
	return hostfw_check(ctx, true, true);
}

PKTGEN(PROG_TYPE, "ingress_v4_not_listed")
int ingress_v4_not_listed_pktgen(struct __ctx_buff *ctx)
{
	return push_packet(ctx, ip_bypass_ingress_v4, sizeof(ip_bypass_ingress_v4));
}

SETUP(PROG_TYPE, "ingress_v4_not_listed")
int ingress_v4_not_listed_setup(struct __ctx_buff *ctx)
{
	hostfw_setup(false);
	return netdev_receive_packet(ctx);
}

CHECK(PROG_TYPE, "ingress_v4_not_listed")
int ingress_v4_not_listed_check(const struct __ctx_buff *ctx)
{
	return hostfw_check(ctx, false, true);
}
