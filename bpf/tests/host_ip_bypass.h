/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/* Copyright Authors of Cilium */

/* Shared by host_ip_bypass.c, host_ip_bypass_disabled.c and
 * host_ip_bypass_ipsec.c. BYPASS_IP is the address in the bypass maps. To make
 * normal processing visible, it is also a local endpoint (SNATed on egress)
 * and a service frontend with a local backend (DNATed on ingress).
 */

#include <bpf/ctx/skb.h>
#include "common.h"
#include "pktgen.h"
#include "scapy.h"

#define ENABLE_IPV6		1

#define NODE_IP			v4_node_one
#define BYPASS_IP		v4_node_two
#define PEER_IP			v4_ext_one
#define BACKEND_IP		v4_pod_one

#define NODE_IP6		((union v6addr *)v6_node_one)
#define BYPASS_IP6		((union v6addr *)v6_node_two)
#define PEER_IP6		((union v6addr *)v6_ext_node_one)
#define BACKEND_IP6		((union v6addr *)v6_pod_one)

#define BYPASS_PORT		tcp_svc_one
#define BACKEND_PORT		tcp_dst_one

#define BACKEND_IFACE		25
#define BACKEND_EP_ID		127

__section_entry
int mock_handle_policy(struct __ctx_buff *ctx __maybe_unused)
{
	return TC_ACT_REDIRECT;
}

struct {
	__uint(type, BPF_MAP_TYPE_PROG_ARRAY);
	__uint(key_size, sizeof(__u32));
	__uint(max_entries, 256);
	__array(values, int());
} mock_policy_call_map __section(".maps") = {
	.values = {
		[BACKEND_EP_ID] = &mock_handle_policy,
	},
};

#define tail_call_dynamic mock_tail_call_dynamic
static __always_inline __maybe_unused void
mock_tail_call_dynamic(struct __ctx_buff *ctx __maybe_unused,
		       const void *map __maybe_unused, __u32 slot __maybe_unused)
{
	tail_call(ctx, &mock_policy_call_map, slot);
}

#include "lib/bpf_host.h"

ASSIGN_CONFIG(bool, enable_ipv4, true)
ASSIGN_CONFIG(bool, enable_ipv6, true)
ASSIGN_CONFIG(bool, enable_nodeport, true)
ASSIGN_CONFIG(bool, enable_bpf_host_routing, true)
ASSIGN_CONFIG(bool, enable_identity_mark, true)
ASSIGN_CONFIG(bool, enable_masquerade_ipv4, true)
ASSIGN_CONFIG(bool, enable_masquerade_ipv6, true)
ASSIGN_CONFIG(union v4addr, nat_ipv4_masquerade, { .be32 = NODE_IP })
ASSIGN_CONFIG(union v6addr, nat_ipv6_masquerade, { .addr = v6_node_one_addr })

/* Set port ranges to have deterministic source port selection */
#include "nodeport_defaults.h"

#include "lib/clear.h"
#include "lib/endpoint.h"
#include "lib/ip_bypass.h"
#include "lib/ipcache.h"
#include "lib/lb.h"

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

const __u8 ip_bypass_ingress_frag_v4[] = {
	SCAPY_BUF_BYTES(ip_bypass_ingress_frag_v4)
};

const __u8 ip_bypass_ingress_frag_v6[] = {
	SCAPY_BUF_BYTES(ip_bypass_ingress_frag_v6)
};

const __u8 ip_bypass_ingress_trunc_v4[] = {
	SCAPY_BUF_BYTES(ip_bypass_ingress_trunc_v4)
};

const __u8 ip_bypass_ingress_trunc_v6[] = {
	SCAPY_BUF_BYTES(ip_bypass_ingress_trunc_v6)
};

const __u8 ip_bypass_from_host_v4[] = {
	SCAPY_BUF_BYTES(ip_bypass_from_host_v4)
};

const __u8 ip_bypass_from_host_v6[] = {
	SCAPY_BUF_BYTES(ip_bypass_from_host_v6)
};

static long count_cb(void *map __maybe_unused, const void *key __maybe_unused,
		     const void *value __maybe_unused, const void *ctx __maybe_unused)
{
	return 0;
}

static __always_inline __u64 map_count(void *map)
{
	return for_each_map_elem(map, count_cb, NULL, 0);
}

/* Every case starts from empty bypass, metrics, CT and SNAT maps. */
static __always_inline void reset_state(void)
{
	clear_map(&cilium_ip_bypass_v4);
	clear_map(&cilium_ip_bypass_v6);
	clear_map(&cilium_metrics);
	clear_map(&cilium_ct4_global);
	clear_map(&cilium_ct_any4_global);
	clear_map(&cilium_ct6_global);
	clear_map(&cilium_ct_any6_global);
	clear_map(&cilium_snat_v4_external);
	clear_map(&cilium_snat_v6_external);
}

/* No metrics, CT or SNAT entries, i.e. the packet was not processed. */
static __always_inline bool no_state(void)
{
	return !map_count(&cilium_metrics) &&
	       !map_count(&cilium_ct4_global) && !map_count(&cilium_ct_any4_global) &&
	       !map_count(&cilium_ct6_global) && !map_count(&cilium_ct_any6_global) &&
	       !map_count(&cilium_snat_v4_external) && !map_count(&cilium_snat_v6_external);
}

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

/* Egress: BYPASS_IP -> PEER_IP via cil_to_netdev. */
static __always_inline int egress_pktgen(struct __ctx_buff *ctx, bool v4)
{
	if (v4)
		return push_packet(ctx, ip_bypass_egress_v4, sizeof(ip_bypass_egress_v4));
	return push_packet(ctx, ip_bypass_egress_v6, sizeof(ip_bypass_egress_v6));
}

static __always_inline int
egress_setup(struct __ctx_buff *ctx, bool v4, bool dst_listed, __u32 mark)
{
	reset_state();

	if (v4) {
		endpoint_v4_add_entry(BYPASS_IP, 0, 0, 0, 0, 0, NULL, NULL);
		ip_bypass_v4_add_entry(dst_listed ? PEER_IP : BYPASS_IP);
	} else {
		endpoint_v6_add_entry(BYPASS_IP6, 0, 0, 0, 0, NULL, NULL);
		ip_bypass_v6_add_entry(dst_listed ? PEER_IP6 : BYPASS_IP6);
	}
	ctx->mark = mark;

	return netdev_send_packet(ctx);
}

/* Normal processing SNATs local endpoint traffic, but not host traffic. */
static __always_inline int
egress_check(const struct __ctx_buff *ctx, bool v4, bool bypass, bool snat)
{
	void *data = (void *)(long)ctx_data(ctx);
	void *data_end = (void *)(long)ctx->data_end;
	__u32 *status_code = data;
	void *l3 = data + sizeof(__u32) + sizeof(struct ethhdr);
	struct metrics_key key = {
		.reason = REASON_FORWARDED,
		.dir = METRIC_EGRESS,
	};

	test_init();

	if ((void *)(status_code + 1) > data_end)
		test_fatal("status code out of bounds");
	assert(*status_code == CTX_ACT_OK);

	if (bypass || !snat) {
		if (v4) {
			ASSERT_CTX_BUF_OFF("egress_v4_unchanged", "Ether", ctx, sizeof(__u32),
					   ip_bypass_egress_v4, sizeof(ip_bypass_egress_v4));
		} else {
			ASSERT_CTX_BUF_OFF("egress_v6_unchanged", "Ether", ctx, sizeof(__u32),
					   ip_bypass_egress_v6, sizeof(ip_bypass_egress_v6));
		}
	} else if (v4) {
		struct iphdr *ip4 = l3;

		if ((void *)(ip4 + 1) > data_end)
			test_fatal("IPv4 header out of bounds");
		assert(ip4->saddr == NODE_IP);
		assert(map_count(&cilium_snat_v4_external));
	} else {
		struct ipv6hdr *ip6 = l3;

		if ((void *)(ip6 + 1) > data_end)
			test_fatal("IPv6 header out of bounds");
		assert(!memcmp(&ip6->saddr, NODE_IP6, sizeof(*NODE_IP6)));
		assert(map_count(&cilium_snat_v6_external));
	}

	assert_metrics_count(key, bypass ? 0 : 1);
	if (bypass)
		assert(no_state());

	test_finish();
}

/* Ingress: PEER_IP -> BYPASS_IP via cil_from_netdev. */
static __always_inline int ingress_pktgen(struct __ctx_buff *ctx, bool v4)
{
	if (v4)
		return push_packet(ctx, ip_bypass_ingress_v4, sizeof(ip_bypass_ingress_v4));
	return push_packet(ctx, ip_bypass_ingress_v6, sizeof(ip_bypass_ingress_v6));
}

static __always_inline int
ingress_setup(struct __ctx_buff *ctx, bool v4, bool src_listed)
{
	reset_state();

	if (v4) {
		lb_v4_add_service(BYPASS_IP, BYPASS_PORT, IPPROTO_TCP, 1, 1);
		lb_v4_add_backend(BYPASS_IP, BYPASS_PORT, 1, 124, BACKEND_IP,
				  BACKEND_PORT, IPPROTO_TCP, 0);
		endpoint_v4_add_entry(BACKEND_IP, BACKEND_IFACE, BACKEND_EP_ID, 0, 0, 0,
				      NULL, NULL);
		ipcache_v4_add_entry(BACKEND_IP, 0, 112233, 0, 0);
		ip_bypass_v4_add_entry(src_listed ? PEER_IP : BYPASS_IP);
	} else {
		lb_v6_add_service(BYPASS_IP6, BYPASS_PORT, IPPROTO_TCP, 1, 2);
		lb_v6_add_backend(BYPASS_IP6, BYPASS_PORT, 1, 125, BACKEND_IP6,
				  BACKEND_PORT, IPPROTO_TCP, 0);
		endpoint_v6_add_entry(BACKEND_IP6, BACKEND_IFACE, BACKEND_EP_ID, 0, 0,
				      NULL, NULL);
		ipcache_v6_add_entry(BACKEND_IP6, 0, 112233, 0, 0);
		ip_bypass_v6_add_entry(src_listed ? PEER_IP6 : BYPASS_IP6);
	}

	return netdev_receive_packet(ctx);
}

static __always_inline int
ingress_check(const struct __ctx_buff *ctx, bool v4, bool bypass)
{
	void *data = (void *)(long)ctx_data(ctx);
	void *data_end = (void *)(long)ctx->data_end;
	__u32 *status_code = data;
	void *l3 = data + sizeof(__u32) + sizeof(struct ethhdr);

	test_init();

	if ((void *)(status_code + 1) > data_end)
		test_fatal("status code out of bounds");

	if (bypass) {
		assert(*status_code == CTX_ACT_OK);
		if (v4) {
			ASSERT_CTX_BUF_OFF("ingress_v4_unchanged", "Ether", ctx, sizeof(__u32),
					   ip_bypass_ingress_v4, sizeof(ip_bypass_ingress_v4));
		} else {
			ASSERT_CTX_BUF_OFF("ingress_v6_unchanged", "Ether", ctx, sizeof(__u32),
					   ip_bypass_ingress_v6, sizeof(ip_bypass_ingress_v6));
		}
		assert(no_state());
	} else if (v4) {
		struct iphdr *ip4 = l3;
		struct tcphdr *l4 = (void *)(ip4 + 1);

		/* Normal processing DNATs the packet to the local backend. */
		assert(*status_code == CTX_ACT_REDIRECT);
		if ((void *)(l4 + 1) > data_end)
			test_fatal("TCP header out of bounds");
		assert(ip4->daddr == BACKEND_IP);
		assert(l4->dest == BACKEND_PORT);
		assert(map_count(&cilium_ct4_global));
	} else {
		struct ipv6hdr *ip6 = l3;
		struct tcphdr *l4 = (void *)(ip6 + 1);

		assert(*status_code == CTX_ACT_REDIRECT);
		if ((void *)(l4 + 1) > data_end)
			test_fatal("TCP header out of bounds");
		assert(!memcmp(&ip6->daddr, BACKEND_IP6, sizeof(*BACKEND_IP6)));
		assert(l4->dest == BACKEND_PORT);
		assert(map_count(&cilium_ct6_global));
	}

	test_finish();
}

/* Non-first fragment PEER_IP -> BYPASS_IP via cil_from_netdev. */
static __always_inline int frag_pktgen(struct __ctx_buff *ctx, bool v4)
{
	if (v4)
		return push_packet(ctx, ip_bypass_ingress_frag_v4,
				   sizeof(ip_bypass_ingress_frag_v4));
	return push_packet(ctx, ip_bypass_ingress_frag_v6,
			   sizeof(ip_bypass_ingress_frag_v6));
}

/* Lists BYPASS_IP and receives the packet on the native device. */
static __always_inline int receive_setup(struct __ctx_buff *ctx, bool v4)
{
	reset_state();

	if (v4)
		ip_bypass_v4_add_entry(BYPASS_IP);
	else
		ip_bypass_v6_add_entry(BYPASS_IP6);

	return netdev_receive_packet(ctx);
}

static __always_inline int
frag_check(const struct __ctx_buff *ctx, bool v4, bool bypass)
{
	void *data = (void *)(long)ctx_data(ctx);
	void *data_end = (void *)(long)ctx->data_end;
	__u32 *status_code = data;

	test_init();

	if ((void *)(status_code + 1) > data_end)
		test_fatal("status code out of bounds");

	if (bypass) {
		assert(*status_code == CTX_ACT_OK);
		if (v4) {
			ASSERT_CTX_BUF_OFF("frag_v4_unchanged", "Ether", ctx, sizeof(__u32),
					   ip_bypass_ingress_frag_v4,
					   sizeof(ip_bypass_ingress_frag_v4));
		} else {
			ASSERT_CTX_BUF_OFF("frag_v6_unchanged", "Ether", ctx, sizeof(__u32),
					   ip_bypass_ingress_frag_v6,
					   sizeof(ip_bypass_ingress_frag_v6));
		}
		assert(no_state());
	} else {
		/* Without fragment tracking, normal processing drops fragments. */
		assert(*status_code == CTX_ACT_DROP);
	}

	test_finish();
}

/* PEER_IP -> BYPASS_IP via cil_from_netdev, truncated before the destination
 * address.
 */
static __always_inline int trunc_pktgen(struct __ctx_buff *ctx, bool v4)
{
	if (v4)
		return push_packet(ctx, ip_bypass_ingress_trunc_v4,
				   sizeof(ip_bypass_ingress_trunc_v4));
	return push_packet(ctx, ip_bypass_ingress_trunc_v6,
			   sizeof(ip_bypass_ingress_trunc_v6));
}

/* Normal processing drops packets with a truncated L3 header. */
static __always_inline int trunc_check(const struct __ctx_buff *ctx)
{
	void *data = (void *)(long)ctx_data(ctx);
	void *data_end = (void *)(long)ctx->data_end;
	__u32 *status_code = data;
	struct metrics_key key = {
		.reason = (__u8)-DROP_INVALID,
		.dir = METRIC_INGRESS,
	};

	test_init();

	if ((void *)(status_code + 1) > data_end)
		test_fatal("status code out of bounds");
	assert(*status_code == CTX_ACT_DROP);
	assert_metrics_count(key, 1);

	test_finish();
}

/* BYPASS_IP -> BACKEND_IP via cil_from_host. */
static __always_inline int from_host_pktgen(struct __ctx_buff *ctx, bool v4)
{
	if (v4)
		return push_packet(ctx, ip_bypass_from_host_v4, sizeof(ip_bypass_from_host_v4));
	return push_packet(ctx, ip_bypass_from_host_v6, sizeof(ip_bypass_from_host_v6));
}

static __always_inline int from_host_setup(struct __ctx_buff *ctx, bool v4)
{
	reset_state();

	if (v4) {
		endpoint_v4_add_entry(BACKEND_IP, BACKEND_IFACE, BACKEND_EP_ID, 0, 0, 0,
				      NULL, NULL);
		ip_bypass_v4_add_entry(BYPASS_IP);
		ip_bypass_v4_add_entry(BACKEND_IP);
	} else {
		endpoint_v6_add_entry(BACKEND_IP6, BACKEND_IFACE, BACKEND_EP_ID, 0, 0,
				      NULL, NULL);
		ip_bypass_v6_add_entry(BYPASS_IP6);
		ip_bypass_v6_add_entry(BACKEND_IP6);
	}

	return host_send_packet(ctx);
}

static __always_inline int from_host_check(const struct __ctx_buff *ctx)
{
	void *data = (void *)(long)ctx_data(ctx);
	void *data_end = (void *)(long)ctx->data_end;
	__u32 *status_code = data;

	test_init();

	if ((void *)(status_code + 1) > data_end)
		test_fatal("status code out of bounds");

	/* Delivered to the local endpoint. */
	assert(*status_code == CTX_ACT_REDIRECT);

	test_finish();
}

/* Packets from BYPASS_IP leave unchanged without side effects. Normal
 * processing SNATs them.
 */
PKTGEN(PROG_TYPE, "egress_v4_src_listed")
int egress_v4_src_listed_pktgen(struct __ctx_buff *ctx)
{
	return egress_pktgen(ctx, true);
}

SETUP(PROG_TYPE, "egress_v4_src_listed")
int egress_v4_src_listed_setup(struct __ctx_buff *ctx)
{
	return egress_setup(ctx, true, false, 0);
}

CHECK(PROG_TYPE, "egress_v4_src_listed")
int egress_v4_src_listed_check(const struct __ctx_buff *ctx)
{
	return egress_check(ctx, true, CONFIG(enable_ip_bypass), true);
}

PKTGEN(PROG_TYPE, "egress_v6_src_listed")
int egress_v6_src_listed_pktgen(struct __ctx_buff *ctx)
{
	return egress_pktgen(ctx, false);
}

SETUP(PROG_TYPE, "egress_v6_src_listed")
int egress_v6_src_listed_setup(struct __ctx_buff *ctx)
{
	return egress_setup(ctx, false, false, 0);
}

CHECK(PROG_TYPE, "egress_v6_src_listed")
int egress_v6_src_listed_check(const struct __ctx_buff *ctx)
{
	return egress_check(ctx, false, CONFIG(enable_ip_bypass), true);
}

/* Host traffic is bypassed too. */
PKTGEN(PROG_TYPE, "egress_v4_host_mark")
int egress_v4_host_mark_pktgen(struct __ctx_buff *ctx)
{
	return egress_pktgen(ctx, true);
}

SETUP(PROG_TYPE, "egress_v4_host_mark")
int egress_v4_host_mark_setup(struct __ctx_buff *ctx)
{
	return egress_setup(ctx, true, false, MARK_MAGIC_HOST);
}

CHECK(PROG_TYPE, "egress_v4_host_mark")
int egress_v4_host_mark_check(const struct __ctx_buff *ctx)
{
	return egress_check(ctx, true, CONFIG(enable_ip_bypass), false);
}

PKTGEN(PROG_TYPE, "egress_v6_host_mark")
int egress_v6_host_mark_pktgen(struct __ctx_buff *ctx)
{
	return egress_pktgen(ctx, false);
}

SETUP(PROG_TYPE, "egress_v6_host_mark")
int egress_v6_host_mark_setup(struct __ctx_buff *ctx)
{
	return egress_setup(ctx, false, false, MARK_MAGIC_HOST);
}

CHECK(PROG_TYPE, "egress_v6_host_mark")
int egress_v6_host_mark_check(const struct __ctx_buff *ctx)
{
	return egress_check(ctx, false, CONFIG(enable_ip_bypass), false);
}

/* Mark bits outside MARK_MAGIC_HOST_MASK, which other software on the host can
 * set, are ignored.
 */
PKTGEN(PROG_TYPE, "egress_v4_host_mark_other_bits")
int egress_v4_host_mark_other_bits_pktgen(struct __ctx_buff *ctx)
{
	return egress_pktgen(ctx, true);
}

SETUP(PROG_TYPE, "egress_v4_host_mark_other_bits")
int egress_v4_host_mark_other_bits_setup(struct __ctx_buff *ctx)
{
	return egress_setup(ctx, true, false, MARK_MAGIC_HOST | ~MARK_MAGIC_HOST_MASK);
}

CHECK(PROG_TYPE, "egress_v4_host_mark_other_bits")
int egress_v4_host_mark_other_bits_check(const struct __ctx_buff *ctx)
{
	return egress_check(ctx, true, CONFIG(enable_ip_bypass), false);
}

PKTGEN(PROG_TYPE, "egress_v6_host_mark_other_bits")
int egress_v6_host_mark_other_bits_pktgen(struct __ctx_buff *ctx)
{
	return egress_pktgen(ctx, false);
}

SETUP(PROG_TYPE, "egress_v6_host_mark_other_bits")
int egress_v6_host_mark_other_bits_setup(struct __ctx_buff *ctx)
{
	return egress_setup(ctx, false, false, MARK_MAGIC_HOST | ~MARK_MAGIC_HOST_MASK);
}

CHECK(PROG_TYPE, "egress_v6_host_mark_other_bits")
int egress_v6_host_mark_other_bits_check(const struct __ctx_buff *ctx)
{
	return egress_check(ctx, false, CONFIG(enable_ip_bypass), false);
}

/* Also without the host mark. */
PKTGEN(PROG_TYPE, "egress_v4_other_mark_bits")
int egress_v4_other_mark_bits_pktgen(struct __ctx_buff *ctx)
{
	return egress_pktgen(ctx, true);
}

SETUP(PROG_TYPE, "egress_v4_other_mark_bits")
int egress_v4_other_mark_bits_setup(struct __ctx_buff *ctx)
{
	return egress_setup(ctx, true, false, ~MARK_MAGIC_HOST_MASK);
}

CHECK(PROG_TYPE, "egress_v4_other_mark_bits")
int egress_v4_other_mark_bits_check(const struct __ctx_buff *ctx)
{
	return egress_check(ctx, true, CONFIG(enable_ip_bypass), true);
}

PKTGEN(PROG_TYPE, "egress_v6_other_mark_bits")
int egress_v6_other_mark_bits_pktgen(struct __ctx_buff *ctx)
{
	return egress_pktgen(ctx, false);
}

SETUP(PROG_TYPE, "egress_v6_other_mark_bits")
int egress_v6_other_mark_bits_setup(struct __ctx_buff *ctx)
{
	return egress_setup(ctx, false, false, ~MARK_MAGIC_HOST_MASK);
}

CHECK(PROG_TYPE, "egress_v6_other_mark_bits")
int egress_v6_other_mark_bits_check(const struct __ctx_buff *ctx)
{
	return egress_check(ctx, false, CONFIG(enable_ip_bypass), true);
}

/* Egress only matches the source address. */
PKTGEN(PROG_TYPE, "egress_v4_dst_listed")
int egress_v4_dst_listed_pktgen(struct __ctx_buff *ctx)
{
	return egress_pktgen(ctx, true);
}

SETUP(PROG_TYPE, "egress_v4_dst_listed")
int egress_v4_dst_listed_setup(struct __ctx_buff *ctx)
{
	return egress_setup(ctx, true, true, 0);
}

CHECK(PROG_TYPE, "egress_v4_dst_listed")
int egress_v4_dst_listed_check(const struct __ctx_buff *ctx)
{
	return egress_check(ctx, true, false, true);
}

PKTGEN(PROG_TYPE, "egress_v6_dst_listed")
int egress_v6_dst_listed_pktgen(struct __ctx_buff *ctx)
{
	return egress_pktgen(ctx, false);
}

SETUP(PROG_TYPE, "egress_v6_dst_listed")
int egress_v6_dst_listed_setup(struct __ctx_buff *ctx)
{
	return egress_setup(ctx, false, true, 0);
}

CHECK(PROG_TYPE, "egress_v6_dst_listed")
int egress_v6_dst_listed_check(const struct __ctx_buff *ctx)
{
	return egress_check(ctx, false, false, true);
}

/* Pod traffic keeps its identity mark after the stack masqueraded it to a
 * bypassed address, and is not bypassed.
 */
PKTGEN(PROG_TYPE, "egress_v4_identity_mark")
int egress_v4_identity_mark_pktgen(struct __ctx_buff *ctx)
{
	return egress_pktgen(ctx, true);
}

SETUP(PROG_TYPE, "egress_v4_identity_mark")
int egress_v4_identity_mark_setup(struct __ctx_buff *ctx)
{
	return egress_setup(ctx, true, false, MARK_MAGIC_IDENTITY);
}

CHECK(PROG_TYPE, "egress_v4_identity_mark")
int egress_v4_identity_mark_check(const struct __ctx_buff *ctx)
{
	return egress_check(ctx, true, false, true);
}

PKTGEN(PROG_TYPE, "egress_v6_identity_mark")
int egress_v6_identity_mark_pktgen(struct __ctx_buff *ctx)
{
	return egress_pktgen(ctx, false);
}

SETUP(PROG_TYPE, "egress_v6_identity_mark")
int egress_v6_identity_mark_setup(struct __ctx_buff *ctx)
{
	return egress_setup(ctx, false, false, MARK_MAGIC_IDENTITY);
}

CHECK(PROG_TYPE, "egress_v6_identity_mark")
int egress_v6_identity_mark_check(const struct __ctx_buff *ctx)
{
	return egress_check(ctx, false, false, true);
}

/* Overlay traffic, whose outer source can be a bypassed address, is not
 * bypassed.
 */
PKTGEN(PROG_TYPE, "egress_v4_overlay_mark")
int egress_v4_overlay_mark_pktgen(struct __ctx_buff *ctx)
{
	return egress_pktgen(ctx, true);
}

SETUP(PROG_TYPE, "egress_v4_overlay_mark")
int egress_v4_overlay_mark_setup(struct __ctx_buff *ctx)
{
	return egress_setup(ctx, true, false, MARK_MAGIC_OVERLAY);
}

CHECK(PROG_TYPE, "egress_v4_overlay_mark")
int egress_v4_overlay_mark_check(const struct __ctx_buff *ctx)
{
	return egress_check(ctx, true, false, true);
}

PKTGEN(PROG_TYPE, "egress_v6_overlay_mark")
int egress_v6_overlay_mark_pktgen(struct __ctx_buff *ctx)
{
	return egress_pktgen(ctx, false);
}

SETUP(PROG_TYPE, "egress_v6_overlay_mark")
int egress_v6_overlay_mark_setup(struct __ctx_buff *ctx)
{
	return egress_setup(ctx, false, false, MARK_MAGIC_OVERLAY);
}

CHECK(PROG_TYPE, "egress_v6_overlay_mark")
int egress_v6_overlay_mark_check(const struct __ctx_buff *ctx)
{
	return egress_check(ctx, false, false, true);
}

/* Traffic that Cilium already masqueraded is not bypassed. */
PKTGEN(PROG_TYPE, "egress_v4_snat_done_mark")
int egress_v4_snat_done_mark_pktgen(struct __ctx_buff *ctx)
{
	return egress_pktgen(ctx, true);
}

SETUP(PROG_TYPE, "egress_v4_snat_done_mark")
int egress_v4_snat_done_mark_setup(struct __ctx_buff *ctx)
{
	return egress_setup(ctx, true, false, MARK_MAGIC_SNAT_DONE);
}

CHECK(PROG_TYPE, "egress_v4_snat_done_mark")
int egress_v4_snat_done_mark_check(const struct __ctx_buff *ctx)
{
	return egress_check(ctx, true, false, false);
}

PKTGEN(PROG_TYPE, "egress_v6_snat_done_mark")
int egress_v6_snat_done_mark_pktgen(struct __ctx_buff *ctx)
{
	return egress_pktgen(ctx, false);
}

SETUP(PROG_TYPE, "egress_v6_snat_done_mark")
int egress_v6_snat_done_mark_setup(struct __ctx_buff *ctx)
{
	return egress_setup(ctx, false, false, MARK_MAGIC_SNAT_DONE);
}

CHECK(PROG_TYPE, "egress_v6_snat_done_mark")
int egress_v6_snat_done_mark_check(const struct __ctx_buff *ctx)
{
	return egress_check(ctx, false, false, false);
}

/* Proxy traffic is not bypassed. */
PKTGEN(PROG_TYPE, "egress_v4_proxy_mark")
int egress_v4_proxy_mark_pktgen(struct __ctx_buff *ctx)
{
	return egress_pktgen(ctx, true);
}

SETUP(PROG_TYPE, "egress_v4_proxy_mark")
int egress_v4_proxy_mark_setup(struct __ctx_buff *ctx)
{
	return egress_setup(ctx, true, false, MARK_MAGIC_PROXY_EGRESS);
}

CHECK(PROG_TYPE, "egress_v4_proxy_mark")
int egress_v4_proxy_mark_check(const struct __ctx_buff *ctx)
{
	return egress_check(ctx, true, false, true);
}

PKTGEN(PROG_TYPE, "egress_v6_proxy_mark")
int egress_v6_proxy_mark_pktgen(struct __ctx_buff *ctx)
{
	return egress_pktgen(ctx, false);
}

SETUP(PROG_TYPE, "egress_v6_proxy_mark")
int egress_v6_proxy_mark_setup(struct __ctx_buff *ctx)
{
	return egress_setup(ctx, false, false, MARK_MAGIC_PROXY_EGRESS);
}

CHECK(PROG_TYPE, "egress_v6_proxy_mark")
int egress_v6_proxy_mark_check(const struct __ctx_buff *ctx)
{
	return egress_check(ctx, false, false, true);
}

/* Packets to BYPASS_IP pass unchanged without side effects, even though it
 * is a service frontend. Normal processing DNATs them.
 */
PKTGEN(PROG_TYPE, "ingress_v4_dst_listed")
int ingress_v4_dst_listed_pktgen(struct __ctx_buff *ctx)
{
	return ingress_pktgen(ctx, true);
}

SETUP(PROG_TYPE, "ingress_v4_dst_listed")
int ingress_v4_dst_listed_setup(struct __ctx_buff *ctx)
{
	return ingress_setup(ctx, true, false);
}

CHECK(PROG_TYPE, "ingress_v4_dst_listed")
int ingress_v4_dst_listed_check(const struct __ctx_buff *ctx)
{
	return ingress_check(ctx, true, CONFIG(enable_ip_bypass));
}

PKTGEN(PROG_TYPE, "ingress_v6_dst_listed")
int ingress_v6_dst_listed_pktgen(struct __ctx_buff *ctx)
{
	return ingress_pktgen(ctx, false);
}

SETUP(PROG_TYPE, "ingress_v6_dst_listed")
int ingress_v6_dst_listed_setup(struct __ctx_buff *ctx)
{
	return ingress_setup(ctx, false, false);
}

CHECK(PROG_TYPE, "ingress_v6_dst_listed")
int ingress_v6_dst_listed_check(const struct __ctx_buff *ctx)
{
	return ingress_check(ctx, false, CONFIG(enable_ip_bypass));
}

/* Ingress only matches the destination address. */
PKTGEN(PROG_TYPE, "ingress_v4_src_listed")
int ingress_v4_src_listed_pktgen(struct __ctx_buff *ctx)
{
	return ingress_pktgen(ctx, true);
}

SETUP(PROG_TYPE, "ingress_v4_src_listed")
int ingress_v4_src_listed_setup(struct __ctx_buff *ctx)
{
	return ingress_setup(ctx, true, true);
}

CHECK(PROG_TYPE, "ingress_v4_src_listed")
int ingress_v4_src_listed_check(const struct __ctx_buff *ctx)
{
	return ingress_check(ctx, true, false);
}

PKTGEN(PROG_TYPE, "ingress_v6_src_listed")
int ingress_v6_src_listed_pktgen(struct __ctx_buff *ctx)
{
	return ingress_pktgen(ctx, false);
}

SETUP(PROG_TYPE, "ingress_v6_src_listed")
int ingress_v6_src_listed_setup(struct __ctx_buff *ctx)
{
	return ingress_setup(ctx, false, true);
}

CHECK(PROG_TYPE, "ingress_v6_src_listed")
int ingress_v6_src_listed_check(const struct __ctx_buff *ctx)
{
	return ingress_check(ctx, false, false);
}

/* Fragments without L4 header get the same verdict. */
PKTGEN(PROG_TYPE, "ingress_v4_fragment")
int ingress_v4_fragment_pktgen(struct __ctx_buff *ctx)
{
	return frag_pktgen(ctx, true);
}

SETUP(PROG_TYPE, "ingress_v4_fragment")
int ingress_v4_fragment_setup(struct __ctx_buff *ctx)
{
	return receive_setup(ctx, true);
}

CHECK(PROG_TYPE, "ingress_v4_fragment")
int ingress_v4_fragment_check(const struct __ctx_buff *ctx)
{
	return frag_check(ctx, true, CONFIG(enable_ip_bypass));
}

PKTGEN(PROG_TYPE, "ingress_v6_fragment")
int ingress_v6_fragment_pktgen(struct __ctx_buff *ctx)
{
	return frag_pktgen(ctx, false);
}

SETUP(PROG_TYPE, "ingress_v6_fragment")
int ingress_v6_fragment_setup(struct __ctx_buff *ctx)
{
	return receive_setup(ctx, false);
}

CHECK(PROG_TYPE, "ingress_v6_fragment")
int ingress_v6_fragment_check(const struct __ctx_buff *ctx)
{
	return frag_check(ctx, false, CONFIG(enable_ip_bypass));
}

/* Packets too short to hold the destination address get the verdict of normal
 * processing.
 */
PKTGEN(PROG_TYPE, "ingress_v4_truncated")
int ingress_v4_truncated_pktgen(struct __ctx_buff *ctx)
{
	return trunc_pktgen(ctx, true);
}

SETUP(PROG_TYPE, "ingress_v4_truncated")
int ingress_v4_truncated_setup(struct __ctx_buff *ctx)
{
	return receive_setup(ctx, true);
}

CHECK(PROG_TYPE, "ingress_v4_truncated")
int ingress_v4_truncated_check(const struct __ctx_buff *ctx)
{
	return trunc_check(ctx);
}

PKTGEN(PROG_TYPE, "ingress_v6_truncated")
int ingress_v6_truncated_pktgen(struct __ctx_buff *ctx)
{
	return trunc_pktgen(ctx, false);
}

SETUP(PROG_TYPE, "ingress_v6_truncated")
int ingress_v6_truncated_setup(struct __ctx_buff *ctx)
{
	return receive_setup(ctx, false);
}

CHECK(PROG_TYPE, "ingress_v6_truncated")
int ingress_v6_truncated_check(const struct __ctx_buff *ctx)
{
	return trunc_check(ctx);
}

/* Only native devices bypass. cilium_host does not, even with both addresses
 * listed.
 */
PKTGEN(PROG_TYPE, "from_host_v4_listed")
int from_host_v4_listed_pktgen(struct __ctx_buff *ctx)
{
	return from_host_pktgen(ctx, true);
}

SETUP(PROG_TYPE, "from_host_v4_listed")
int from_host_v4_listed_setup(struct __ctx_buff *ctx)
{
	return from_host_setup(ctx, true);
}

CHECK(PROG_TYPE, "from_host_v4_listed")
int from_host_v4_listed_check(const struct __ctx_buff *ctx)
{
	return from_host_check(ctx);
}

PKTGEN(PROG_TYPE, "from_host_v6_listed")
int from_host_v6_listed_pktgen(struct __ctx_buff *ctx)
{
	return from_host_pktgen(ctx, false);
}

SETUP(PROG_TYPE, "from_host_v6_listed")
int from_host_v6_listed_setup(struct __ctx_buff *ctx)
{
	return from_host_setup(ctx, false);
}

CHECK(PROG_TYPE, "from_host_v6_listed")
int from_host_v6_listed_check(const struct __ctx_buff *ctx)
{
	return from_host_check(ctx);
}
