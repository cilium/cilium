// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Cilium */

#include <bpf/ctx/skb.h>
#include "common.h"
#include "pktgen.h"

#define ENABLE_IPV6		1

/* GH#50064: a N/S LB selects this endpoint as local backend. The endpoint's
 * ingress CT entry must get node_port, so that from-container RevDNATs the
 * reply and routes it with the service address as source.
 *
 * Direct connections to the endpoint must not be marked as NodePort and
 * their replies must retain the backend address as source.
 *
 * Both scenarios are tested for IPv4 and IPv6. Each case consists of two
 * steps: delivering the client's SYN to the backend and sending the
 * backend's SYN-ACK using the CT state established by the first step.
 */

#define CLIENT_IP		v4_ext_one
#define CLIENT_IPV6		v6_ext_node_one
#define CLIENT_PORT		__bpf_htons(53758)

#define FRONTEND_IP		v4_svc_one
#define FRONTEND_IPV6		v6_svc_one
#define FRONTEND_PORT		__bpf_htons(80)

#define GATEWAY_IP		v4_node_two
#define GATEWAY_IPV6		v6_node_two

#define BACKEND_IP		v4_pod_two
#define BACKEND_IPV6		v6_pod_two
#define BACKEND_PORT		__bpf_htons(8080)

#define DEFAULT_IFACE		24
#define REVNAT_ID		109

static volatile const __u8 *node_mac = mac_one;
static volatile const __u8 *backend_mac = mac_two;

#define fib_lookup mock_fib_lookup

static __always_inline long
mock_fib_lookup(void *ctx, struct bpf_fib_lookup *params, int plen, __u32 flags);

#define redirect_neigh mock_redirect_neigh

static __always_inline int
mock_redirect_neigh(int ifindex, const struct bpf_redir_neigh *params, int plen,
		    __u32 flags);

#include "lib/bpf_lxc.h"

ASSIGN_CONFIG(bool, enable_ipv4, true)
ASSIGN_CONFIG(bool, enable_ipv6, true)
ASSIGN_CONFIG(union v4addr, endpoint_ipv4, { .be32 = BACKEND_IP })
ASSIGN_CONFIG(union v6addr, endpoint_ipv6, { .addr = v6_pod_two_addr })
ASSIGN_CONFIG(bool, enable_nodeport, true)

#include "lib/clear.h"
#include "lib/lb.h"
#include "lib/policy.h"

/* Record redirect_neigh() calls to verify that the reply is redirected
 * through the next hop selected by the FIB lookup.
 */
struct redirect_recorder {
	__u32 calls;
	__u32 ifindex;
	struct bpf_redir_neigh nh;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(key_size, sizeof(__u32));
	__uint(value_size, sizeof(struct redirect_recorder));
	__uint(max_entries, 1);
} redirect_recorder_map __section_maps_btf;

/* Emulate source-based routing on a single egress device. Traffic
 * originating from the service address uses the gateway as next hop,
 * while traffic originating from the backend address retains the
 * original destination as next hop.
 */
static __always_inline long
mock_fib_lookup(__maybe_unused void *ctx, struct bpf_fib_lookup *params,
		__maybe_unused int plen, __maybe_unused __u32 flags)
{
	params->ifindex = DEFAULT_IFACE;

	if (params->family == AF_INET) {
		if (params->ipv4_src == FRONTEND_IP)
			params->ipv4_dst = GATEWAY_IP;
	} else if (ipv6_addr_equals((union v6addr *)params->ipv6_src,
				    (union v6addr *)FRONTEND_IPV6)) {
		ipv6_addr_copy((union v6addr *)params->ipv6_dst,
			       (union v6addr *)GATEWAY_IPV6);
	}

	return BPF_FIB_LKUP_RET_SUCCESS;
}

/* Capture the selected egress interface and next hop instead of
 * performing the actual redirect.
 */
static __always_inline int
mock_redirect_neigh(int ifindex, const struct bpf_redir_neigh *params,
		    __maybe_unused int plen, __maybe_unused __u32 flags)
{
	__u32 key = 0;
	struct redirect_recorder *rec = map_lookup_elem(&redirect_recorder_map, &key);

	if (!rec || !params)
		return CTX_ACT_DROP;

	rec->calls++;
	rec->ifindex = ifindex;
	rec->nh = *params;

	return CTX_ACT_REDIRECT;
}

static __always_inline int
build_v4(struct __ctx_buff *ctx, bool to_backend)
{
	struct pktgen builder;
	struct tcphdr *l4;

	pktgen__init(&builder, ctx);

	if (to_backend)
		l4 = pktgen__push_ipv4_tcp_packet(&builder,
						  (__u8 *)node_mac, (__u8 *)backend_mac,
						  CLIENT_IP, BACKEND_IP,
						  CLIENT_PORT, BACKEND_PORT);
	else
		l4 = pktgen__push_ipv4_tcp_packet(&builder,
						  (__u8 *)backend_mac, (__u8 *)node_mac,
						  BACKEND_IP, CLIENT_IP,
						  BACKEND_PORT, CLIENT_PORT);
	if (!l4)
		return TEST_ERROR;

	l4->syn = 1;
	l4->ack = to_backend ? 0 : 1;

	pktgen__finish(&builder);
	return 0;
}

static __always_inline int
build_v6(struct __ctx_buff *ctx, bool to_backend)
{
	struct pktgen builder;
	struct tcphdr *l4;

	pktgen__init(&builder, ctx);

	if (to_backend)
		l4 = pktgen__push_ipv6_tcp_packet(&builder,
						  (__u8 *)node_mac, (__u8 *)backend_mac,
						  (__u8 *)CLIENT_IPV6, (__u8 *)BACKEND_IPV6,
						  CLIENT_PORT, BACKEND_PORT);
	else
		l4 = pktgen__push_ipv6_tcp_packet(&builder,
						  (__u8 *)backend_mac, (__u8 *)node_mac,
						  (__u8 *)BACKEND_IPV6, (__u8 *)CLIENT_IPV6,
						  BACKEND_PORT, CLIENT_PORT);
	if (!l4)
		return TEST_ERROR;

	l4->syn = 1;
	l4->ack = to_backend ? 0 : 1;

	pktgen__finish(&builder);
	return 0;
}

/* Look up the endpoint's ingress CT entry created by the SYN step. */
static __always_inline struct ct_entry *lookup_v4(void)
{
	struct ipv4_ct_tuple tuple = {
		.nexthdr = IPPROTO_TCP,
		.saddr = BACKEND_IP,
		.daddr = CLIENT_IP,
		.sport = CLIENT_PORT,
		.dport = BACKEND_PORT,
		.flags = TUPLE_F_IN,
	};

	return map_lookup_elem(&cilium_ct4_global, &tuple);
}

/* See comment in lookup_v4(). */
static __always_inline struct ct_entry *lookup_v6(void)
{
	struct ipv6_ct_tuple tuple __align_stack_8 = {
		.nexthdr = IPPROTO_TCP,
		.saddr = *(union v6addr *)BACKEND_IPV6,
		.daddr = *(union v6addr *)CLIENT_IPV6,
		.sport = CLIENT_PORT,
		.dport = BACKEND_PORT,
		.flags = TUPLE_F_IN,
	};

	return map_lookup_elem(&cilium_ct6_global, &tuple);
}

static __always_inline struct redirect_recorder *lookup_recorder(void)
{
	__u32 key = 0;

	return map_lookup_elem(&redirect_recorder_map, &key);
}

static __always_inline int reset_recorder(void)
{
	struct redirect_recorder *rec = lookup_recorder();

	if (!rec)
		return TEST_ERROR;

	memset(rec, 0, sizeof(*rec));
	return 0;
}

/* For NodePort connections, seed the egress CT entry that nodeport_lb4()
 * creates in from-netdev. For direct connections, leave it absent.
 *
 * Then deliver the SYN the way ipv4_local_delivery() does.
 */
static __always_inline int
setup_syn_v4(struct __ctx_buff *ctx, bool nodeport)
{
	struct ipv4_ct_tuple tuple = {
		.nexthdr = IPPROTO_TCP,
		.saddr = BACKEND_IP,
		.daddr = CLIENT_IP,
		.sport = CLIENT_PORT,
		.dport = BACKEND_PORT,
		.flags = TUPLE_F_OUT,
	};
	struct ct_state state = {
		.node_port = 1,
		.rev_nat_index = REVNAT_ID,
	};

	if (reset_recorder())
		return TEST_ERROR;

	clear_map(&cilium_ct4_global);
	lb_v4_add_service(FRONTEND_IP, FRONTEND_PORT, IPPROTO_TCP, 1, REVNAT_ID);
	policy_add_ingress_allow_all_entry();

	if (nodeport &&
	    ct_create4(&cilium_ct4_global, NULL, &tuple, ctx, CT_EGRESS, &state, NULL))
		return TEST_ERROR;

	local_delivery_fill_meta(ctx, WORLD_ID, false, false, false, false, 0);
	return pod_receive_packet_by_tailcall(ctx);
}

/* See comment in setup_syn_v4(). */
static __always_inline int
setup_syn_v6(struct __ctx_buff *ctx, bool nodeport)
{
	struct ipv6_ct_tuple tuple __align_stack_8 = {
		.nexthdr = IPPROTO_TCP,
		.saddr = *(union v6addr *)BACKEND_IPV6,
		.daddr = *(union v6addr *)CLIENT_IPV6,
		.sport = CLIENT_PORT,
		.dport = BACKEND_PORT,
		.flags = TUPLE_F_OUT,
	};
	struct ct_state state = {
		.node_port = 1,
		.rev_nat_index = REVNAT_ID,
	};

	if (reset_recorder())
		return TEST_ERROR;

	clear_map(&cilium_ct6_global);
	lb_v6_add_service((union v6addr *)FRONTEND_IPV6, FRONTEND_PORT, IPPROTO_TCP,
			  1, REVNAT_ID);
	policy_add_ingress_allow_all_entry();

	if (nodeport &&
	    ct_create6(&cilium_ct6_global, NULL, &tuple, ctx, CT_EGRESS, &state, NULL))
		return TEST_ERROR;

	local_delivery_fill_meta(ctx, WORLD_ID, false, false, false, false, 0);
	return pod_receive_packet_by_tailcall(ctx);
}

/* Verify that the SYN was accepted and that the endpoint's ingress
 * CT entry is marked as NodePort only for N/S LB connections.
 */
static __always_inline int
check_syn(const struct __ctx_buff *ctx, const struct ct_entry *entry, bool nodeport)
{
	void *data = (void *)(long)ctx_data(ctx);
	void *data_end = (void *)(long)ctx->data_end;
	__u32 *status_code = data;

	test_init();

	if (data + sizeof(__u32) > data_end)
		test_fatal("status code out of bounds");

	assert(*status_code == CTX_ACT_OK);

	if (!entry)
		test_fatal("no ingress CT entry");

	if (entry->node_port != nodeport)
		test_fatal("CT entry node_port is %d, want %d",
			   entry->node_port, nodeport);

	test_finish();
}

/* For NodePort connections, verify that reverse DNAT restores the
 * service address and port, and that the reply is redirected through
 * the next hop selected for the service source address.
 *
 * For direct connections, verify that the backend address and port
 * are preserved and that the reply is passed to the stack.
 */
static __always_inline int
check_synack_v4(const struct __ctx_buff *ctx, bool nodeport)
{
	void *data = (void *)(long)ctx_data(ctx);
	void *data_end = (void *)(long)ctx->data_end;
	__u32 *status_code = data;
	struct iphdr *l3 = data + sizeof(__u32) + sizeof(struct ethhdr);
	struct tcphdr *l4 = (void *)(l3 + 1);
	struct redirect_recorder *rec = lookup_recorder();

	test_init();

	if ((void *)(l4 + 1) > data_end)
		test_fatal("packet out of bounds");

	if (!rec)
		test_fatal("no redirect recorder");

	assert(l3->daddr == CLIENT_IP);
	assert(l4->dest == CLIENT_PORT);
	assert(ctx_snat_done(ctx) == nodeport);

	if (nodeport) {
		assert(*status_code == CTX_ACT_REDIRECT);
		assert(l3->saddr == FRONTEND_IP);
		assert(l4->source == FRONTEND_PORT);
		assert(rec->calls == 1);
		assert(rec->ifindex == DEFAULT_IFACE);
		assert(rec->nh.nh_family == AF_INET);
		assert(rec->nh.ipv4_nh == GATEWAY_IP);
	} else {
		assert(*status_code == CTX_ACT_OK);
		assert(l3->saddr == BACKEND_IP);
		assert(l4->source == BACKEND_PORT);
		assert(rec->calls == 0);
	}

	test_finish();
}

/* See comment in check_synack_v4(). */
static __always_inline int
check_synack_v6(const struct __ctx_buff *ctx, bool nodeport)
{
	void *data = (void *)(long)ctx_data(ctx);
	void *data_end = (void *)(long)ctx->data_end;
	__u32 *status_code = data;
	struct ipv6hdr *l3 = data + sizeof(__u32) + sizeof(struct ethhdr);
	struct tcphdr *l4 = (void *)(l3 + 1);
	struct redirect_recorder *rec = lookup_recorder();

	test_init();

	if ((void *)(l4 + 1) > data_end)
		test_fatal("packet out of bounds");

	if (!rec)
		test_fatal("no redirect recorder");

	assert(ipv6_addr_equals((union v6addr *)&l3->daddr,
				(union v6addr *)CLIENT_IPV6));
	assert(l4->dest == CLIENT_PORT);
	assert(ctx_snat_done(ctx) == nodeport);

	if (nodeport) {
		assert(*status_code == CTX_ACT_REDIRECT);
		assert(ipv6_addr_equals((union v6addr *)&l3->saddr,
					(union v6addr *)FRONTEND_IPV6));
		assert(l4->source == FRONTEND_PORT);
		assert(rec->calls == 1);
		assert(rec->ifindex == DEFAULT_IFACE);
		assert(rec->nh.nh_family == AF_INET6);
		assert(ipv6_addr_equals((union v6addr *)rec->nh.ipv6_nh,
					(union v6addr *)GATEWAY_IPV6));
	} else {
		assert(*status_code == CTX_ACT_OK);
		assert(ipv6_addr_equals((union v6addr *)&l3->saddr,
					(union v6addr *)BACKEND_IPV6));
		assert(l4->source == BACKEND_PORT);
		assert(rec->calls == 0);
	}

	test_finish();
}

/* IPv4: the endpoint is the local backend of a N/S LB connection. */

PKTGEN(PROG_TYPE, "01_v4_nodeport_1_syn")
int v4_nodeport_syn_pktgen(struct __ctx_buff *ctx)
{
	return build_v4(ctx, true);
}

SETUP(PROG_TYPE, "01_v4_nodeport_1_syn")
int v4_nodeport_syn_setup(struct __ctx_buff *ctx)
{
	return setup_syn_v4(ctx, true);
}

CHECK(PROG_TYPE, "01_v4_nodeport_1_syn")
int v4_nodeport_syn_check(const struct __ctx_buff *ctx)
{
	return check_syn(ctx, lookup_v4(), true);
}

PKTGEN(PROG_TYPE, "01_v4_nodeport_2_synack")
int v4_nodeport_synack_pktgen(struct __ctx_buff *ctx)
{
	return build_v4(ctx, false);
}

SETUP(PROG_TYPE, "01_v4_nodeport_2_synack")
int v4_nodeport_synack_setup(struct __ctx_buff *ctx)
{
	return pod_send_packet(ctx);
}

CHECK(PROG_TYPE, "01_v4_nodeport_2_synack")
int v4_nodeport_synack_check(const struct __ctx_buff *ctx)
{
	return check_synack_v4(ctx, true);
}

/* IPv4: the client connects to the endpoint directly. */

PKTGEN(PROG_TYPE, "02_v4_direct_1_syn")
int v4_direct_syn_pktgen(struct __ctx_buff *ctx)
{
	return build_v4(ctx, true);
}

SETUP(PROG_TYPE, "02_v4_direct_1_syn")
int v4_direct_syn_setup(struct __ctx_buff *ctx)
{
	return setup_syn_v4(ctx, false);
}

CHECK(PROG_TYPE, "02_v4_direct_1_syn")
int v4_direct_syn_check(const struct __ctx_buff *ctx)
{
	return check_syn(ctx, lookup_v4(), false);
}

PKTGEN(PROG_TYPE, "02_v4_direct_2_synack")
int v4_direct_synack_pktgen(struct __ctx_buff *ctx)
{
	return build_v4(ctx, false);
}

SETUP(PROG_TYPE, "02_v4_direct_2_synack")
int v4_direct_synack_setup(struct __ctx_buff *ctx)
{
	return pod_send_packet(ctx);
}

CHECK(PROG_TYPE, "02_v4_direct_2_synack")
int v4_direct_synack_check(const struct __ctx_buff *ctx)
{
	return check_synack_v4(ctx, false);
}

/* IPv6: the endpoint is the local backend of a N/S LB connection. */

PKTGEN(PROG_TYPE, "03_v6_nodeport_1_syn")
int v6_nodeport_syn_pktgen(struct __ctx_buff *ctx)
{
	return build_v6(ctx, true);
}

SETUP(PROG_TYPE, "03_v6_nodeport_1_syn")
int v6_nodeport_syn_setup(struct __ctx_buff *ctx)
{
	return setup_syn_v6(ctx, true);
}

CHECK(PROG_TYPE, "03_v6_nodeport_1_syn")
int v6_nodeport_syn_check(const struct __ctx_buff *ctx)
{
	return check_syn(ctx, lookup_v6(), true);
}

PKTGEN(PROG_TYPE, "03_v6_nodeport_2_synack")
int v6_nodeport_synack_pktgen(struct __ctx_buff *ctx)
{
	return build_v6(ctx, false);
}

SETUP(PROG_TYPE, "03_v6_nodeport_2_synack")
int v6_nodeport_synack_setup(struct __ctx_buff *ctx)
{
	return pod_send_packet(ctx);
}

CHECK(PROG_TYPE, "03_v6_nodeport_2_synack")
int v6_nodeport_synack_check(const struct __ctx_buff *ctx)
{
	return check_synack_v6(ctx, true);
}

/* IPv6: the client connects to the endpoint directly. */

PKTGEN(PROG_TYPE, "04_v6_direct_1_syn")
int v6_direct_syn_pktgen(struct __ctx_buff *ctx)
{
	return build_v6(ctx, true);
}

SETUP(PROG_TYPE, "04_v6_direct_1_syn")
int v6_direct_syn_setup(struct __ctx_buff *ctx)
{
	return setup_syn_v6(ctx, false);
}

CHECK(PROG_TYPE, "04_v6_direct_1_syn")
int v6_direct_syn_check(const struct __ctx_buff *ctx)
{
	return check_syn(ctx, lookup_v6(), false);
}

PKTGEN(PROG_TYPE, "04_v6_direct_2_synack")
int v6_direct_synack_pktgen(struct __ctx_buff *ctx)
{
	return build_v6(ctx, false);
}

SETUP(PROG_TYPE, "04_v6_direct_2_synack")
int v6_direct_synack_setup(struct __ctx_buff *ctx)
{
	return pod_send_packet(ctx);
}

CHECK(PROG_TYPE, "04_v6_direct_2_synack")
int v6_direct_synack_check(const struct __ctx_buff *ctx)
{
	return check_synack_v6(ctx, false);
}
