// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Cilium */

#include <bpf/ctx/skb.h>
#include "common.h"
#include "pktgen.h"

/*
 * Test configurations
 */
#define CLIENT_MAC		mac_one
#define CLIENT_ROUTER_MAC	mac_two
#define BACKEND_ROUTER_MAC	mac_three
#define CLIENT_IP		v4_pod_one
#define BACKEND_IP		v4_pod_two
#define CLIENT_PORT		tcp_src_one
#define BACKEND_PORT		tcp_src_two
#define BACKEND_NODE_IP		v4_ext_one
#define FRONTEND_IP		v4_svc_one
#define FRONTEND_PORT		tcp_svc_one
#define BACKEND_CLUSTER_ID	2
#define BACKEND_IDENTITY	(0x00000000 | (BACKEND_CLUSTER_ID << 16) | 0xff01)

/*
 * Datapath configurations
 */

/* Overlapping PodCIDR is only supported for IPv4 for now */

/* Cluster-aware addressing is mandatory for overlapping PodCIDR support */
#define ENABLE_CLUSTER_AWARE_ADDRESSING		1

/* Import some default values */

/* Import map definitions and some default values */
#include <bpf/config/node.h>

/* Need to undef EVENT_SOURCE here since it is defined in
 * both of common.h and bpf_lxc.c.
 */
#undef EVENT_SOURCE

/* Include an actual datapath code */
#include "lib/bpf_lxc.h"

/* Overwrite (local) cluster_id defined in clustermesh.h */
ASSIGN_CONFIG(__u32, cluster_id, 1)

/* Set the LXC source address to be the address of pod one */
ASSIGN_CONFIG(union v4addr, endpoint_ipv4, { .be32 = CLIENT_IP})

ASSIGN_CONFIG(bool, enable_ipv4, true)
ASSIGN_CONFIG(__u32, security_label, 0x10042)
ASSIGN_CONFIG(bool, enable_conntrack_accounting, true)
ASSIGN_CONFIG(bool, enable_conntrack_telemetry, true)
ASSIGN_CONFIG(bool, enable_nodeport, true)
ASSIGN_CONFIG(bool, enable_bpf_routing, true)

/* Overlapping PodCIDR depends on tunnel */
ASSIGN_CONFIG(bool, enable_tunnel_mode, true)

/* Set dummy ifindex for tunnel device */
ASSIGN_CONFIG(__u32, encap_ifindex, 1)

#include "lib/endpoint.h"
#include "lib/ipcache.h"
#include "lib/lb.h"
#include "lib/policy.h"

/*
 * Tests
 */

static __always_inline int
pktgen_from_lxc(struct __ctx_buff *ctx, bool syn, bool ack)
{
	struct pktgen builder;
	struct tcphdr *l4;
	void *data;

	pktgen__init(&builder, ctx);

	l4 = pktgen__push_ipv4_tcp_packet(&builder,
					  (__u8 *)CLIENT_MAC, (__u8 *)CLIENT_ROUTER_MAC,
					  CLIENT_IP, FRONTEND_IP,
					  CLIENT_PORT, FRONTEND_PORT);
	if (!l4)
		return TEST_ERROR;

	l4->syn = syn ? 1 : 0;
	l4->ack = ack ? 1 : 0;

	data = pktgen__push_data(&builder, default_data, sizeof(default_data));
	if (!data)
		return TEST_ERROR;

	pktgen__finish(&builder);

	return 0;
}

static __always_inline int
pktgen_to_lxc(struct __ctx_buff *ctx, bool syn, bool ack)
{
	struct pktgen builder;
	struct tcphdr *l4;
	void *data;

	pktgen__init(&builder, ctx);

	l4 = pktgen__push_ipv4_tcp_packet(&builder,
					  (__u8 *)BACKEND_ROUTER_MAC,
					  (__u8 *)CLIENT_MAC,
					  BACKEND_IP, CLIENT_IP,
					  BACKEND_PORT, CLIENT_PORT);
	if (!l4)
		return TEST_ERROR;

	l4->syn = syn ? 1 : 0;
	l4->ack = ack ? 1 : 0;

	data = pktgen__push_data(&builder, default_data, sizeof(default_data));
	if (!data)
		return TEST_ERROR;

	pktgen__finish(&builder);

	return 0;
}

static __always_inline int
setup_lxc_to_overlay_syn(struct __ctx_buff *ctx, __be32 backend_ip)
{
	lb_v4_add_service(FRONTEND_IP, FRONTEND_PORT, IPPROTO_TCP, 1, 1);
	lb_v4_add_backend(FRONTEND_IP, FRONTEND_PORT, 1, 1,
			  backend_ip, BACKEND_PORT, IPPROTO_TCP,
			  BACKEND_CLUSTER_ID);

	ipcache_v4_add_entry(backend_ip, BACKEND_CLUSTER_ID, BACKEND_IDENTITY,
			     BACKEND_NODE_IP, 0);

	policy_add_egress_allow_l3_l4_entry(BACKEND_IDENTITY, IPPROTO_TCP,
					    BACKEND_PORT, 0);

	/* Additionally create an endpoint on the local node with the same
	 * IP as that of the target backend, so that we assert that traffic
	 * does not get incorrectly forwarded to it.
	 */
	endpoint_v4_add_entry(backend_ip, 0, 0, 0, UNKNOWN_ID,
			      0, (__u8 *)mac_one, (__u8 *)mac_one);

	return pod_send_packet(ctx);
}

static __always_inline int
check_lxc_to_overlay_syn(struct __ctx_buff *ctx, __be32 backend_ip,
			 __u16 ip_csum, __u16 tcp_csum)
{
	void *data, *data_end;
	__u32 *status_code;
	struct tcphdr *l4;
	struct ethhdr *l2;
	struct iphdr *l3;
	struct ipv4_ct_tuple tuple;
	struct ct_entry *entry;
	__u32 cluster_id;

	test_init();

	data = (void *)(long)ctx_data(ctx);
	data_end = (void *)(long)ctx->data_end;

	if (data + sizeof(__u32) > data_end)
		test_fatal("status code out of bounds");

	status_code = data;

	if (*status_code != CTX_ACT_REDIRECT)
		test_fatal("unexpected status code %d, want %d", *status_code, CTX_ACT_REDIRECT);

	l2 = data + sizeof(__u32);
	if ((void *)l2 + sizeof(struct ethhdr) > data_end)
		test_fatal("l2 out of bounds");

	l3 = (void *)l2 + sizeof(struct ethhdr);
	if ((void *)l3 + sizeof(struct iphdr) > data_end)
		test_fatal("l3 out of bounds");

	l4 = (void *)l3 + sizeof(struct iphdr);
	if ((void *)l4 + sizeof(struct tcphdr) > data_end)
		test_fatal("l4 out of bounds");

	if (memcmp(l2->h_source, (__u8 *)CLIENT_MAC, ETH_ALEN) != 0)
		test_fatal("src MAC has changed")

	if (memcmp(l2->h_dest, (__u8 *)CLIENT_ROUTER_MAC, ETH_ALEN) != 0)
		test_fatal("dst MAC has changed")

	if (l3->saddr != CLIENT_IP)
		test_fatal("src IP has changed");

	if (l3->daddr != backend_ip)
		test_fatal("dst IP hasn't been NATed to remote backend IP");

	if (l3->check != bpf_htons(ip_csum))
		test_fatal("L3 checksum is invalid: %x", bpf_htons(l3->check));

	if (l4->source != CLIENT_PORT)
		test_fatal("src port has changed");

	if (l4->dest != BACKEND_PORT)
		test_fatal("dst port hasn't been NATed to backend port");

	if (l4->check != bpf_htons(tcp_csum))
		test_fatal("L4 checksum is invalid: %x != %x", l4->check, bpf_htons(tcp_csum));

	/* Check service conntrack state is in the default CT */
	tuple.daddr = FRONTEND_IP;
	tuple.saddr = CLIENT_IP;
	tuple.dport = CLIENT_PORT;
	tuple.sport = FRONTEND_PORT;
	tuple.nexthdr = IPPROTO_TCP;
	tuple.flags = TUPLE_F_SERVICE;

	entry = map_lookup_elem(&cilium_ct4_global, &tuple);
	if (!entry)
		test_fatal("couldn't find service conntrack entry");

	/* Check egress conntrack state is in the per-cluster CT */
	tuple.daddr   = CLIENT_IP;
	tuple.saddr   = backend_ip;
	tuple.dport   = BACKEND_PORT;
	tuple.sport   = CLIENT_PORT;
	tuple.nexthdr = IPPROTO_TCP;
	tuple.flags   = TUPLE_F_OUT;

	entry = map_lookup_elem(&per_cluster_ct_tcp4_2, &tuple);
	if (!entry)
		test_fatal("couldn't find egress conntrack entry");

	cluster_id = ctx_get_cluster_id_mark(ctx);
	if (cluster_id != BACKEND_CLUSTER_ID)
		test_fatal("ctx->mark cluster_id should be %u, got %u",
			   BACKEND_CLUSTER_ID, cluster_id);

	test_finish();
}

PKTGEN(PROG_TYPE, "01_lxc_to_overlay_syn")
int lxc_to_overlay_syn_pktgen(struct __ctx_buff *ctx)
{
	return pktgen_from_lxc(ctx, true, false);
}

SETUP(PROG_TYPE, "01_lxc_to_overlay_syn")
int lxc_to_overlay_syn_setup(struct __ctx_buff *ctx)
{
	return setup_lxc_to_overlay_syn(ctx, BACKEND_IP);
}

CHECK(PROG_TYPE, "01_lxc_to_overlay_syn")
int lxc_to_overlay_syn_check(struct __ctx_buff *ctx)
{
	return check_lxc_to_overlay_syn(ctx, BACKEND_IP, 0xf968, 0x35ec);
}

PKTGEN(PROG_TYPE, "01_bis_lxc_to_overlay_syn_same_ip")
int lxc_to_overlay_syn_same_ip_pktgen(struct __ctx_buff *ctx)
{
	return pktgen_from_lxc(ctx, true, false);
}

SETUP(PROG_TYPE, "01_bis_lxc_to_overlay_syn_same_ip")
int lxc_to_overlay_syn_same_ip_setup(struct __ctx_buff *ctx)
{
	return setup_lxc_to_overlay_syn(ctx, CLIENT_IP);
}

CHECK(PROG_TYPE, "01_bis_lxc_to_overlay_syn_same_ip")
int lxc_to_overlay_syn_same_ip_check(struct __ctx_buff *ctx)
{
	return check_lxc_to_overlay_syn(ctx, CLIENT_IP, 0xf969, 0x35ed);
}

PKTGEN(PROG_TYPE, "02_overlay_to_lxc_synack")
int overlay_to_lxc_synack_pktgen(struct __ctx_buff *ctx)
{
	return pktgen_to_lxc(ctx, true, true);
}

SETUP(PROG_TYPE, "02_overlay_to_lxc_synack")
int overlay_to_lxc_synack_setup(struct __ctx_buff *ctx)
{
	/* Emulate metadata filled by ipv4_local_delivery on bpf_overlay */
	local_delivery_fill_meta(ctx, BACKEND_IDENTITY, true, false, false, true, 2);

	return pod_receive_packet_by_tailcall(ctx);
}

CHECK(PROG_TYPE, "02_overlay_to_lxc_synack")
int overlay_to_lxc_synack_check(struct __ctx_buff *ctx)
{
	void *data, *data_end;
	__u32 *status_code;
	struct tcphdr *l4;
	struct ethhdr *l2;
	struct iphdr *l3;
	struct ipv4_ct_tuple tuple;
	struct ct_entry *entry;

	test_init();

	data = (void *)(long)ctx_data(ctx);
	data_end = (void *)(long)ctx->data_end;

	if (data + sizeof(__u32) > data_end)
		test_fatal("status code out of bounds");

	status_code = data;

	if (*status_code != CTX_ACT_REDIRECT)
		test_fatal("unexpected status code %d, want %d", *status_code, CTX_ACT_REDIRECT);

	l2 = data + sizeof(__u32);
	if ((void *)l2 + sizeof(struct ethhdr) > data_end)
		test_fatal("l2 out of bounds");

	l3 = (void *)l2 + sizeof(struct ethhdr);
	if ((void *)l3 + sizeof(struct iphdr) > data_end)
		test_fatal("l3 out of bounds");

	l4 = (void *)l3 + sizeof(struct iphdr);
	if ((void *)l4 + sizeof(struct tcphdr) > data_end)
		test_fatal("l4 out of bounds");

	if (memcmp(l2->h_source, (__u8 *)BACKEND_ROUTER_MAC, ETH_ALEN) != 0)
		test_fatal("src MAC has changed")

	if (memcmp(l2->h_dest, (__u8 *)CLIENT_MAC, ETH_ALEN) != 0)
		test_fatal("dst MAC has changed")

	if (l3->saddr != FRONTEND_IP)
		test_fatal("src IP is not service frontend IP");

	if (l3->daddr != CLIENT_IP)
		test_fatal("dst IP is not client IP");

	if (l3->check != bpf_htons(0x402))
		test_fatal("L3 checksum is invalid: %x", bpf_htons(l3->check));

	if (l4->source != FRONTEND_PORT)
		test_fatal("src port is not service frontend port");

	if (l4->dest != CLIENT_PORT)
		test_fatal("dst port is not client port");

	if (l4->check != bpf_htons(0xc2c5))
		test_fatal("L4 checksum is invalid: %x != %x", l4->check, bpf_htons(0xc2c5));

	/* Make sure we hit the conntrack entry */
	tuple.daddr   = CLIENT_IP;
	tuple.saddr   = BACKEND_IP;
	tuple.dport   = BACKEND_PORT;
	tuple.sport   = CLIENT_PORT;
	tuple.nexthdr = IPPROTO_TCP;
	tuple.flags   = TUPLE_F_OUT;

	entry = map_lookup_elem(&per_cluster_ct_tcp4_2, &tuple);
	if (!entry)
		test_fatal("couldn't find egress conntrack entry");

	if (entry->packets != 2)
		test_fatal("rx packet didn't hit ingress conntrack entry");

	assert_ct_stats_packets4(&tuple, 1, 1);

	test_finish();
}

PKTGEN(PROG_TYPE, "03_lxc_to_overlay_ack")
int lxc_to_overlay_ack_pktgen(struct __ctx_buff *ctx)
{
	return pktgen_from_lxc(ctx, false, true);
}

SETUP(PROG_TYPE, "03_lxc_to_overlay_ack")
int lxc_to_overlay_ack_setup(struct __ctx_buff *ctx)
{
	return pod_send_packet(ctx);
}

CHECK(PROG_TYPE, "03_lxc_to_overlay_ack")
int lxc_to_overlay_ack_check(struct __ctx_buff *ctx)
{
	void *data, *data_end;
	__u32 *status_code;
	struct tcphdr *l4;
	struct ethhdr *l2;
	struct iphdr *l3;
	struct ipv4_ct_tuple tuple;
	struct ct_entry *entry;

	test_init();

	data = (void *)(long)ctx_data(ctx);
	data_end = (void *)(long)ctx->data_end;

	if (data + sizeof(__u32) > data_end)
		test_fatal("status code out of bounds");

	status_code = data;

	if (*status_code != CTX_ACT_REDIRECT)
		test_fatal("unexpected status code %d, want %d", *status_code, CTX_ACT_REDIRECT);

	l2 = data + sizeof(__u32);
	if ((void *)l2 + sizeof(struct ethhdr) > data_end)
		test_fatal("l2 out of bounds");

	l3 = (void *)l2 + sizeof(struct ethhdr);
	if ((void *)l3 + sizeof(struct iphdr) > data_end)
		test_fatal("l3 out of bounds");

	l4 = (void *)l3 + sizeof(struct iphdr);
	if ((void *)l4 + sizeof(struct tcphdr) > data_end)
		test_fatal("l4 out of bounds");

	if (memcmp(l2->h_source, (__u8 *)CLIENT_MAC, ETH_ALEN) != 0)
		test_fatal("src MAC has changed")

	if (memcmp(l2->h_dest, (__u8 *)CLIENT_ROUTER_MAC, ETH_ALEN) != 0)
		test_fatal("dst MAC has changed")

	if (l3->saddr != CLIENT_IP)
		test_fatal("src IP has changed");

	if (l3->daddr != BACKEND_IP)
		test_fatal("dst IP hasn't been NATed to remote backend IP");

	if (l3->check != bpf_htons(0xf968))
		test_fatal("L3 checksum is invalid: %x", bpf_htons(l3->check));

	if (l4->source != CLIENT_PORT)
		test_fatal("src port has changed");

	if (l4->dest != BACKEND_PORT)
		test_fatal("dst port hasn't been NATed to backend port");

	if (l4->check != bpf_htons(0x35de))
		test_fatal("L4 checksum is invalid: %x != %x", l4->check, bpf_htons(0x35de));

	/* Make sure we hit the conntrack entry */
	tuple.daddr   = CLIENT_IP;
	tuple.saddr   = BACKEND_IP;
	tuple.dport   = BACKEND_PORT;
	tuple.sport   = CLIENT_PORT;
	tuple.nexthdr = IPPROTO_TCP;
	tuple.flags   = TUPLE_F_OUT;

	entry = map_lookup_elem(&per_cluster_ct_tcp4_2, &tuple);
	if (!entry)
		test_fatal("couldn't find egress conntrack entry");

	if (entry->packets != 3)
		test_fatal("tx packet didn't hit egress conntrack entry");

	assert_ct_stats_packets4(&tuple, 1, 2);

	test_finish();
}
