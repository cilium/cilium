// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Cilium */

#include <bpf/ctx/skb.h>
#include "common.h"
#include "pktgen.h"

static volatile __u32 tunnel_remote_ipv4;

static __always_inline int
mock_ctx_set_tunnel_key(struct __sk_buff *ctx, const struct bpf_tunnel_key *key,
			__u32 size, __u32 flags)
{
	tunnel_remote_ipv4 = key->remote_ipv4;
	return skb_set_tunnel_key(ctx, key, size, flags);
}

#undef ctx_set_tunnel_key
#define ctx_set_tunnel_key mock_ctx_set_tunnel_key

/*
 * Test configurations
 */
#define BACKEND_MAC			mac_one
#define BACKEND_ROUTER_MAC		mac_two
#define CLIENT_IP			v4_pod_one
#define BACKEND_IP			v4_pod_two
#define CLIENT_NODE_IP			v4_ext_one
#define CLIENT_TUNNEL_IP		v4_node_two
#define BACKEND_PORT			tcp_src_one
#define CLIENT_INTER_CLUSTER_SNAT_PORT	tcp_src_two
#define CLIENT_CLUSTER_ID		1
#define CLIENT_IDENTITY			(0x00000000 | (CLIENT_CLUSTER_ID << 16) | 0xff01)

/*
 * Datapath configurations
 */

/* Overlapping PodCIDR is only supported for IPv4 for now */

/* Cluster-aware addressing is mandatory for overlapping PodCIDR support */
#define ENABLE_CLUSTER_AWARE_ADDRESSING		1
#define ENABLE_INTER_CLUSTER_SNAT		1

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

/* Set the LXC source address to be the address of the backend pod */
ASSIGN_CONFIG(union v4addr, endpoint_ipv4, { .be32 = BACKEND_IP})

ASSIGN_CONFIG(bool, enable_ipv4, true)
ASSIGN_CONFIG(bool, enable_conntrack_accounting, true)
ASSIGN_CONFIG(bool, enable_nodeport, true)
ASSIGN_CONFIG(bool, enable_conntrack_telemetry, true)

/* Overlapping PodCIDR depends on tunnel */
ASSIGN_CONFIG(bool, enable_tunnel_mode, true)

/* Set dummy ifindex for tunnel device */
ASSIGN_CONFIG(__u32, encap_ifindex, 1)

#include "lib/ipcache.h"
#include "lib/policy.h"

/*
 * Tests
 */

static __always_inline int
pktgen_to_lxc(struct __ctx_buff *ctx, bool syn, bool ack)
{
	struct pktgen builder;
	struct tcphdr *l4;
	void *data;

	pktgen__init(&builder, ctx);

	l4 = pktgen__push_ipv4_tcp_packet(&builder,
					  (__u8 *)BACKEND_ROUTER_MAC,
					  (__u8 *)BACKEND_MAC,
					  CLIENT_NODE_IP, BACKEND_IP,
					  CLIENT_INTER_CLUSTER_SNAT_PORT, BACKEND_PORT);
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
pktgen_from_lxc(struct __ctx_buff *ctx, bool syn, bool ack)
{
	struct pktgen builder;
	struct tcphdr *l4;
	void *data;

	pktgen__init(&builder, ctx);

	l4 = pktgen__push_ipv4_tcp_packet(&builder,
					  (__u8 *)BACKEND_MAC,
					  (__u8 *)BACKEND_ROUTER_MAC,
					  BACKEND_IP, CLIENT_NODE_IP,
					  BACKEND_PORT, CLIENT_INTER_CLUSTER_SNAT_PORT);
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

PKTGEN(PROG_TYPE, "01_overlay_to_lxc_syn")
int overlay_to_lxc_syn_pktgen(struct __ctx_buff *ctx)
{
	return pktgen_to_lxc(ctx, true, false);
}

SETUP(PROG_TYPE, "01_overlay_to_lxc_syn")
int overlay_to_lxc_syn_setup(struct __ctx_buff *ctx)
{
	/*
	 * Apply policy based on the remote "real"
	 * identity instead of remote-node identity.
	 */
	policy_add_ingress_allow_l3_l4_entry(CLIENT_IDENTITY, IPPROTO_TCP,
					     BACKEND_PORT, 0);

	/* Emulate metadata filled by ipv4_local_delivery on bpf_overlay */
	local_delivery_fill_meta(ctx, CLIENT_IDENTITY, true, false, false, true, 0);

	return pod_receive_packet_by_tailcall(ctx);
}

CHECK(PROG_TYPE, "01_overlay_to_lxc_syn")
int overlay_to_lxc_syn_check(struct __ctx_buff *ctx)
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

	if (memcmp(l2->h_dest, (__u8 *)BACKEND_MAC, ETH_ALEN) != 0)
		test_fatal("dst MAC has changed")

	if (l3->saddr != CLIENT_NODE_IP)
		test_fatal("src IP has changed");

	if (l3->daddr != BACKEND_IP)
		test_fatal("dst IP has changed");

	if (l3->check != bpf_htons(0x4111))
		test_fatal("L3 checksum is invalid: %x", bpf_htons(l3->check));

	if (l4->source != CLIENT_INTER_CLUSTER_SNAT_PORT)
		test_fatal("src port has changed");

	if (l4->dest != BACKEND_PORT)
		test_fatal("dst port has changed");

	if (l4->check != bpf_htons(0x7d94))
		test_fatal("L4 checksum is invalid: %x != %x", l4->check, bpf_htons(0x7d94));

	/* Check ingress conntrack state is in the default CT */
	tuple.daddr   = CLIENT_NODE_IP;
	tuple.saddr   = BACKEND_IP;
	tuple.dport   = BACKEND_PORT;
	tuple.sport   = CLIENT_INTER_CLUSTER_SNAT_PORT;
	tuple.nexthdr = IPPROTO_TCP;
	tuple.flags   = TUPLE_F_IN;

	entry = map_lookup_elem(&cilium_ct4_global, &tuple);
	if (!entry)
		test_fatal("couldn't find ingress conntrack entry");

	if (!entry->from_tunnel)
		test_fatal("from_tunnel flag is not set on ingress conntrack entry");

	if (entry->src_sec_id != CLIENT_IDENTITY)
		test_fatal("src_security_identity is not client identity");

	test_finish();
}

PKTGEN(PROG_TYPE, "02_lxc_to_overlay_synack")
int lxc_to_overlay_synack_pktgen(struct __ctx_buff *ctx)
{
	return pktgen_from_lxc(ctx, true, true);
}

SETUP(PROG_TYPE, "02_lxc_to_overlay_synack")
int lxc_to_overlay_synack_setup(struct __ctx_buff *ctx)
{
	ipcache_v4_add_entry_with_flags(CLIENT_NODE_IP, 0, REMOTE_NODE_ID,
					0, 0, true, true);

	return pod_send_packet(ctx);
}

CHECK(PROG_TYPE, "02_lxc_to_overlay_synack")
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

	if (memcmp(l2->h_source, (__u8 *)BACKEND_MAC, ETH_ALEN) != 0)
		test_fatal("src MAC has changed");

	if (memcmp(l2->h_dest, (__u8 *)BACKEND_ROUTER_MAC, ETH_ALEN) != 0)
		test_fatal("dst MAC has changed");

	if (l3->saddr != BACKEND_IP)
		test_fatal("src IP has changed");

	if (l3->daddr != CLIENT_NODE_IP)
		test_fatal("dst IP has changed");

	if (l3->check != bpf_htons(0x4111))
		test_fatal("L3 checksum is invalid: %x", bpf_htons(l3->check));

	if (l4->source != BACKEND_PORT)
		test_fatal("src port has changed");

	if (l4->dest != CLIENT_INTER_CLUSTER_SNAT_PORT)
		test_fatal("dst port has changed");

	if (l4->check != bpf_htons(0x7d84))
		test_fatal("L4 checksum is invalid: %x != %x", l4->check, bpf_htons(0x7d84));

	/* Make sure we hit the conntrack entry */
	tuple.saddr   = BACKEND_IP;
	tuple.daddr   = CLIENT_NODE_IP;
	tuple.dport   = BACKEND_PORT;
	tuple.sport   = CLIENT_INTER_CLUSTER_SNAT_PORT;
	tuple.nexthdr = IPPROTO_TCP;
	tuple.flags   = TUPLE_F_IN;

	entry = map_lookup_elem(&cilium_ct4_global, &tuple);
	if (!entry)
		test_fatal("couldn't find egress conntrack entry");

	if (entry->packets != 2)
		test_fatal("tx packet didn't hit conntrack entry");

	assert_ct_stats_packets4(&tuple, 1, 1);

	test_finish();
}

PKTGEN(PROG_TYPE, "03_overlay_to_lxc_ack")
int overlay_to_lxc_ack_pktgen(struct __ctx_buff *ctx)
{
	return pktgen_to_lxc(ctx, false, true);
}

SETUP(PROG_TYPE, "03_overlay_to_lxc_ack")
int overlay_to_lxc_ack_setup(struct __ctx_buff *ctx)
{
	/* Emulate metadata filled by ipv4_local_delivery on bpf_overlay */
	local_delivery_fill_meta(ctx, CLIENT_IDENTITY, true, false, false, true, 0);

	return pod_receive_packet_by_tailcall(ctx);
}

CHECK(PROG_TYPE, "03_overlay_to_lxc_ack")
int overlay_to_lxc_ack_check(struct __ctx_buff *ctx)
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

	if (memcmp(l2->h_dest, (__u8 *)BACKEND_MAC, ETH_ALEN) != 0)
		test_fatal("dst MAC has changed")

	if (l3->saddr != CLIENT_NODE_IP)
		test_fatal("src IP has changed");

	if (l3->daddr != BACKEND_IP)
		test_fatal("dst IP has changed");

	if (l3->check != bpf_htons(0x4111))
		test_fatal("L3 checksum is invalid: %x", bpf_htons(l3->check));

	if (l4->source != CLIENT_INTER_CLUSTER_SNAT_PORT)
		test_fatal("src port has changed");

	if (l4->dest != BACKEND_PORT)
		test_fatal("dst port has changed");

	if (l4->check != bpf_htons(0x7d86))
		test_fatal("L4 checksum is invalid: %x != %x", l4->check, bpf_htons(0x7d86));

	/* Make sure we hit the conntrack entry */
	tuple.daddr   = CLIENT_NODE_IP;
	tuple.saddr   = BACKEND_IP;
	tuple.dport   = BACKEND_PORT;
	tuple.sport   = CLIENT_INTER_CLUSTER_SNAT_PORT;
	tuple.nexthdr = IPPROTO_TCP;
	tuple.flags   = TUPLE_F_IN;

	entry = map_lookup_elem(&cilium_ct4_global, &tuple);
	if (!entry)
		test_fatal("couldn't find ingress conntrack entry");

	if (entry->packets != 3)
		test_fatal("rx packet didn't hit conntrack entry");

	assert_ct_stats_packets4(&tuple, 2, 1);

	test_finish();
}

static __always_inline int
setup_reply_tunnel(struct __ctx_buff *ctx, __be32 tunnel_ip, bool remote_cluster)
{
	struct ipv4_ct_tuple tuple = {
		.saddr = BACKEND_IP,
		.daddr = CLIENT_NODE_IP,
		.sport = CLIENT_INTER_CLUSTER_SNAT_PORT,
		.dport = BACKEND_PORT,
		.nexthdr = IPPROTO_TCP,
		.flags = TUPLE_F_IN,
	};
	struct ct_state state = {
		.src_sec_id = CLIENT_IDENTITY,
		.from_tunnel = true,
	};

	if (ct_create4(&cilium_ct4_global, CT_STATS_SKIP, NULL, &tuple, ctx, CT_INGRESS, &state, NULL) < 0)
		return TEST_ERROR;

	tunnel_remote_ipv4 = 0;
	ipcache_v4_add_entry_with_flags(CLIENT_NODE_IP, 0, REMOTE_NODE_ID,
					tunnel_ip, 0, true, remote_cluster);

	return pod_send_packet(ctx);
}

static __always_inline int
check_reply_tunnel(struct __ctx_buff *ctx, int expected_action, __be32 expected_tunnel_ip)
{
	void *data = (void *)(long)ctx_data(ctx);
	void *data_end = (void *)(long)ctx->data_end;
	__s32 *status_code = data;
	__u32 expected_remote = bpf_ntohl(expected_tunnel_ip);

	test_init();

	if (data + sizeof(__u32) > data_end)
		test_fatal("status code out of bounds");

	if (*status_code != expected_action)
		test_fatal("unexpected status code %d, want %d", *status_code, expected_action);

	if (tunnel_remote_ipv4 != expected_remote)
		test_fatal("unexpected tunnel destination %x, want %x", tunnel_remote_ipv4,
			   expected_remote);

	test_finish();
}

PKTGEN(PROG_TYPE, "04_synack_same_cluster_node")
int synack_same_cluster_node_pktgen(struct __ctx_buff *ctx)
{
	return pktgen_from_lxc(ctx, true, true);
}

SETUP(PROG_TYPE, "04_synack_same_cluster_node")
int synack_same_cluster_node_setup(struct __ctx_buff *ctx)
{
	return setup_reply_tunnel(ctx, 0, false);
}

CHECK(PROG_TYPE, "04_synack_same_cluster_node")
int synack_same_cluster_node_check(struct __ctx_buff *ctx)
{
	/* The node belongs to the local cluster, hence the reply should not
	 * be redirected to the tunnel.
	 */
	return check_reply_tunnel(ctx, CTX_ACT_OK, 0);
}

PKTGEN(PROG_TYPE, "05_synack_remote_cilium_internal_ip")
int synack_remote_cilium_internal_ip_pktgen(struct __ctx_buff *ctx)
{
	return pktgen_from_lxc(ctx, true, true);
}

SETUP(PROG_TYPE, "05_synack_remote_cilium_internal_ip")
int synack_remote_cilium_internal_ip_setup(struct __ctx_buff *ctx)
{
	return setup_reply_tunnel(ctx, CLIENT_TUNNEL_IP, true);
}

CHECK(PROG_TYPE, "05_synack_remote_cilium_internal_ip")
int synack_remote_cilium_internal_ip_check(struct __ctx_buff *ctx)
{
	/* The destination already has a tunnel endpoint configured, which
	 * should not be overwritten with the IP of the destination itself.
	 */
	return check_reply_tunnel(ctx, CTX_ACT_REDIRECT, CLIENT_TUNNEL_IP);
}
