// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Cilium */

#include <bpf/ctx/skb.h>
#include "common.h"
#include "pktgen.h"

/* Enable code paths under test */

#define POD_SEC_IDENTITY		112233

#define NODE_IP				v4_node_one
#define NODE_PORT			bpf_htons(50000)
#define NODE_SNAT_PORT			bpf_htons(50001)

#define SERVER_IP			v4_ext_one
#define SERVER_PORT			bpf_htons(80)

static volatile const __u8 *node_mac = mac_one;
static volatile const __u8 *server_mac = mac_two;

#include "lib/bpf_host.h"

ASSIGN_CONFIG(bool, enable_ipv4, true)
ASSIGN_CONFIG(bool, enable_conntrack_accounting, true)
ASSIGN_CONFIG(bool, enable_host_firewall, true)
ASSIGN_CONFIG(bool, enable_conntrack_dir_accounting, true)

#include "lib/endpoint.h"
#include "lib/ipcache.h"
#include "lib/policy.h"

/* Send a request from pod to external endpoint. Emulate that it was
 * SNATed by our iptables setup by setting the .saddr to NODE_IP and
 * marking the packet with MARK_MAGIC_IDENTITY (rather than MARK_MAGIC_HOST).
 *
 * Also send a reply.
 *
 * The egress path should create a CT entry, but apply no egress network policy.
 * The ingress path should apply no ingress network policy.
 */
PKTGEN(PROG_TYPE, "hostfw_iptables_host_ipv4_01_pod")
int hostfw_iptables_host_ipv4_01_pod_pktgen(struct __ctx_buff *ctx)
{
	struct pktgen builder;
	struct udphdr *udp;

	/* Init packet builder */
	pktgen__init(&builder, ctx);

	udp = pktgen__push_ipv4_udp_packet(&builder,
					   (__u8 *)node_mac, (__u8 *)server_mac,
					   NODE_IP, SERVER_IP,
					   NODE_SNAT_PORT, SERVER_PORT);
	if (!udp)
		return TEST_ERROR;

	/* Calc lengths, set protocol fields and calc checksums */
	pktgen__finish(&builder);

	return 0;
}

SETUP(PROG_TYPE, "hostfw_iptables_host_ipv4_01_pod")
int hostfw_iptables_host_ipv4_01_pod_setup(struct __ctx_buff *ctx)
{
	endpoint_v4_add_entry(NODE_IP, 0, 0, ENDPOINT_F_HOST, HOST_ID,
			      0, (__u8 *)node_mac, (__u8 *)node_mac);
	ipcache_v4_add_entry(NODE_IP, 0, HOST_ID, 0, 0);
	ipcache_v4_add_world_entry();

	policy_add_egress_deny_all_entry();

	set_identity_mark(ctx, POD_SEC_IDENTITY, MARK_MAGIC_IDENTITY);

	return netdev_send_packet(ctx);
}

CHECK(PROG_TYPE, "hostfw_iptables_host_ipv4_01_pod")
int hostfw_iptables_host_ipv4_01_pod_check(const struct __ctx_buff *ctx)
{
	void *data, *data_end;
	__u32 *status_code;

	test_init();

	endpoint_v4_del_entry(NODE_IP);

	data = (void *)(long)ctx_data(ctx);
	data_end = (void *)(long)ctx->data_end;

	if (data + sizeof(__u32) > data_end)
		test_fatal("status code out of bounds");

	status_code = data;

	assert(*status_code == CTX_ACT_OK);

	/* Check whether HostFW created a CT entry */
	struct ipv4_ct_tuple tuple = {
		.daddr   = NODE_IP,
		.saddr   = SERVER_IP,
		.dport   = SERVER_PORT,
		.sport   = NODE_SNAT_PORT,
		.nexthdr = IPPROTO_UDP,
		.flags = TUPLE_F_OUT,
	};
	struct ct_entry *ct_entry = map_lookup_elem(get_ct_map4(&tuple), &tuple);

	if (!ct_entry)
		test_fatal("no CT entry found");

	assert(ct_entry->packets == 1);

	struct ct_stats *stats4 = map_lookup_elem(__get_ct_stats_map(false, false, CT_STATS_LOCAL), &tuple);

	if (!stats4)
		test_fatal("no CT stats entry found");

	assert(stats4->tx_packets == 1);
	assert(stats4->rx_packets == 0);

	policy_delete_egress_all_entry();

	test_finish();
}

PKTGEN(PROG_TYPE, "hostfw_iptables_host_ipv4_02_pod")
int hostfw_iptables_host_ipv4_02_pod_pktgen(struct __ctx_buff *ctx)
{
	struct pktgen builder;
	struct udphdr *udp;

	/* Init packet builder */
	pktgen__init(&builder, ctx);

	udp = pktgen__push_ipv4_udp_packet(&builder,
					   (__u8 *)server_mac, (__u8 *)node_mac,
					   SERVER_IP, NODE_IP,
					   SERVER_PORT, NODE_SNAT_PORT);
	if (!udp)
		return TEST_ERROR;

	/* Calc lengths, set protocol fields and calc checksums */
	pktgen__finish(&builder);

	return 0;
}

SETUP(PROG_TYPE, "hostfw_iptables_host_ipv4_02_pod")
int hostfw_iptables_host_ipv4_02_pod_setup(struct __ctx_buff *ctx)
{
	policy_add_ingress_deny_all_entry();

	return netdev_receive_packet(ctx);
}

CHECK(PROG_TYPE, "hostfw_iptables_host_ipv4_02_pod")
int hostfw_iptables_host_ipv4_02_pod_check(const struct __ctx_buff *ctx)
{
	void *data, *data_end;
	__u32 *status_code;

	test_init();

	data = (void *)(long)ctx_data(ctx);
	data_end = (void *)(long)ctx->data_end;

	if (data + sizeof(__u32) > data_end)
		test_fatal("status code out of bounds");

	status_code = data;

	assert(*status_code == CTX_ACT_OK);

	/* Check whether HostFW updated the CT entry */
	struct ipv4_ct_tuple tuple = {
		.daddr   = NODE_IP,
		.saddr   = SERVER_IP,
		.dport   = SERVER_PORT,
		.sport   = NODE_SNAT_PORT,
		.nexthdr = IPPROTO_UDP,
		.flags = TUPLE_F_OUT,
	};
	struct ct_entry *ct_entry = map_lookup_elem(get_ct_map4(&tuple), &tuple);

	if (!ct_entry)
		test_fatal("no CT entry found");

	assert(ct_entry->packets == 2);

	struct ct_stats *stats4 = map_lookup_elem(__get_ct_stats_map(false, false, CT_STATS_LOCAL), &tuple);

	if (!stats4)
		test_fatal("no CT stats entry found");

	assert(stats4->tx_packets == 1);
	assert(stats4->rx_packets == 1);

	policy_delete_ingress_all_entry();

	test_finish();
}

/* Send a request from host to external endpoint.
 *
 * The egress path should apply egress network policy and drop the packet.
 */
PKTGEN(PROG_TYPE, "hostfw_iptables_host_ipv4_03_host")
int hostfw_iptables_host_ipv4_03_host_pktgen(struct __ctx_buff *ctx)
{
	struct pktgen builder;
	struct udphdr *udp;

	/* Init packet builder */
	pktgen__init(&builder, ctx);

	udp = pktgen__push_ipv4_udp_packet(&builder,
					   (__u8 *)node_mac, (__u8 *)server_mac,
					   NODE_IP, SERVER_IP,
					   NODE_PORT, SERVER_PORT);
	if (!udp)
		return TEST_ERROR;

	/* Calc lengths, set protocol fields and calc checksums */
	pktgen__finish(&builder);

	return 0;
}

SETUP(PROG_TYPE, "hostfw_iptables_host_ipv4_03_host")
int hostfw_iptables_host_ipv4_03_host_setup(struct __ctx_buff *ctx)
{
	policy_add_egress_deny_all_entry();

	set_identity_mark(ctx, 0, MARK_MAGIC_HOST);

	return netdev_send_packet(ctx);
}

CHECK(PROG_TYPE, "hostfw_iptables_host_ipv4_03_host")
int hostfw_iptables_host_ipv4_03_host_check(const struct __ctx_buff *ctx)
{
	void *data, *data_end;
	__u32 *status_code;

	test_init();

	data = (void *)(long)ctx_data(ctx);
	data_end = (void *)(long)ctx->data_end;

	if (data + sizeof(__u32) > data_end)
		test_fatal("status code out of bounds");

	status_code = data;

	assert(*status_code == CTX_ACT_DROP);

	policy_delete_egress_all_entry();

	test_finish();
}

/* Send a request from host to external endpoint. Also send a reply.
 *
 * The egress path should apply egress network policy, and let the packet pass.
 * The ingress path should skip ingress network policy.
 */
PKTGEN(PROG_TYPE, "hostfw_iptables_host_ipv4_04_host")
int hostfw_iptables_host_ipv4_04_host_pktgen(struct __ctx_buff *ctx)
{
	struct pktgen builder;
	struct udphdr *udp;

	/* Init packet builder */
	pktgen__init(&builder, ctx);

	udp = pktgen__push_ipv4_udp_packet(&builder,
					   (__u8 *)node_mac, (__u8 *)server_mac,
					   NODE_IP, SERVER_IP,
					   NODE_PORT, SERVER_PORT);
	if (!udp)
		return TEST_ERROR;

	/* Calc lengths, set protocol fields and calc checksums */
	pktgen__finish(&builder);

	return 0;
}

SETUP(PROG_TYPE, "hostfw_iptables_host_ipv4_04_host")
int hostfw_iptables_host_ipv4_04_host_setup(struct __ctx_buff *ctx)
{
	set_identity_mark(ctx, 0, MARK_MAGIC_HOST);

	policy_add_egress_allow_all_entry();

	return netdev_send_packet(ctx);
}

CHECK(PROG_TYPE, "hostfw_iptables_host_ipv4_04_host")
int hostfw_iptables_host_ipv4_04_host_check(const struct __ctx_buff *ctx)
{
	void *data, *data_end;
	__u32 *status_code;

	test_init();

	data = (void *)(long)ctx_data(ctx);
	data_end = (void *)(long)ctx->data_end;

	if (data + sizeof(__u32) > data_end)
		test_fatal("status code out of bounds");

	status_code = data;

	assert(*status_code == CTX_ACT_OK);

	/* Check whether HostFW created a CT entry */
	struct ipv4_ct_tuple tuple = {
		.daddr   = NODE_IP,
		.saddr   = SERVER_IP,
		.dport   = SERVER_PORT,
		.sport   = NODE_PORT,
		.nexthdr = IPPROTO_UDP,
		.flags = TUPLE_F_OUT,
	};
	struct ct_entry *ct_entry = map_lookup_elem(get_ct_map4(&tuple), &tuple);

	if (!ct_entry)
		test_fatal("no CT entry found");

	assert(ct_entry->packets == 1);

	struct ct_stats *stats4 = map_lookup_elem(__get_ct_stats_map(false, false, CT_STATS_LOCAL), &tuple);

	if (!stats4)
		test_fatal("no CT stats entry found");

	assert(stats4->tx_packets == 1);
	assert(stats4->rx_packets == 0);

	policy_delete_egress_all_entry();

	test_finish();
}

PKTGEN(PROG_TYPE, "hostfw_iptables_host_ipv4_05_host")
int hostfw_iptables_host_ipv4_05_host_pktgen(struct __ctx_buff *ctx)
{
	struct pktgen builder;
	struct udphdr *udp;

	/* Init packet builder */
	pktgen__init(&builder, ctx);

	udp = pktgen__push_ipv4_udp_packet(&builder,
					   (__u8 *)server_mac, (__u8 *)node_mac,
					   SERVER_IP, NODE_IP,
					   SERVER_PORT, NODE_PORT);
	if (!udp)
		return TEST_ERROR;

	/* Calc lengths, set protocol fields and calc checksums */
	pktgen__finish(&builder);

	return 0;
}

SETUP(PROG_TYPE, "hostfw_iptables_host_ipv4_05_host")
int hostfw_iptables_host_ipv4_05_host_setup(struct __ctx_buff *ctx)
{
	policy_add_ingress_deny_all_entry();

	return netdev_receive_packet(ctx);
}

CHECK(PROG_TYPE, "hostfw_iptables_host_ipv4_05_host")
int hostfw_iptables_host_ipv4_05_host_check(const struct __ctx_buff *ctx)
{
	void *data, *data_end;
	__u32 *status_code;

	test_init();

	data = (void *)(long)ctx_data(ctx);
	data_end = (void *)(long)ctx->data_end;

	if (data + sizeof(__u32) > data_end)
		test_fatal("status code out of bounds");

	status_code = data;

	assert(*status_code == CTX_ACT_OK);

	/* Check whether HostFW updated the CT entry */
	struct ipv4_ct_tuple tuple = {
		.daddr   = NODE_IP,
		.saddr   = SERVER_IP,
		.dport   = SERVER_PORT,
		.sport   = NODE_PORT,
		.nexthdr = IPPROTO_UDP,
		.flags = TUPLE_F_OUT,
	};
	struct ct_entry *ct_entry = map_lookup_elem(get_ct_map4(&tuple), &tuple);

	if (!ct_entry)
		test_fatal("no CT entry found");

	assert(ct_entry->packets == 2);

	struct ct_stats *stats4 = map_lookup_elem(__get_ct_stats_map(false, false, CT_STATS_LOCAL), &tuple);

	if (!stats4)
		test_fatal("no CT stats entry found");

	assert(stats4->tx_packets == 1);
	assert(stats4->rx_packets == 1);

	policy_delete_ingress_all_entry();

	test_finish();
}
