// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Cilium */

#include <bpf/ctx/skb.h>
#include "common.h"
#include "pktgen.h"

/* Enable code paths under test */
#define SECONDARY_IFACE_IFINDEX	44

#define ctx_redirect mock_ctx_redirect
static __always_inline __maybe_unused int
mock_ctx_redirect(const struct __sk_buff *ctx __maybe_unused,
		  int ifindex __maybe_unused, __u32 flags __maybe_unused);

#define redirect_neigh mock_redirect_neigh
static __always_inline __maybe_unused int
mock_redirect_neigh(int ifindex, struct bpf_redir_neigh *params, int plen,
		    __u32 flags);

#define fib_lookup mock_fib_lookup
static __always_inline __maybe_unused long
mock_fib_lookup(void *ctx __maybe_unused, const struct bpf_fib_lookup *params __maybe_unused,
		int plen __maybe_unused, __u32 flags __maybe_unused);

#define skb_set_tunnel_key mock_skb_set_tunnel_key
static __always_inline __maybe_unused int
mock_skb_set_tunnel_key(struct __sk_buff *skb __maybe_unused,
			const struct bpf_tunnel_key *key,
			__u32 size __maybe_unused, __u32 flags);

#include "lib/bpf_host.h"

ASSIGN_CONFIG(bool, enable_ipv4, true)
ASSIGN_CONFIG(bool, enable_ipv6, true)
ASSIGN_CONFIG(bool, enable_masquerade_ipv6, true)
ASSIGN_CONFIG(bool, enable_conntrack_accounting, true)
ASSIGN_CONFIG(bool, enable_masquerade_ipv4, true)
ASSIGN_CONFIG(bool, enable_host_firewall, true)
ASSIGN_CONFIG(bool, enable_nodeport, true)
ASSIGN_CONFIG(bool, enable_egress_gateway, true)
ASSIGN_CONFIG(__u32, encap_ifindex, 42)

#include "lib/egressgw.h"
#include "lib/endpoint.h"
#include "lib/ipcache.h"

/* Set port ranges to have deterministic source port selection */
#include "nodeport_defaults.h"

static __always_inline __maybe_unused int
mock_ctx_redirect(const struct __sk_buff *ctx __maybe_unused,
		  int ifindex __maybe_unused, __u32 flags __maybe_unused)
{
	if ((__u32)ifindex == CONFIG(encap_ifindex))
		return CTX_ACT_REDIRECT;
	if (ifindex == SECONDARY_IFACE_IFINDEX)
		return CTX_ACT_REDIRECT;

	return CTX_ACT_DROP;
}

static __always_inline __maybe_unused int
mock_redirect_neigh(int ifindex, struct bpf_redir_neigh *params __maybe_unused,
		    int plen __maybe_unused, __u32 flags __maybe_unused)
{
	if ((__u32)ifindex == CONFIG(encap_ifindex))
		return CTX_ACT_REDIRECT;
	if (ifindex == SECONDARY_IFACE_IFINDEX)
		return CTX_ACT_REDIRECT;

	return CTX_ACT_DROP;
}

struct tunnel_key_state {
	struct bpf_tunnel_key key;
	__u32 flags;
	bool called;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(key_size, sizeof(__u32));
	__uint(value_size, sizeof(struct tunnel_key_state));
	__uint(max_entries, 1);
} tunnel_key_map __section_maps_btf;

static __always_inline __maybe_unused int
mock_skb_set_tunnel_key(struct __sk_buff *skb __maybe_unused,
			const struct bpf_tunnel_key *key,
			__u32 size __maybe_unused, __u32 flags)
{
	__u32 map_key = 0;
	struct tunnel_key_state *state = map_lookup_elem(&tunnel_key_map, &map_key);

	if (state) {
		memcpy(&state->key, key, sizeof(*key));
		state->flags = flags;
		state->called = true;
	}

	return 0;
}

static __always_inline __maybe_unused long
mock_fib_lookup(void *ctx __maybe_unused, const struct bpf_fib_lookup *params __maybe_unused,
		int plen __maybe_unused, __u32 flags __maybe_unused)
{
	/* expect no FIB lookup for packets that arrived via overlay */
	return -1;
}

/* Test that a packet matching an egress gateway policy on the to-netdev program
 * gets correctly SNATed with the egress IP of the policy.
 */
PKTGEN(PROG_TYPE, "tc_egressgw_snat1")
int egressgw_snat1_pktgen(struct __ctx_buff *ctx)
{
	return egressgw_pktgen(ctx, (struct egressgw_test_ctx) {
			.test = TEST_SNAT1,
		});
}

SETUP(PROG_TYPE, "tc_egressgw_snat1")
int egressgw_snat1_setup(struct __ctx_buff *ctx)
{
	add_egressgw_policy_entry(CLIENT_IP, EXTERNAL_SVC_IP & 0xffffff, 24,
				  GATEWAY_NODE_IP, EGRESS_IP, 0);
	ipcache_v4_add_entry(EGRESS_IP, 0, HOST_ID, 0, 0);

	set_identity_mark(ctx, CLIENT_IDENTITY, MARK_MAGIC_EGW_DONE);

	return netdev_send_packet(ctx);
}

CHECK(PROG_TYPE, "tc_egressgw_snat1")
int egressgw_snat1_check(const struct __ctx_buff *ctx)
{
	return egressgw_snat_check(ctx, (struct egressgw_test_ctx) {
			.test = TEST_SNAT1,
			.packets = 1,
			.status_code = CTX_ACT_OK
		});
}

/* Test that a packet matching an egress gateway policy on the from-netdev program
 * gets correctly revSNATed and connection tracked.
 */
PKTGEN(PROG_TYPE, "tc_egressgw_snat1_2_reply")
int egressgw_snat1_2_reply_pktgen(struct __ctx_buff *ctx)
{
	return egressgw_pktgen(ctx, (struct egressgw_test_ctx) {
			.test = TEST_SNAT1,
			.dir = CT_INGRESS,
		});
}

SETUP(PROG_TYPE, "tc_egressgw_snat1_2_reply")
int egressgw_snat1_2_reply_setup(struct __ctx_buff *ctx)
{
	/* install ipcache entry for the CLIENT_IP: */
	ipcache_v4_add_entry(CLIENT_IP, 0, 0, CLIENT_NODE_IP, 0);

	return netdev_receive_packet(ctx);
}

CHECK(PROG_TYPE, "tc_egressgw_snat1_2_reply")
int egressgw_snat1_2_reply_check(const struct __ctx_buff *ctx)
{
	return egressgw_snat_check(ctx, (struct egressgw_test_ctx) {
			.test = TEST_SNAT1,
			.dir = CT_INGRESS,
			.packets = 2,
			.status_code = CTX_ACT_REDIRECT,
		});
}

PKTGEN(PROG_TYPE, "tc_egressgw_snat2")
int egressgw_snat2_pktgen(struct __ctx_buff *ctx)
{
	return egressgw_pktgen(ctx, (struct egressgw_test_ctx) {
			.test = TEST_SNAT2,
		});
}

SETUP(PROG_TYPE, "tc_egressgw_snat2")
int egressgw_snat2_setup(struct __ctx_buff *ctx)
{
	set_identity_mark(ctx, CLIENT_IDENTITY, MARK_MAGIC_EGW_DONE);

	return netdev_send_packet(ctx);
}

CHECK(PROG_TYPE, "tc_egressgw_snat2")
int egressgw_snat2_check(struct __ctx_buff *ctx)
{
	int ret = egressgw_snat_check(ctx, (struct egressgw_test_ctx) {
			.test = TEST_SNAT2,
			.packets = 1,
			.status_code = CTX_ACT_OK
		});

	del_egressgw_policy_entry(CLIENT_IP, EXTERNAL_SVC_IP & 0Xffffff, 24);

	return ret;
}

/* Test that a packet matching an egress gateway policy on the to-netdev program
 * gets correctly SNATed with the desired egress IP of the policy, event if the
 * packet hits a stale NAT entry.
 */
PKTGEN(PROG_TYPE, "tc_egressgw_tuple_collision1")
int egressgw_tuple_collision1_pktgen(struct __ctx_buff *ctx)
{
	return egressgw_pktgen(ctx, (struct egressgw_test_ctx) {
			.test = TEST_SNAT_TUPLE_COLLISION,
		});
}

SETUP(PROG_TYPE, "tc_egressgw_tuple_collision1")
int egressgw_tuple_collision1_setup(struct __ctx_buff *ctx)
{
	add_egressgw_policy_entry(CLIENT_IP, EXTERNAL_SVC_IP & 0xffffff, 24,
				  GATEWAY_NODE_IP, EGRESS_IP, 0);
	ipcache_v4_add_entry(EGRESS_IP, 0, HOST_ID, 0, 0);

	set_identity_mark(ctx, CLIENT_IDENTITY, MARK_MAGIC_EGW_DONE);

	return netdev_send_packet(ctx);
}

CHECK(PROG_TYPE, "tc_egressgw_tuple_collision1")
int egressgw_tuple_collision1_check(const struct __ctx_buff *ctx)
{
	int ret = egressgw_snat_check(ctx, (struct egressgw_test_ctx) {
			.test = TEST_SNAT_TUPLE_COLLISION,
			.packets = 1,
			.status_code = CTX_ACT_OK
		});

	del_egressgw_policy_entry(CLIENT_IP, EXTERNAL_SVC_IP & 0Xffffff, 24);

	return ret;
}

PKTGEN(PROG_TYPE, "tc_egressgw_tuple_collision2")
int egressgw_tuple_collision2_pktgen(struct __ctx_buff *ctx)
{
	return egressgw_pktgen(ctx, (struct egressgw_test_ctx) {
			.test = TEST_SNAT_TUPLE_COLLISION,
		});
}

SETUP(PROG_TYPE, "tc_egressgw_tuple_collision2")
int egressgw_tuple_collision2_setup(struct __ctx_buff *ctx)
{
	add_egressgw_policy_entry(CLIENT_IP, EXTERNAL_SVC_IP & 0xffffff, 24,
				  GATEWAY_NODE_IP, EGRESS_IP3, 0);
	ipcache_v4_add_entry(EGRESS_IP3, 0, HOST_ID, 0, 0);

	set_identity_mark(ctx, CLIENT_IDENTITY, MARK_MAGIC_EGW_DONE);

	return netdev_send_packet(ctx);
}

CHECK(PROG_TYPE, "tc_egressgw_tuple_collision2")
int egressgw_tuple_collision2_check(const struct __ctx_buff *ctx)
{
	return egressgw_snat_check(ctx, (struct egressgw_test_ctx) {
			.test = TEST_SNAT_TUPLE_COLLISION,
			.tuple_collision = true,
			.packets = 2,
			.status_code = CTX_ACT_OK
		});
}

/* Test that a packet matching an egress gateway policy on the from-netdev program
 * gets correctly revSNATed and connection tracked, even if the packet hits a
 * stale NAT entry.
 */
PKTGEN(PROG_TYPE, "tc_egressgw_tuple_collision2_reply")
int egressgw_tuple_collision2_reply_pktgen(struct __ctx_buff *ctx)
{
	return egressgw_pktgen(ctx, (struct egressgw_test_ctx) {
			.test = TEST_SNAT_TUPLE_COLLISION,
			.tuple_collision = true,
			.dir = CT_INGRESS,
		});
}

SETUP(PROG_TYPE, "tc_egressgw_tuple_collision2_reply")
int egressgw_tuple_collision2_reply_setup(struct __ctx_buff *ctx)
{
	/* install ipcache entry for the CLIENT_IP: */
	ipcache_v4_add_entry(CLIENT_IP, 0, 0, CLIENT_NODE_IP, 0);

	return netdev_receive_packet(ctx);
}

CHECK(PROG_TYPE, "tc_egressgw_tuple_collision2_reply")
int egressgw_tuple_collision2_reply_check(const struct __ctx_buff *ctx)
{
	int ret = egressgw_snat_check(ctx, (struct egressgw_test_ctx) {
			.test = TEST_SNAT_TUPLE_COLLISION,
			.dir = CT_INGRESS,
			.packets = 3,
			.status_code = CTX_ACT_REDIRECT,
		});

	del_egressgw_policy_entry(CLIENT_IP, EXTERNAL_SVC_IP & 0Xffffff, 24);

	return ret;
}

/* Test that a packet matching an excluded CIDR egress gateway policy on the
 * to-netdev program does not get SNATed with the egress IP of the policy.
 */
PKTGEN(PROG_TYPE, "tc_egressgw_skip_excluded_cidr_snat")
int egressgw_skip_excluded_cidr_snat_pktgen(struct __ctx_buff *ctx)
{
	return egressgw_pktgen(ctx, (struct egressgw_test_ctx) {
			.test = TEST_SNAT_EXCL_CIDR,
		});
}

SETUP(PROG_TYPE, "tc_egressgw_skip_excluded_cidr_snat")
int egressgw_skip_excluded_cidr_snat_setup(struct __ctx_buff *ctx)
{
	add_egressgw_policy_entry(CLIENT_IP, EXTERNAL_SVC_IP & 0xffffff, 24,
				  GATEWAY_NODE_IP, 0, 0);
	add_egressgw_policy_entry(CLIENT_IP, EXTERNAL_SVC_IP, 32,
				  EGRESS_GATEWAY_EXCLUDED_CIDR, 0, 0);

	set_identity_mark(ctx, CLIENT_IDENTITY, MARK_MAGIC_EGW_DONE);

	return netdev_send_packet(ctx);
}

CHECK(PROG_TYPE, "tc_egressgw_skip_excluded_cidr_snat")
int egressgw_skip_excluded_cidr_snat_check(const struct __ctx_buff *ctx)
{
	void *data, *data_end;
	__u32 *status_code;
	struct tcphdr *l4;
	struct ethhdr *l2;
	struct iphdr *l3;

	test_init();

	del_egressgw_policy_entry(CLIENT_IP, EXTERNAL_SVC_IP, 32);

	data = (void *)(long)ctx_data(ctx);
	data_end = (void *)(long)ctx->data_end;

	if (data + sizeof(__u32) > data_end)
		test_fatal("status code out of bounds");

	status_code = data;
	assert(*status_code == CTX_ACT_OK);

	l2 = data + sizeof(__u32);
	if ((void *)l2 + sizeof(struct ethhdr) > data_end)
		test_fatal("l2 out of bounds");

	l3 = (void *)l2 + sizeof(struct ethhdr);
	if ((void *)l3 + sizeof(struct iphdr) > data_end)
		test_fatal("l3 out of bounds");

	if (l3->check != bpf_htons(0x4112))
		test_fatal("L3 checksum is invalid: %x", bpf_htons(l3->check));

	l4 = (void *)l3 + sizeof(struct iphdr);
	if ((void *)l4 + sizeof(struct tcphdr) > data_end)
		test_fatal("l4 out of bounds");

	if (memcmp(l2->h_source, (__u8 *)client_mac, ETH_ALEN) != 0)
		test_fatal("src MAC is not the client MAC")

	if (memcmp(l2->h_dest, (__u8 *)ext_svc_mac, ETH_ALEN) != 0)
		test_fatal("dst MAC is not the external svc MAC")

	if (l3->saddr != CLIENT_IP)
		test_fatal("src IP has changed");

	if (l3->daddr != EXTERNAL_SVC_IP)
		test_fatal("dst IP has changed");

	if (l4->source != client_port(TEST_SNAT_EXCL_CIDR))
		test_fatal("src TCP port has changed");

	if (l4->dest != EXTERNAL_SVC_PORT)
		test_fatal("dst port has changed");

	test_finish();
}

/* Test that a packet from a local endpoint that skips masquerading is still
 * SNATed with the egress IP when it matches an egress gateway policy.
 */
PKTGEN(PROG_TYPE, "tc_egressgw_snat_no_snat_ep")
int egressgw_snat_no_snat_ep_pktgen(struct __ctx_buff *ctx)
{
	return egressgw_pktgen(ctx, (struct egressgw_test_ctx) {
			.test = TEST_SNAT_NO_SNAT_EP,
		});
}

SETUP(PROG_TYPE, "tc_egressgw_snat_no_snat_ep")
int egressgw_snat_no_snat_ep_setup(struct __ctx_buff *ctx)
{
	add_egressgw_policy_entry(CLIENT_IP, EXTERNAL_SVC_IP & 0xffffff, 24,
				  GATEWAY_NODE_IP, EGRESS_IP, 0);
	ipcache_v4_add_entry(EGRESS_IP, 0, HOST_ID, 0, 0);
	endpoint_v4_add_entry(CLIENT_IP, 0, 0, ENDPOINT_F_NO_SNAT_V4, 0, 0, NULL, NULL);

	set_identity_mark(ctx, CLIENT_IDENTITY, MARK_MAGIC_EGW_DONE);

	return netdev_send_packet(ctx);
}

CHECK(PROG_TYPE, "tc_egressgw_snat_no_snat_ep")
int egressgw_snat_no_snat_ep_check(const struct __ctx_buff *ctx)
{
	void *data, *data_end;
	__u32 *status_code;
	struct iphdr *l3;

	test_init();

	endpoint_v4_del_entry(CLIENT_IP);
	del_egressgw_policy_entry(CLIENT_IP, EXTERNAL_SVC_IP & 0xffffff, 24);

	data = (void *)(long)ctx_data(ctx);
	data_end = (void *)(long)ctx->data_end;

	if (data + sizeof(__u32) > data_end)
		test_fatal("status code out of bounds");

	status_code = data;
	assert(*status_code == CTX_ACT_OK);

	l3 = data + sizeof(__u32) + sizeof(struct ethhdr);
	if ((void *)l3 + sizeof(struct iphdr) > data_end)
		test_fatal("l3 out of bounds");

	if (l3->saddr != EGRESS_IP)
		test_fatal("src IP hasn't been NATed to the egress IP");

	test_finish();
}

/* Test that a packet matching an egress gateway policy on the to-netdev program
 * gets correctly SNATed with the egress IP of the policy (IPv6).
 */
PKTGEN(PROG_TYPE, "tc_v6_egressgw_snat1")
int egressgw_snat1_pktgen_v6(struct __ctx_buff *ctx)
{
	return egressgw_pktgen_v6(ctx, (struct egressgw_test_ctx) {
			.test = TEST_SNAT1,
		});
}

SETUP(PROG_TYPE, "tc_v6_egressgw_snat1")
int egressgw_snat1_setup_v6(struct __ctx_buff *ctx)
{
	union v6addr ext_svc_ip = EXTERNAL_SVC_IP_V6;
	union v6addr client_ip = CLIENT_IP_V6;
	union v6addr egress_ip = EGRESS_IP_V6;

	add_egressgw_policy_entry_v6(&client_ip, &ext_svc_ip, IPV6_SUBNET_PREFIX, GATEWAY_NODE_IP,
				     &egress_ip, 0);
	ipcache_v6_add_entry(&egress_ip, 0, HOST_ID, 0, 0);

	set_identity_mark(ctx, CLIENT_IDENTITY, MARK_MAGIC_EGW_DONE);

	return netdev_send_packet(ctx);
}

CHECK(PROG_TYPE, "tc_v6_egressgw_snat1")
int egressgw_snat1_check_v6(const struct __ctx_buff *ctx)
{
	return egressgw_snat_check_v6(ctx, (struct egressgw_test_ctx) {
			.test = TEST_SNAT1,
			.packets = 1,
			.status_code = CTX_ACT_OK
		});
}

/* Test that a packet matching an egress gateway policy on the from-netdev program
 * gets correctly revSNATed and connection tracked (IPv6).
 */
PKTGEN(PROG_TYPE, "tc_v6_egressgw_snat1_2_reply")
int egressgw_snat1_2_reply_pktgen_v6(struct __ctx_buff *ctx)
{
	return egressgw_pktgen_v6(ctx, (struct egressgw_test_ctx) {
			.test = TEST_SNAT1,
			.dir = CT_INGRESS,
		});
}

SETUP(PROG_TYPE, "tc_v6_egressgw_snat1_2_reply")
int egressgw_snat1_2_reply_setup_v6(struct __ctx_buff *ctx)
{
	union v6addr client_ip = CLIENT_IP_V6;

	/* install ipcache entry for the CLIENT_IP: */
	ipcache_v6_add_entry(&client_ip, 0, 0, CLIENT_NODE_IP, 0);

	return netdev_receive_packet(ctx);
}

CHECK(PROG_TYPE, "tc_v6_egressgw_snat1_2_reply")
int egressgw_snat1_2_reply_check_v6(const struct __ctx_buff *ctx)
{
	return egressgw_snat_check_v6(ctx, (struct egressgw_test_ctx) {
			.test = TEST_SNAT1,
			.dir = CT_INGRESS,
			.packets = 2,
			.status_code = CTX_ACT_REDIRECT,
		});
}

PKTGEN(PROG_TYPE, "tc_v6_egressgw_snat2")
int egressgw_snat2_pktgen_v6(struct __ctx_buff *ctx)
{
	return egressgw_pktgen_v6(ctx, (struct egressgw_test_ctx) {
			.test = TEST_SNAT2,
		});
}

SETUP(PROG_TYPE, "tc_v6_egressgw_snat2")
int egressgw_snat2_setup_v6(struct __ctx_buff *ctx)
{
	set_identity_mark(ctx, CLIENT_IDENTITY, MARK_MAGIC_EGW_DONE);

	return netdev_send_packet(ctx);
}

CHECK(PROG_TYPE, "tc_v6_egressgw_snat2")
int egressgw_snat2_check_v6(struct __ctx_buff *ctx)
{
	union v6addr ext_svc_ip = EXTERNAL_SVC_IP_V6;
	union v6addr client_ip = CLIENT_IP_V6;

	int ret = egressgw_snat_check_v6(ctx, (struct egressgw_test_ctx) {
			.test = TEST_SNAT2,
			.packets = 1,
			.status_code = CTX_ACT_OK
		});

	del_egressgw_policy_entry_v6(&client_ip, &ext_svc_ip, IPV6_SUBNET_PREFIX);

	return ret;
}

/* Test that a packet matching an egress gateway policy on the to-netdev program
 * gets correctly SNATed with the desired egress IP of the policy, even if the
 * packet hits a stale NAT entry (IPv6).
 */
PKTGEN(PROG_TYPE, "tc_v6_egressgw_tuple_collision1")
int egressgw_tuple_collision1_pktgen_v6(struct __ctx_buff *ctx)
{
	return egressgw_pktgen_v6(ctx, (struct egressgw_test_ctx) {
			.test = TEST_SNAT_TUPLE_COLLISION,
		});
}

SETUP(PROG_TYPE, "tc_v6_egressgw_tuple_collision1")
int egressgw_tuple_collision1_setup_v6(struct __ctx_buff *ctx)
{
	union v6addr ext_svc_ip = EXTERNAL_SVC_IP_V6;
	union v6addr client_ip = CLIENT_IP_V6;
	union v6addr egress_ip = EGRESS_IP_V6;

	add_egressgw_policy_entry_v6(&client_ip, &ext_svc_ip, IPV6_SUBNET_PREFIX, GATEWAY_NODE_IP,
				     &egress_ip, 0);
	ipcache_v6_add_entry(&egress_ip, 0, HOST_ID, 0, 0);

	set_identity_mark(ctx, CLIENT_IDENTITY, MARK_MAGIC_EGW_DONE);

	return netdev_send_packet(ctx);
}

CHECK(PROG_TYPE, "tc_v6_egressgw_tuple_collision1")
int egressgw_tuple_collision1_check_v6(const struct __ctx_buff *ctx)
{
	union v6addr ext_svc_ip = EXTERNAL_SVC_IP_V6;
	union v6addr client_ip = CLIENT_IP_V6;

	int ret = egressgw_snat_check_v6(ctx, (struct egressgw_test_ctx) {
			.test = TEST_SNAT_TUPLE_COLLISION,
			.packets = 1,
			.status_code = CTX_ACT_OK
		});

	del_egressgw_policy_entry_v6(&client_ip, &ext_svc_ip, IPV6_SUBNET_PREFIX);

	return ret;
}

PKTGEN(PROG_TYPE, "tc_v6_egressgw_tuple_collision2")
int egressgw_tuple_collision2_pktgen_v6(struct __ctx_buff *ctx)
{
	return egressgw_pktgen_v6(ctx, (struct egressgw_test_ctx) {
			.test = TEST_SNAT_TUPLE_COLLISION,
		});
}

SETUP(PROG_TYPE, "tc_v6_egressgw_tuple_collision2")
int egressgw_tuple_collision2_setup_v6(struct __ctx_buff *ctx)
{
	union v6addr ext_svc_ip = EXTERNAL_SVC_IP_V6;
	union v6addr client_ip = CLIENT_IP_V6;
	union v6addr egress_ip = EGRESS_IP3_V6;

	add_egressgw_policy_entry_v6(&client_ip, &ext_svc_ip, IPV6_SUBNET_PREFIX, GATEWAY_NODE_IP,
				     &egress_ip, 0);
	ipcache_v6_add_entry(&egress_ip, 0, HOST_ID, 0, 0);

	set_identity_mark(ctx, CLIENT_IDENTITY, MARK_MAGIC_EGW_DONE);

	return netdev_send_packet(ctx);
}

CHECK(PROG_TYPE, "tc_v6_egressgw_tuple_collision2")
int egressgw_tuple_collision2_check_v6(const struct __ctx_buff *ctx)
{
	return egressgw_snat_check_v6(ctx, (struct egressgw_test_ctx) {
			.test = TEST_SNAT_TUPLE_COLLISION,
			.tuple_collision = true,
			.packets = 2,
			.status_code = CTX_ACT_OK
		});
}

/* Test that a packet matching an egress gateway policy on the from-netdev program
 * gets correctly revSNATed and connection tracked, even if the packet hits a
 * stale NAT entry (IPv6).
 */
PKTGEN(PROG_TYPE, "tc_v6_egressgw_tuple_collision2_reply")
int egressgw_tuple_collision2_reply_pktgen_v6(struct __ctx_buff *ctx)
{
	return egressgw_pktgen_v6(ctx, (struct egressgw_test_ctx) {
			.test = TEST_SNAT_TUPLE_COLLISION,
			.tuple_collision = true,
			.dir = CT_INGRESS,
		});
}

SETUP(PROG_TYPE, "tc_v6_egressgw_tuple_collision2_reply")
int egressgw_tuple_collision2_reply_setup_v6(struct __ctx_buff *ctx)
{
	union v6addr client_ip = CLIENT_IP_V6;

	/* install ipcache entry for the CLIENT_IP: */
	ipcache_v6_add_entry(&client_ip, 0, 0, CLIENT_NODE_IP, 0);

	return netdev_receive_packet(ctx);
}

CHECK(PROG_TYPE, "tc_v6_egressgw_tuple_collision2_reply")
int egressgw_tuple_collision2_reply_check_v6(const struct __ctx_buff *ctx)
{
	union v6addr ext_svc_ip = EXTERNAL_SVC_IP_V6;
	union v6addr client_ip = CLIENT_IP_V6;

	int ret = egressgw_snat_check_v6(ctx, (struct egressgw_test_ctx) {
			.test = TEST_SNAT_TUPLE_COLLISION,
			.dir = CT_INGRESS,
			.packets = 3,
			.status_code = CTX_ACT_REDIRECT,
		});

	del_egressgw_policy_entry_v6(&client_ip, &ext_svc_ip, IPV6_SUBNET_PREFIX);

	return ret;
}

/* Test that a packet matching an excluded CIDR egress gateway policy on the
 * to-netdev program does not get SNATed with the egress IP of the policy (IPv6).
 */
PKTGEN(PROG_TYPE, "tc_v6_egressgw_skip_excluded_cidr_snat")
int egressgw_skip_excluded_cidr_snat_pktgen_v6(struct __ctx_buff *ctx)
{
	return egressgw_pktgen_v6(ctx, (struct egressgw_test_ctx) {
			.test = TEST_SNAT_EXCL_CIDR,
		});
}

SETUP(PROG_TYPE, "tc_v6_egressgw_skip_excluded_cidr_snat")
int egressgw_skip_excluded_cidr_snat_setup_v6(struct __ctx_buff *ctx)
{
	union v6addr ext_svc_ip = EXTERNAL_SVC_IP_V6;
	union v6addr client_ip = CLIENT_IP_V6;

	add_egressgw_policy_entry_v6(&client_ip, &ext_svc_ip, IPV6_SUBNET_PREFIX, GATEWAY_NODE_IP,
				     &EGRESS_GATEWAY_NO_EGRESS_IP_V6, 0);
	add_egressgw_policy_entry_v6(&client_ip, &ext_svc_ip, 128, EGRESS_GATEWAY_EXCLUDED_CIDR,
				     &EGRESS_GATEWAY_NO_EGRESS_IP_V6, 0);

	set_identity_mark(ctx, CLIENT_IDENTITY, MARK_MAGIC_EGW_DONE);

	return netdev_send_packet(ctx);
}

CHECK(PROG_TYPE, "tc_v6_egressgw_skip_excluded_cidr_snat")
int egressgw_skip_excluded_cidr_snat_check_v6(const struct __ctx_buff *ctx)
{
	void *data, *data_end;
	__u32 *status_code;
	struct tcphdr *l4;
	struct ethhdr *l2;
	struct ipv6hdr *l3;
	union v6addr ext_svc_ip = EXTERNAL_SVC_IP_V6;
	union v6addr client_ip = CLIENT_IP_V6;

	test_init();

	del_egressgw_policy_entry_v6(&client_ip, &ext_svc_ip, 128);

	data = (void *)(long)ctx_data(ctx);
	data_end = (void *)(long)ctx->data_end;

	if (data + sizeof(__u32) > data_end)
		test_fatal("status code out of bounds");

	status_code = data;
	assert(*status_code == CTX_ACT_OK);

	l2 = data + sizeof(__u32);
	if ((void *)l2 + sizeof(struct ethhdr) > data_end)
		test_fatal("l2 out of bounds");

	l3 = (void *)l2 + sizeof(struct ethhdr);
	if ((void *)l3 + sizeof(struct ipv6hdr) > data_end)
		test_fatal("l3 out of bounds");

	l4 = (void *)l3 + sizeof(struct ipv6hdr);
	if ((void *)l4 + sizeof(struct tcphdr) > data_end)
		test_fatal("l4 out of bounds");

	if (memcmp(l2->h_source, (__u8 *)client_mac, ETH_ALEN) != 0)
		test_fatal("src MAC is not the client MAC");

	if (memcmp(l2->h_dest, (__u8 *)ext_svc_mac, ETH_ALEN) != 0)
		test_fatal("dst MAC is not the external svc MAC");

	if (memcmp(&l3->saddr, &client_ip, sizeof(union v6addr)) != 0)
		test_fatal("src IP has changed");

	if (memcmp(&l3->daddr, &ext_svc_ip, sizeof(union v6addr)) != 0)
		test_fatal("dst IP has changed");

	if (l4->source != client_port(TEST_SNAT_EXCL_CIDR))
		test_fatal("src TCP port has changed");

	if (l4->dest != EXTERNAL_SVC_PORT)
		test_fatal("dst port has changed");

	test_finish();
}

/* Test that a packet from a local endpoint that skips masquerading is still
 * SNATed with the egress IP when it matches an egress gateway policy (IPv6).
 */
PKTGEN(PROG_TYPE, "tc_v6_egressgw_snat_no_snat_ep")
int egressgw_snat_no_snat_ep_pktgen_v6(struct __ctx_buff *ctx)
{
	return egressgw_pktgen_v6(ctx, (struct egressgw_test_ctx) {
			.test = TEST_SNAT_NO_SNAT_EP,
		});
}

SETUP(PROG_TYPE, "tc_v6_egressgw_snat_no_snat_ep")
int egressgw_snat_no_snat_ep_setup_v6(struct __ctx_buff *ctx)
{
	union v6addr ext_svc_ip = EXTERNAL_SVC_IP_V6;
	union v6addr client_ip = CLIENT_IP_V6;
	union v6addr egress_ip = EGRESS_IP_V6;

	add_egressgw_policy_entry_v6(&client_ip, &ext_svc_ip, IPV6_SUBNET_PREFIX, GATEWAY_NODE_IP,
				     &egress_ip, 0);
	ipcache_v6_add_entry(&egress_ip, 0, HOST_ID, 0, 0);
	endpoint_v6_add_entry(&client_ip, 0, 0, ENDPOINT_F_NO_SNAT_V6, 0, NULL, NULL);

	set_identity_mark(ctx, CLIENT_IDENTITY, MARK_MAGIC_EGW_DONE);

	return netdev_send_packet(ctx);
}

CHECK(PROG_TYPE, "tc_v6_egressgw_snat_no_snat_ep")
int egressgw_snat_no_snat_ep_check_v6(const struct __ctx_buff *ctx)
{
	union v6addr ext_svc_ip = EXTERNAL_SVC_IP_V6;
	union v6addr client_ip = CLIENT_IP_V6;
	union v6addr egress_ip = EGRESS_IP_V6;
	void *data, *data_end;
	__u32 *status_code;
	struct ipv6hdr *l3;

	test_init();

	endpoint_v6_del_entry(&client_ip);
	del_egressgw_policy_entry_v6(&client_ip, &ext_svc_ip, IPV6_SUBNET_PREFIX);

	data = (void *)(long)ctx_data(ctx);
	data_end = (void *)(long)ctx->data_end;

	if (data + sizeof(__u32) > data_end)
		test_fatal("status code out of bounds");

	status_code = data;
	assert(*status_code == CTX_ACT_OK);

	l3 = data + sizeof(__u32) + sizeof(struct ethhdr);
	if ((void *)l3 + sizeof(struct ipv6hdr) > data_end)
		test_fatal("l3 out of bounds");

	if (memcmp(&l3->saddr, &egress_ip, sizeof(union v6addr)) != 0)
		test_fatal("src IP hasn't been NATed to the egress IP");

	test_finish();
}

/* Test IPv4 SNAT and IPv6-underlay reply tunnel redirect on the gateway node. */
PKTGEN(PROG_TYPE, "tc_egressgw_snat_v6_underlay")
int egressgw_snat_v6_underlay_pktgen(struct __ctx_buff *ctx)
{
	return egressgw_pktgen(ctx, (struct egressgw_test_ctx) {
			.test = TEST_SNAT_V6_UNDERLAY,
		});
}

SETUP(PROG_TYPE, "tc_egressgw_snat_v6_underlay")
int egressgw_snat_v6_underlay_setup(struct __ctx_buff *ctx)
{
	union v6addr gw_ip = GATEWAY_NODE_IP_V6;

	add_egressgw_policy_entry_v6_gw(CLIENT_IP, EXTERNAL_SVC_IP & 0xffffff, 24,
					&gw_ip, EGRESS_IP, 0);
	ipcache_v4_add_entry(EGRESS_IP, 0, HOST_ID, 0, 0);

	set_identity_mark(ctx, CLIENT_IDENTITY, MARK_MAGIC_EGW_DONE);

	return netdev_send_packet(ctx);
}

CHECK(PROG_TYPE, "tc_egressgw_snat_v6_underlay")
int egressgw_snat_v6_underlay_check(const struct __ctx_buff *ctx)
{
	return egressgw_snat_check(ctx, (struct egressgw_test_ctx) {
			.test = TEST_SNAT_V6_UNDERLAY,
			.packets = 1,
			.status_code = CTX_ACT_OK,
		});
}

PKTGEN(PROG_TYPE, "tc_egressgw_snat_v6_underlay_reply")
int egressgw_snat_v6_underlay_reply_pktgen(struct __ctx_buff *ctx)
{
	return egressgw_pktgen(ctx, (struct egressgw_test_ctx) {
			.test = TEST_SNAT_V6_UNDERLAY,
			.dir = CT_INGRESS,
		});
}

SETUP(PROG_TYPE, "tc_egressgw_snat_v6_underlay_reply")
int egressgw_snat_v6_underlay_reply_setup(struct __ctx_buff *ctx)
{
	union v6addr client_node_ip = CLIENT_NODE_IP_V6;
	__u32 key = 0;
	struct tunnel_key_state *state = map_lookup_elem(&tunnel_key_map, &key);

	if (!state)
		return TEST_ERROR;
	memset(state, 0, sizeof(*state));

	ipcache_v4_add_entry_ipv6_underlay(CLIENT_IP, 0, 0, &client_node_ip, 0);

	return netdev_receive_packet(ctx);
}

CHECK(PROG_TYPE, "tc_egressgw_snat_v6_underlay_reply")
int egressgw_snat_v6_underlay_reply_check(const struct __ctx_buff *ctx)
{
	union v6addr client_node_ip = CLIENT_NODE_IP_V6;
	__u32 key = 0;
	struct tunnel_key_state *state;
	int ret;

	ret = egressgw_snat_check(ctx, (struct egressgw_test_ctx) {
			.test = TEST_SNAT_V6_UNDERLAY,
			.dir = CT_INGRESS,
			.packets = 2,
			.status_code = CTX_ACT_REDIRECT,
		});
	del_egressgw_policy_entry(CLIENT_IP, EXTERNAL_SVC_IP & 0xffffff, 24);
	if (ret != TEST_PASS)
		return ret;

	test_init();
	state = map_lookup_elem(&tunnel_key_map, &key);
	if (!state || !state->called)
		test_fatal("tunnel key was not set");
	assert(state->flags == BPF_F_TUNINFO_IPV6);
	assert(memcmp(state->key.remote_ipv6, &client_node_ip, sizeof(client_node_ip)) == 0);
	test_finish();
}

/* Test IPv6 SNAT and IPv6-underlay reply tunnel redirect on the gateway node. */
PKTGEN(PROG_TYPE, "tc_v6_egressgw_snat_v6_underlay")
int egressgw_snat_v6_underlay_pktgen_v6(struct __ctx_buff *ctx)
{
	return egressgw_pktgen_v6(ctx, (struct egressgw_test_ctx) {
			.test = TEST_SNAT_V6_UNDERLAY,
		});
}

SETUP(PROG_TYPE, "tc_v6_egressgw_snat_v6_underlay")
int egressgw_snat_v6_underlay_setup_v6(struct __ctx_buff *ctx)
{
	union v6addr ext_svc_ip = EXTERNAL_SVC_IP_V6;
	union v6addr client_ip = CLIENT_IP_V6;
	union v6addr egress_ip = EGRESS_IP_V6;
	union v6addr gw_ip = GATEWAY_NODE_IP_V6;

	add_egressgw_policy_entry_v6_v6_gw(&client_ip, &ext_svc_ip, IPV6_SUBNET_PREFIX,
					   &gw_ip, &egress_ip, 0);
	ipcache_v6_add_entry(&egress_ip, 0, HOST_ID, 0, 0);

	set_identity_mark(ctx, CLIENT_IDENTITY, MARK_MAGIC_EGW_DONE);

	return netdev_send_packet(ctx);
}

CHECK(PROG_TYPE, "tc_v6_egressgw_snat_v6_underlay")
int egressgw_snat_v6_underlay_check_v6(const struct __ctx_buff *ctx)
{
	return egressgw_snat_check_v6(ctx, (struct egressgw_test_ctx) {
			.test = TEST_SNAT_V6_UNDERLAY,
			.packets = 1,
			.status_code = CTX_ACT_OK,
		});
}

PKTGEN(PROG_TYPE, "tc_v6_egressgw_snat_v6_underlay_reply")
int egressgw_snat_v6_underlay_reply_pktgen_v6(struct __ctx_buff *ctx)
{
	return egressgw_pktgen_v6(ctx, (struct egressgw_test_ctx) {
			.test = TEST_SNAT_V6_UNDERLAY,
			.dir = CT_INGRESS,
		});
}

SETUP(PROG_TYPE, "tc_v6_egressgw_snat_v6_underlay_reply")
int egressgw_snat_v6_underlay_reply_setup_v6(struct __ctx_buff *ctx)
{
	union v6addr client_ip = CLIENT_IP_V6;
	union v6addr client_node_ip = CLIENT_NODE_IP_V6;
	__u32 key = 0;
	struct tunnel_key_state *state = map_lookup_elem(&tunnel_key_map, &key);

	if (!state)
		return TEST_ERROR;
	memset(state, 0, sizeof(*state));

	ipcache_v6_add_entry_ipv6_underlay(&client_ip, 0, 0, &client_node_ip, 0);

	return netdev_receive_packet(ctx);
}

CHECK(PROG_TYPE, "tc_v6_egressgw_snat_v6_underlay_reply")
int egressgw_snat_v6_underlay_reply_check_v6(const struct __ctx_buff *ctx)
{
	union v6addr client_node_ip = CLIENT_NODE_IP_V6;
	__u32 key = 0;
	struct tunnel_key_state *state;
	int ret;

	ret = egressgw_snat_check_v6(ctx, (struct egressgw_test_ctx) {
			.test = TEST_SNAT_V6_UNDERLAY,
			.dir = CT_INGRESS,
			.packets = 2,
			.status_code = CTX_ACT_REDIRECT,
		});
	if (ret != TEST_PASS)
		return ret;

	test_init();
	state = map_lookup_elem(&tunnel_key_map, &key);
	if (!state || !state->called)
		test_fatal("tunnel key was not set");
	assert(state->flags == BPF_F_TUNINFO_IPV6);
	assert(memcmp(state->key.remote_ipv6, &client_node_ip, sizeof(client_node_ip)) == 0);
	test_finish();
}

/* Test IPv6 reply redirect when the IPv6 tunnel endpoint has zero leading bytes. */
PKTGEN(PROG_TYPE, "tc_v6_egressgw_snat_v6_underlay_reply_leading_zero")
int egressgw_snat_v6_underlay_reply_leading_zero_pktgen_v6(struct __ctx_buff *ctx)
{
	return egressgw_pktgen_v6(ctx, (struct egressgw_test_ctx) {
			.test = TEST_SNAT_V6_UNDERLAY,
			.dir = CT_INGRESS,
		});
}

SETUP(PROG_TYPE, "tc_v6_egressgw_snat_v6_underlay_reply_leading_zero")
int egressgw_snat_v6_underlay_reply_leading_zero_setup_v6(struct __ctx_buff *ctx)
{
	union v6addr client_ip = CLIENT_IP_V6;
	union v6addr client_node_ip = { .addr = { [15] = 1 } };
	__u32 key = 0;
	struct tunnel_key_state *state = map_lookup_elem(&tunnel_key_map, &key);

	if (!state)
		return TEST_ERROR;
	memset(state, 0, sizeof(*state));

	ipcache_v6_add_entry_ipv6_underlay(&client_ip, 0, 0, &client_node_ip, 0);

	return netdev_receive_packet(ctx);
}

CHECK(PROG_TYPE, "tc_v6_egressgw_snat_v6_underlay_reply_leading_zero")
int egressgw_snat_v6_underlay_reply_leading_zero_check_v6(const struct __ctx_buff *ctx)
{
	union v6addr ext_svc_ip = EXTERNAL_SVC_IP_V6;
	union v6addr client_ip = CLIENT_IP_V6;
	union v6addr client_node_ip = { .addr = { [15] = 1 } };
	__u32 key = 0;
	struct tunnel_key_state *state;
	int ret;

	ret = egressgw_snat_check_v6(ctx, (struct egressgw_test_ctx) {
			.test = TEST_SNAT_V6_UNDERLAY,
			.dir = CT_INGRESS,
			.packets = 3,
			.status_code = CTX_ACT_REDIRECT,
		});
	del_egressgw_policy_entry_v6(&client_ip, &ext_svc_ip, IPV6_SUBNET_PREFIX);
	if (ret != TEST_PASS)
		return ret;

	test_init();
	state = map_lookup_elem(&tunnel_key_map, &key);
	if (!state || !state->called)
		test_fatal("tunnel key was not set");
	assert(state->flags == BPF_F_TUNINFO_IPV6);
	assert(memcmp(state->key.remote_ipv6, &client_node_ip, sizeof(client_node_ip)) == 0);
	test_finish();
}
