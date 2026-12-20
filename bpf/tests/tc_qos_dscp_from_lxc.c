// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Cilium */

#include <bpf/ctx/skb.h>
#include "common.h"
#include "pktgen.h"

/* Tests Network QoS DSCP marking at pod egress, and its copy to the outer
 * header when the packet is encapsulated.
 */

#define SRC_MAC mac_one
#define SRC_IPV4 v4_pod_one
#define SRC_IPV6 v6_pod_one
#define SRC_TCP_PORT tcp_src_one
#define DST_MAC mac_two
#define DST_IPV4 v4_pod_two
#define DST_IPV6 v6_pod_two
#define DST_TCP_PORT tcp_svc_one

#define ENABLE_IPV6 1

#define QOS_DSCP_EF		46
#define QOS_TOS_EF		(QOS_DSCP_EF << 2)
#define ECN_ECT0		0x02

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(key_size, sizeof(__u32));
	__uint(value_size, sizeof(struct bpf_tunnel_key));
	__uint(max_entries, 1);
} tunnel_key_map __section_maps_btf;

#define skb_set_tunnel_key mock_skb_set_tunnel_key
static __always_inline int
mock_skb_set_tunnel_key(__maybe_unused struct __sk_buff *skb,
			const struct bpf_tunnel_key *from,
			__maybe_unused __u32 size,
			__maybe_unused __u32 flags)
{
	__u32 map_key = 0;
	struct bpf_tunnel_key *mock_key = map_lookup_elem(&tunnel_key_map, &map_key);

	if (mock_key)
		memcpy(mock_key, from, sizeof(*from));

	return 0;
}

#include "lib/bpf_lxc.h"

#include "lib/ipcache.h"
#include "lib/policy.h"

ASSIGN_CONFIG(bool, enable_ipv4, true)
ASSIGN_CONFIG(bool, enable_ipv6, true)
ASSIGN_CONFIG(bool, enable_tunnel_mode, true)
ASSIGN_CONFIG(__u32, encap_ifindex, 1)
ASSIGN_CONFIG(bool, enable_qos, true)

static __always_inline int
pktgen_from_lxc(struct __ctx_buff *ctx, bool v4, __u8 tos)
{
	struct pktgen builder;
	struct tcphdr *l4;
	void *data;

	pktgen__init(&builder, ctx);

	if (v4) {
		struct iphdr *l3;

		l3 = pktgen__push_ipv4_packet(&builder, (__u8 *)SRC_MAC,
					      (__u8 *)DST_MAC, SRC_IPV4, DST_IPV4);
		if (!l3)
			return TEST_ERROR;
		l3->tos = tos;
	} else {
		struct ipv6hdr *l3;

		l3 = pktgen__push_ipv6_packet(&builder, (__u8 *)SRC_MAC,
					      (__u8 *)DST_MAC, (__u8 *)SRC_IPV6,
					      (__u8 *)DST_IPV6);
		if (!l3)
			return TEST_ERROR;
		l3->priority = tos >> 4;
		l3->flow_lbl[0] = (__u8)(tos << 4);
	}

	l4 = pktgen__push_default_tcphdr(&builder);
	if (!l4)
		return TEST_ERROR;
	l4->source = SRC_TCP_PORT;
	l4->dest = DST_TCP_PORT;

	data = pktgen__push_data(&builder, default_data, sizeof(default_data));
	if (!data)
		return TEST_ERROR;

	pktgen__finish(&builder);
	return 0;
}

static __always_inline int
setup(struct __ctx_buff *ctx, bool v4, bool marked)
{
	struct qos_ep_key key = { .ep_id = LXC_ID };
	struct qos_ep_info info = {
		.dscp = QOS_DSCP_EF,
		.flags = QOS_EP_F_DSCP,
	};
	struct bpf_tunnel_key zero = {};
	__u32 map_key = 0;

	map_update_elem(&tunnel_key_map, &map_key, &zero, BPF_ANY);

	if (marked)
		map_update_elem(&cilium_qos_ep, &key, &info, BPF_ANY);
	else
		map_delete_elem(&cilium_qos_ep, &key);

	policy_add_egress_allow_all_entry();

	if (v4)
		ipcache_v4_add_entry(DST_IPV4, 0, 1230, v4_node_two, 0);
	else
		ipcache_v6_add_entry((union v6addr *)DST_IPV6, 0, 1230,
				     v4_node_two, 0);

	return pod_send_packet(ctx);
}

static __always_inline int
check(const struct __ctx_buff *ctx, bool v4, __u8 want_tos,
      __u8 want_outer_tos)
{
	struct bpf_tunnel_key *tunnel_key;
	void *data, *data_end;
	__u32 *status_code;
	struct ethhdr *l2;
	__u32 map_key = 0;

	test_init();

	data = (void *)(long)ctx->data;
	data_end = (void *)(long)ctx->data_end;

	if (data + sizeof(*status_code) > data_end)
		test_fatal("status code out of bounds");

	status_code = data;
	assert(*status_code == CTX_ACT_REDIRECT);

	l2 = data + sizeof(*status_code);
	if ((void *)l2 + sizeof(struct ethhdr) > data_end)
		test_fatal("l2 out of bounds");

	if (v4) {
		struct iphdr *l3 = (void *)l2 + sizeof(struct ethhdr);

		if ((void *)l3 + sizeof(struct iphdr) > data_end)
			test_fatal("l3 out of bounds");

		if (l3->tos != want_tos)
			test_fatal("tos is %x, want %x", l3->tos, want_tos);

		if (csum_fold(csum_diff(NULL, 0, l3, sizeof(*l3), 0)) != 0)
			test_fatal("L3 checksum is invalid");
	} else {
		struct ipv6hdr *l3 = (void *)l2 + sizeof(struct ethhdr);
		__u8 tclass;

		if ((void *)l3 + sizeof(struct ipv6hdr) > data_end)
			test_fatal("l3 out of bounds");

		tclass = (__u8)((l3->priority << 4) | (l3->flow_lbl[0] >> 4));
		if (tclass != want_tos)
			test_fatal("traffic class is %x, want %x", tclass, want_tos);

		if (l3->version != 6)
			test_fatal("version was changed");
		if ((l3->flow_lbl[0] & 0x0f) != 0)
			test_fatal("flow label was changed");
	}

	tunnel_key = map_lookup_elem(&tunnel_key_map, &map_key);
	if (!tunnel_key)
		test_fatal("no tunnel key");
	if (tunnel_key->remote_ipv4 != bpf_ntohl(v4_node_two))
		test_fatal("packet was not encapsulated");
	if (tunnel_key->tunnel_tos != want_outer_tos)
		test_fatal("outer tos is %x, want %x", tunnel_key->tunnel_tos,
			   want_outer_tos);

	test_finish();
}

/* An endpoint with a DSCP marking has its packets marked, and the marking is
 * copied to the outer header.
 */
PKTGEN("tc", "01_ipv4_marked")
int ipv4_marked_pktgen(struct __ctx_buff *ctx)
{
	return pktgen_from_lxc(ctx, true, 0);
}

SETUP("tc", "01_ipv4_marked")
int ipv4_marked_setup(struct __ctx_buff *ctx)
{
	return setup(ctx, true, true);
}

CHECK("tc", "01_ipv4_marked")
int ipv4_marked_check(const struct __ctx_buff *ctx)
{
	return check(ctx, true, QOS_TOS_EF, QOS_TOS_EF);
}

/* The ECN bits of the packet are kept, and left out of the outer ToS: the
 * tunnel driver derives the outer ECN from the inner header itself.
 */
PKTGEN("tc", "02_ipv4_marked_keeps_ecn")
int ipv4_marked_keeps_ecn_pktgen(struct __ctx_buff *ctx)
{
	return pktgen_from_lxc(ctx, true, ECN_ECT0);
}

SETUP("tc", "02_ipv4_marked_keeps_ecn")
int ipv4_marked_keeps_ecn_setup(struct __ctx_buff *ctx)
{
	return setup(ctx, true, true);
}

CHECK("tc", "02_ipv4_marked_keeps_ecn")
int ipv4_marked_keeps_ecn_check(const struct __ctx_buff *ctx)
{
	return check(ctx, true, QOS_TOS_EF | ECN_ECT0, QOS_TOS_EF);
}

/* Without a marking, the packet is left alone, and a DSCP the application set
 * is still copied to the outer header.
 */
PKTGEN("tc", "03_ipv4_unmarked")
int ipv4_unmarked_pktgen(struct __ctx_buff *ctx)
{
	return pktgen_from_lxc(ctx, true, 10 << 2);
}

SETUP("tc", "03_ipv4_unmarked")
int ipv4_unmarked_setup(struct __ctx_buff *ctx)
{
	return setup(ctx, true, false);
}

CHECK("tc", "03_ipv4_unmarked")
int ipv4_unmarked_check(const struct __ctx_buff *ctx)
{
	return check(ctx, true, 10 << 2, 10 << 2);
}

/* A marking overrides the DSCP the application set. */
PKTGEN("tc", "04_ipv4_marked_overrides_app")
int ipv4_marked_overrides_app_pktgen(struct __ctx_buff *ctx)
{
	return pktgen_from_lxc(ctx, true, 10 << 2);
}

SETUP("tc", "04_ipv4_marked_overrides_app")
int ipv4_marked_overrides_app_setup(struct __ctx_buff *ctx)
{
	return setup(ctx, true, true);
}

CHECK("tc", "04_ipv4_marked_overrides_app")
int ipv4_marked_overrides_app_check(const struct __ctx_buff *ctx)
{
	return check(ctx, true, QOS_TOS_EF, QOS_TOS_EF);
}

PKTGEN("tc", "05_ipv6_marked")
int ipv6_marked_pktgen(struct __ctx_buff *ctx)
{
	return pktgen_from_lxc(ctx, false, 0);
}

SETUP("tc", "05_ipv6_marked")
int ipv6_marked_setup(struct __ctx_buff *ctx)
{
	return setup(ctx, false, true);
}

CHECK("tc", "05_ipv6_marked")
int ipv6_marked_check(const struct __ctx_buff *ctx)
{
	return check(ctx, false, QOS_TOS_EF, QOS_TOS_EF);
}

PKTGEN("tc", "06_ipv6_marked_keeps_ecn")
int ipv6_marked_keeps_ecn_pktgen(struct __ctx_buff *ctx)
{
	return pktgen_from_lxc(ctx, false, ECN_ECT0);
}

SETUP("tc", "06_ipv6_marked_keeps_ecn")
int ipv6_marked_keeps_ecn_setup(struct __ctx_buff *ctx)
{
	return setup(ctx, false, true);
}

CHECK("tc", "06_ipv6_marked_keeps_ecn")
int ipv6_marked_keeps_ecn_check(const struct __ctx_buff *ctx)
{
	return check(ctx, false, QOS_TOS_EF | ECN_ECT0, QOS_TOS_EF);
}

PKTGEN("tc", "07_ipv6_unmarked")
int ipv6_unmarked_pktgen(struct __ctx_buff *ctx)
{
	return pktgen_from_lxc(ctx, false, 0);
}

SETUP("tc", "07_ipv6_unmarked")
int ipv6_unmarked_setup(struct __ctx_buff *ctx)
{
	return setup(ctx, false, false);
}

CHECK("tc", "07_ipv6_unmarked")
int ipv6_unmarked_check(const struct __ctx_buff *ctx)
{
	return check(ctx, false, 0, 0);
}
