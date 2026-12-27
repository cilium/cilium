// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Cilium */

#include <bpf/ctx/skb.h>
#include "common.h"
#include "pktgen.h"

/* Enable code paths under test */
#define ENCAP_IFINDEX		1
#define ENABLE_IPV4		1
#define TUNNEL_MODE		1

#define BACKEND_IFINDEX		12345
#define BACKEND_MAC		mac_one
#define BACKEND_ROUTER_MAC	mac_two
#define CLIENT_ROUTER_MAC	mac_three
#define BACKEND_IP		v4_pod_one
#define CLIENT_IP		v4_pod_two
#define CLIENT_NODE_IP		v4_ext_one
#define CLIENT_PORT		__bpf_htons(4321)
#define CRAP_PORT		__bpf_htons(80)
#define CRAP_IP			IPV4(203, 0, 113, 10)
#define CLIENT_IDENTITY		112233

/* Emulate input from the tunnel device, carrying the client's identity. */
#define skb_get_tunnel_key mock_skb_get_tunnel_key

int mock_skb_get_tunnel_key(struct __ctx_buff *ctx __maybe_unused, struct bpf_tunnel_key *to,
			    __u32 size __maybe_unused, __u32 flags __maybe_unused)
{
	to->remote_ipv4 = CLIENT_NODE_IP;
	to->tunnel_id = CLIENT_IDENTITY;
	return 0;
}

/* send_drop_notify() uses ctx_store_meta() internally, which would break the
 * skb->cb checks below.
 */
#include <lib/dbg.h>
#include <lib/drop.h>

#define _send_drop_notify mock_send_drop_notify

static __always_inline
int mock_send_drop_notify(__u8 file __maybe_unused, __u16 line __maybe_unused,
			  struct __ctx_buff *ctx __maybe_unused, __u32 src __maybe_unused,
			  __u32 dst __maybe_unused, __u32 dst_id __maybe_unused,
			  __u32 reason __maybe_unused, __u32 exitcode,
			  enum metric_dir direction __maybe_unused)
{
	return exitcode;
}

#include "lib/bpf_overlay.h"

ASSIGN_CONFIG(bool, enable_ipv4, true)

#include "lib/endpoint.h"

/* CRAP traffic from a remote pod must be delivered to the local backend with
 * the identity from the tunnel, not as world, so the backend's ingress policy
 * sees the real client.
 */
PKTGEN("tc", "tc_crap_overlay_identity")
int tc_crap_overlay_identity_pktgen(struct __ctx_buff *ctx)
{
	struct pktgen builder;
	struct tcphdr *l4;
	void *data;

	pktgen__init(&builder, ctx);

	l4 = pktgen__push_ipv4_tcp_packet(&builder,
					  (__u8 *)CLIENT_ROUTER_MAC, (__u8 *)BACKEND_ROUTER_MAC,
					  CLIENT_IP, CRAP_IP,
					  CLIENT_PORT, CRAP_PORT);
	if (!l4)
		return TEST_ERROR;

	data = pktgen__push_data(&builder, default_data, sizeof(default_data));
	if (!data)
		return TEST_ERROR;

	pktgen__finish(&builder);
	return 0;
}

SETUP("tc", "tc_crap_overlay_identity")
int tc_crap_overlay_identity_setup(struct __ctx_buff *ctx)
{
	struct crap_key key = { .dst_ip = CRAP_IP };
	struct crap_value val = {
		.rules[0] = { .pod_ip = BACKEND_IP, .port_begin = 80, .port_end = 80 },
	};

	map_update_elem(&cilium_crap_map, &key, &val, BPF_ANY);
	endpoint_v4_add_entry(BACKEND_IP, BACKEND_IFINDEX, 0, 0, 0, 0,
			      (__u8 *)BACKEND_MAC, (__u8 *)BACKEND_ROUTER_MAC);

	return overlay_receive_packet(ctx);
}

CHECK("tc", "tc_crap_overlay_identity")
int tc_crap_overlay_identity_check(const struct __ctx_buff *ctx)
{
	void *data, *data_end;
	__u32 *status_code;
	__u32 meta;

	test_init();

	data = (void *)(long)ctx_data(ctx);
	data_end = (void *)(long)ctx->data_end;

	if (data + sizeof(__u32) > data_end)
		test_fatal("status code out of bounds");

	status_code = data;

	/* The packet goes to ipv4_local_delivery() and is dropped with a missed
	 * tail call, as the policy program map is empty.
	 */
	assert(*status_code == CTX_ACT_DROP);

	meta = ctx_load_meta(ctx, CB_SRC_LABEL);
	if (meta != CLIENT_IDENTITY)
		test_fatal("skb->cb[CB_SRC_LABEL] should be %d, got %d", CLIENT_IDENTITY, meta);

	meta = ctx_load_meta(ctx, CB_DELIVERY_FLAGS);
	if (meta & CB_DELIVERY_FLAGS_FROM_HOST)
		test_fatal("skb->cb[CB_DELIVERY_FLAGS] has CB_DELIVERY_FLAGS_FROM_HOST");
	if (!(meta & CB_DELIVERY_FLAGS_FROM_TUNNEL))
		test_fatal("skb->cb[CB_DELIVERY_FLAGS] should have CB_DELIVERY_FLAGS_FROM_TUNNEL");

	test_finish();
}
