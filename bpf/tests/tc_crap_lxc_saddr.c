// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Cilium */

#include <bpf/ctx/skb.h>
#include "common.h"
#include "pktgen.h"

/* Enable code paths under test */
#define ENABLE_IPV4 1
#define TUNNEL_MODE 1

#define POD_IP			v4_pod_one
#define OTHER_POD_IP		v4_pod_two
#define CLIENT_IP		v4_ext_one
#define CLIENT_PORT		__bpf_htons(4321)
#define CRAP_PORT		__bpf_htons(80)

/* CRAP IP whose backend is the sending pod. */
#define CRAP_IP_OWN		IPV4(203, 0, 113, 10)
/* CRAP IP whose backend is another pod. */
#define CRAP_IP_OTHER		IPV4(203, 0, 113, 11)

static volatile const __u8 *pod_mac = mac_one;
static volatile const __u8 *gw_mac = mac_two;

#include "lib/bpf_lxc.h"

ASSIGN_CONFIG(bool, enable_ipv4, true)
ASSIGN_CONFIG(union v4addr, endpoint_ipv4, { .be32 = POD_IP })
ASSIGN_CONFIG(bool, enable_sip_verification, true)

#include "lib/metrics.h"

static __always_inline void crap_add_entry(__be32 crap_ip, __be32 pod_ip)
{
	struct crap_key key = { .dst_ip = crap_ip };
	struct crap_value val = {
		.rules[0] = { .pod_ip = pod_ip, .port_begin = 0, .port_end = 65535 },
	};

	map_update_elem(&cilium_crap_map, &key, &val, BPF_ANY);
}

static __always_inline int build_reply(struct __ctx_buff *ctx, __be32 saddr)
{
	struct pktgen builder;
	struct tcphdr *l4;
	void *data;

	pktgen__init(&builder, ctx);

	l4 = pktgen__push_ipv4_tcp_packet(&builder,
					  (__u8 *)pod_mac, (__u8 *)gw_mac,
					  saddr, CLIENT_IP,
					  CRAP_PORT, CLIENT_PORT);
	if (!l4)
		return TEST_ERROR;

	data = pktgen__push_data(&builder, default_data, sizeof(default_data));
	if (!data)
		return TEST_ERROR;

	pktgen__finish(&builder);
	return 0;
}

/* The backend of a CRAP IP may send with the CRAP IP as source. */
PKTGEN("tc", "tc_crap_lxc_saddr_backend")
int tc_crap_lxc_saddr_backend_pktgen(struct __ctx_buff *ctx)
{
	return build_reply(ctx, CRAP_IP_OWN);
}

SETUP("tc", "tc_crap_lxc_saddr_backend")
int tc_crap_lxc_saddr_backend_setup(struct __ctx_buff *ctx)
{
	crap_add_entry(CRAP_IP_OWN, POD_IP);

	return pod_send_packet(ctx);
}

CHECK("tc", "tc_crap_lxc_saddr_backend")
int tc_crap_lxc_saddr_backend_check(const struct __ctx_buff *ctx)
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

	test_finish();
}

/* Any other pod sending with the CRAP IP as source is spoofing it, and must
 * be dropped by the source IP verification.
 */
PKTGEN("tc", "tc_crap_lxc_saddr_spoofed")
int tc_crap_lxc_saddr_spoofed_pktgen(struct __ctx_buff *ctx)
{
	return build_reply(ctx, CRAP_IP_OTHER);
}

SETUP("tc", "tc_crap_lxc_saddr_spoofed")
int tc_crap_lxc_saddr_spoofed_setup(struct __ctx_buff *ctx)
{
	crap_add_entry(CRAP_IP_OTHER, OTHER_POD_IP);

	return pod_send_packet(ctx);
}

CHECK("tc", "tc_crap_lxc_saddr_spoofed")
int tc_crap_lxc_saddr_spoofed_check(const struct __ctx_buff *ctx)
{
	struct metrics_key key = {};
	void *data, *data_end;
	__u32 *status_code;

	test_init();

	data = (void *)(long)ctx_data(ctx);
	data_end = (void *)(long)ctx->data_end;

	if (data + sizeof(__u32) > data_end)
		test_fatal("status code out of bounds");

	status_code = data;
	assert(*status_code == CTX_ACT_DROP);

	key.reason = (__u8)-DROP_INVALID_SIP;
	key.dir = METRIC_EGRESS;
	assert_metrics_count(key, 1);

	test_finish();
}
