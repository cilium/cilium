// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Cilium */

#include <bpf/ctx/skb.h>
#include "common.h"
#include "pktgen.h"

#include "lib/bpf_lxc.h"
#include "lib/policy.h"

ASSIGN_CONFIG(bool, enable_ipv4, true)
ASSIGN_CONFIG(union v4addr, endpoint_ipv4, { .be32 = v4_pod_one })
ASSIGN_CONFIG(bool, enable_ipv4_egress_only, true)
ASSIGN_CONFIG(struct ipv4_snat_exclusion_prefix, ipv4_snat_exclusion, {
	.dst_addr = { .be32 = IPV4(192, 168, 0, 0) },
	.bits = 24,
	.enabled = true,
})

static __always_inline int packet_to(struct __ctx_buff *ctx, __be32 dst)
{
	struct pktgen builder;

	pktgen__init(&builder, ctx);
	if (!pktgen__push_ipv4_tcp_packet(&builder, (__u8 *)mac_one, (__u8 *)mac_two,
					 v4_pod_one, dst, bpf_htons(12345), bpf_htons(443)))
		return TEST_ERROR;
	pktgen__finish(&builder);
	return 0;
}

PKTGEN("tc", "ipv4_egress_only_1_drop_pool_destination")
int packet_to_egress_pool(struct __ctx_buff *ctx)
{
	return packet_to(ctx, v4_pod_two);
}

SETUP("tc", "ipv4_egress_only_1_drop_pool_destination")
int send_to_egress_pool(struct __ctx_buff *ctx)
{
	policy_add_egress_allow_all_entry();
	return pod_send_packet(ctx);
}

CHECK("tc", "ipv4_egress_only_1_drop_pool_destination")
int check_egress_pool_drop(const struct __ctx_buff *ctx)
{
	const __u32 *status = (void *)(long)ctx_data(ctx);
	const void *data_end = (void *)(long)ctx->data_end;
	struct metrics_key key = { .reason = -DROP_POLICY_DENY, .dir = METRIC_EGRESS };

	test_init();
	if ((const void *)(status + 1) > data_end)
		test_fatal("status code out of bounds");
	assert(*status == CTX_ACT_DROP);
	assert_metrics_count(key, 1);
	test_finish();
}

PKTGEN("tc", "ipv4_egress_only_2_allow_external_destination")
int packet_to_external_ipv4(struct __ctx_buff *ctx)
{
	return packet_to(ctx, v4_ext_one);
}

SETUP("tc", "ipv4_egress_only_2_allow_external_destination")
int send_to_external_ipv4(struct __ctx_buff *ctx)
{
	policy_add_egress_allow_all_entry();
	return pod_send_packet(ctx);
}

CHECK("tc", "ipv4_egress_only_2_allow_external_destination")
int check_external_egress(const struct __ctx_buff *ctx)
{
	const __u32 *status = (void *)(long)ctx_data(ctx);
	const void *data_end = (void *)(long)ctx->data_end;

	test_init();
	if ((const void *)(status + 1) > data_end)
		test_fatal("status code out of bounds");
	assert(*status == CTX_ACT_OK);
	test_finish();
}
