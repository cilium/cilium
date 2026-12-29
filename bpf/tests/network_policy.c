// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Cilium */

#include <bpf/ctx/skb.h>
#include "common.h"
#include "pktgen.h"
#include <node_config.h>

#include <bpf/config/global.h>

#include <lib/policy.h>

#include "lib/policy.h"
#include "network_policy_tuples.h"

ASSIGN_CONFIG(bool, enable_ipv4, true)
ASSIGN_CONFIG(bool, enable_ipv6, true)
ASSIGN_CONFIG(bool, allow_icmp_frag_needed, true)

#define REMOTE_IDENTITY		112233

static __always_inline int
check_egress_policy(struct __ctx_buff *ctx, __u32 dst_id, __u8 proto, __be16 dport)
{
	__u8 match_type;
	__u8 audited;
	__u16 proxy_port;
	__u32 cookie;

	return policy_can_egress(ctx, 0 /* ignored */, dst_id,
				 0 /* ICMP only */,
				 dport, proto, 0 /* ICMP only */,
				 &match_type, &audited, &proxy_port, &cookie);
}

CHECK(PROG_TYPE, "network_policy_egress_allow")
int network_policy_egress_allow_check(struct __ctx_buff *ctx)
{
	test_init();

	TEST("deny by default", {
		int ret;

		ret = check_egress_policy(ctx, REMOTE_IDENTITY, IPPROTO_UDP,
					  __bpf_htons(80));
		assert(ret == DROP_POLICY);

		ret = check_egress_policy(ctx, REMOTE_IDENTITY, IPPROTO_TCP,
					  __bpf_htons(80));
		assert(ret == DROP_POLICY);
	});

	/* Allow access to UDP port 80, at REMOTE_IDENTITY. */
	TEST("L3+L4 policy", {
		int ret;

		policy_add_egress_allow_l3_l4_entry(REMOTE_IDENTITY, IPPROTO_UDP,
						    __bpf_htons(80), 0);

		ret = check_egress_policy(ctx, REMOTE_IDENTITY, IPPROTO_UDP,
					  __bpf_htons(80));
		assert(ret == CTX_ACT_OK);
		ret = check_egress_policy(ctx, REMOTE_IDENTITY, IPPROTO_UDP,
					  __bpf_htons(81));
		assert(ret == DROP_POLICY);

		ret = check_egress_policy(ctx, REMOTE_IDENTITY, IPPROTO_TCP,
					  __bpf_htons(80));
		assert(ret == DROP_POLICY);

		policy_delete_egress_l3_l4_entry(REMOTE_IDENTITY, IPPROTO_UDP,
						 __bpf_htons(80), 0);
	});

	/* Allow access to UDP ports 80-83, at REMOTE_IDENTITY. */
	TEST("L3 + partially wildcarded L4 policy", {
		int ret;

		policy_add_egress_allow_l3_l4_entry(REMOTE_IDENTITY, IPPROTO_UDP,
						    __bpf_htons(80), 2);

		ret = check_egress_policy(ctx, REMOTE_IDENTITY, IPPROTO_UDP,
					  __bpf_htons(79));
		assert(ret == DROP_POLICY);

		ret = check_egress_policy(ctx, REMOTE_IDENTITY, IPPROTO_UDP,
					  __bpf_htons(80));
		assert(ret == CTX_ACT_OK);

		ret = check_egress_policy(ctx, REMOTE_IDENTITY, IPPROTO_UDP,
					  __bpf_htons(81));
		assert(ret == CTX_ACT_OK);

		ret = check_egress_policy(ctx, REMOTE_IDENTITY, IPPROTO_UDP,
					  __bpf_htons(82));
		assert(ret == CTX_ACT_OK);

		ret = check_egress_policy(ctx, REMOTE_IDENTITY, IPPROTO_UDP,
					  __bpf_htons(83));
		assert(ret == CTX_ACT_OK);

		ret = check_egress_policy(ctx, REMOTE_IDENTITY, IPPROTO_UDP,
					  __bpf_htons(84));
		assert(ret == DROP_POLICY);

		ret = check_egress_policy(ctx, REMOTE_IDENTITY, IPPROTO_TCP,
					  __bpf_htons(80));
		assert(ret == DROP_POLICY);

		policy_delete_egress_l3_l4_entry(REMOTE_IDENTITY, IPPROTO_UDP,
						 __bpf_htons(80), 2);
	});

	/* Allow access to all UDP ports, at REMOTE_IDENTITY. */
	TEST("L3 + wildcarded L4 policy", {
		int ret;

		policy_add_egress_allow_l3_l4_entry(REMOTE_IDENTITY, IPPROTO_UDP, 0, 0);

		ret = check_egress_policy(ctx, REMOTE_IDENTITY, IPPROTO_UDP,
					  __bpf_htons(80));
		assert(ret == CTX_ACT_OK);

		ret = check_egress_policy(ctx, REMOTE_IDENTITY, IPPROTO_TCP,
					  __bpf_htons(80));
		assert(ret == DROP_POLICY);

		policy_delete_egress_l3_l4_entry(REMOTE_IDENTITY, IPPROTO_UDP, 0, 0);
	});

	/* Allow full L3 access, at REMOTE_IDENTITY. */
	TEST("L3 policy", {
		int ret;

		policy_add_egress_allow_l3_entry(REMOTE_IDENTITY);

		ret = check_egress_policy(ctx, REMOTE_IDENTITY, IPPROTO_UDP,
					  __bpf_htons(80));
		assert(ret == CTX_ACT_OK);

		ret = check_egress_policy(ctx, REMOTE_IDENTITY, IPPROTO_TCP,
					  __bpf_htons(80));
		assert(ret == CTX_ACT_OK);

		policy_delete_egress_l3_entry(REMOTE_IDENTITY);
	});

	/* Allow access to UDP port 80, at all dst endpoints. */
	TEST("L4-only policy", {
		int ret;

		policy_add_egress_allow_l4_entry(IPPROTO_UDP, __bpf_htons(80), 0);

		ret = check_egress_policy(ctx, REMOTE_IDENTITY, IPPROTO_UDP,
					  __bpf_htons(80));
		assert(ret == CTX_ACT_OK);
		ret = check_egress_policy(ctx, REMOTE_IDENTITY, IPPROTO_UDP,
					  __bpf_htons(81));
		assert(ret == DROP_POLICY);

		ret = check_egress_policy(ctx, REMOTE_IDENTITY, IPPROTO_TCP,
					  __bpf_htons(80));
		assert(ret == DROP_POLICY);

		policy_delete_egress_l4_entry(IPPROTO_UDP, __bpf_htons(80), 0);
	});

	/* Allow access to UDP ports 80-83, at all dst endpoints. */
	TEST("partially wildcarded L4-only policy", {
		int ret;

		policy_add_egress_allow_l3_l4_entry(0, IPPROTO_UDP,
						    __bpf_htons(80), 2);

		ret = check_egress_policy(ctx, REMOTE_IDENTITY, IPPROTO_UDP,
					  __bpf_htons(79));
		assert(ret == DROP_POLICY);

		ret = check_egress_policy(ctx, REMOTE_IDENTITY, IPPROTO_UDP,
					  __bpf_htons(80));
		assert(ret == CTX_ACT_OK);

		ret = check_egress_policy(ctx, REMOTE_IDENTITY, IPPROTO_UDP,
					  __bpf_htons(81));
		assert(ret == CTX_ACT_OK);

		ret = check_egress_policy(ctx, REMOTE_IDENTITY, IPPROTO_UDP,
					  __bpf_htons(82));
		assert(ret == CTX_ACT_OK);

		ret = check_egress_policy(ctx, REMOTE_IDENTITY, IPPROTO_UDP,
					  __bpf_htons(83));
		assert(ret == CTX_ACT_OK);

		ret = check_egress_policy(ctx, REMOTE_IDENTITY, IPPROTO_UDP,
					  __bpf_htons(84));
		assert(ret == DROP_POLICY);

		ret = check_egress_policy(ctx, REMOTE_IDENTITY, IPPROTO_TCP,
					  __bpf_htons(80));
		assert(ret == DROP_POLICY);

		policy_delete_egress_l3_l4_entry(0, IPPROTO_UDP,
						 __bpf_htons(80), 2);
	});

	/* Allow access to all UDP ports, at all dst endpoints. */
	TEST("wildcarded L4-only policy", {
		int ret;

		policy_add_egress_allow_l4_entry(IPPROTO_UDP, 0, 0);

		ret = check_egress_policy(ctx, REMOTE_IDENTITY, IPPROTO_UDP,
					  __bpf_htons(80));
		assert(ret == CTX_ACT_OK);

		ret = check_egress_policy(ctx, REMOTE_IDENTITY, IPPROTO_TCP,
					  __bpf_htons(80));
		assert(ret == DROP_POLICY);

		policy_delete_egress_l4_entry(IPPROTO_UDP, 0, 0);
	});

	/* Allow full L3 access, at all dst endpoints. */
	TEST("allow-all", {
		int ret;

		policy_add_egress_allow_all_entry();

		ret = check_egress_policy(ctx, REMOTE_IDENTITY, IPPROTO_UDP,
					  __bpf_htons(80));
		assert(ret == CTX_ACT_OK);

		ret = check_egress_policy(ctx, REMOTE_IDENTITY, IPPROTO_TCP,
					  __bpf_htons(80));
		assert(ret == CTX_ACT_OK);

		policy_delete_egress_all_entry();
	});

	/* tests that partial aggregates are correctly calculated */
	TEST("aggregate-for-id", {
		/* shorthand */
		__u32 c = AGGREGATE_CLUSTER_ID;
		__u32 m = AGGREGATE_CLUSTER_MESH_ID;
		__u32 n = AGGREGATE_REMOTE_NODE_ID;
		__u32 w = AGGREGATE_WORLD_ID;

		/* all aggregates must aggregate to themselves */
		assert(aggregate_for_identity(0) == 0);
		assert(aggregate_for_identity(c) == c);
		assert(aggregate_for_identity(m) == m);
		assert(aggregate_for_identity(n) == n);
		assert(aggregate_for_identity(w) == w);

		/* in-cluster identity */
		assert(aggregate_for_identity(400) == AGGREGATE_CLUSTER_ID);
		/* cluster-mesh identity */
		assert(aggregate_for_identity(0x0001aabb) == AGGREGATE_CLUSTER_MESH_ID);

		/* world identities */
		assert(aggregate_for_identity(16777217) == w);
		assert(aggregate_for_identity(WORLD_IPV4_ID) == 0);
		assert(aggregate_for_identity(WORLD_IPV6_ID) == 0);
		assert(aggregate_for_identity(WORLD_ID) == 0);

		/* remote node identities */
		assert(aggregate_for_identity(REMOTE_NODE_ID) == 0);
		assert(aggregate_for_identity(KUBE_APISERVER_NODE_ID) == 0);
		assert(aggregate_for_identity(33554432) == n);
	});

    /* tests that aggregates match the userspace implementation */
	TEST("aggregate-for-id-userspace", {
		for (unsigned long i = 0; i < ARRAY_SIZE(aggregate_nid_in); i++)
			assert(aggregate_for_identity(aggregate_nid_in[i]) == aggregate_nid_out[i]);
	});

	test_finish();
}

CHECK(PROG_TYPE, "network_policy_ingress_allow")
int network_policy_ingress_allow_check(struct __ctx_buff *ctx)
{
	const int off = ETH_HLEN + sizeof(struct ipv6hdr);
	struct icmp6hdr hdr = {};
	__u8 match_type;
	__u8 audited;
	__u16 proxy_port;
	__u32 cookie;

	test_init();

	TEST("ICMPv6 Packet Too Big", {
		int ret;

		assert(ctx_change_tail(ctx, off + sizeof(hdr), 0) == 0);

		hdr.icmp6_type = ICMPV6_PKT_TOOBIG;
		proxy_port = 1234;
		assert(ctx_store_bytes(ctx, off, &hdr, sizeof(hdr), 0) == 0);
		ret = policy_can_ingress(ctx, REMOTE_IDENTITY, 0, ETH_P_IPV6, 0,
					 IPPROTO_ICMPV6, off, false,
					 &match_type, &audited, &proxy_port,
					 &cookie);
		assert(ret == CTX_ACT_OK);
		assert(proxy_port == 0);

		policy_add_ingress_deny_all_entry();
		ret = policy_can_ingress(ctx, REMOTE_IDENTITY, 0, ETH_P_IPV6, 0,
					 IPPROTO_ICMPV6, off, false,
					 &match_type, &audited, &proxy_port,
					 &cookie);
		policy_delete_ingress_all_entry();
		assert(ret == CTX_ACT_OK);

		hdr.icmp6_type = ICMPV6_ECHO_REQUEST;
		assert(ctx_store_bytes(ctx, off, &hdr, sizeof(hdr), 0) == 0);
		ret = policy_can_ingress(ctx, REMOTE_IDENTITY, 0, ETH_P_IPV6, 0,
					 IPPROTO_ICMPV6, off, false,
					 &match_type, &audited, &proxy_port,
					 &cookie);
		assert(ret == DROP_POLICY);

		hdr.icmp6_type = ICMPV6_PKT_TOOBIG;
		assert(ctx_store_bytes(ctx, off, &hdr, sizeof(hdr), 0) == 0);
		assert(ctx_change_tail(ctx, off + sizeof(hdr) - 1, 0) == 0);
		ret = policy_can_ingress(ctx, REMOTE_IDENTITY, 0, ETH_P_IPV6, 0,
					 IPPROTO_ICMPV6, off, false,
					 &match_type, &audited, &proxy_port,
					 &cookie);
		assert(ret == DROP_INVALID);
	});

	test_finish();
}
