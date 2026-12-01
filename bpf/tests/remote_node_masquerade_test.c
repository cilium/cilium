// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Cilium */

#include <bpf/ctx/skb.h>
#include <bpf/api.h>
#include "common.h"
#include "pktgen.h"

#include <bpf/config/global.h>
#include <bpf/config/node.h>

ASSIGN_CONFIG(bool, debug, true)

/* Flags for this test case: Remote Node Masquerade ENABLED */
/* Note: Remote node masquerade is configured via ASSIGN_CONFIG below */
#define ENABLE_BPF_MASQUERADE 1
ASSIGN_CONFIG(bool, enable_masquerade_ipv4, true)
#define IS_BPF_HOST 1

#include <lib/dbg.h>
#include <lib/time.h>
#include "bpf_nat_tuples.h"
#define IPV4_MASQUERADE bpf_htonl(0x0A000001) /* 10.0.0.1 */
#define IPV4_DST	bpf_htonl(0x02020202) /* 2.2.2.2 - remote node */
#define IPV4_INTERNAL_DST	bpf_htonl(0x02020203) /* 2.2.2.3 - remote node InternalIP */

/* Include conntrack headers for extend protocols declaration */
#include <lib/conntrack.h>

/* Include necessary headers to get configuration declarations */
#include <lib/nat.h>

ASSIGN_CONFIG(bool, enable_ipv4, true)
/* Configure the test with proper values for enabled remote node masquerade */
ASSIGN_CONFIG(union v4addr, nat_ipv4_masquerade, { .be32 = IPV4_MASQUERADE })
ASSIGN_CONFIG(bool, enable_remote_node_masquerade, true)
ASSIGN_CONFIG(__u32, trace_payload_len, 128UL)
ASSIGN_CONFIG(bool, enable_extended_ip_protocols, false)
ASSIGN_CONFIG(bool, enable_sctp, true)
ASSIGN_CONFIG(bool, enable_nodeport, true)

/* For this test, we assume non-tunnel mode to hit the specific path */
ASSIGN_CONFIG(bool, enable_tunnel_mode, false)

#include "lib/ipcache.h"

CHECK(PROG_TYPE, "nat4_remote_node_masquerade_enabled_test")
int test_nat4_remote_node_masquerade_enabled(__maybe_unused struct __ctx_buff *ctx)
{
	struct snat_v4_args *args = AUX(snat_v4_args);
	fraginfo_t fraginfo = 0;
	int l4_off = 0;
	int ret;

	test_init();

	ipcache_v4_add_entry(IPV4_DST, 0, REMOTE_NODE_ID, 0, 0);

	/* Set up the tuple as if the packet is going to a remote node */
	args->tuple.daddr = IPV4_DST;
	args->tuple.saddr = bpf_htonl(0xDEADBEEF); /* Unlikely to be a local endpoint */
	args->tuple.nexthdr = IPPROTO_TCP;
	args->tuple.sport = bpf_htons(12345);
	args->tuple.dport = bpf_htons(443);
	args->tuple.flags = NAT_DIR_EGRESS;

	/* Setup NAT target structure */
	args->target.min_port = NODEPORT_PORT_MIN_NAT; /* Standard min port */
	args->target.max_port = NODEPORT_PORT_MAX_NAT; /* Standard max port */
	args->target.addr = 0;
	args->target.from_local_endpoint = false;
	args->target.egress_gateway = false;
	args->target.cluster_id = 0;
	args->target.needs_ct = false;
	args->target.ifindex = 0;

	/*
	 * Test: With enable_remote_node_masquerade configured as true via ASSIGN_CONFIG.
	 * Expect NAT_NEEDED and target.addr to be set.
	 */
	ret = snat_v4_needs_masquerade(ctx, fraginfo, l4_off);
	assert(ret == NAT_NEEDED);
	assert(args->target.addr == IPV4_MASQUERADE); /* Masquerade address set */

	test_finish();
	return 0;
}

CHECK(PROG_TYPE, "nat4_remote_node_masquerade_internal_ip_test")
int test_nat4_remote_node_masquerade_internal_ip(__maybe_unused struct __ctx_buff *ctx)
{
	struct snat_v4_args *args = AUX(snat_v4_args);
	fraginfo_t fraginfo = 0;
	int l4_off = 0;
	int ret;

	test_init();

	ipcache_v4_add_node_internal_ip_entry(IPV4_INTERNAL_DST, REMOTE_NODE_ID);

	args->tuple.daddr = IPV4_INTERNAL_DST;
	args->tuple.saddr = bpf_htonl(0xDEADBEEF);
	args->tuple.nexthdr = IPPROTO_TCP;
	args->tuple.sport = bpf_htons(12345);
	args->tuple.dport = bpf_htons(443);
	args->tuple.flags = NAT_DIR_EGRESS;

	args->target.min_port = NODEPORT_PORT_MIN_NAT;
	args->target.max_port = NODEPORT_PORT_MAX_NAT;
	args->target.addr = 0;
	args->target.from_local_endpoint = false;
	args->target.egress_gateway = false;
	args->target.cluster_id = 0;
	args->target.needs_ct = false;
	args->target.ifindex = 0;

	/*
	 * Test: traffic to a remote node InternalIP is never masqueraded by
	 * enable_remote_node_masquerade. In native routing mode, it is punted
	 * to the stack without SNAT.
	 */
	ret = snat_v4_needs_masquerade(ctx, fraginfo, l4_off);
	assert(ret == NAT_PUNT_TO_STACK);
	assert(args->target.addr == 0);

	test_finish();
	return 0;
}

BPF_LICENSE("Dual BSD/GPL");
