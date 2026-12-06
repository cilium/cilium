/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/* Copyright Authors of Cilium */

#include <bpf/ctx/skb.h>
#include "common.h"
#include "pktgen.h"
#include "scapy.h"

#define ENABLE_IPV6 1

/* Define an endpoint ID that we'll use as index into policy maps. */
#define TEST_LXC_ID_LOCAL 233

/* Define host and LXC interface index */
#define TEST_HOST_IFACE 24
#define TEST_LXC_IFACE 25

/* Define mac addresses we expect to see on redirected packet */
static volatile const __u8 *node_mac = mac_three;
static volatile const __u8 *ep_mac = mac_four;

/* Counters to record helper usage across tests */
enum {
	RECORD_TAILCALL = 0,
	RECORD_REDIRECT,
	RECORD_REDIRECT_PEER,
	RECORD__MAX
};

static unsigned int num_calls[RECORD__MAX] = {};

static __always_inline
void clear_records(void)
{
	/* Reset counters in case a previous scenario ran in the same .o */
	num_calls[RECORD_TAILCALL] = 0;
	num_calls[RECORD_REDIRECT] = 0;
	num_calls[RECORD_REDIRECT_PEER] = 0;
}

/* Mocked out BPF helpers that we're intending to test usage of. */
int mock_ctx_redirect(const struct __ctx_buff *ctx __maybe_unused,
		      int ifindex __maybe_unused,
		      __u32 flags __maybe_unused)
{
	num_calls[RECORD_REDIRECT]++;
	return CTX_ACT_REDIRECT;
}

int mock_ctx_redirect_peer(const struct __ctx_buff *ctx __maybe_unused,
			   int ifindex __maybe_unused,
			   __u32 flags __maybe_unused)
{
	num_calls[RECORD_REDIRECT_PEER]++;
	return CTX_ACT_REDIRECT;
}

int mock_tail_policy(struct __ctx_buff *ctx); /* Defined below bpf_host inclusion */

__section_entry
int mock_handle_policy(struct __ctx_buff *ctx)
{
	num_calls[RECORD_TAILCALL]++;

	/* If we've invoked a policy tailcall exactly once, we can proceed to
	 * a redirect. In the case of bpf_host, we need to call our mock
	 * policy handling, which will call redirect_ep().
	 */
	if (num_calls[RECORD_TAILCALL] == 1)
		return mock_tail_policy(ctx);

	return CTX_ACT_DROP;
}

struct {
	__uint(type, BPF_MAP_TYPE_PROG_ARRAY);
	__uint(key_size, sizeof(__u32));
	__uint(max_entries, 256);
	__array(values, int());
} mock_policy_call_map __section(".maps") = {
	.values = {
		[TEST_LXC_ID_LOCAL] = &mock_handle_policy,
	},
};

static __always_inline __maybe_unused void
mock_tail_call_dynamic(struct __ctx_buff *ctx __maybe_unused,
		       const void *map __maybe_unused,
		       __u32 slot __maybe_unused)
{
	tail_call(ctx, &mock_policy_call_map, slot);
}

#define tail_call_dynamic mock_tail_call_dynamic
#define ctx_redirect mock_ctx_redirect
#define ctx_redirect_peer mock_ctx_redirect_peer

/* Override ctx_get_ingress_ifindex so should_redirect_peer() and the
 * enforce-at-source guard in local_delivery() see a realistic value.
 * cil_from_host runs on TC ingress of a host device, so the kernel populates
 * skb->ingress_ifindex (> 0). BPF_PROG_TEST_RUN leaves it at 0 on synthetic
 * skbs, which would misrepresent the from_host path and, on netkit, hide the
 * double policy-enforcement regression this test guards against: with
 * ingress_ifindex > 0 the enforce-at-source block must be taken on netkit too
 * (the !enable_netkit || ingress_ifindex > 0 arm), so we do a single plain
 * redirect() and skip the policy tail-call instead of doing both.
 */
#define ctx_get_ingress_ifindex mock_ctx_get_ingress_ifindex
static __always_inline __maybe_unused __u32
mock_ctx_get_ingress_ifindex(const struct __sk_buff *ctx __maybe_unused)
{
	return TEST_HOST_IFACE;
}

/* Load the appropriate BPF programs. */
#include "lib/bpf_host.h"

/* Mocked out policy function so we can test redirect_ep(). This is needed
 * because the policy logic is in bpf_lxc and we can't include that here.
 * But, the aim of this test is to exercise the redirect_ep() logic so this
 * seems OK.
 */
int mock_tail_policy(struct __ctx_buff *ctx)
{
	__u32 delivery_flags = ctx_load_meta(ctx, CB_DELIVERY_FLAGS);
	bool do_redirect = delivery_flags & CB_DELIVERY_FLAGS_REDIRECT;
	bool from_host = delivery_flags & CB_DELIVERY_FLAGS_FROM_HOST;
	bool use_redirect_peer = delivery_flags & CB_DELIVERY_FLAGS_USE_REDIRECT_PEER;

	/* We should always be from_host here. */
	if (do_redirect && from_host)
		return redirect_ep(ctx, CONFIG(interface_ifindex),
				   use_redirect_peer, false);

	/* Failure path */
	return CTX_ACT_DROP;
}

ASSIGN_CONFIG(bool, enable_ipv4, true)
ASSIGN_CONFIG(bool, enable_ipv6, true)

/* Set our host interface index */
ASSIGN_CONFIG(__u32, interface_ifindex, TEST_HOST_IFACE)

/* Deal with all configuration permutations that affect the operation of
 * the local_delivery code paths:
 *
 * - Datapath driver
 * - BPF host routing
 * - Per-endpoint routes
 */
#ifdef __CONFIG_ENABLE_NETKIT
#define TEST_DRIVER_NAME "netkit"
ASSIGN_CONFIG(bool, enable_netkit, true)
#else
#define TEST_DRIVER_NAME "veth"
ASSIGN_CONFIG(bool, enable_netkit, false)
#endif
#ifdef __CONFIG_ENABLE_BPF_HOST_ROUTING
#define TEST_ROUTING_NAME "+bpf"
ASSIGN_CONFIG(bool, enable_bpf_host_routing, true)
#else
#define TEST_ROUTING_NAME "+legacy"
ASSIGN_CONFIG(bool, enable_bpf_host_routing, false)
#endif
#ifdef __CONFIG_ENABLE_ENDPOINT_ROUTES
#define TEST_EPROUTES_NAME "+epr"
ASSIGN_CONFIG(bool, enable_endpoint_routes, true)
#else
#define TEST_EPROUTES_NAME ""
ASSIGN_CONFIG(bool, enable_endpoint_routes, false)
#endif

#define TEST_CONFIG_NAME TEST_DRIVER_NAME TEST_ROUTING_NAME TEST_EPROUTES_NAME

/* Source identity so we can validate skb mark. With ingress_ifindex > 0 the
 * enforce-at-source block runs whenever endpoint routes are enabled, on both
 * veth and netkit, stamping the identity mark. (Without it, only the policy
 * tail-call runs and the mark stays 0.)
 */
#define TEST_SRC_IDENTITY 0xCAFE

#ifdef __CONFIG_ENABLE_ENDPOINT_ROUTES
#define TEST_SKB_MARK (__u32)((TEST_SRC_IDENTITY << 16) | MARK_MAGIC_IDENTITY)
#else
#define TEST_SKB_MARK (__u32)0x0
#endif

#include "lib/endpoint.h"
#include "lib/ipcache.h"
#include "lib/lb.h"
#include "lib/policy.h"

/* Test 1 ---------------------------------------------------------------------------------
 *
 * from_host + ingress_ifindex > 0: the enforce-at-source block is taken
 * on both veth and netkit, so a single plain redirect() and no policy
 * tail-call. On netkit this is the regression guard for 210b5866e0: the
 * !enable_netkit guard alone would pass through to the tail-call AND
 * plain redirect, double-enforcing ingress policy.
 */
#ifdef __CONFIG_ENABLE_ENDPOINT_ROUTES
#define TEST1_EXPECTED_NUM_CALLS { 0, 1, 0 }
#else
#define TEST1_EXPECTED_NUM_CALLS { 1, 1, 0 }
#endif

/* packet defined in ./scapy/tc_redirect_pkt_defs.py */
const __u8 tc_redirect_host_ipv4_pre[] = {
	SCAPY_BUF_BYTES(tc_redirect_host_ipv4_pre)
};

/* packet defined in ./scapy/tc_redirect_pkt_defs.py */
const __u8 tc_redirect_host_ipv4_post[] = {
	SCAPY_BUF_BYTES(tc_redirect_host_ipv4_post)
};

/* Setup for this test:
 * +--------External--------+    +----------Pod 1---------+
 * | v4_ext_one:high-port   | -> | v4_pod_one:tcp_svc_one |
 * +------------------------+    +------------------------+
 */
PKTGEN(PROG_TYPE, "tc_redirect_host_ipv4")
int tc_redirect_host_ipv4_pktgen(struct __ctx_buff *ctx)
{
	struct pktgen builder;

	pktgen__init(&builder, ctx);

	scapy_push_data(&builder, tc_redirect_host_ipv4_pre,
			sizeof(tc_redirect_host_ipv4_pre));

	pktgen__finish(&builder);

	return 0;
}

/* Test that sending a packet from the host into a Pod is correctly forwarded via
 * the appropriate bpf redirect helper.
 */
SETUP(PROG_TYPE, "tc_redirect_host_ipv4")
int tc_redirect_host_ipv4_setup(struct __ctx_buff *ctx)
{
	/* Add an IPCache entry for pod 1 */
	ipcache_v4_add_entry(v4_pod_one, 0, 112233, 0, 0);

	/* Add endpoint for local LXC */
	endpoint_v4_add_entry(v4_pod_one, TEST_LXC_IFACE, TEST_LXC_ID_LOCAL, 0, 0, 0,
			      (const __u8 *)ep_mac, (const __u8 *)node_mac);

	/* Add source identity to test mark */
	ipcache_v4_add_entry(v4_ext_one, 0, TEST_SRC_IDENTITY, 0, 0);

	clear_records();
	return host_send_packet(ctx);
}

CHECK(PROG_TYPE, "tc_redirect_host_ipv4")
int tc_redirect_host_ipv4_check(__maybe_unused const struct __ctx_buff *ctx)
{
	const unsigned int expected[RECORD__MAX] = TEST1_EXPECTED_NUM_CALLS;
	void *data;
	void *data_end;
	__u32 *status_code;

	test_init();

	endpoint_v4_del_entry(v4_pod_one);

	data = (void *)(long)ctx->data;
	data_end = (void *)(long)ctx->data_end;

	if (data + sizeof(__u32) > data_end)
		test_fatal("status code out of bounds");

	/* Should trigger CTX_ACT_REDIRECT */
	status_code = data;
	assert(*status_code == CTX_ACT_REDIRECT);

	if (ctx->mark != TEST_SKB_MARK)
		test_fatal(TEST_CONFIG_NAME ": Incorrect skb mark: 0x%lx != 0x%lx",
			   ctx->mark, TEST_SKB_MARK);

	/* Test redirect calls */
	test_log(TEST_CONFIG_NAME ": test1 %u/%u/%u (tc/r/rp)",
		 num_calls[RECORD_TAILCALL],
		 num_calls[RECORD_REDIRECT],
		 num_calls[RECORD_REDIRECT_PEER]);
	if (num_calls[RECORD_TAILCALL] != expected[RECORD_TAILCALL])
		test_fatal(TEST_CONFIG_NAME ": Incorrect number of tail calls");
	if (num_calls[RECORD_REDIRECT] != expected[RECORD_REDIRECT])
		test_fatal(TEST_CONFIG_NAME ": Incorrect number of bpf_redirect() calls")
	if (num_calls[RECORD_REDIRECT_PEER] != expected[RECORD_REDIRECT_PEER])
		test_fatal(TEST_CONFIG_NAME ": Incorrect nunmber of bpf_redirect_peer() calls")

	/* Check the packet. */
	ASSERT_CTX_BUF_OFF("tc_redirect_host_ipv4_post",
			   "Ether", ctx, sizeof(__u32),
			   tc_redirect_host_ipv4_post,
			   sizeof(tc_redirect_host_ipv4_post));

	test_finish();
}

/* A reply of a downstream proxy connection carries the bare proxy mark, as
 * opposed to the upstream ones that also carry the client's identity. With
 * endpoint routes the mark that reaches cil_to_container must stay bare,
 * even though the source has an identity in the ipcache, so that the lxc
 * program can tell the packet apart. Reuse the packets of tc_redirect_host_ipv4.
 */
PKTGEN(PROG_TYPE, "tc_redirect_host_proxy_reply_ipv4")
int tc_redirect_host_proxy_reply_ipv4_pktgen(struct __ctx_buff *ctx)
{
	return tc_redirect_host_ipv4_pktgen(ctx);
}

SETUP(PROG_TYPE, "tc_redirect_host_proxy_reply_ipv4")
int tc_redirect_host_proxy_reply_ipv4_setup(struct __ctx_buff *ctx)
{
	ctx->mark = MARK_MAGIC_PROXY_EGRESS;

	return tc_redirect_host_ipv4_setup(ctx);
}

CHECK(PROG_TYPE, "tc_redirect_host_proxy_reply_ipv4")
int tc_redirect_host_proxy_reply_ipv4_check(const struct __ctx_buff *ctx)
{
#ifdef __CONFIG_ENABLE_ENDPOINT_ROUTES
	const __u32 expected_mark = MARK_MAGIC_PROXY_EGRESS;
#else
	/* The policy tail-call gets the flag through CB_DELIVERY_FLAGS. */
	const __u32 expected_mark = 0;
#endif

	void *data = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;

	test_init();

	endpoint_v4_del_entry(v4_pod_one);

	if (data + sizeof(__u32) > data_end)
		test_fatal("status code out of bounds");

	assert(*(__u32 *)data == CTX_ACT_REDIRECT);

	test_log(TEST_DRIVER_NAME ": mark 0x%lx", ctx->mark);
	if (ctx->mark != expected_mark)
		test_fatal(TEST_DRIVER_NAME ": Incorrect skb mark: 0x%lx != 0x%x",
			   ctx->mark, expected_mark);

	test_finish();
}

/* packet defined in ./scapy/tc_redirect_pkt_defs.py */
const __u8 tc_redirect_host_ipv6_pre[] = {
	SCAPY_BUF_BYTES(tc_redirect_host_ipv6_pre)
};

/* packet defined in ./scapy/tc_redirect_pkt_defs.py */
const __u8 tc_redirect_host_ipv6_post[] = {
	SCAPY_BUF_BYTES(tc_redirect_host_ipv6_post)
};

/* Setup for this test:
 * +--------External--------+    +----------Pod 1---------+
 * | v6_ext_one:high-port   | -> | v6_pod_one:tcp_svc_one |
 * +------------------------+    +------------------------+
 */
PKTGEN(PROG_TYPE, "tc_redirect_host_ipv6")
int tc_redirect_host_ipv6_pktgen(struct __ctx_buff *ctx)
{
	struct pktgen builder;

	pktgen__init(&builder, ctx);

	scapy_push_data(&builder, tc_redirect_host_ipv6_pre,
			sizeof(tc_redirect_host_ipv6_pre));

	pktgen__finish(&builder);

	return 0;
}

/* Test that sending a packet from the host into a Pod is correctly forwarded via
 * the appropriate bpf redirect helper.
 */
SETUP(PROG_TYPE, "tc_redirect_host_ipv6")
int tc_redirect_host_ipv6_setup(struct __ctx_buff *ctx)
{
	const union v6addr pod_ip = { .addr = v6_pod_one_addr };
	const union v6addr ext_ip = { .addr = v6_ext_node_one_addr };

	/* Add an IPCache entry for pod 1 */
	ipcache_v6_add_entry(&pod_ip, 0, 112233, 0, 0);

	/* Add endpoint for local LXC */
	endpoint_v6_add_entry(&pod_ip, TEST_LXC_IFACE, TEST_LXC_ID_LOCAL, 0, 0,
			      (const __u8 *)ep_mac, (const __u8 *)node_mac);

	/* Add source identity to test mark */
	ipcache_v6_add_entry(&ext_ip, 0, TEST_SRC_IDENTITY, 0, 0);

	clear_records();
	return host_send_packet(ctx);
}

CHECK(PROG_TYPE, "tc_redirect_host_ipv6")
int tc_redirect_host_ipv6_check(__maybe_unused const struct __ctx_buff *ctx)
{
	const unsigned int expected[RECORD__MAX] = TEST1_EXPECTED_NUM_CALLS;
	const union v6addr pod_ip = { .addr = v6_pod_one_addr };
	void *data;
	void *data_end;
	__u32 *status_code;

	test_init();

	endpoint_v6_del_entry(&pod_ip);

	data = (void *)(long)ctx->data;
	data_end = (void *)(long)ctx->data_end;

	if (data + sizeof(__u32) > data_end)
		test_fatal("status code out of bounds");

	/* Should trigger CTX_ACT_REDIRECT */
	status_code = data;
	assert(*status_code == CTX_ACT_REDIRECT);

	if (ctx->mark != TEST_SKB_MARK)
		test_fatal(TEST_CONFIG_NAME ": Incorrect skb mark: 0x%lx != 0x%lx",
			   ctx->mark, TEST_SKB_MARK);

	/* Test redirect calls */
	test_log(TEST_CONFIG_NAME ": test1 %u/%u/%u (tc/r/rp)",
		 num_calls[RECORD_TAILCALL],
		 num_calls[RECORD_REDIRECT],
		 num_calls[RECORD_REDIRECT_PEER]);
	if (num_calls[RECORD_TAILCALL] != expected[RECORD_TAILCALL])
		test_fatal(TEST_CONFIG_NAME ": Incorrect number of tail calls");
	if (num_calls[RECORD_REDIRECT] != expected[RECORD_REDIRECT])
		test_fatal(TEST_CONFIG_NAME ": Incorrect number of bpf_redirect() calls")
	if (num_calls[RECORD_REDIRECT_PEER] != expected[RECORD_REDIRECT_PEER])
		test_fatal(TEST_CONFIG_NAME ": Incorrect nunmber of bpf_redirect_peer() calls")

	/* Check the packet. */
	ASSERT_CTX_BUF_OFF("tc_redirect_host_ipv6_post",
			   "Ether", ctx, sizeof(__u32),
			   tc_redirect_host_ipv6_post,
			   sizeof(tc_redirect_host_ipv6_post));

	test_finish();
}
