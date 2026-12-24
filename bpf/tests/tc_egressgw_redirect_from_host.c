// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Cilium */

#include <bpf/ctx/skb.h>
#include "common.h"
#include "pktgen.h"

#define PRIMARY_IFACE			21
#define EGRESS_IFACE			22

#define RT_TBID				3

#define fib_lookup mock_fib_lookup
static __always_inline __maybe_unused long
mock_fib_lookup(void *ctx __maybe_unused,
		struct bpf_fib_lookup *params __maybe_unused,
		int plen __maybe_unused, __u32 flags __maybe_unused);

#define skb_set_tunnel_key mock_skb_set_tunnel_key
static __always_inline __maybe_unused int
mock_skb_set_tunnel_key(struct __sk_buff *skb __maybe_unused,
			const struct bpf_tunnel_key *key,
			__u32 size __maybe_unused, __u32 flags);

#include "lib/bpf_host.h"

ASSIGN_CONFIG(bool, enable_masquerade_ipv6, true)

#include "lib/egressgw.h"
#include "lib/endpoint.h"
#include "lib/ipcache.h"
ASSIGN_CONFIG(bool, enable_masquerade_ipv4, true)
#include "lib/metrics.h"

ASSIGN_CONFIG(bool, enable_ipv4, true)
ASSIGN_CONFIG(bool, enable_ipv6, true)
ASSIGN_CONFIG(bool, enable_host_firewall, true)
ASSIGN_CONFIG(__u32, interface_ifindex, PRIMARY_IFACE)
ASSIGN_CONFIG(bool, enable_nodeport, true)
ASSIGN_CONFIG(bool, enable_egress_gateway, true)
ASSIGN_CONFIG(__u32, encap_ifindex, 0)

struct fib_lookup_settings {
	__u32 tbid;
	bool fib_lookup_called;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(key_size, sizeof(__u32));
	__uint(value_size, sizeof(struct fib_lookup_settings));
	__uint(max_entries, 1);
} fib_lookup_settings_map __section_maps_btf;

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
mock_fib_lookup(void *ctx __maybe_unused,
		struct bpf_fib_lookup *params __maybe_unused,
		int plen __maybe_unused, __u32 flags __maybe_unused)
{
	__u32 key = 0;
	struct fib_lookup_settings *settings = map_lookup_elem(&fib_lookup_settings_map, &key);

	if (settings) {
		settings->fib_lookup_called = true;

		if (settings->tbid) {
			if (flags != (BPF_FIB_LOOKUP_DIRECT | BPF_FIB_LOOKUP_TBID))
				return -1;

			if (params->tbid != settings->tbid)
				return -2;
		}
	}

	/* Any regular FIB lookup for this packet will use the pod IP.
	 * Confirm that the EGW FIB lookup is egressIP-aware.
	 */
	params->ifindex = (params->ipv4_src == EGRESS_IP) ? EGRESS_IFACE :
							    PRIMARY_IFACE;
	return 0;
}

/* Test that a packet matching an egress gateway policy on the to-netdev
 * program egresses locally.
 */
PKTGEN(PROG_TYPE, "tc_egressgw_egress1")
int egressgw_egress1_pktgen(struct __ctx_buff *ctx)
{
	return egressgw_pktgen(ctx, (struct egressgw_test_ctx) {
			.test = TEST_SNAT1,
		});
}

SETUP(PROG_TYPE, "tc_egressgw_egress1")
int egressgw_egress1_setup(struct __ctx_buff *ctx)
{
	__u32 key = 0;
	struct fib_lookup_settings *settings = map_lookup_elem(&fib_lookup_settings_map, &key);

	if (!settings)
		return TEST_ERROR;

	settings->fib_lookup_called = false;

	endpoint_v4_add_entry(GATEWAY_NODE_IP, 0, 0, ENDPOINT_F_HOST,
			      0, 0, NULL, NULL);
	endpoint_v4_add_entry(EGRESS_IP, 0, 0, ENDPOINT_F_HOST,
			      0, 0, NULL, NULL);

	create_ct_entry(ctx, client_port(TEST_SNAT1));

	ipcache_v4_add_entry(EGRESS_IP, 0, HOST_ID, 0, 0);
	ipcache_v4_add_world_entry();

	add_egressgw_policy_entry(CLIENT_IP, EXTERNAL_SVC_IP & 0xffffff, 24, GATEWAY_NODE_IP,
				  EGRESS_IP, 0);

	return netdev_send_packet(ctx);
}

CHECK(PROG_TYPE, "tc_egressgw_egress1")
int egressgw_egress1_check(const struct __ctx_buff *ctx)
{
	__u32 key = 0;
	struct fib_lookup_settings *settings = map_lookup_elem(&fib_lookup_settings_map, &key);

	if (!settings || !settings->fib_lookup_called)
		return TEST_ERROR;

	int ret = egressgw_status_check(ctx, (struct egressgw_test_ctx) {
			.status_code = CTX_ACT_REDIRECT,
	});

	return ret;
}

/* Test that a packet matching an egress gateway policy on the to-netdev
 * program egresses locally. Using the ifindex in the policy.
 */
PKTGEN(PROG_TYPE, "tc_egressgw_egress2_ifindex")
int egressgw_egress2_ifindex_pktgen(struct __ctx_buff *ctx)
{
	return egressgw_pktgen(ctx, (struct egressgw_test_ctx) {
			.test = TEST_SNAT1,
		});
}

SETUP(PROG_TYPE, "tc_egressgw_egress2_ifindex")
int egressgw_egress2_ifindex_setup(struct __ctx_buff *ctx)
{
	__u32 key = 0;
	struct fib_lookup_settings *settings = map_lookup_elem(&fib_lookup_settings_map, &key);

	if (!settings)
		return TEST_ERROR;

	settings->fib_lookup_called = false;

	add_egressgw_policy_entry(CLIENT_IP, EXTERNAL_SVC_IP & 0xffffff, 24, GATEWAY_NODE_IP,
				  EGRESS_IP, PRIMARY_IFACE);

	return netdev_send_packet(ctx);
}

CHECK(PROG_TYPE, "tc_egressgw_egress2_ifindex")
int egressgw_egress2_ifindex_check(const struct __ctx_buff *ctx)
{
	__u32 key = 0;
	struct fib_lookup_settings *settings = map_lookup_elem(&fib_lookup_settings_map, &key);

	if (!settings || settings->fib_lookup_called)
		return TEST_ERROR;

	int ret = egressgw_status_check(ctx, (struct egressgw_test_ctx) {
			.status_code = CTX_ACT_OK,
	});

	return ret;
}

/* Test that a packet matching an egress gateway policy on the to-netdev
 * program egresses locally, using the endpoint's rt_info.
 */
PKTGEN(PROG_TYPE, "tc_egressgw_egress3_rt_info")
int egressgw_egress3_rt_info_pktgen(struct __ctx_buff *ctx)
{
	return egressgw_pktgen(ctx, (struct egressgw_test_ctx) {
			.test = TEST_SNAT1,
		});
}

SETUP(PROG_TYPE, "tc_egressgw_egress3_rt_info")
int egressgw_egress3_rt_info_setup(struct __ctx_buff *ctx)
{
	__u32 key = 0;
	struct fib_lookup_settings *settings = map_lookup_elem(&fib_lookup_settings_map, &key);

	if (!settings)
		return TEST_ERROR;

	settings->fib_lookup_called = false;
	settings->tbid = RT_TBID;

	endpoint_v4_add_entry_with_rt_info(CLIENT_IP, 0, 0, 0, 0, 0, RT_TBID,
					   NULL, NULL);

	add_egressgw_policy_entry(CLIENT_IP, EXTERNAL_SVC_IP & 0xffffff, 24, GATEWAY_NODE_IP,
				  EGRESS_IP, 0);

	return netdev_send_packet(ctx);
}

CHECK(PROG_TYPE, "tc_egressgw_egress3_rt_info")
int egressgw_egress3_rt_info_check(const struct __ctx_buff *ctx)
{
	int ret = egressgw_status_check(ctx, (struct egressgw_test_ctx) {
			.status_code = CTX_ACT_REDIRECT,
	});
	__u32 key = 0;

	struct fib_lookup_settings *settings = map_lookup_elem(&fib_lookup_settings_map, &key);

	if (!settings || !settings->fib_lookup_called)
		return TEST_ERROR;

	settings->tbid = 0;

	endpoint_v4_del_entry(CLIENT_IP);
	endpoint_v4_del_entry(GATEWAY_NODE_IP);
	endpoint_v4_del_entry(EGRESS_IP);

	del_egressgw_policy_entry(CLIENT_IP, EXTERNAL_SVC_IP & 0xffffff, 24);

	return ret;
}

/* Test that a packet matching an egress gateway policy on the to-netdev
 * program gets redirected to the gateway node.
 */
PKTGEN(PROG_TYPE, "tc_egressgw_redirect")
int egressgw_redirect_pktgen(struct __ctx_buff *ctx)
{
	return egressgw_pktgen(ctx, (struct egressgw_test_ctx) {
			.test = TEST_REDIRECT,
		});
}

SETUP(PROG_TYPE, "tc_egressgw_redirect")
int egressgw_redirect_setup(struct __ctx_buff *ctx)
{
	ipcache_v4_add_world_entry();
	create_ct_entry(ctx, client_port(TEST_REDIRECT));
	add_egressgw_policy_entry(CLIENT_IP, EXTERNAL_SVC_IP & 0xffffff, 24, GATEWAY_NODE_IP,
				  EGRESS_IP, 0);
	ipcache_v4_add_entry(EGRESS_IP, 0, HOST_ID, 0, 0);

	return netdev_send_packet(ctx);
}

CHECK(PROG_TYPE, "tc_egressgw_redirect")
int egressgw_redirect_check(const struct __ctx_buff *ctx)
{
	int ret = egressgw_status_check(ctx, (struct egressgw_test_ctx) {
			.status_code = TC_ACT_REDIRECT,
	});

	del_egressgw_policy_entry(CLIENT_IP, EXTERNAL_SVC_IP & 0xffffff, 24);

	return ret;
}

/* Test that a packet matching an excluded CIDR egress gateway policy on the
 * to-netdev program does not get redirected to the gateway node.
 */
PKTGEN(PROG_TYPE, "tc_egressgw_skip_excluded_cidr_redirect")
int egressgw_skip_excluded_cidr_redirect_pktgen(struct __ctx_buff *ctx)
{
	return egressgw_pktgen(ctx, (struct egressgw_test_ctx) {
			.test = TEST_REDIRECT_EXCL_CIDR,
		});
}

SETUP(PROG_TYPE, "tc_egressgw_skip_excluded_cidr_redirect")
int egressgw_skip_excluded_cidr_redirect_setup(struct __ctx_buff *ctx)
{
	ipcache_v4_add_world_entry();
	create_ct_entry(ctx, client_port(TEST_REDIRECT_EXCL_CIDR));
	add_egressgw_policy_entry(CLIENT_IP, EXTERNAL_SVC_IP & 0xffffff, 24, GATEWAY_NODE_IP,
				  EGRESS_IP, 0);
	add_egressgw_policy_entry(CLIENT_IP, EXTERNAL_SVC_IP, 32, EGRESS_GATEWAY_EXCLUDED_CIDR,
				  EGRESS_IP, 0);
	ipcache_v4_add_entry(EGRESS_IP, 0, HOST_ID, 0, 0);

	return netdev_send_packet(ctx);
}

CHECK(PROG_TYPE, "tc_egressgw_skip_excluded_cidr_redirect")
int egressgw_skip_excluded_cidr_redirect_check(const struct __ctx_buff *ctx)
{
	int ret = egressgw_status_check(ctx, (struct egressgw_test_ctx) {
			.status_code = TC_ACT_OK,
	});

	del_egressgw_policy_entry(CLIENT_IP, EXTERNAL_SVC_IP & 0xffffff, 24);
	del_egressgw_policy_entry(CLIENT_IP, EXTERNAL_SVC_IP, 32);

	return ret;
}

/* Test that a packet matching an egress gateway policy without a gateway on the
 * to-netdev program does not get redirected to the gateway node.
 */
PKTGEN(PROG_TYPE, "tc_egressgw_skip_no_gateway_redirect")
int egressgw_skip_no_gateway_redirect_pktgen(struct __ctx_buff *ctx)
{
	return egressgw_pktgen(ctx, (struct egressgw_test_ctx) {
			.test = TEST_REDIRECT_SKIP_NO_GATEWAY,
		});
}

SETUP(PROG_TYPE, "tc_egressgw_skip_no_gateway_redirect")
int egressgw_skip_no_gateway_redirect_setup(struct __ctx_buff *ctx)
{
	metrics_del_entry((__u8)-DROP_NO_EGRESS_GATEWAY, METRIC_EGRESS);
	ipcache_v4_add_world_entry();
	create_ct_entry(ctx, client_port(TEST_REDIRECT_SKIP_NO_GATEWAY));
	add_egressgw_policy_entry(CLIENT_IP, EXTERNAL_SVC_IP, 32, EGRESS_GATEWAY_NO_GATEWAY,
				  EGRESS_IP, 0);

	return netdev_send_packet(ctx);
}

CHECK(PROG_TYPE, "tc_egressgw_skip_no_gateway_redirect")
int egressgw_skip_no_gateway_redirect_check(const struct __ctx_buff *ctx)
{
	struct metrics_value *entry = NULL;
	struct metrics_key key = {};

	int ret = egressgw_status_check(ctx, (struct egressgw_test_ctx) {
			.status_code = CTX_ACT_DROP,
	});
	if (ret != TEST_PASS)
		return ret;

	test_init();

	key.reason = (__u8)-DROP_NO_EGRESS_GATEWAY;
	key.dir = METRIC_EGRESS;
	entry = map_lookup_elem(&cilium_metrics, &key);
	if (!entry)
		test_fatal("metrics entry not found");

	__u64 count = 1;

	assert_metrics_count(key, count);

	del_egressgw_policy_entry(CLIENT_IP, EXTERNAL_SVC_IP, 32);

	test_finish();
}

/* Test that a packet matching an egress gateway policy without an egressIP on the
 * to-netdev program gets dropped.
 */
PKTGEN(PROG_TYPE, "tc_egressgw_drop_no_egress_ip")
int egressgw_drop_no_egress_ip_pktgen(struct __ctx_buff *ctx)
{
	return egressgw_pktgen(ctx, (struct egressgw_test_ctx) {
			.test = TEST_DROP_NO_EGRESS_IP,
		});
}

SETUP(PROG_TYPE, "tc_egressgw_drop_no_egress_ip")
int egressgw_drop_no_egress_ip_setup(struct __ctx_buff *ctx)
{
	metrics_del_entry((__u8)-DROP_NO_EGRESS_IP, METRIC_EGRESS);
	ipcache_v4_add_world_entry();
	endpoint_v4_add_entry(GATEWAY_NODE_IP, 0, 0, ENDPOINT_F_HOST, 0, 0, NULL, NULL);

	create_ct_entry(ctx, client_port(TEST_DROP_NO_EGRESS_IP));
	add_egressgw_policy_entry(CLIENT_IP, EXTERNAL_SVC_IP, 32, GATEWAY_NODE_IP,
				  EGRESS_GATEWAY_NO_EGRESS_IP, 0);

	return netdev_send_packet(ctx);
}

CHECK(PROG_TYPE, "tc_egressgw_drop_no_egress_ip")
int egressgw_drop_no_egress_ip_check(const struct __ctx_buff *ctx)
{
	struct metrics_value *entry = NULL;
	struct metrics_key key = {};

	int ret = egressgw_status_check(ctx, (struct egressgw_test_ctx) {
			.status_code = CTX_ACT_DROP,
	});
	if (ret != TEST_PASS)
		return ret;

	test_init();

	key.reason = (__u8)-DROP_NO_EGRESS_IP;
	key.dir = METRIC_EGRESS;
	entry = map_lookup_elem(&cilium_metrics, &key);
	if (!entry)
		test_fatal("metrics entry not found");

	__u64 count = 1;

	assert_metrics_count(key, count);

	del_egressgw_policy_entry(CLIENT_IP, EXTERNAL_SVC_IP, 32);
	endpoint_v4_del_entry(GATEWAY_NODE_IP);

	test_finish();
}

/* Test that a packet matching an egress gateway policy on the to-netdev
 * program egresses locally.
 */
PKTGEN(PROG_TYPE, "tc_egressgw_v6_egress1")
int egressgw_v6_egress1_pktgen(struct __ctx_buff *ctx)
{
	return egressgw_pktgen_v6(ctx, (struct egressgw_test_ctx) {
			.test = TEST_SNAT1,
		});
}

SETUP(PROG_TYPE, "tc_egressgw_v6_egress1")
int egressgw_v6_egress1_setup(struct __ctx_buff *ctx)
{
	union v6addr ext_svc_ip = EXTERNAL_SVC_IP_V6;
	union v6addr client_ip = CLIENT_IP_V6;
	union v6addr egress_ip = EGRESS_IP_V6;
	__u32 key = 0;
	struct fib_lookup_settings *settings = map_lookup_elem(&fib_lookup_settings_map, &key);

	if (!settings)
		return TEST_ERROR;

	settings->fib_lookup_called = false;

	endpoint_v6_add_entry(&client_ip, 0, 0, 0, 0, NULL, NULL);
	endpoint_v4_add_entry(GATEWAY_NODE_IP, 0, 0, ENDPOINT_F_HOST,
			      0, 0, NULL, NULL);
	endpoint_v6_add_entry(&egress_ip, 0, 0, ENDPOINT_F_HOST,
			      0, NULL, NULL);

	create_ct_entry_v6(ctx, client_port(TEST_SNAT1));

	ipcache_v6_add_entry(&egress_ip, 0, HOST_ID, 0, 0);
	ipcache_v6_add_world_entry();

	add_egressgw_policy_entry_v6(&client_ip, &ext_svc_ip, IPV6_SUBNET_PREFIX, GATEWAY_NODE_IP,
				     &egress_ip, 0);

	return netdev_send_packet(ctx);
}

CHECK(PROG_TYPE, "tc_egressgw_v6_egress1")
int egressgw_v6_egress1_check(const struct __ctx_buff *ctx)
{
	int ret = egressgw_status_check(ctx, (struct egressgw_test_ctx) {
			.status_code = CTX_ACT_REDIRECT,
	});
	__u32 key = 0;

	struct fib_lookup_settings *settings = map_lookup_elem(&fib_lookup_settings_map, &key);

	if (!settings || !settings->fib_lookup_called)
		return TEST_ERROR;

	return ret;
}

/* Test that a packet matching an egress gateway policy on the to-netdev
 * program egresses locally. Using the ifindex in the policy.
 */
PKTGEN(PROG_TYPE, "tc_egressgw_v6_egress2_ifindex")
int egressgw_v6_egress2_ifindex_pktgen(struct __ctx_buff *ctx)
{
	return egressgw_pktgen_v6(ctx, (struct egressgw_test_ctx) {
			.test = TEST_SNAT1,
		});
}

SETUP(PROG_TYPE, "tc_egressgw_v6_egress2_ifindex")
int egressgw_v6_egress2_ifindex_setup(struct __ctx_buff *ctx)
{
	union v6addr ext_svc_ip = EXTERNAL_SVC_IP_V6;
	union v6addr client_ip = CLIENT_IP_V6;
	union v6addr egress_ip = EGRESS_IP_V6;
	__u32 key = 0;
	struct fib_lookup_settings *settings = map_lookup_elem(&fib_lookup_settings_map, &key);

	if (!settings)
		return TEST_ERROR;

	settings->fib_lookup_called = false;

	add_egressgw_policy_entry_v6(&client_ip, &ext_svc_ip, IPV6_SUBNET_PREFIX, GATEWAY_NODE_IP,
				     &egress_ip, PRIMARY_IFACE);

	return netdev_send_packet(ctx);
}

CHECK(PROG_TYPE, "tc_egressgw_v6_egress2_ifindex")
int egressgw_v6_egress2_ifindex_check(const struct __ctx_buff *ctx)
{
	int ret = egressgw_status_check(ctx, (struct egressgw_test_ctx) {
			.status_code = CTX_ACT_OK,
	});
	__u32 key = 0;

	struct fib_lookup_settings *settings = map_lookup_elem(&fib_lookup_settings_map, &key);

	if (!settings || settings->fib_lookup_called)
		return TEST_ERROR;

	return ret;
}

/* Test that a packet matching an egress gateway policy on the to-netdev
 * program egresses locally, using the endpoint's rt_info.
 */
PKTGEN(PROG_TYPE, "tc_egressgw_v6_egress3_rt_info")
int egressgw_v6_egress3_rt_info_pktgen(struct __ctx_buff *ctx)
{
	return egressgw_pktgen_v6(ctx, (struct egressgw_test_ctx) {
			.test = TEST_SNAT1,
		});
}

SETUP(PROG_TYPE, "tc_egressgw_v6_egress3_rt_info")
int egressgw_v6_egress3_rt_info_setup(struct __ctx_buff *ctx)
{
	union v6addr ext_svc_ip = EXTERNAL_SVC_IP_V6;
	union v6addr egress_ip = EGRESS_IP_V6;
	union v6addr client_ip = CLIENT_IP_V6;
	__u32 key = 0;
	struct fib_lookup_settings *settings = map_lookup_elem(&fib_lookup_settings_map, &key);

	if (!settings)
		return TEST_ERROR;

	settings->fib_lookup_called = false;
	settings->tbid = RT_TBID;

	endpoint_v6_add_entry_with_rt_info(&client_ip, 0, 0, 0, 0, RT_TBID,
					   NULL, NULL);

	add_egressgw_policy_entry_v6(&client_ip, &ext_svc_ip, IPV6_SUBNET_PREFIX, GATEWAY_NODE_IP,
				     &egress_ip, 0);

	return netdev_send_packet(ctx);
}

CHECK(PROG_TYPE, "tc_egressgw_v6_egress3_rt_info")
int egressgw_v6_egress3_rt_info_check(const struct __ctx_buff *ctx)
{
	union v6addr ext_svc_ip = EXTERNAL_SVC_IP_V6;
	union v6addr client_ip = CLIENT_IP_V6;
	union v6addr egress_ip = EGRESS_IP_V6;
	int ret = egressgw_status_check(ctx, (struct egressgw_test_ctx) {
			.status_code = CTX_ACT_REDIRECT,
	});
	__u32 key = 0;

	struct fib_lookup_settings *settings = map_lookup_elem(&fib_lookup_settings_map, &key);

	if (!settings || !settings->fib_lookup_called)
		return TEST_ERROR;

	settings->tbid = 0;

	endpoint_v6_del_entry(&client_ip);
	endpoint_v4_del_entry(GATEWAY_NODE_IP);
	endpoint_v6_del_entry(&egress_ip);

	del_egressgw_policy_entry_v6(&client_ip, &ext_svc_ip, IPV6_SUBNET_PREFIX);

	return ret;
}

/* Test that a packet matching an egress gateway policy on the to-netdev
 * program gets redirected to the gateway node (IPv6).
 */
PKTGEN(PROG_TYPE, "tc_egressgw_redirect_v6")
int egressgw_redirect_pktgen_v6(struct __ctx_buff *ctx)
{
	return egressgw_pktgen_v6(ctx, (struct egressgw_test_ctx) {
			.test = TEST_REDIRECT,
	});
}

SETUP(PROG_TYPE, "tc_egressgw_redirect_v6")
int egressgw_redirect_setup_v6(struct __ctx_buff *ctx)
{
	union v6addr ext_svc_ip = EXTERNAL_SVC_IP_V6;
	union v6addr client_ip = CLIENT_IP_V6;
	union v6addr egress_ip = EGRESS_IP_V6;

	ipcache_v6_add_world_entry();
	create_ct_entry_v6(ctx, client_port(TEST_REDIRECT));
	add_egressgw_policy_entry_v6(&client_ip, &ext_svc_ip, IPV6_SUBNET_PREFIX, GATEWAY_NODE_IP,
				     &egress_ip, 0);
	ipcache_v6_add_entry(&egress_ip, 0, HOST_ID, 0, 0);

	return netdev_send_packet(ctx);
}

CHECK(PROG_TYPE, "tc_egressgw_redirect_v6")
int egressgw_redirect_check_v6(const struct __ctx_buff *ctx)
{
	union v6addr ext_svc_ip = EXTERNAL_SVC_IP_V6;
	union v6addr client_ip = CLIENT_IP_V6;

	int ret = egressgw_status_check(ctx, (struct egressgw_test_ctx) {
			.status_code = TC_ACT_REDIRECT,
	});

	del_egressgw_policy_entry_v6(&client_ip, &ext_svc_ip, IPV6_SUBNET_PREFIX);

	return ret;
}

/* Test that a packet matching an excluded CIDR egress gateway policy on the
 * to-netdev program does not get redirected to the gateway node (IPv6).
 */
PKTGEN(PROG_TYPE, "tc_egressgw_skip_excluded_cidr_redirect_v6")
int egressgw_skip_excluded_cidr_redirect_pktgen_v6(struct __ctx_buff *ctx)
{
	return egressgw_pktgen_v6(ctx, (struct egressgw_test_ctx) {
			.test = TEST_REDIRECT_EXCL_CIDR,
	});
}

SETUP(PROG_TYPE, "tc_egressgw_skip_excluded_cidr_redirect_v6")
int egressgw_skip_excluded_cidr_redirect_setup_v6(struct __ctx_buff *ctx)
{
	union v6addr ext_svc_ip = EXTERNAL_SVC_IP_V6;
	union v6addr client_ip = CLIENT_IP_V6;
	union v6addr egress_ip = EGRESS_IP_V6;

	ipcache_v6_add_world_entry();
	create_ct_entry_v6(ctx, client_port(TEST_REDIRECT_EXCL_CIDR));
	add_egressgw_policy_entry_v6(&client_ip, &ext_svc_ip, IPV6_SUBNET_PREFIX, GATEWAY_NODE_IP,
				     &egress_ip, 0);
	add_egressgw_policy_entry_v6(&client_ip, &ext_svc_ip, 128, EGRESS_GATEWAY_EXCLUDED_CIDR,
				     &egress_ip, 0);
	ipcache_v6_add_entry(&egress_ip, 0, HOST_ID, 0, 0);

	return netdev_send_packet(ctx);
}

CHECK(PROG_TYPE, "tc_egressgw_skip_excluded_cidr_redirect_v6")
int egressgw_skip_excluded_cidr_redirect_check_v6(const struct __ctx_buff *ctx)
{
	union v6addr ext_svc_ip = EXTERNAL_SVC_IP_V6;
	union v6addr client_ip = CLIENT_IP_V6;

	int ret = egressgw_status_check(ctx, (struct egressgw_test_ctx) {
			.status_code = TC_ACT_OK,
	});

	del_egressgw_policy_entry_v6(&client_ip, &ext_svc_ip, IPV6_SUBNET_PREFIX);
	del_egressgw_policy_entry_v6(&client_ip, &ext_svc_ip, 128);

	return ret;
}

/* Test that a packet matching an egress gateway policy without a gateway on the
 * to-netdev program does not get redirected to the gateway node (IPv6).
 */
PKTGEN(PROG_TYPE, "tc_egressgw_skip_no_gateway_redirect_v6")
int egressgw_skip_no_gateway_redirect_pktgen_v6(struct __ctx_buff *ctx)
{
	return egressgw_pktgen_v6(ctx, (struct egressgw_test_ctx) {
			.test = TEST_REDIRECT_SKIP_NO_GATEWAY,
	});
}

SETUP(PROG_TYPE, "tc_egressgw_skip_no_gateway_redirect_v6")
int egressgw_skip_no_gateway_redirect_setup_v6(struct __ctx_buff *ctx)
{
	union v6addr ext_svc_ip = EXTERNAL_SVC_IP_V6;
	union v6addr client_ip = CLIENT_IP_V6;
	union v6addr egress_ip = EGRESS_IP_V6;

	metrics_del_entry((__u8)-DROP_NO_EGRESS_GATEWAY, METRIC_EGRESS);

	ipcache_v6_add_world_entry();
	create_ct_entry_v6(ctx, client_port(TEST_REDIRECT_SKIP_NO_GATEWAY));
	add_egressgw_policy_entry_v6(&client_ip, &ext_svc_ip, 128, EGRESS_GATEWAY_NO_GATEWAY,
				     &egress_ip, 0);

	return netdev_send_packet(ctx);
}

CHECK(PROG_TYPE, "tc_egressgw_skip_no_gateway_redirect_v6")
int egressgw_skip_no_gateway_redirect_check_v6(const struct __ctx_buff *ctx)
{
	union v6addr ext_svc_ip = EXTERNAL_SVC_IP_V6;
	union v6addr client_ip = CLIENT_IP_V6;
	struct metrics_value *entry = NULL;
	struct metrics_key key = {};

	int ret = egressgw_status_check(ctx, (struct egressgw_test_ctx) {
			.status_code = CTX_ACT_DROP,
	});
	if (ret != TEST_PASS)
		return ret;

	test_init();

	key.reason = (__u8)-DROP_NO_EGRESS_GATEWAY;
	key.dir = METRIC_EGRESS;
	entry = map_lookup_elem(&cilium_metrics, &key);
	if (!entry)
		test_fatal("metrics entry not found");

	__u64 count = 1;

	assert_metrics_count(key, count);

	del_egressgw_policy_entry_v6(&client_ip, &ext_svc_ip, 128);

	test_finish();
}

/* Test that a packet matching an egress gateway policy without an egressIP on the
 * to-netdev program gets dropped (IPv6).
 */
PKTGEN(PROG_TYPE, "tc_egressgw_drop_no_egress_ip_v6")
int egressgw_drop_no_egress_ip_pktgen_v6(struct __ctx_buff *ctx)
{
	return egressgw_pktgen_v6(ctx, (struct egressgw_test_ctx) {
			.test = TEST_DROP_NO_EGRESS_IP,
	});
}

SETUP(PROG_TYPE, "tc_egressgw_drop_no_egress_ip_v6")
int egressgw_drop_no_egress_ip_setup_v6(struct __ctx_buff *ctx)
{
	union v6addr ext_svc_ip = EXTERNAL_SVC_IP_V6;
	union v6addr client_ip = CLIENT_IP_V6;

	metrics_del_entry((__u8)-DROP_NO_EGRESS_IP, METRIC_EGRESS);
	ipcache_v6_add_world_entry();
	endpoint_v4_add_entry(GATEWAY_NODE_IP, 0, 0, ENDPOINT_F_HOST, 0, 0, NULL, NULL);

	create_ct_entry_v6(ctx, client_port(TEST_DROP_NO_EGRESS_IP));
	add_egressgw_policy_entry_v6(&client_ip, &ext_svc_ip, 128, GATEWAY_NODE_IP,
				     &EGRESS_GATEWAY_NO_EGRESS_IP_V6, 0);

	return netdev_send_packet(ctx);
}

CHECK(PROG_TYPE, "tc_egressgw_drop_no_egress_ip_v6")
int egressgw_drop_no_egress_ip_check_v6(const struct __ctx_buff *ctx)
{
	union v6addr ext_svc_ip = EXTERNAL_SVC_IP_V6;
	union v6addr client_ip = CLIENT_IP_V6;
	struct metrics_value *entry = NULL;
	struct metrics_key key = {};

	int ret = egressgw_status_check(ctx, (struct egressgw_test_ctx) {
			.status_code = CTX_ACT_DROP,
	});
	if (ret != TEST_PASS)
		return ret;

	test_init();

	key.reason = (__u8)-DROP_NO_EGRESS_IP;
	key.dir = METRIC_EGRESS;
	entry = map_lookup_elem(&cilium_metrics, &key);
	if (!entry)
		test_fatal("metrics entry not found");

	__u64 count = 1;

	assert_metrics_count(key, count);

	del_egressgw_policy_entry_v6(&client_ip, &ext_svc_ip, 128);
	endpoint_v4_del_entry(GATEWAY_NODE_IP);

	test_finish();
}

/* Test that an IPv4 packet matching an egress gateway policy with an IPv6
 * gateway IP gets redirected into an IPv6 tunnel.
 */
PKTGEN(PROG_TYPE, "tc_egressgw_redirect_v6_gw")
int egressgw_redirect_v6_gw_pktgen(struct __ctx_buff *ctx)
{
	return egressgw_pktgen(ctx, (struct egressgw_test_ctx) {
			.test = TEST_REDIRECT,
		});
}

SETUP(PROG_TYPE, "tc_egressgw_redirect_v6_gw")
int egressgw_redirect_v6_gw_setup(struct __ctx_buff *ctx)
{
	union v6addr gw_ip = GATEWAY_NODE_IP_V6;
	__u32 key = 0;
	struct tunnel_key_state *state = map_lookup_elem(&tunnel_key_map, &key);

	if (!state)
		return TEST_ERROR;
	memset(state, 0, sizeof(*state));

	ipcache_v4_add_world_entry();
	create_ct_entry(ctx, client_port(TEST_REDIRECT));
	add_egressgw_policy_entry_v6_gw(CLIENT_IP, EXTERNAL_SVC_IP & 0xffffff, 24, &gw_ip,
					EGRESS_IP, 0);
	ipcache_v4_add_entry(EGRESS_IP, 0, HOST_ID, 0, 0);

	return netdev_send_packet(ctx);
}

CHECK(PROG_TYPE, "tc_egressgw_redirect_v6_gw")
int egressgw_redirect_v6_gw_check(const struct __ctx_buff *ctx)
{
	union v6addr gw_ip = GATEWAY_NODE_IP_V6;
	__u32 key = 0;
	struct tunnel_key_state *state;
	int ret;

	ret = egressgw_status_check(ctx, (struct egressgw_test_ctx) {
			.status_code = TC_ACT_REDIRECT,
	});
	del_egressgw_policy_entry(CLIENT_IP, EXTERNAL_SVC_IP & 0xffffff, 24);
	if (ret != TEST_PASS)
		return ret;

	test_init();
	state = map_lookup_elem(&tunnel_key_map, &key);
	if (!state || !state->called)
		test_fatal("tunnel key was not set");
	assert(state->flags == BPF_F_TUNINFO_IPV6);
	assert(memcmp(state->key.remote_ipv6, &gw_ip, sizeof(gw_ip)) == 0);
	test_finish();
}

/* Test that an IPv4 packet matching a policy whose IPv6 gateway is the local
 * node egresses locally instead of tunneling.
 */
PKTGEN(PROG_TYPE, "tc_egressgw_egress_v6_gw")
int egressgw_egress_v6_gw_pktgen(struct __ctx_buff *ctx)
{
	return egressgw_pktgen(ctx, (struct egressgw_test_ctx) {
			.test = TEST_SNAT1,
		});
}

SETUP(PROG_TYPE, "tc_egressgw_egress_v6_gw")
int egressgw_egress_v6_gw_setup(struct __ctx_buff *ctx)
{
	union v6addr gw_ip = GATEWAY_NODE_IP_V6;
	__u32 key = 0;
	struct fib_lookup_settings *settings = map_lookup_elem(&fib_lookup_settings_map, &key);
	struct tunnel_key_state *state = map_lookup_elem(&tunnel_key_map, &key);

	if (!settings || !state)
		return TEST_ERROR;

	settings->fib_lookup_called = false;
	memset(state, 0, sizeof(*state));

	endpoint_v6_add_entry(&gw_ip, 0, 0, ENDPOINT_F_HOST, 0, NULL, NULL);
	endpoint_v4_add_entry(EGRESS_IP, 0, 0, ENDPOINT_F_HOST, 0, 0, NULL, NULL);

	create_ct_entry(ctx, client_port(TEST_SNAT1));
	ipcache_v4_add_entry(EGRESS_IP, 0, HOST_ID, 0, 0);
	ipcache_v4_add_world_entry();

	add_egressgw_policy_entry_v6_gw(CLIENT_IP, EXTERNAL_SVC_IP & 0xffffff, 24, &gw_ip,
					EGRESS_IP, 0);

	return netdev_send_packet(ctx);
}

CHECK(PROG_TYPE, "tc_egressgw_egress_v6_gw")
int egressgw_egress_v6_gw_check(const struct __ctx_buff *ctx)
{
	union v6addr gw_ip = GATEWAY_NODE_IP_V6;
	__u32 key = 0;
	struct fib_lookup_settings *settings;
	struct tunnel_key_state *state;
	int ret;

	ret = egressgw_status_check(ctx, (struct egressgw_test_ctx) {
			.status_code = CTX_ACT_REDIRECT,
	});
	del_egressgw_policy_entry(CLIENT_IP, EXTERNAL_SVC_IP & 0xffffff, 24);
	endpoint_v6_del_entry(&gw_ip);
	if (ret != TEST_PASS)
		return ret;

	test_init();
	settings = map_lookup_elem(&fib_lookup_settings_map, &key);
	state = map_lookup_elem(&tunnel_key_map, &key);
	if (!settings || !state)
		test_fatal("mock state missing");
	assert(settings->fib_lookup_called);
	assert(!state->called);
	test_finish();
}

/* Test that an IPv6 gateway address with zero leading bytes does not match
 * IPv4 sentinel values (EGRESS_GATEWAY_NO_GATEWAY).
 */
PKTGEN(PROG_TYPE, "tc_egressgw_redirect_v6_gw_leading_zero")
int egressgw_redirect_v6_gw_leading_zero_pktgen(struct __ctx_buff *ctx)
{
	return egressgw_pktgen(ctx, (struct egressgw_test_ctx) {
			.test = TEST_REDIRECT,
		});
}

SETUP(PROG_TYPE, "tc_egressgw_redirect_v6_gw_leading_zero")
int egressgw_redirect_v6_gw_leading_zero_setup(struct __ctx_buff *ctx)
{
	union v6addr gw_ip = { .addr = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 } };
	__u32 key = 0;
	struct tunnel_key_state *state = map_lookup_elem(&tunnel_key_map, &key);

	if (!state)
		return TEST_ERROR;
	memset(state, 0, sizeof(*state));

	ipcache_v4_add_world_entry();
	create_ct_entry(ctx, client_port(TEST_REDIRECT));
	add_egressgw_policy_entry_v6_gw(CLIENT_IP, EXTERNAL_SVC_IP & 0xffffff, 24, &gw_ip,
					EGRESS_IP, 0);
	ipcache_v4_add_entry(EGRESS_IP, 0, HOST_ID, 0, 0);

	return netdev_send_packet(ctx);
}

CHECK(PROG_TYPE, "tc_egressgw_redirect_v6_gw_leading_zero")
int egressgw_redirect_v6_gw_leading_zero_check(const struct __ctx_buff *ctx)
{
	union v6addr gw_ip = { .addr = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 } };
	__u32 key = 0;
	struct tunnel_key_state *state;
	int ret;

	ret = egressgw_status_check(ctx, (struct egressgw_test_ctx) {
			.status_code = TC_ACT_REDIRECT,
	});
	del_egressgw_policy_entry(CLIENT_IP, EXTERNAL_SVC_IP & 0xffffff, 24);
	if (ret != TEST_PASS)
		return ret;

	test_init();
	state = map_lookup_elem(&tunnel_key_map, &key);
	if (!state || !state->called)
		test_fatal("tunnel key was not set");
	assert(state->flags == BPF_F_TUNINFO_IPV6);
	assert(memcmp(state->key.remote_ipv6, &gw_ip, sizeof(gw_ip)) == 0);
	test_finish();
}

/* Test that an IPv6 gateway address whose leading bytes match
 * EGRESS_GATEWAY_EXCLUDED_CIDR (0.0.0.1) is still redirected.
 */
PKTGEN(PROG_TYPE, "tc_egressgw_redirect_v6_gw_leading_one")
int egressgw_redirect_v6_gw_leading_one_pktgen(struct __ctx_buff *ctx)
{
	return egressgw_pktgen(ctx, (struct egressgw_test_ctx) {
			.test = TEST_REDIRECT,
		});
}

SETUP(PROG_TYPE, "tc_egressgw_redirect_v6_gw_leading_one")
int egressgw_redirect_v6_gw_leading_one_setup(struct __ctx_buff *ctx)
{
	union v6addr gw_ip = { .addr = { 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 } };
	__u32 key = 0;
	struct tunnel_key_state *state = map_lookup_elem(&tunnel_key_map, &key);

	if (!state)
		return TEST_ERROR;
	memset(state, 0, sizeof(*state));

	ipcache_v4_add_world_entry();
	create_ct_entry(ctx, client_port(TEST_REDIRECT));
	add_egressgw_policy_entry_v6_gw(CLIENT_IP, EXTERNAL_SVC_IP & 0xffffff, 24, &gw_ip,
					EGRESS_IP, 0);
	ipcache_v4_add_entry(EGRESS_IP, 0, HOST_ID, 0, 0);

	return netdev_send_packet(ctx);
}

CHECK(PROG_TYPE, "tc_egressgw_redirect_v6_gw_leading_one")
int egressgw_redirect_v6_gw_leading_one_check(const struct __ctx_buff *ctx)
{
	union v6addr gw_ip = { .addr = { 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 } };
	__u32 key = 0;
	struct tunnel_key_state *state;
	int ret;

	ret = egressgw_status_check(ctx, (struct egressgw_test_ctx) {
			.status_code = TC_ACT_REDIRECT,
	});
	del_egressgw_policy_entry(CLIENT_IP, EXTERNAL_SVC_IP & 0xffffff, 24);
	if (ret != TEST_PASS)
		return ret;

	test_init();
	state = map_lookup_elem(&tunnel_key_map, &key);
	if (!state || !state->called)
		test_fatal("tunnel key was not set");
	assert(state->flags == BPF_F_TUNINFO_IPV6);
	assert(memcmp(state->key.remote_ipv6, &gw_ip, sizeof(gw_ip)) == 0);
	test_finish();
}

/* Test that an IPv6 packet matching an egress gateway policy with an IPv6
 * gateway IP gets redirected into an IPv6 tunnel.
 */
PKTGEN(PROG_TYPE, "tc_egressgw_redirect_v6_v6_gw")
int egressgw_redirect_v6_v6_gw_pktgen(struct __ctx_buff *ctx)
{
	return egressgw_pktgen_v6(ctx, (struct egressgw_test_ctx) {
			.test = TEST_REDIRECT,
		});
}

SETUP(PROG_TYPE, "tc_egressgw_redirect_v6_v6_gw")
int egressgw_redirect_v6_v6_gw_setup(struct __ctx_buff *ctx)
{
	union v6addr ext_svc_ip = EXTERNAL_SVC_IP_V6;
	union v6addr client_ip = CLIENT_IP_V6;
	union v6addr egress_ip = EGRESS_IP_V6;
	union v6addr gw_ip = GATEWAY_NODE_IP_V6;
	__u32 key = 0;
	struct tunnel_key_state *state = map_lookup_elem(&tunnel_key_map, &key);

	if (!state)
		return TEST_ERROR;
	memset(state, 0, sizeof(*state));

	ipcache_v6_add_world_entry();
	create_ct_entry_v6(ctx, client_port(TEST_REDIRECT));
	add_egressgw_policy_entry_v6_v6_gw(&client_ip, &ext_svc_ip, IPV6_SUBNET_PREFIX, &gw_ip,
					   &egress_ip, 0);
	ipcache_v6_add_entry(&egress_ip, 0, HOST_ID, 0, 0);

	return netdev_send_packet(ctx);
}

CHECK(PROG_TYPE, "tc_egressgw_redirect_v6_v6_gw")
int egressgw_redirect_v6_v6_gw_check(const struct __ctx_buff *ctx)
{
	union v6addr ext_svc_ip = EXTERNAL_SVC_IP_V6;
	union v6addr client_ip = CLIENT_IP_V6;
	union v6addr gw_ip = GATEWAY_NODE_IP_V6;
	__u32 key = 0;
	struct tunnel_key_state *state;
	int ret;

	ret = egressgw_status_check(ctx, (struct egressgw_test_ctx) {
			.status_code = TC_ACT_REDIRECT,
	});
	del_egressgw_policy_entry_v6(&client_ip, &ext_svc_ip, IPV6_SUBNET_PREFIX);
	if (ret != TEST_PASS)
		return ret;

	test_init();
	state = map_lookup_elem(&tunnel_key_map, &key);
	if (!state || !state->called)
		test_fatal("tunnel key was not set");
	assert(state->flags == BPF_F_TUNINFO_IPV6);
	assert(memcmp(state->key.remote_ipv6, &gw_ip, sizeof(gw_ip)) == 0);
	test_finish();
}

/* Test that an IPv6 packet matching a policy whose IPv6 gateway is the local
 * node egresses locally instead of tunneling.
 */
PKTGEN(PROG_TYPE, "tc_egressgw_v6_egress_v6_gw")
int egressgw_v6_egress_v6_gw_pktgen(struct __ctx_buff *ctx)
{
	return egressgw_pktgen_v6(ctx, (struct egressgw_test_ctx) {
			.test = TEST_SNAT1,
		});
}

SETUP(PROG_TYPE, "tc_egressgw_v6_egress_v6_gw")
int egressgw_v6_egress_v6_gw_setup(struct __ctx_buff *ctx)
{
	union v6addr ext_svc_ip = EXTERNAL_SVC_IP_V6;
	union v6addr client_ip = CLIENT_IP_V6;
	union v6addr egress_ip = EGRESS_IP_V6;
	union v6addr gw_ip = GATEWAY_NODE_IP_V6;
	__u32 key = 0;
	struct fib_lookup_settings *settings = map_lookup_elem(&fib_lookup_settings_map, &key);
	struct tunnel_key_state *state = map_lookup_elem(&tunnel_key_map, &key);

	if (!settings || !state)
		return TEST_ERROR;

	settings->fib_lookup_called = false;
	memset(state, 0, sizeof(*state));

	endpoint_v6_add_entry(&client_ip, 0, 0, 0, 0, NULL, NULL);
	endpoint_v6_add_entry(&gw_ip, 0, 0, ENDPOINT_F_HOST, 0, NULL, NULL);
	endpoint_v6_add_entry(&egress_ip, 0, 0, ENDPOINT_F_HOST, 0, NULL, NULL);

	create_ct_entry_v6(ctx, client_port(TEST_SNAT1));
	ipcache_v6_add_entry(&egress_ip, 0, HOST_ID, 0, 0);
	ipcache_v6_add_world_entry();

	add_egressgw_policy_entry_v6_v6_gw(&client_ip, &ext_svc_ip, IPV6_SUBNET_PREFIX, &gw_ip,
					   &egress_ip, 0);

	return netdev_send_packet(ctx);
}

CHECK(PROG_TYPE, "tc_egressgw_v6_egress_v6_gw")
int egressgw_v6_egress_v6_gw_check(const struct __ctx_buff *ctx)
{
	union v6addr ext_svc_ip = EXTERNAL_SVC_IP_V6;
	union v6addr client_ip = CLIENT_IP_V6;
	union v6addr gw_ip = GATEWAY_NODE_IP_V6;
	__u32 key = 0;
	struct fib_lookup_settings *settings;
	struct tunnel_key_state *state;
	int ret;

	ret = egressgw_status_check(ctx, (struct egressgw_test_ctx) {
			.status_code = CTX_ACT_REDIRECT,
	});
	del_egressgw_policy_entry_v6(&client_ip, &ext_svc_ip, IPV6_SUBNET_PREFIX);
	endpoint_v6_del_entry(&gw_ip);
	if (ret != TEST_PASS)
		return ret;

	test_init();
	settings = map_lookup_elem(&fib_lookup_settings_map, &key);
	state = map_lookup_elem(&tunnel_key_map, &key);
	if (!settings || !state)
		test_fatal("mock state missing");
	assert(settings->fib_lookup_called);
	assert(!state->called);
	test_finish();
}
