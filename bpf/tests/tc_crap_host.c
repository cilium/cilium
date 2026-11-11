// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Cilium */

#include <bpf/ctx/skb.h>
#include "common.h"
#include "pktgen.h"

/* Enable code paths under test */
#define ENCAP_IFINDEX		1
#define ENABLE_IPV4		1
#define TUNNEL_MODE		1

#define CLIENT_MAC		mac_one
#define NODE_MAC		mac_two
#define CLIENT_IP		v4_ext_one
#define CLIENT_PORT		__bpf_htons(4321)
#define CRAP_PORT		__bpf_htons(80)
#define BACKEND_IDENTITY	112233

/* CRAP IP whose backend is a remote pod reachable through the tunnel. */
#define CRAP_IP_TUNNEL		IPV4(203, 0, 113, 10)
#define BACKEND_IP_TUNNEL	v4_pod_one
#define BACKEND_NODE_IP		v4_node_two

/* CRAP IP whose backend has no tunnel endpoint in the ipcache. */
#define CRAP_IP_NO_TUNNEL	IPV4(203, 0, 113, 11)
#define BACKEND_IP_NO_TUNNEL	v4_pod_two

#include "lib/bpf_host.h"

ASSIGN_CONFIG(bool, enable_ipv4, true)

#include "lib/ipcache.h"

static __always_inline void crap_add_entry(__be32 crap_ip, __be32 pod_ip)
{
	struct crap_key key = { .dst_ip = crap_ip };
	struct crap_value val = {
		.rules[0] = { .pod_ip = pod_ip, .port_begin = 80, .port_end = 80 },
	};

	map_update_elem(&cilium_crap_map, &key, &val, BPF_ANY);
}

static __always_inline int build_request(struct __ctx_buff *ctx, __be32 daddr)
{
	struct pktgen builder;
	struct tcphdr *l4;
	void *data;

	pktgen__init(&builder, ctx);

	l4 = pktgen__push_ipv4_tcp_packet(&builder,
					  (__u8 *)CLIENT_MAC, (__u8 *)NODE_MAC,
					  CLIENT_IP, daddr,
					  CLIENT_PORT, CRAP_PORT);
	if (!l4)
		return TEST_ERROR;

	data = pktgen__push_data(&builder, default_data, sizeof(default_data));
	if (!data)
		return TEST_ERROR;

	pktgen__finish(&builder);
	return 0;
}

static __always_inline __u32 status_code(const struct __ctx_buff *ctx)
{
	void *data = (void *)(long)ctx_data(ctx);
	void *data_end = (void *)(long)ctx->data_end;

	if (data + sizeof(__u32) > data_end)
		return TEST_ERROR;

	return *(__u32 *)data;
}

/* A remote backend with a tunnel endpoint gets the packet encapsulated. */
PKTGEN("tc", "tc_crap_host_tunnel")
int tc_crap_host_tunnel_pktgen(struct __ctx_buff *ctx)
{
	return build_request(ctx, CRAP_IP_TUNNEL);
}

SETUP("tc", "tc_crap_host_tunnel")
int tc_crap_host_tunnel_setup(struct __ctx_buff *ctx)
{
	crap_add_entry(CRAP_IP_TUNNEL, BACKEND_IP_TUNNEL);
	ipcache_v4_add_entry(BACKEND_IP_TUNNEL, 0, BACKEND_IDENTITY, BACKEND_NODE_IP, 0);

	return netdev_receive_packet(ctx);
}

CHECK("tc", "tc_crap_host_tunnel")
int tc_crap_host_tunnel_check(const struct __ctx_buff *ctx)
{
	test_init();

	assert(status_code(ctx) == CTX_ACT_REDIRECT);

	test_finish();
}

/* A backend without tunnel endpoint must not be encapsulated towards
 * 0.0.0.0. The packet gets regular handling instead.
 */
PKTGEN("tc", "tc_crap_host_no_tunnel")
int tc_crap_host_no_tunnel_pktgen(struct __ctx_buff *ctx)
{
	return build_request(ctx, CRAP_IP_NO_TUNNEL);
}

SETUP("tc", "tc_crap_host_no_tunnel")
int tc_crap_host_no_tunnel_setup(struct __ctx_buff *ctx)
{
	crap_add_entry(CRAP_IP_NO_TUNNEL, BACKEND_IP_NO_TUNNEL);
	ipcache_v4_add_entry(BACKEND_IP_NO_TUNNEL, 0, BACKEND_IDENTITY, 0, 0);

	return netdev_receive_packet(ctx);
}

CHECK("tc", "tc_crap_host_no_tunnel")
int tc_crap_host_no_tunnel_check(const struct __ctx_buff *ctx)
{
	test_init();

	assert(status_code(ctx) == CTX_ACT_OK);

	test_finish();
}
