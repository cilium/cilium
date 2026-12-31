// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Cilium */


#include <bpf/ctx/unspec.h>
#include "common.h"
#include "pktgen.h"

#define SOCK_COOKIE 100
#define NETNS_COOKIE 5000
#define HOST_NETNS_COOKIE 42

#define get_socket_cookie(ctx) mock_get_socket_cookie(ctx)

static __always_inline
__u64 mock_get_socket_cookie(const void *ctx __maybe_unused)
{
	return SOCK_COOKIE;
}

#define get_netns_cookie(ctx) mock_get_netns_cookie(ctx)

static __always_inline
int mock_get_netns_cookie(const struct bpf_sock_addr *addr)
{
	/* ctx_in_hostns() may call this with NULL for its runtime-config fallback. */
	return addr ? NETNS_COOKIE : HOST_NETNS_COOKIE;
}

/* Inline the hook: the verifier checks a global function on its own and would
 * reject the access to a struct bpf_sock that lives on the test's stack.
 */
static __always_inline int cil_sock_release(struct bpf_sock *ctx);

#include "bpf_sock.c"

ASSIGN_CONFIG(bool, enable_ipv4, true)
ASSIGN_CONFIG(bool, enable_ipv6, false)
ASSIGN_CONFIG(__u64, host_netns_cookie, HOST_NETNS_COOKIE)

#include "lib/ipcache.h"
#include "lib/lb.h"

CHECK("xdp", "sock_release_v4_in_v6_ipv6_disabled")
int test_sock_release_v4_in_v6(__maybe_unused struct xdp_md *ctx)
{
	struct bpf_sock sk = {
		.family = AF_INET6,
	};
	struct bpf_sock_addr addr = {
		.user_port = tcp_svc_one,
		.protocol = IPPROTO_TCP,
		.sk = &sk,
	};
	struct ipv4_revnat_tuple key = {
		.cookie = SOCK_COOKIE,
		.address = v4_pod_one,
		.port = tcp_dst_one,
	};
	union v6addr dst;

	lb_v4_add_service_with_flags(v4_svc_one, tcp_svc_one, IPPROTO_TCP, 1, 1,
				     SVC_FLAG_ROUTABLE, 0);
	lb_v4_add_backend(v4_svc_one, tcp_svc_one, 1, 124,
			  v4_pod_one, tcp_dst_one, IPPROTO_TCP, 0);
	ipcache_v4_add_entry(v4_pod_one, 0, 112233, 0, 0);

	test_init();

	build_v4_in_v6(&dst, v4_svc_one);
	ctx_set_v6_address(&addr, &dst);
	assert(!__sock6_xlate_fwd(&addr, false, true));
	assert(map_lookup_elem(&cilium_lb4_reverse_sk, &key));

	ctx_get_v6_address(&addr, &dst);
	sk.dst_ip6[0] = dst.p1;
	sk.dst_ip6[1] = dst.p2;
	sk.dst_ip6[2] = dst.p3;
	sk.dst_ip6[3] = dst.p4;
	sk.dst_port = (__be16)addr.user_port;
	assert(cil_sock_release(&sk) == SYS_PROCEED);
	assert(!map_lookup_elem(&cilium_lb4_reverse_sk, &key));

	test_finish();
}
