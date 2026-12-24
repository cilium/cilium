// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Cilium */

/* Datapath test for the service ICMP PMTU relay.
 *
 * Covers the L4/DSR IPv4 path: an ICMPv4 "fragmentation needed" addressed to a
 * DSR service VIP, carrying the backend's oversized reply (src = VIP:svc_port,
 * dst = client) embedded, must be rewritten so it is addressed to the backend
 * that owns the connection -- outer dst and embedded src rewritten to the
 * backend, embedded L4 source port rewritten to the backend port -- with every
 * touched checksum kept valid, and the helper must return CTX_ACT_REDIRECT so
 * the caller delivers it to the backend.
 *
 * The backend is re-derived via Maglev (the relay is Maglev-only), so the test
 * mocks the maglev maps and points every LUT slot at the one backend. The L7
 * flood path is covered by svc_icmp_pmtu_relay_l7.c.
 */

#include <bpf/ctx/skb.h>
#include <bpf/api.h>
#include "svc_icmp_pmtu_relay_common.h"

#include <bpf/config/global.h>

#define LB_DEFAULT_ALG LB_SELECTION_MAGLEV

#include "nodeport_defaults.h"
#undef LB_MAGLEV_LUT_SIZE
#define LB_MAGLEV_LUT_SIZE 20

/* Mock maglev maps used by lb4_select_backend_id_maglev(). */
struct lb4_maglev_map_inner {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(key_size, sizeof(__u32));
	__uint(value_size, sizeof(__u32) * LB_MAGLEV_LUT_SIZE);
	__uint(max_entries, 1);
} test_lb4_maglev_map_inner __section_maps_btf;

struct {
	__uint(type, BPF_MAP_TYPE_HASH_OF_MAPS);
	__type(key, __u32);
	__type(value, __u32);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__uint(max_entries, TEST_LB_MAGLEV_MAP_MAX_ENTRIES);
	__uint(map_flags, TEST_CONDITIONAL_PREALLOC);
	__array(values, struct lb4_maglev_map_inner);
} cilium_lb4_maglev __section_maps_btf = {
	.values = {[TEST_REVNAT] = &test_lb4_maglev_map_inner, },
};

/* lb.h also references the IPv6 Maglev map; it stays empty here. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH_OF_MAPS);
	__type(key, __u32);
	__type(value, __u32);
	__uint(max_entries, 1);
	__array(values, struct lb4_maglev_map_inner);
} cilium_lb6_maglev __section_maps_btf;

#define OVERWRITE_MAGLEV_MAP_FROM_TEST 1

#include <lib/dbg.h>
#include <lib/eps.h>
#include <lib/pmtud.h>
#include "lib/lb.h"
#include "scapy.h"

ASSIGN_CONFIG(bool, enable_ipv4, true)

/* IP-option DSR dispatch: the relay delivers to a backend that is not a
 * local endpoint. */
ASSIGN_CONFIG(struct dsr_config, dsr_cfg, {
	.enable = true,
	.enable_pmtu_discovery_relay = true,
	.dispatch_mode = DSR_DISPATCH_OPT,
})

#define BACKEND_ID	124

/* packets defined in ./scapy/svc_icmp_pmtu_relay_pkt_defs.py */
const __u8 svc_icmp_pmtu_relay_v4[] = {
	SCAPY_BUF_BYTES(svc_icmp_pmtu_relay_v4)
};

const __u8 svc_icmp_pmtu_relay_v4_relayed[] = {
	SCAPY_BUF_BYTES(svc_icmp_pmtu_relay_v4_relayed)
};

PKTGEN("tc", "svc_icmp_pmtu_relay_dsr_v4")
int svc_icmp_pmtu_relay_dsr_v4_pktgen(struct __ctx_buff *ctx)
{
	struct pktgen builder;

	pktgen__init(&builder, ctx);
	if (!scapy_push_data(&builder, svc_icmp_pmtu_relay_v4,
			     sizeof(svc_icmp_pmtu_relay_v4)))
		return TEST_ERROR;
	pktgen__finish(&builder);
	return 0;
}

SETUP("tc", "svc_icmp_pmtu_relay_dsr_v4")
int svc_icmp_pmtu_relay_dsr_v4_setup(struct __ctx_buff *ctx)
{
	__u32 backends[LB_MAGLEV_LUT_SIZE];
	__u32 zero = 0;
	void *data, *data_end;
	struct iphdr *ip4;
	int i, ret;

	/* Point every maglev LUT slot at the single backend so the re-derivation
	 * is deterministic regardless of the hashed tuple. */
	for (i = 0; i < LB_MAGLEV_LUT_SIZE; i++)
		backends[i] = BACKEND_ID;
	map_update_elem(&test_lb4_maglev_map_inner, &zero, backends, BPF_ANY);

	/* DSR service VIP:80 with one backend. */
	lb_v4_add_service_with_flags(v4_svc_one, tcp_svc_one, IPPROTO_TCP, 1,
				     TEST_REVNAT, SVC_FLAG_ROUTABLE,
				     SVC_FLAG_FWD_MODE_DSR);
	lb_v4_add_backend(v4_svc_one, tcp_svc_one, 1, BACKEND_ID,
			  v4_pod_one, tcp_dst_one, IPPROTO_TCP, 0);

	data = (void *)(long)ctx->data;
	data_end = (void *)(long)ctx->data_end;
	ip4 = data + sizeof(struct ethhdr);
	if ((void *)ip4 + sizeof(*ip4) > data_end)
		return TEST_ERROR;

	ret = handle_icmp_svc_pmtu_v4(ctx, ip4, ETH_HLEN + ipv4_hdrlen(ip4));
	if (ret != CTX_ACT_REDIRECT)
		return TEST_ERROR;

	return TEST_PASS;
}

CHECK("tc", "svc_icmp_pmtu_relay_dsr_v4")
int svc_icmp_pmtu_relay_dsr_v4_check(const struct __ctx_buff *ctx)
{
	void *data = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;
	__u32 *status_code = data;

	test_init();

	if (data + sizeof(*status_code) > data_end)
		test_fatal("status code out of bounds");
	if (*status_code != TEST_PASS)
		test_fatal("SETUP failed with status code: %d", *status_code);

	ASSERT_CTX_BUF_OFF("svc_icmp_pmtu_relay_v4_relayed", "Ether", ctx,
			   sizeof(__u32), svc_icmp_pmtu_relay_v4_relayed,
			   sizeof(svc_icmp_pmtu_relay_v4_relayed));

	test_finish();
}

BPF_LICENSE("Dual BSD/GPL");
