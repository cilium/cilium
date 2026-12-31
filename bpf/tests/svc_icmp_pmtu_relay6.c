// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Cilium */

/* Datapath test for the IPv6 L4/DSR path of the service ICMP PMTU relay: an
 * ICMPv6 "packet too big" addressed to a DSR service VIP, embedding the
 * backend's oversized reply (src = VIP:svc_port, dst = client), must be
 * rewritten to the backend that owns the connection (outer dst, embedded src
 * and embedded L4 source port) with the outer ICMPv6 and embedded TCP checksums
 * kept valid, and the helper must return CTX_ACT_REDIRECT. See the IPv4 sibling
 * for the maglev mocking.
 */

#include <bpf/ctx/skb.h>
#include <bpf/api.h>
#include "svc_icmp_pmtu_relay_common.h"

#include <bpf/config/global.h>

#define LB_DEFAULT_ALG LB_SELECTION_MAGLEV

#include "nodeport_defaults.h"
#undef LB_MAGLEV_LUT_SIZE
#define LB_MAGLEV_LUT_SIZE 20

struct lb6_maglev_map_inner {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(key_size, sizeof(__u32));
	__uint(value_size, sizeof(__u32) * LB_MAGLEV_LUT_SIZE);
	__uint(max_entries, 1);
} test_lb6_maglev_map_inner __section_maps_btf;

struct {
	__uint(type, BPF_MAP_TYPE_HASH_OF_MAPS);
	__type(key, __u32);
	__type(value, __u32);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__uint(max_entries, TEST_LB_MAGLEV_MAP_MAX_ENTRIES);
	__uint(map_flags, TEST_CONDITIONAL_PREALLOC);
	__array(values, struct lb6_maglev_map_inner);
} cilium_lb6_maglev __section_maps_btf = {
	.values = {[TEST_REVNAT] = &test_lb6_maglev_map_inner, },
};

/* lb.h also references the IPv4 Maglev map; it stays empty here. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH_OF_MAPS);
	__type(key, __u32);
	__type(value, __u32);
	__uint(max_entries, 1);
	__array(values, struct lb6_maglev_map_inner);
} cilium_lb4_maglev __section_maps_btf;

#define OVERWRITE_MAGLEV_MAP_FROM_TEST 1

#include <lib/dbg.h>
#include <lib/eps.h>
#include <lib/pmtud.h>
#include "lib/lb.h"
#include "scapy.h"

ASSIGN_CONFIG(bool, enable_ipv6, true)

/* IP-option DSR dispatch: the relay delivers to a backend that is not a
 * local endpoint. */
ASSIGN_CONFIG(struct dsr_config, dsr_cfg, {
	.enable = true,
	.enable_pmtu_discovery_relay = true,
	.dispatch_mode = DSR_DISPATCH_OPT,
})

#define BACKEND_ID	124

/* packets defined in ./scapy/svc_icmp_pmtu_relay_pkt_defs.py */
const __u8 svc_icmp_pmtu_relay_v6[] = {
	SCAPY_BUF_BYTES(svc_icmp_pmtu_relay_v6)
};

const __u8 svc_icmp_pmtu_relay_v6_relayed[] = {
	SCAPY_BUF_BYTES(svc_icmp_pmtu_relay_v6_relayed)
};

PKTGEN("tc", "svc_icmp_pmtu_relay_dsr_v6")
int svc_icmp_pmtu_relay_dsr_v6_pktgen(struct __ctx_buff *ctx)
{
	struct pktgen builder;

	pktgen__init(&builder, ctx);
	if (!scapy_push_data(&builder, svc_icmp_pmtu_relay_v6,
			     sizeof(svc_icmp_pmtu_relay_v6)))
		return TEST_ERROR;
	pktgen__finish(&builder);
	return 0;
}

SETUP("tc", "svc_icmp_pmtu_relay_dsr_v6")
int svc_icmp_pmtu_relay_dsr_v6_setup(struct __ctx_buff *ctx)
{
	union v6addr vip = { .addr = v6_svc_one_addr };
	union v6addr backend = { .addr = v6_pod_one_addr };
	__u32 backends[LB_MAGLEV_LUT_SIZE];
	__u32 zero = 0;
	void *data, *data_end;
	struct ipv6hdr *ip6;
	int i, ret;

	for (i = 0; i < LB_MAGLEV_LUT_SIZE; i++)
		backends[i] = BACKEND_ID;
	map_update_elem(&test_lb6_maglev_map_inner, &zero, backends, BPF_ANY);

	lb_v6_add_service_with_flags(&vip, tcp_svc_one, IPPROTO_TCP, 1, TEST_REVNAT,
				     SVC_FLAG_ROUTABLE, SVC_FLAG_FWD_MODE_DSR);
	lb_v6_add_backend(&vip, tcp_svc_one, 1, BACKEND_ID, &backend, tcp_dst_one,
			  IPPROTO_TCP, 0);

	data = (void *)(long)ctx->data;
	data_end = (void *)(long)ctx->data_end;
	ip6 = data + sizeof(struct ethhdr);
	if ((void *)ip6 + sizeof(*ip6) > data_end)
		return TEST_ERROR;

	ret = handle_icmp_svc_pmtu_v6(ctx, ip6, ETH_HLEN + sizeof(*ip6));
	if (ret != CTX_ACT_REDIRECT)
		return TEST_ERROR;

	return TEST_PASS;
}

CHECK("tc", "svc_icmp_pmtu_relay_dsr_v6")
int svc_icmp_pmtu_relay_dsr_v6_check(const struct __ctx_buff *ctx)
{
	void *data = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;
	__u32 *status_code = data;

	test_init();

	if (data + sizeof(*status_code) > data_end)
		test_fatal("status code out of bounds");
	if (*status_code != TEST_PASS)
		test_fatal("SETUP failed with status code: %d", *status_code);

	ASSERT_CTX_BUF_OFF("svc_icmp_pmtu_relay_v6_relayed", "Ether", ctx,
			   sizeof(__u32), svc_icmp_pmtu_relay_v6_relayed,
			   sizeof(svc_icmp_pmtu_relay_v6_relayed));

	test_finish();
}

BPF_LICENSE("Dual BSD/GPL");
