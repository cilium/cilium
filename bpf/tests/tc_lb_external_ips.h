/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
 * Copyright Authors of Cilium
 */

#include <bpf/ctx/skb.h>
#include "common.h"
#include "pktgen.h"

#ifdef NORTH_SOUTH_TEST
# define CLIENT_IP		v4_ext_one
# define CLIENT_IPV6		v6_ext_node_one
# define HOOK			netdev_receive_packet

#include "lib/bpf_host.h"
#elif defined(EAST_WEST_TEST)
# define CLIENT_IP			v4_pod_two
# define CLIENT_IPV6			v6_pod_two
# define HOOK				pod_send_packet

#include "lib/bpf_lxc.h"

ASSIGN_CONFIG(struct socket_lb_config, socket_lb, { .hostns_only = true })
#else
# error "Test direction not defined"
#endif

#define CLIENT_PORT		tcp_src_one

#define FRONTEND_IP		v4_ext_two
#define FRONTEND_IPV6		v6_ext_node_two
#define FRONTEND_PORT		tcp_svc_one

#define BACKEND_IP		v4_pod_one
#define BACKEND_IPV6		v6_pod_one
#define BACKEND_PORT		tcp_dst_one

#define NAT_REV_INDEX		1
#define NAT_REV_INDEX_2		1
#define BACKEND_COUNT		1
#define BACKEND_IFINDEX		11
#define BACKEND_ID		124

#include "lib/policy.h"
#include "lib/endpoint.h"
#include "lib/lb.h"
#include "scapy.h"

ASSIGN_CONFIG(bool, enable_ipv4, true)
ASSIGN_CONFIG(bool, enable_ipv6, true)
/* For checking statistics in conntrack map. */
ASSIGN_CONFIG(bool, enable_conntrack_accounting, true)
ASSIGN_CONFIG(bool, enable_nodeport, true)
ASSIGN_CONFIG(bool, enable_conntrack_telemetry, true)

/* Expected CT tuple to check for conntrack */
#define EXPECTED_CT_TUPLE {\
	.saddr = CLIENT_IP, \
	.sport = FRONTEND_PORT, \
	.daddr = FRONTEND_IP, \
	.dport = CLIENT_PORT, \
	.nexthdr = IPPROTO_TCP, \
	.flags = TUPLE_F_SERVICE }

/* packet defined in ./scapy/lb_pkt_defs.py */
const __u8 lb4_ns_external_ip[] = {
	SCAPY_BUF_BYTES(lb4_ns_external_ip)
};

/* packet defined in ./scapy/lb_pkt_defs.py */
const __u8 lb4_ns_external_ip_post_dnat[] = {
	SCAPY_BUF_BYTES(lb4_ns_external_ip_post_dnat)
};

/* packet defined in ./scapy/lb_pkt_defs.py */
const __u8 lb4_ew_external_ip[] = {
	SCAPY_BUF_BYTES(lb4_ew_external_ip)
};

/* Expected CT tuple to check for conntrack */
#define EXPECTED_CT_TUPLE6 {\
	.saddr = *(union v6addr *)CLIENT_IPV6, \
	.sport = FRONTEND_PORT, \
	.daddr = *(union v6addr *)FRONTEND_IPV6, \
	.dport = CLIENT_PORT, \
	.nexthdr = IPPROTO_TCP, \
	.flags = TUPLE_F_SERVICE }

/* packet defined in ./scapy/lb_pkt_defs.py */
const __u8 lb6_ns_external_ip[] = {
	SCAPY_BUF_BYTES(lb6_ns_external_ip)
};

/* packet defined in ./scapy/lb_pkt_defs.py */
const __u8 lb6_ns_external_ip_post_dnat[] = {
	SCAPY_BUF_BYTES(lb6_ns_external_ip_post_dnat)
};

/* packet defined in ./scapy/lb_pkt_defs.py */
const __u8 lb6_ew_external_ip[] = {
	SCAPY_BUF_BYTES(lb6_ew_external_ip)
};

/* Test that a request for an ExternalIP service is handled correctly:
 * - For North-South traffic, the packet should be accepted and DNATed to the
 *   backend, and a conntrack entry should be created for the connection.
 * - For East-West traffic, the packet should be dropped and no conntrack entry
 *   should be created for the connection.
 */
PKTGEN(PROG_TYPE, "tc_lb4_external_ips")
int lb4_external_ips_pktgen(struct __ctx_buff *ctx)
{
	struct pktgen builder;

	pktgen__init(&builder, ctx);

#ifdef NORTH_SOUTH_TEST
	scapy_push_data(&builder, lb4_ns_external_ip, sizeof(lb4_ns_external_ip));
#else
	scapy_push_data(&builder, lb4_ew_external_ip, sizeof(lb4_ew_external_ip));
#endif

	pktgen__finish(&builder);

	return 0;
}

SETUP(PROG_TYPE, "tc_lb4_external_ips")
int lb4_external_ips_setup(struct __ctx_buff *ctx)
{
	policy_add_egress_allow_all_entry();

	endpoint_v4_add_entry(BACKEND_IP, BACKEND_IFINDEX, 0, 0, 0, 0,
			      (__u8 *)mac_one, (__u8 *)mac_two);
	lb_v4_add_service_with_flags(FRONTEND_IP, FRONTEND_PORT,
				     IPPROTO_TCP, BACKEND_COUNT, NAT_REV_INDEX,
				     SVC_FLAG_ROUTABLE | SVC_FLAG_EXTERNAL_IP |
				     SVC_FLAG_EXT_LOCAL_SCOPE, SVC_FLAG_TWO_SCOPES);
	lb_v4_add_backend(FRONTEND_IP, FRONTEND_PORT, BACKEND_COUNT, BACKEND_ID,
			  BACKEND_IP, BACKEND_PORT, IPPROTO_TCP, 0);

	return HOOK(ctx);
}

CHECK(PROG_TYPE, "tc_lb4_external_ips")
int lb4_external_ips_check(__maybe_unused const struct __ctx_buff *ctx)
{
	void *data, *data_end;
	__u32 *status_code;
	struct ct_entry *ct_entry;
	struct ipv4_ct_tuple tuple = EXPECTED_CT_TUPLE;

	test_init();

	data = ctx_data(ctx);
	data_end = ctx_data_end(ctx);
	status_code = data;

	assert(data + sizeof(__u32) <= data_end)

#ifdef NORTH_SOUTH_TEST
	/* Ensure packet is accepted. */
	assert(*status_code == CTX_ACT_OK);

	/* Ensure packet is correctly DNATed. */
	ASSERT_CTX_BUF_OFF("lb4_ns_external_ip_post_dnat", "Ether", ctx, sizeof(__u32),
			   lb4_ns_external_ip_post_dnat, sizeof(lb4_ns_external_ip_post_dnat));

	/* Ensure CT entry is updated accordingly (SVC). */
	ct_entry = map_lookup_elem(get_ct_map4(&tuple), &tuple);
	assert(ct_entry);
	assert(ct_entry->packets == 1);
	assert(ct_entry->bytes == sizeof(lb4_ns_external_ip_post_dnat));

<<<<<<< HEAD
	assert_ct_stats4(&tuple, 0, 0, 1, sizeof(lb4_ns_external_ip_post_dnat));
=======
	/* SERVICE entries are only accounted under DSR. */
	assert(!map_lookup_elem(__get_ct_stats_map(false, true, CT_STATS_LOCAL), &tuple));
>>>>>>> 35815bb737 (bpf: account TUPLE_F_SERVICE CT entries only under DSR)
#else
	/* Ensure packet is dropped. */
	assert(*status_code == CTX_ACT_DROP);

	/* Ensure packet is not DNATed. */
	ASSERT_CTX_BUF_OFF("lb4_ew_external_ip", "Ether", ctx, sizeof(__u32),
			   lb4_ew_external_ip, sizeof(lb4_ew_external_ip));

	/* Ensure drop metrics are updated accordingly. */
	struct metrics_key metric_key = {
		.reason = -DROP_NO_SERVICE,
		.dir = METRIC_EGRESS,
	};
	__u64 count = 1;

	assert_metrics_count(metric_key, count);

	/* Ensure CT entry is not populated (SVC). */
	ct_entry = map_lookup_elem(get_ct_map4(&tuple), &tuple);
	assert(!ct_entry);
#endif

	test_finish();
}

/* Test that a request for an ExternalIP service is handled correctly:
 * - For North-South traffic, the packet should be accepted and DNATed to the
 *   backend, and a conntrack entry should be created for the connection.
 * - For East-West traffic, the packet should be dropped and no conntrack entry
 *   should be created for the connection.
 */
PKTGEN(PROG_TYPE, "tc_lb6_external_ips")
int lb6_external_ips_pktgen(struct __ctx_buff *ctx)
{
	struct pktgen builder;

	pktgen__init(&builder, ctx);

#ifdef NORTH_SOUTH_TEST
	scapy_push_data(&builder, lb6_ns_external_ip, sizeof(lb6_ns_external_ip));
#else
	scapy_push_data(&builder, lb6_ew_external_ip, sizeof(lb6_ew_external_ip));
#endif

	pktgen__finish(&builder);

	return 0;
}

SETUP(PROG_TYPE, "tc_lb6_external_ips")
int lb6_external_ips_setup(struct __ctx_buff *ctx)
{
	policy_add_egress_allow_all_entry();

	endpoint_v6_add_entry((union v6addr *)BACKEND_IPV6, BACKEND_IFINDEX, 0, 0, 0,
			      (__u8 *)mac_one, (__u8 *)mac_two);
	lb_v6_add_service_with_flags((union v6addr *)FRONTEND_IPV6, FRONTEND_PORT,
				     IPPROTO_TCP, BACKEND_COUNT, NAT_REV_INDEX_2,
				     SVC_FLAG_ROUTABLE | SVC_FLAG_EXTERNAL_IP |
				     SVC_FLAG_EXT_LOCAL_SCOPE, SVC_FLAG_TWO_SCOPES);
	lb_v6_add_backend((union v6addr *)FRONTEND_IPV6, FRONTEND_PORT, BACKEND_COUNT, BACKEND_ID,
			  (union v6addr *)BACKEND_IPV6, BACKEND_PORT, IPPROTO_TCP, 0);

	return HOOK(ctx);
}

CHECK(PROG_TYPE, "tc_lb6_external_ips")
int lb6_external_ips_check(__maybe_unused const struct __ctx_buff *ctx)
{
	void *data, *data_end;
	__u32 *status_code;
	struct ct_entry *ct_entry;
	struct ipv6_ct_tuple tuple = EXPECTED_CT_TUPLE6;

	test_init();

	data = ctx_data(ctx);
	data_end = ctx_data_end(ctx);
	status_code = data;

	assert(data + sizeof(__u32) <= data_end)

#ifdef NORTH_SOUTH_TEST
	/* Ensure packet is accepted. */
	assert(*status_code == CTX_ACT_OK);

	/* Ensure packet is correctly DNATed. */
	ASSERT_CTX_BUF_OFF("lb6_ns_external_ip_post_dnat", "Ether", ctx, sizeof(__u32),
			   lb6_ns_external_ip_post_dnat, sizeof(lb6_ns_external_ip_post_dnat));

	/* Ensure CT entry is updated accordingly (SVC). */
	ct_entry = map_lookup_elem(get_ct_map6(&tuple), &tuple);
	assert(ct_entry);
	assert(ct_entry->packets == 1);
	assert(ct_entry->bytes == sizeof(lb6_ns_external_ip_post_dnat));

<<<<<<< HEAD
	assert_ct_stats6(&tuple, 0, 0, 1, sizeof(lb6_ns_external_ip_post_dnat));
=======
	/* SERVICE entries are only accounted under DSR. */
	assert(!map_lookup_elem(__get_ct_stats_map(true, true, CT_STATS_LOCAL), &tuple));
>>>>>>> 35815bb737 (bpf: account TUPLE_F_SERVICE CT entries only under DSR)
#else
	/* Ensure packet is dropped. */
	assert(*status_code == CTX_ACT_DROP);

	/* Ensure packet is not DNATed. */
	ASSERT_CTX_BUF_OFF("lb6_ew_external_ip", "Ether", ctx, sizeof(__u32),
			   lb6_ew_external_ip, sizeof(lb6_ew_external_ip));

	/* Ensure drop metrics are updated accordingly. */
	struct metrics_key metric_key = {
		.reason = -DROP_NO_SERVICE,
		.dir = METRIC_EGRESS,
	};
	__u64 count = 2;

	assert_metrics_count(metric_key, count);

	/* Ensure CT entry is not populated (SVC). */
	ct_entry = map_lookup_elem(get_ct_map6(&tuple), &tuple);
	assert(!ct_entry);
#endif

	test_finish();
}
