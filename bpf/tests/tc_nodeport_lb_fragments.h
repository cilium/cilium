/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
 * Copyright Authors of Cilium
 */

#include <bpf/ctx/skb.h>
#include "common.h"
#include "pktgen.h"

#ifdef NORTH_SOUTH_TEST
# define CLIENT_IP	v4_ext_one
# define CLIENT_IPV6	v6_ext_node_one
# define HOOK		netdev_receive_packet

# include "lib/bpf_host.h"
#elif defined(EAST_WEST_TEST)
# define CLIENT_IP	v4_pod_two
# define CLIENT_IPV6	v6_pod_two
# define HOOK		pod_send_packet

# include "lib/bpf_lxc.h"

ASSIGN_CONFIG(struct socket_lb_config, socket_lb, { .hostns_only = true })
#else
# error "Needs to be included with either NORTH_SOUTH_TEST or EAST_WEST_TEST defined"
#endif

ASSIGN_CONFIG(bool, enable_ipv4, true)
ASSIGN_CONFIG(bool, enable_ipv6, true)
ASSIGN_CONFIG(bool, enable_conntrack_accounting, true)
ASSIGN_CONFIG(bool, enable_conntrack_telemetry, true)
ASSIGN_CONFIG(bool, enable_ipv4_fragments, true)
ASSIGN_CONFIG(bool, enable_ipv6_fragments, true)
ASSIGN_CONFIG(bool, enable_nodeport, true)

#include "lib/endpoint.h"
#include "lib/policy.h"
#include "lib/lb.h"
#include "scapy.h"

#define CLIENT_PORT	tcp_src_one

#define FRONTEND_IP	v4_svc_one
#define FRONTEND_IPV6	v6_svc_one
#define FRONTEND_PORT	tcp_svc_one

#define BACKEND_IP	v4_pod_one
#define BACKEND_IPV6	v6_pod_one
#define BACKEND_PORT	tcp_dst_one

#define NAT_REV_INDEX	1
#define BACKEND_COUNT	1
#define BACKEND_ID	124
#define BACKEND_IFINDEX	11

/* Expected CT tuple to check for conntrack */
#define EXPECTED_CT_TUPLE {\
	.saddr = CLIENT_IP, \
	.sport = FRONTEND_PORT, \
	.daddr = FRONTEND_IP, \
	.dport = CLIENT_PORT, \
	.nexthdr = IPPROTO_TCP, \
	.flags = TUPLE_F_SERVICE }

/* Expected post-DNAT CT tuple, accounting the packets of the connection */
#define EXPECTED_POST_DNAT_CT_TUPLE {\
	.saddr = BACKEND_IP, \
	.sport = CLIENT_PORT, \
	.daddr = CLIENT_IP, \
	.dport = BACKEND_PORT, \
	.nexthdr = IPPROTO_TCP, \
	.flags = TUPLE_F_OUT }

/* Expected fragment ID to check for conntrack */
#define EXPECTED_FRAG_ID { \
	.saddr = CLIENT_IP, \
	.daddr = FRONTEND_IP, \
	.id = bpf_htons(256), \
	.proto = IPPROTO_TCP }

/* Expected metrics key to check for fragment-related metrics */
#define EXPECTED_METRIC_KEY { \
	.reason = REASON_FRAG_PACKET, \
	.dir = METRIC_SERVICE }

/* Test that the 1st fragment of an external-to-nodeport request is handled correctly */

/* packet defined in ./scapy/lb_pkt_defs.py */
const __u8 lb4_ns_nodeport_fragment1[] = {
	SCAPY_BUF_BYTES(lb4_ns_nodeport_fragment1)
};

/* packet defined in ./scapy/lb_pkt_defs.py */
const __u8 lb4_ns_nodeport_fragment2[] = {
	SCAPY_BUF_BYTES(lb4_ns_nodeport_fragment2)
};

/* packet defined in ./scapy/lb_pkt_defs.py */
const __u8 lb4_ns_nodeport_fragment1_post_dnat[] = {
	SCAPY_BUF_BYTES(lb4_ns_nodeport_fragment1_post_dnat)
};

/* packet defined in ./scapy/lb_pkt_defs.py */
const __u8 lb4_ns_nodeport_fragment2_post_dnat[] = {
	SCAPY_BUF_BYTES(lb4_ns_nodeport_fragment2_post_dnat)
};

/* packet defined in ./scapy/lb_pkt_defs.py */
const __u8 lb4_ew_nodeport_fragment1[] = {
	SCAPY_BUF_BYTES(lb4_ew_nodeport_fragment1)
};

/* packet defined in ./scapy/lb_pkt_defs.py */
const __u8 lb4_ew_nodeport_fragment2[] = {
	SCAPY_BUF_BYTES(lb4_ew_nodeport_fragment2)
};

/* packet defined in ./scapy/lb_pkt_defs.py */
const __u8 lb4_ew_nodeport_fragment1_post_dnat[] = {
	SCAPY_BUF_BYTES(lb4_ew_nodeport_fragment1_post_dnat)
};

/* packet defined in ./scapy/lb_pkt_defs.py */
const __u8 lb4_ew_nodeport_fragment2_post_dnat[] = {
	SCAPY_BUF_BYTES(lb4_ew_nodeport_fragment2_post_dnat)
};

/* Expected CT tuple to check for conntrack */
#define EXPECTED_CT_TUPLE6 {\
	.saddr = *(union v6addr *)CLIENT_IPV6, \
	.sport = FRONTEND_PORT, \
	.daddr = *(union v6addr *)FRONTEND_IPV6, \
	.dport = CLIENT_PORT, \
	.nexthdr = IPPROTO_TCP, \
	.flags = TUPLE_F_SERVICE }

/* Expected post-DNAT CT tuple, accounting the packets of the connection */
#define EXPECTED_POST_DNAT_CT_TUPLE6 {\
	.saddr = *(union v6addr *)BACKEND_IPV6, \
	.sport = CLIENT_PORT, \
	.daddr = *(union v6addr *)CLIENT_IPV6, \
	.dport = BACKEND_PORT, \
	.nexthdr = IPPROTO_TCP, \
	.flags = TUPLE_F_OUT }

/* Expected fragment ID to check for conntrack */
#define EXPECTED_FRAG_ID6 { \
	.saddr = *(union v6addr *)CLIENT_IPV6, \
	.daddr = *(union v6addr *)FRONTEND_IPV6, \
	.id = bpf_htonl(256), \
	.proto = IPPROTO_TCP }

/* packet defined in ./scapy/lb_pkt_defs.py */
const __u8 lb6_ns_nodeport_fragment1[] = {
	SCAPY_BUF_BYTES(lb6_ns_nodeport_fragment1)
};

/* packet defined in ./scapy/lb_pkt_defs.py */
const __u8 lb6_ns_nodeport_fragment2[] = {
	SCAPY_BUF_BYTES(lb6_ns_nodeport_fragment2)
};

/* packet defined in ./scapy/lb_pkt_defs.py */
const __u8 lb6_ns_nodeport_fragment1_post_dnat[] = {
	SCAPY_BUF_BYTES(lb6_ns_nodeport_fragment1_post_dnat)
};

/* packet defined in ./scapy/lb_pkt_defs.py */
const __u8 lb6_ns_nodeport_fragment2_post_dnat[] = {
	SCAPY_BUF_BYTES(lb6_ns_nodeport_fragment2_post_dnat)
};

/* packet defined in ./scapy/lb_pkt_defs.py */
const __u8 lb6_ew_nodeport_fragment1[] = {
	SCAPY_BUF_BYTES(lb6_ew_nodeport_fragment1)
};

/* packet defined in ./scapy/lb_pkt_defs.py */
const __u8 lb6_ew_nodeport_fragment2[] = {
	SCAPY_BUF_BYTES(lb6_ew_nodeport_fragment2)
};

/* packet defined in ./scapy/lb_pkt_defs.py */
const __u8 lb6_ew_nodeport_fragment1_post_dnat[] = {
	SCAPY_BUF_BYTES(lb6_ew_nodeport_fragment1_post_dnat)
};

/* packet defined in ./scapy/lb_pkt_defs.py */
const __u8 lb6_ew_nodeport_fragment2_post_dnat[] = {
	SCAPY_BUF_BYTES(lb6_ew_nodeport_fragment2_post_dnat)
};

/* Test that the 1st fragment of an external-to-nodeport request is handled correctly */
PKTGEN(PROG_TYPE, "tc_nodeport_lb4_fragments_1")
int nodeport_lb4_fragments_1_pktgen(struct __ctx_buff *ctx)
{
	struct pktgen builder;

	pktgen__init(&builder, ctx);

#ifdef NORTH_SOUTH_TEST
	scapy_push_data(&builder, lb4_ns_nodeport_fragment1, sizeof(lb4_ns_nodeport_fragment1));
#else
	scapy_push_data(&builder, lb4_ew_nodeport_fragment1, sizeof(lb4_ew_nodeport_fragment1));
#endif

	pktgen__finish(&builder);

	return 0;
}

SETUP(PROG_TYPE, "tc_nodeport_lb4_fragments_1")
int nodeport_lb4_fragments_1_setup(struct __ctx_buff *ctx)
{
	policy_add_egress_allow_all_entry();

	endpoint_v4_add_entry(BACKEND_IP, BACKEND_IFINDEX, 0, 0, 0, 0,
			      (__u8 *)mac_one, (__u8 *)mac_two);
	lb_v4_add_service_with_flags(FRONTEND_IP, FRONTEND_PORT, IPPROTO_TCP, BACKEND_COUNT,
				     NAT_REV_INDEX, SVC_FLAG_ROUTABLE | SVC_FLAG_NODEPORT, 0);
	lb_v4_add_backend(FRONTEND_IP, FRONTEND_PORT, BACKEND_COUNT, BACKEND_ID,
			  BACKEND_IP, BACKEND_PORT, IPPROTO_TCP, 0);

	return HOOK(ctx);
}

CHECK(PROG_TYPE, "tc_nodeport_lb4_fragments_1")
int nodeport_lb4_fragments_1_check(struct __ctx_buff *ctx)
{
	__u32 *status_code;
	void *data_end;
	void *data;
	struct ct_entry *ct_entry;
	struct ipv4_frag_l4ports *l4ports;
	struct ipv4_ct_tuple expected_ct_tuple = EXPECTED_CT_TUPLE;
	struct ipv4_ct_tuple post_dnat_ct_tuple = EXPECTED_POST_DNAT_CT_TUPLE;
	struct ipv4_frag_id expected_frag_id = EXPECTED_FRAG_ID;
	struct metrics_key metric_key = EXPECTED_METRIC_KEY;
	__u64 count = 1;
	__u64 bytes = 0;

	test_init();

	endpoint_v4_del_entry(BACKEND_IP);

	data = ctx_data(ctx);
	data_end = ctx_data_end(ctx);
	status_code = data;

	/* Ensure packet offset and status code. */
	assert(data + sizeof(__u32) <= data_end);
	assert(*status_code == CTX_ACT_OK);

	/* Ensure fragment L4 ports are being tracked. */
	l4ports = map_lookup_elem(&cilium_ipv4_frag_datagrams, &expected_frag_id);
	assert(l4ports);
	assert(l4ports->dport == FRONTEND_PORT);
	assert(l4ports->sport == CLIENT_PORT);

	/* Ensure fragment-related metrics are updated accordingly. */
	assert_metrics_count(metric_key, count);

	/* Ensure packet has been DNAT correctly. */
#ifdef NORTH_SOUTH_TEST
	ASSERT_CTX_BUF_OFF("lb4_ns_nodeport_fragment1_post_dnat", "Ether", ctx, sizeof(__u32),
			   lb4_ns_nodeport_fragment1_post_dnat,
			   sizeof(lb4_ns_nodeport_fragment1_post_dnat));
	bytes = sizeof(lb4_ns_nodeport_fragment1_post_dnat);
#else
	ASSERT_CTX_BUF_OFF("lb4_ew_nodeport_fragment1_post_dnat", "Ether", ctx, sizeof(__u32),
			   lb4_ew_nodeport_fragment1_post_dnat,
			   sizeof(lb4_ew_nodeport_fragment1_post_dnat));
	bytes = sizeof(lb4_ew_nodeport_fragment1_post_dnat);
#endif

	/* Ensure CT entry is updated accordingly (SVC). */
	ct_entry = map_lookup_elem(get_ct_map4(&expected_ct_tuple), &expected_ct_tuple);
	assert(ct_entry);
	assert(ct_entry->packets == count);
	assert(ct_entry->bytes == bytes);

<<<<<<< HEAD
	assert_ct_stats4(&expected_ct_tuple, 0, 0, count, bytes);
=======
	/* SERVICE entries are only accounted under DSR. */
	assert(!map_lookup_elem(__get_ct_stats_map(false, true, CT_STATS_LOCAL), &expected_ct_tuple));
	assert_ct_stats(false, true, CT_STATS_LOCAL, &post_dnat_ct_tuple, 0, 0, count, bytes);
>>>>>>> 35815bb737 (bpf: account TUPLE_F_SERVICE CT entries only under DSR)

	test_finish();
}

/* Test that the 2nd fragment is handled correctly */
PKTGEN(PROG_TYPE, "tc_nodeport_lb4_fragments_2")
int nodeport_lb4_fragments_2_pktgen(struct __ctx_buff *ctx)
{
	struct pktgen builder;

	pktgen__init(&builder, ctx);

#ifdef NORTH_SOUTH_TEST
	scapy_push_data(&builder, lb4_ns_nodeport_fragment2, sizeof(lb4_ns_nodeport_fragment2));
#else
	scapy_push_data(&builder, lb4_ew_nodeport_fragment2, sizeof(lb4_ew_nodeport_fragment2));
#endif

	pktgen__finish(&builder);

	return 0;
}

SETUP(PROG_TYPE, "tc_nodeport_lb4_fragments_2")
int nodeport_lb4_fragments_2_setup(struct __ctx_buff *ctx)
{
	endpoint_v4_add_entry(BACKEND_IP, BACKEND_IFINDEX, 0, 0, 0, 0,
			      (__u8 *)mac_one, (__u8 *)mac_two);

	return HOOK(ctx);
}

CHECK(PROG_TYPE, "tc_nodeport_lb4_fragments_2")
int nodeport_lb4_fragments_2_check(struct __ctx_buff *ctx)
{
	__u32 *status_code;
	void *data_end;
	void *data;
	struct ct_entry *ct_entry;
	struct ipv4_ct_tuple expected_ct_tuple = EXPECTED_CT_TUPLE;
	struct ipv4_ct_tuple post_dnat_ct_tuple = EXPECTED_POST_DNAT_CT_TUPLE;
	struct metrics_key metric_key = EXPECTED_METRIC_KEY;
	__u64 count = 2;
	__u64 bytes = 0;

	test_init();

	endpoint_v4_del_entry(BACKEND_IP);

	data = ctx_data(ctx);
	data_end = ctx_data_end(ctx);
	status_code = data;

	/* Ensure packet offset and status code. */
	assert(data + sizeof(__u32) <= data_end);
	assert(*status_code == CTX_ACT_OK);

	/* Ensure fragment-related metrics are updated accordingly. */
	assert_metrics_count(metric_key, count);

	/* Ensure packet has been DNAT correctly. */
#ifdef NORTH_SOUTH_TEST
	ASSERT_CTX_BUF_OFF("lb4_ns_nodeport_fragment2_post_dnat", "Ether", ctx, sizeof(__u32),
			   lb4_ns_nodeport_fragment2_post_dnat,
			   sizeof(lb4_ns_nodeport_fragment2_post_dnat));
	bytes = sizeof(lb4_ns_nodeport_fragment1_post_dnat) +
		sizeof(lb4_ns_nodeport_fragment2_post_dnat);
#else
	ASSERT_CTX_BUF_OFF("lb4_ew_nodeport_fragment2_post_dnat", "Ether", ctx, sizeof(__u32),
			   lb4_ew_nodeport_fragment2_post_dnat,
			   sizeof(lb4_ew_nodeport_fragment2_post_dnat));
	bytes = sizeof(lb4_ew_nodeport_fragment1_post_dnat) +
		sizeof(lb4_ew_nodeport_fragment2_post_dnat);
#endif

	/* Ensure CT entry is updated accordingly (SVC). */
	ct_entry = map_lookup_elem(get_ct_map4(&expected_ct_tuple), &expected_ct_tuple);
	assert(ct_entry);
	assert(ct_entry->packets == count);
	assert(ct_entry->bytes == bytes);

<<<<<<< HEAD
	assert_ct_stats4(&expected_ct_tuple, 0, 0, count, bytes);
=======
	/* SERVICE entries are only accounted under DSR. */
	assert(!map_lookup_elem(__get_ct_stats_map(false, true, CT_STATS_LOCAL), &expected_ct_tuple));
	assert_ct_stats(false, true, CT_STATS_LOCAL, &post_dnat_ct_tuple, 0, 0, count, bytes);
>>>>>>> 35815bb737 (bpf: account TUPLE_F_SERVICE CT entries only under DSR)

	test_finish();
}

/* Test that the 1st fragment is handled correctly */
PKTGEN(PROG_TYPE, "tc_nodeport_lb6_fragment1")
int nodeport_lb6_fragment1_pktgen(struct __ctx_buff *ctx)
{
	struct pktgen builder;

	pktgen__init(&builder, ctx);

#ifdef NORTH_SOUTH_TEST
	scapy_push_data(&builder, lb6_ns_nodeport_fragment1, sizeof(lb6_ns_nodeport_fragment1));
#else
	scapy_push_data(&builder, lb6_ew_nodeport_fragment1, sizeof(lb6_ew_nodeport_fragment1));
#endif

	pktgen__finish(&builder);

	return 0;
}

SETUP(PROG_TYPE, "tc_nodeport_lb6_fragment1")
int nodeport_lb6_fragment1_setup(struct __ctx_buff *ctx)
{
	policy_add_egress_allow_all_entry();

	endpoint_v6_add_entry((union v6addr *)BACKEND_IPV6, BACKEND_IFINDEX, 0, 0, 0,
			      (__u8 *)mac_one, (__u8 *)mac_two);
	lb_v6_add_service_with_flags((union v6addr *)FRONTEND_IPV6, FRONTEND_PORT, IPPROTO_TCP,
				     BACKEND_COUNT, NAT_REV_INDEX,
				     SVC_FLAG_ROUTABLE | SVC_FLAG_NODEPORT, 0);
	lb_v6_add_backend((union v6addr *)FRONTEND_IPV6, FRONTEND_PORT, BACKEND_COUNT, BACKEND_ID,
			  (union v6addr *)BACKEND_IPV6, BACKEND_PORT, IPPROTO_TCP, 0);

	return HOOK(ctx);
}

CHECK(PROG_TYPE, "tc_nodeport_lb6_fragment1")
int nodeport_lb6_fragment1_check(struct __ctx_buff *ctx)
{
	__u32 *status_code;
	void *data_end;
	void *data;
	struct ipv6_frag_l4ports *l4ports;
	struct ct_entry *ct_entry;
	struct ipv6_frag_id expected_frag_id = EXPECTED_FRAG_ID6;
	struct ipv6_ct_tuple expected_ct_tuple = EXPECTED_CT_TUPLE6;
	struct ipv6_ct_tuple post_dnat_ct_tuple = EXPECTED_POST_DNAT_CT_TUPLE6;
	struct metrics_key metric_key = EXPECTED_METRIC_KEY;
	__u64 metric_count = 3;
	__u64 count = 1;
	__u64 bytes = 0;

	test_init();

	data = ctx_data(ctx);
	data_end = ctx_data_end(ctx);
	status_code = data;

	/* Ensure packet offset and status code. */
	assert(data + sizeof(__u32) <= data_end);
	assert(*status_code == CTX_ACT_OK);

	/* Ensure fragment L4 ports are being tracked. */
	l4ports = map_lookup_elem(&cilium_ipv6_frag_datagrams, &expected_frag_id);
	assert(l4ports);
	assert(l4ports->dport == FRONTEND_PORT);
	assert(l4ports->sport == CLIENT_PORT);

	/* Ensure fragment-related metrics are updated accordingly. */
	assert_metrics_count(metric_key, metric_count);

	/* Ensure packet has been DNAT correctly. */
#ifdef NORTH_SOUTH_TEST
	ASSERT_CTX_BUF_OFF("tcp6_first_fragment_ok", "Ether", ctx, sizeof(__u32),
			   lb6_ns_nodeport_fragment1_post_dnat,
			   sizeof(lb6_ns_nodeport_fragment1_post_dnat));
	bytes = sizeof(lb6_ns_nodeport_fragment1_post_dnat);
#else
	ASSERT_CTX_BUF_OFF("tcp6_first_fragment_ok", "Ether", ctx, sizeof(__u32),
			   lb6_ew_nodeport_fragment1_post_dnat,
			   sizeof(lb6_ew_nodeport_fragment1_post_dnat));
	bytes = sizeof(lb6_ew_nodeport_fragment1_post_dnat);
#endif

	/* Ensure CT entry is updated accordingly (SVC). */
	ct_entry = map_lookup_elem(get_ct_map6(&expected_ct_tuple), &expected_ct_tuple);
	assert(ct_entry);
	assert(ct_entry->packets == count);
	assert(ct_entry->bytes == bytes);

<<<<<<< HEAD
	assert_ct_stats6(&expected_ct_tuple, 0, 0, count, bytes);
=======
	/* SERVICE entries are only accounted under DSR. */
	assert(!map_lookup_elem(__get_ct_stats_map(true, true, CT_STATS_LOCAL), &expected_ct_tuple));
	assert_ct_stats(true, true, CT_STATS_LOCAL, &post_dnat_ct_tuple, 0, 0, count, bytes);
>>>>>>> 35815bb737 (bpf: account TUPLE_F_SERVICE CT entries only under DSR)

	test_finish();
}

/* Test that the 2nd fragment is handled correctly */
PKTGEN(PROG_TYPE, "tc_nodeport_lb6_fragment2")
int nodeport_lb6_fragment2_pktgen(struct __ctx_buff *ctx)
{
	struct pktgen builder;

	pktgen__init(&builder, ctx);

#ifdef NORTH_SOUTH_TEST
	scapy_push_data(&builder, lb6_ns_nodeport_fragment2, sizeof(lb6_ns_nodeport_fragment2));
#else
	scapy_push_data(&builder, lb6_ew_nodeport_fragment2, sizeof(lb6_ew_nodeport_fragment2));
#endif

	pktgen__finish(&builder);

	return 0;
}

SETUP(PROG_TYPE, "tc_nodeport_lb6_fragment2")
int nodeport_lb6_fragment2_setup(struct __ctx_buff *ctx)
{
	return HOOK(ctx);
}

CHECK(PROG_TYPE, "tc_nodeport_lb6_fragment2")
int nodeport_lb6_fragment2_check(struct __ctx_buff *ctx)
{
	__u32 *status_code;
	void *data_end;
	void *data;
	struct ct_entry *ct_entry;
	struct ipv6_ct_tuple expected_ct_tuple = EXPECTED_CT_TUPLE6;
	struct ipv6_ct_tuple post_dnat_ct_tuple = EXPECTED_POST_DNAT_CT_TUPLE6;
	struct metrics_key metric_key = EXPECTED_METRIC_KEY;
	__u64 count = 2;
	__u64 metric_count = 4;
	__u64 bytes = 0;

	test_init();

	data = ctx_data(ctx);
	data_end = ctx_data_end(ctx);
	status_code = data;

	/* Ensure packet offset and status code. */
	assert(data + sizeof(__u32) <= data_end);
	assert(*status_code == CTX_ACT_OK);

	/* Ensure fragment-related metrics are updated accordingly. */
	assert_metrics_count(metric_key, metric_count);

	/* Ensure packet has been DNAT correctly. */
#ifdef NORTH_SOUTH_TEST
	ASSERT_CTX_BUF_OFF("tcp6_second_fragment_ok", "Ether", ctx, sizeof(__u32),
			   lb6_ns_nodeport_fragment2_post_dnat,
			   sizeof(lb6_ns_nodeport_fragment2_post_dnat));
	bytes = sizeof(lb6_ns_nodeport_fragment1_post_dnat) +
		sizeof(lb6_ns_nodeport_fragment2_post_dnat);
#else
	ASSERT_CTX_BUF_OFF("tcp6_second_fragment_ok", "Ether", ctx, sizeof(__u32),
			   lb6_ew_nodeport_fragment2_post_dnat,
			   sizeof(lb6_ew_nodeport_fragment2_post_dnat));
	bytes = sizeof(lb6_ew_nodeport_fragment1_post_dnat) +
		sizeof(lb6_ew_nodeport_fragment2_post_dnat);
#endif

	/* Ensure CT entry is updated accordingly (SVC). */
	ct_entry = map_lookup_elem(get_ct_map6(&expected_ct_tuple), &expected_ct_tuple);
	assert(ct_entry);
	assert(ct_entry->packets == count);
	assert(ct_entry->bytes == bytes);

<<<<<<< HEAD
	assert_ct_stats6(&expected_ct_tuple, 0, 0, count, bytes);
=======
	/* SERVICE entries are only accounted under DSR. */
	assert(!map_lookup_elem(__get_ct_stats_map(true, true, CT_STATS_LOCAL), &expected_ct_tuple));
	assert_ct_stats(true, true, CT_STATS_LOCAL, &post_dnat_ct_tuple, 0, 0, count, bytes);
>>>>>>> 35815bb737 (bpf: account TUPLE_F_SERVICE CT entries only under DSR)

	test_finish();
}
