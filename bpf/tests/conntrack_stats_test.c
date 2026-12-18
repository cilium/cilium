// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Cilium */

#include <bpf/ctx/skb.h>
#include "common.h"

#include <bpf/config/node.h>
#include "lib/common.h"
#include "lib/conntrack_stats.h"

ASSIGN_CONFIG(bool, enable_conntrack_telemetry, true)

CHECK(PROG_TYPE, "conntrack_stats")
int conntrack_stats_check(__maybe_unused struct __ctx_buff *ctx)
{
	test_init();

	TEST("map_selection", {
		assert(__get_ct_stats_map(false, true) == &cilium_global_ct_stats_tcp4);
		assert(__get_ct_stats_map(false, false) == &cilium_global_ct_stats_any4);
		assert(__get_ct_stats_map(true, true) == &cilium_global_ct_stats_tcp6);
		assert(__get_ct_stats_map(true, false) == &cilium_global_ct_stats_any6);
		assert(__get_ct_stats_map(false, true) == &cilium_global_ct_stats_tcp4);
	});

	TEST("directions", {
		struct ipv4_ct_tuple tuple = {};

		tuple.saddr = 1;
		tuple.nexthdr = IPPROTO_TCP;

		ct_stats_create(&tuple, false, true, 1, 100, CT_INGRESS);
		ct_stats_update(&tuple, false, true, 1, 10, CT_EGRESS);
		ct_stats_update(&tuple, false, true, 1, 1, CT_SERVICE);

		assert_ct_stats4(&tuple, 1, 100, 2, 11);

		/* A new connection reusing the tuple starts from scratch. */
		ct_stats_create(&tuple, false, true, 1, 5, CT_EGRESS);

		assert_ct_stats4(&tuple, 0, 0, 1, 5);
	});

	TEST("ipv6_non_tcp", {
		struct ipv6_ct_tuple tuple = {};

		tuple.sport = 1;
		tuple.nexthdr = IPPROTO_UDP;

		ct_stats_create(&tuple, true, false, 1, 100, CT_EGRESS);
		ct_stats_update(&tuple, true, false, 1, 10, CT_INGRESS);

		assert_ct_stats6(&tuple, 1, 10, 1, 100);
		assert(!map_lookup_elem(&cilium_global_ct_stats_tcp6, &tuple));
	});

	TEST("in_flight", {
		struct ipv4_ct_tuple tuple = {};

		tuple.saddr = 2;
		tuple.nexthdr = IPPROTO_TCP;

		/* Updates don't create new entries (e.g. evicted ones). */
		ct_stats_update(&tuple, false, true, 1, 100, CT_EGRESS);
		assert(!map_lookup_elem(&cilium_global_ct_stats_tcp4, &tuple));
	});

	test_finish();
}
