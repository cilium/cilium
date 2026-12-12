// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Cilium */

#include <bpf/ctx/skb.h>

static __u64 __now;

#define ktime_get_ns()	(__now * NSEC_PER_SEC)
#define jiffies64()	(__now)

#include "common.h"


#include <bpf/config/node.h>
#include "lib/common.h"

/* Is not part of these tests, and is causing issues in the CI */
#undef CONNTRACK_ACCOUNTING

#include "lib/conntrack.h"
#include "lib/conntrack_map.h"

#define REPORT_ALL_FLAGS 0xFF
#define REPORT_NO_FLAGS 0x0

ASSIGN_CONFIG(bool, enable_ipv4, true)
ASSIGN_CONFIG(__u32, trace_payload_len, 128UL);
ASSIGN_CONFIG(bool, enable_nodeport, true)

/* Advance global (fake) time by one unit. */
void advance_time(void)
{
	__now = __now + 1;
}

/* Return true IFF 'entry' will expire in 'seconds'. */
bool timeout_in(const struct ct_entry *entry, int seconds)
{
	return entry->lifetime == __now + seconds;
}

CHECK(PROG_TYPE, "conntrack")
int bpf_test(__maybe_unused struct __sk_buff *sctx)
{
	test_init();

	TEST("ct_update_timeout", {
		struct ct_entry entry = {};
		union tcp_flags flags = {};
		__u32 then;
		int monitor = 0;

		/* No update initially; mostly just because __now is less than the
		 * default report interval.
		 */
		monitor = __ct_update_timeout(&entry, 1000, CT_INGRESS, flags, REPORT_ALL_FLAGS);
		assert(!monitor);

		/* When a full report interval has passed, report. */
		__now += 1 + CONFIG(monitor_report_interval);
		monitor = __ct_update_timeout(&entry, 1000, CT_INGRESS, flags, REPORT_ALL_FLAGS);
		assert(monitor);
		assert(entry.last_rx_report == __now);
		assert(entry.last_tx_report == 0);
		assert(entry.rx_flags_seen == 0);
		/* If <= a full report interval passes, don't report. */
		then = (__u32)__now;
		__now += CONFIG(monitor_report_interval);
		monitor = __ct_update_timeout(&entry, 1000, CT_INGRESS, flags, REPORT_ALL_FLAGS);
		assert(!monitor);
		assert(entry.last_rx_report == then);

		/* When flags change, report. */
		flags.value |= TCP_FLAG_SYN;
		monitor = __ct_update_timeout(&entry, 1000, CT_INGRESS, flags, REPORT_ALL_FLAGS);
		assert(monitor);
		assert(entry.last_rx_report == __now);
		assert(entry.rx_flags_seen == tcp_flags_to_u8(TCP_FLAG_SYN));
		assert(entry.last_tx_report == 0);
		assert(entry.tx_flags_seen == 0);
		/* Same call; no report. */
		monitor = __ct_update_timeout(&entry, 1000, CT_INGRESS, flags, REPORT_ALL_FLAGS);
		assert(!monitor);

		/* If flags change but flag reporting is disabled, skip it. */
		flags.value |= TCP_FLAG_FIN;
		monitor = __ct_update_timeout(&entry, 1000, CT_INGRESS, flags, REPORT_NO_FLAGS);
		assert(!monitor);
		assert(entry.rx_flags_seen == tcp_flags_to_u8(TCP_FLAG_SYN));
		assert(entry.tx_flags_seen == 0);
	});

	TEST("ct_lookup", {
		struct __ctx_buff ctx = {};
		int res;
		struct ipv4_ct_tuple tuple = {
			.nexthdr = IPPROTO_TCP
		};

		struct ct_entry ct_entry_new = {};

		res = map_update_elem(get_ct_map4(&tuple), &tuple, &ct_entry_new, BPF_ANY);
		if (IS_ERR(res))
			test_fatal("map_update_elem: %lld", res);

		struct ct_entry *entry = map_lookup_elem(get_ct_map4(&tuple), &tuple);

		if (!entry)
			test_fatal("ct entry lookup failed");

		union tcp_flags seen_flags = {0};
		__u32 monitor = 0;

		seen_flags.value |= TCP_FLAG_SYN;

		/* First packet is monitored */
		res = __ct_lookup(get_ct_map4(&tuple), &ctx, &tuple,
				  ct_tcp_select_action(seen_flags), CT_INGRESS,
				  CT_ENTRY_ANY, NULL, true, seen_flags, &monitor);
		assert(res == CT_ESTABLISHED);
		assert(monitor == TRACE_PAYLOAD_LEN);
		assert(timeout_in(entry, CONFIG(ct_timeouts).syn_timeout));

		/* Second packet with the same flags is not monitored; it does reset
		 * lifetime back to the SYN timeout.
		 */
		advance_time();
		res = __ct_lookup(get_ct_map4(&tuple), &ctx, &tuple,
				  ct_tcp_select_action(seen_flags), CT_INGRESS,
				  CT_ENTRY_ANY, NULL, true, seen_flags, &monitor);
		assert(res == CT_ESTABLISHED);
		assert(monitor == 0);
		assert(timeout_in(entry, CONFIG(ct_timeouts).syn_timeout));

		/* Subsequent non-SYN packets result in a default TCP lifetime */
		advance_time();
		seen_flags.value &= ~TCP_FLAG_SYN;
		res = __ct_lookup(get_ct_map4(&tuple), &ctx, &tuple,
				  ct_tcp_select_action(seen_flags), CT_INGRESS,
				  CT_ENTRY_ANY, NULL, true, seen_flags, &monitor);
		assert(res == CT_ESTABLISHED);
		assert(monitor == 0);
		assert(timeout_in(entry, CONFIG(ct_timeouts).connection_lifetime_tcp));

		/* Monitor if the connection is closing on one side */
		advance_time();
		seen_flags.value |= TCP_FLAG_FIN;
		res = __ct_lookup(get_ct_map4(&tuple), &ctx, &tuple,
				  ct_tcp_select_action(seen_flags), CT_INGRESS,
				  CT_ENTRY_ANY, NULL, true, seen_flags, &monitor);
		assert(res == CT_ESTABLISHED);
		assert(monitor == TRACE_PAYLOAD_LEN);
		assert(timeout_in(entry, CONFIG(ct_timeouts).connection_lifetime_tcp));

		/* This doesn't automatically trigger monitor for subsequent packets */
		advance_time();
		seen_flags.value &= ~TCP_FLAG_FIN;
		res = __ct_lookup(get_ct_map4(&tuple), &ctx, &tuple,
				  ct_tcp_select_action(seen_flags), CT_INGRESS,
				  CT_ENTRY_ANY, NULL, true, seen_flags, &monitor);
		assert(res == CT_ESTABLISHED);
		assert(monitor == 0);
		assert(timeout_in(entry, CONFIG(ct_timeouts).connection_lifetime_tcp));

		/* Monitor if the connection is closing on the other side. This
		 * second FIN on the other side will reset lifetime to
		 * the close timeout.
		 */
		advance_time();
		seen_flags.value |= TCP_FLAG_FIN;
		res = __ct_lookup(get_ct_map4(&tuple), &ctx, &tuple,
				  ct_tcp_select_action(seen_flags), CT_EGRESS,
				  CT_ENTRY_ANY, NULL, true, seen_flags, &monitor);
		assert(res == CT_ESTABLISHED);
		assert(monitor == TRACE_PAYLOAD_LEN);
		assert(timeout_in(entry, CONFIG(ct_timeouts).close_timeout));

		/* This doesn't automatically trigger monitor for subsequent packets */
		advance_time();
		monitor = 0;
		seen_flags.value &= ~TCP_FLAG_FIN;
		res = __ct_lookup(get_ct_map4(&tuple), &ctx, &tuple,
				  ct_tcp_select_action(seen_flags), CT_EGRESS,
				  CT_ENTRY_ANY, NULL, true, seen_flags, &monitor);
		assert(res == CT_ESTABLISHED);
		assert(monitor == 0);
		assert(timeout_in(entry, CONFIG(ct_timeouts).close_timeout - 1));

		/* A connection is reopened due to a newly seen SYN.*/
		advance_time();
		monitor = 0;
		seen_flags.value = TCP_FLAG_SYN;
		res = __ct_lookup(get_ct_map4(&tuple), &ctx, &tuple,
				  ct_tcp_select_action(seen_flags), CT_EGRESS,
				  CT_ENTRY_ANY, NULL, true, seen_flags, &monitor);
		assert(res == CT_NEW);
		assert(monitor == TRACE_PAYLOAD_LEN);
		assert(timeout_in(entry, CONFIG(ct_timeouts).syn_timeout));

		/* Label connection as new if the tuple wasn't previously tracked */
		tuple.saddr = 123;
		seen_flags.value = TCP_FLAG_SYN;
		res = __ct_lookup(get_ct_map4(&tuple), &ctx, &tuple,
				  ct_tcp_select_action(seen_flags), CT_INGRESS,
				  CT_ENTRY_ANY, NULL, true, seen_flags, &monitor);
		assert(res == CT_NEW);
		assert(monitor == TRACE_PAYLOAD_LEN);
	});

	TEST("ct_lookup_rst", {
		struct __ctx_buff ctx = {};
		int res;
		struct ipv4_ct_tuple tuple = {};
		struct ct_entry ct_entry_new = {};
		union tcp_flags seen_flags = {0};
		__u32 monitor = 0;
		const __u8 syn = tcp_flags_to_u8(TCP_FLAG_SYN);

		tuple.nexthdr = IPPROTO_TCP;
		tuple.saddr = 234;

		res = map_update_elem(get_ct_map4(&tuple), &tuple, &ct_entry_new, BPF_ANY);
		if (IS_ERR(res))
			test_fatal("map_update_elem: %lld", res);

		struct ct_entry *entry = map_lookup_elem(get_ct_map4(&tuple), &tuple);

		if (!entry)
			test_fatal("ct entry lookup failed");

		/* SYN in ingress direction only records the RX SYN. */
		seen_flags.value = TCP_FLAG_SYN;
		res = __ct_lookup(get_ct_map4(&tuple), &ctx, &tuple,
				  ct_tcp_select_action(seen_flags), CT_INGRESS,
				  CT_ENTRY_ANY, NULL, true, seen_flags, &monitor);
		assert(res == CT_ESTABLISHED);
		assert(monitor == TRACE_PAYLOAD_LEN);
		assert(entry->rx_flags_seen & syn);
		assert(!(entry->tx_flags_seen & syn));
		assert(timeout_in(entry, CONFIG(ct_timeouts).syn_timeout));

		/* SYN-ACK in egress direction records the TX SYN. */
		advance_time();
		seen_flags.value = TCP_FLAG_SYN | TCP_FLAG_ACK;
		res = __ct_lookup(get_ct_map4(&tuple), &ctx, &tuple,
				  ct_tcp_select_action(seen_flags), CT_EGRESS,
				  CT_ENTRY_ANY, NULL, true, seen_flags, &monitor);
		assert(res == CT_ESTABLISHED);
		assert(monitor == TRACE_PAYLOAD_LEN);
		assert(entry->rx_flags_seen & syn);
		assert(entry->tx_flags_seen & syn);
		assert(timeout_in(entry, CONFIG(ct_timeouts).syn_timeout));

		/* ACK completes the handshake and sets the established TCP lifetime. */
		advance_time();
		seen_flags.value = TCP_FLAG_ACK;
		res = __ct_lookup(get_ct_map4(&tuple), &ctx, &tuple,
				  ct_tcp_select_action(seen_flags), CT_INGRESS,
				  CT_ENTRY_ANY, NULL, true, seen_flags, &monitor);
		assert(res == CT_ESTABLISHED);
		assert(monitor == TRACE_PAYLOAD_LEN);
		assert(entry->rx_flags_seen & syn);
		assert(entry->tx_flags_seen & syn);
		assert(timeout_in(entry, CONFIG(ct_timeouts).connection_lifetime_tcp));

		/* RST on an established connection in ingress direction closes
		 * both directions and lowers the lifetime to close_timeout.
		 */
		advance_time();
		seen_flags.value = TCP_FLAG_RST;
		res = __ct_lookup(get_ct_map4(&tuple), &ctx, &tuple,
				  ct_tcp_select_action(seen_flags), CT_INGRESS,
				  CT_ENTRY_ANY, NULL, true, seen_flags, &monitor);
		assert(res == CT_ESTABLISHED);
		assert(monitor == TRACE_PAYLOAD_LEN);
		assert(entry->rx_closing == 1);
		assert(entry->tx_closing == 1);
		assert(!ct_entry_alive(entry));
		assert(timeout_in(entry, CONFIG(ct_timeouts).close_timeout));

		/* Reopen the closed connection and establish it again. */
		advance_time();
		seen_flags.value = TCP_FLAG_SYN;
		res = __ct_lookup(get_ct_map4(&tuple), &ctx, &tuple,
				  ct_tcp_select_action(seen_flags), CT_INGRESS,
				  CT_ENTRY_ANY, NULL, true, seen_flags, &monitor);
		assert(res == CT_NEW);
		assert(monitor == TRACE_PAYLOAD_LEN);
		assert(entry->rx_flags_seen & syn);
		assert(!(entry->tx_flags_seen & syn));
		assert(timeout_in(entry, CONFIG(ct_timeouts).syn_timeout));

		advance_time();
		seen_flags.value = TCP_FLAG_SYN | TCP_FLAG_ACK;
		res = __ct_lookup(get_ct_map4(&tuple), &ctx, &tuple,
				  ct_tcp_select_action(seen_flags), CT_EGRESS,
				  CT_ENTRY_ANY, NULL, true, seen_flags, &monitor);
		assert(res == CT_ESTABLISHED);
		assert(monitor == TRACE_PAYLOAD_LEN);
		assert(entry->rx_flags_seen & syn);
		assert(entry->tx_flags_seen & syn);
		assert(timeout_in(entry, CONFIG(ct_timeouts).syn_timeout));

		advance_time();
		seen_flags.value = TCP_FLAG_ACK;
		res = __ct_lookup(get_ct_map4(&tuple), &ctx, &tuple,
				  ct_tcp_select_action(seen_flags), CT_INGRESS,
				  CT_ENTRY_ANY, NULL, true, seen_flags, &monitor);
		assert(res == CT_ESTABLISHED);
		assert(monitor == TRACE_PAYLOAD_LEN);
		assert(entry->rx_flags_seen & syn);
		assert(entry->tx_flags_seen & syn);
		assert(timeout_in(entry, CONFIG(ct_timeouts).connection_lifetime_tcp));

		/* RST on an established connection in egress direction also
		 * closes both directions and lowers the lifetime to
		 * close_timeout.
		 */
		advance_time();
		seen_flags.value = TCP_FLAG_RST;
		res = __ct_lookup(get_ct_map4(&tuple), &ctx, &tuple,
				  ct_tcp_select_action(seen_flags), CT_EGRESS,
				  CT_ENTRY_ANY, NULL, true, seen_flags, &monitor);
		assert(res == CT_ESTABLISHED);
		assert(monitor == TRACE_PAYLOAD_LEN);
		assert(entry->rx_closing == 1);
		assert(entry->tx_closing == 1);
		assert(!ct_entry_alive(entry));
		assert(timeout_in(entry, CONFIG(ct_timeouts).close_timeout));

		/* Reopen with a SYN in ingress direction only. An RST on this
		 * unestablished connection closes both directions as well.
		 */
		advance_time();
		seen_flags.value = TCP_FLAG_SYN;
		res = __ct_lookup(get_ct_map4(&tuple), &ctx, &tuple,
				  ct_tcp_select_action(seen_flags), CT_INGRESS,
				  CT_ENTRY_ANY, NULL, true, seen_flags, &monitor);
		assert(res == CT_NEW);
		assert(monitor == TRACE_PAYLOAD_LEN);
		assert(entry->rx_flags_seen & syn);
		assert(!(entry->tx_flags_seen & syn));
		assert(timeout_in(entry, CONFIG(ct_timeouts).syn_timeout));

		advance_time();
		seen_flags.value = TCP_FLAG_RST;
		res = __ct_lookup(get_ct_map4(&tuple), &ctx, &tuple,
				  ct_tcp_select_action(seen_flags), CT_INGRESS,
				  CT_ENTRY_ANY, NULL, true, seen_flags, &monitor);
		assert(res == CT_ESTABLISHED);
		assert(monitor == TRACE_PAYLOAD_LEN);
		assert(entry->rx_closing == 1);
		assert(entry->tx_closing == 1);
		assert(!ct_entry_alive(entry));
		assert(timeout_in(entry, CONFIG(ct_timeouts).close_timeout));
	});

	TEST("ct_has_nodeport_egress_entry", {
		struct ct_entry entry = {};
		__u16 rev_nat_index = 0;

		entry.node_port = 1;
		entry.rev_nat_index = 42;

		/* An alive NodePort entry drives reverse-NAT. */
		assert(__ct_has_nodeport_egress_entry(&entry, &rev_nat_index, false));
		assert(rev_nat_index == 42);

		/* Once both directions have seen a closing packet, the connection
		 * is fully closed. Its egress tuple can now be reused by an
		 * unrelated flow, so it must no longer be treated as a NodePort
		 * egress entry.
		 */
		rev_nat_index = 0;
		entry.rx_closing = 1;
		entry.tx_closing = 1;
		assert(!__ct_has_nodeport_egress_entry(&entry, &rev_nat_index, false));
		assert(rev_nat_index == 0);

		/* Closing in only one direction doesn't terminate the connection. */
		entry.tx_closing = 0;
		assert(__ct_has_nodeport_egress_entry(&entry, &rev_nat_index, false));
		assert(rev_nat_index == 42);
	});

	test_finish();
}

CHECK(PROG_TYPE, "conntrack_svc")
int svc_test(__maybe_unused struct __sk_buff *sctx)
{
	test_init();

	TEST("ct_lookup_svc", {
		struct __ctx_buff ctx = {};
		int res;
		struct ipv4_ct_tuple tuple = {};
		struct ct_state ct_state = {};
		union tcp_flags seen_flags = {0};
		__u32 monitor = 0;

		tuple.nexthdr = IPPROTO_TCP;
		tuple.flags = CT_SERVICE;

		struct ct_entry ct_entry_new = {};

		res = map_update_elem(get_ct_map4(&tuple), &tuple, &ct_entry_new, BPF_ANY);
		if (IS_ERR(res))
			test_fatal("map_update_elem: %lld", res);

		struct ct_entry *entry = map_lookup_elem(get_ct_map4(&tuple), &tuple);

		if (!entry)
			test_fatal("ct entry lookup failed");

		seen_flags.value |= TCP_FLAG_SYN;

		/* First packet is monitored */
		res = __ct_lookup(get_ct_map4(&tuple), &ctx, &tuple,
				  ct_tcp_select_action(seen_flags), CT_SERVICE,
				  CT_ENTRY_SVC, &ct_state, true, seen_flags, &monitor);
		assert(res == CT_ESTABLISHED);
		assert(monitor == TRACE_PAYLOAD_LEN);
		assert(timeout_in(entry, CONFIG(ct_timeouts).syn_timeout));

		/* Second packet with the same flags is not monitored; it does reset
		 * lifetime back to the SYN timeout.
		 */
		advance_time();
		res = __ct_lookup(get_ct_map4(&tuple), &ctx, &tuple,
				  ct_tcp_select_action(seen_flags), CT_SERVICE,
				  CT_ENTRY_SVC, &ct_state, true, seen_flags, &monitor);
		assert(res == CT_ESTABLISHED);
		assert(monitor == 0);
		assert(timeout_in(entry, CONFIG(ct_timeouts).syn_timeout));

		/* Subsequent non-SYN packets result in a default SVC TCP lifetime */
		advance_time();
		seen_flags.value &= ~TCP_FLAG_SYN;
		res = __ct_lookup(get_ct_map4(&tuple), &ctx, &tuple,
				  ct_tcp_select_action(seen_flags), CT_SERVICE,
				  CT_ENTRY_SVC, &ct_state, true, seen_flags, &monitor);
		assert(res == CT_ESTABLISHED);
		assert(monitor == 0);
		assert(timeout_in(entry, CONFIG(ct_timeouts).service_lifetime_tcp));

		/* Monitor & lower lifetime if the connection is closing on just one side */
		advance_time();
		seen_flags.value |= TCP_FLAG_FIN;
		res = __ct_lookup(get_ct_map4(&tuple), &ctx, &tuple,
				  ct_tcp_select_action(seen_flags), CT_SERVICE,
				  CT_ENTRY_SVC, &ct_state, true, seen_flags, &monitor);
		assert(res == CT_ESTABLISHED);
		assert(monitor == TRACE_PAYLOAD_LEN);
		assert(timeout_in(entry, CONFIG(ct_timeouts).close_timeout));

		/* Label connection as new if the tuple wasn't previously tracked */
		tuple.saddr = 456;
		seen_flags.value = TCP_FLAG_SYN;
		res = __ct_lookup(get_ct_map4(&tuple), &ctx, &tuple,
				  ct_tcp_select_action(seen_flags), CT_SERVICE,
				  CT_ENTRY_SVC, &ct_state, true, seen_flags, &monitor);
		assert(res == CT_NEW);
		assert(monitor == TRACE_PAYLOAD_LEN);
	});

	test_finish();
}

BPF_LICENSE("Dual BSD/GPL");
