// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Cilium */
//go:build ignore

#include <bpf/ctx/unspec.h>
#include <bpf/config/global.h>
#include <bpf/config/node.h>

#define IS_BPF_ALIGNCHECKER	1

/*
 * The __COUNTER__ macro expands to an integer value which is increasing every
 * time the macro is used.  Extra macros are required so that the __COUNTER__
 * value is actually expanded before concatenation with the _ prefix.  Thus,
 * the first occurrence of add_type(TYPE) will expand to "TYPE _0", the second
 * to "TYPE _1", etc.
 */
#define __add_type(TYPE, N) TYPE _ ## N
#define __expand(TYPE, N) __add_type(TYPE, N)
#define add_type(TYPE) __expand(TYPE, __COUNTER__)

#include "lib/common.h"
add_type(struct ipv4_ct_tuple);
add_type(struct ipv6_ct_tuple);

#include "lib/conntrack.h"
add_type(struct ct_entry);

#include "lib/eps.h"
add_type(struct endpoint_key);
add_type(struct endpoint_info);
add_type(struct ipcache_key);
add_type(struct remote_endpoint_info);

#include "lib/lb.h"
add_type(struct lb4_key);
add_type(struct lb4_service);
add_type(struct lb4_backend);
add_type(struct lb6_key);
add_type(struct lb6_service);
add_type(struct lb6_backend);
add_type(struct lb4_affinity_key);
add_type(struct lb6_affinity_key);
add_type(struct lb_affinity_val);
add_type(struct lb_affinity_match);
add_type(struct lb4_src_range_key);
add_type(struct lb6_src_range_key);

#include "lib/metrics.h"
add_type(struct metrics_key);
add_type(struct metrics_value);

#include "lib/policy.h"
add_type(struct policy_key);
add_type(struct policy_entry);

#include "lib/nat.h"
add_type(struct ipv4_nat_entry);
add_type(struct ipv6_nat_entry);

#include "lib/trace.h"
add_type(struct trace_notify);

#include "lib/drop.h"
add_type(struct drop_notify);

#include "lib/policy_log.h"
add_type(struct policy_verdict_notify);

#include "lib/dbg.h"
add_type(struct debug_msg);
add_type(struct debug_capture_msg);

#include "lib/sock.h"
add_type(struct ipv4_revnat_tuple);
add_type(struct ipv4_revnat_entry);
add_type(struct ipv6_revnat_tuple);
add_type(struct ipv6_revnat_entry);

#include "lib/ipv4.h"
add_type(struct ipv4_frag_id);
add_type(struct ipv4_frag_l4ports);

#include "lib/ipv6.h"
add_type(struct ipv6_frag_id);
add_type(struct ipv6_frag_l4ports);

#include "lib/eth.h"
add_type(union macaddr);

#include "lib/edt.h"
add_type(struct edt_id);
add_type(struct edt_info);

#include "lib/egress_gateway.h"
add_type(struct egress_gw_policy_key);
add_type(struct egress_gw_policy_entry_v2);
add_type(struct egress_gw_policy_key6);
add_type(struct egress_gw_policy_entry6);

#include "lib/vtep.h"
add_type(struct vtep_key);
add_type(struct vtep_value);

#include "lib/srv6_maps.h"
add_type(struct srv6_vrf_key4);
add_type(struct srv6_vrf_key6);
add_type(struct srv6_policy_key4);
add_type(struct srv6_policy_key6);

#include "lib/trace_sock.h"
add_type(struct trace_sock_notify);

#include "lib/ipsec.h"
add_type(struct encrypt_config);

#include "lib/mcast.h"
add_type(struct mcast_subscriber_v4);

#include "lib/node.h"
add_type(struct node_key);
add_type(struct node_value);

#include "lib/lrp.h"
add_type(struct skip_lb4_key);
add_type(struct skip_lb6_key);

#include "lib/network_device.h"
add_type(struct device_state);

#include "lib/lpm.h"
add_type(struct lpm_v4_key);
add_type(struct lpm_v6_key);
#include "lib/crap.h"
add_type(struct crap_key);
add_type(struct crap_rule);
add_type(struct crap_value);
