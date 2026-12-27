/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/* Copyright Authors of Cilium */

#pragma once

#include <linux/bpf.h>
#include <bpf/section.h>
#include <bpf/loader.h>
#include <lib/static_data.h>

#include "ipv4.h"

#define MAX_CRAP_RULES_PER_IP 8

struct crap_key {
	__u32 dst_ip;
};

struct crap_rule {
	__u32 pod_ip;
	__u16 port_begin;
	__u16 port_end;
};

/* Entry is managed by the agent from k8s resources. Entries without this
 * flag were added manually, e.g. with cilium-dbg, and are left alone by the
 * agent. The datapath ignores the flags.
 */
#define CRAP_F_MANAGED	1

struct crap_value {
	struct crap_rule rules[MAX_CRAP_RULES_PER_IP];
	__u32 flags;
};

static __always_inline bool
crap_rule_is_valid(const struct crap_rule *rule)
{
	return rule->pod_ip != 0;
}

static __always_inline bool
crap_rule_port_match(__u16 dport, const struct crap_rule *rule)
{
	return dport >= rule->port_begin && dport <= rule->port_end;
}

/* Loads the destination port of a TCP/UDP packet. Non-first fragments get
 * the ports of their first fragment through the fragment tracking map, if
 * fragment handling is enabled. Returns false if the port can't be
 * determined, in which case the packet must not be matched against CRAP
 * rules.
 */
static __always_inline bool
crap_check_proto_and_load_dport(struct __ctx_buff *ctx, const struct iphdr *ip4,
				__u16 *dport)
{
	__be16 ports[2];

	if (ip4->protocol != IPPROTO_TCP && ip4->protocol != IPPROTO_UDP)
		return false;

	if (ipv4_load_l4_ports(ctx, ip4, ipfrag_encode_ipv4(ip4),
			       ETH_HLEN + ipv4_hdrlen(ip4), CT_INGRESS, ports) < 0)
		return false;

	/* ports[] holds sport, dport, as in the L4 header. */
	*dport = bpf_ntohs(ports[1]);
	return true;
}

/* Returns true if pod_ip is the backend of any rule in val. */
static __always_inline bool
crap_value_has_pod(const struct crap_value *val, __be32 pod_ip)
{
#pragma unroll
	for (int i = 0; i < MAX_CRAP_RULES_PER_IP; i++) {
		const struct crap_rule *rule = &val->rules[i];

		if (!crap_rule_is_valid(rule))
			break;
		if (rule->pod_ip == pod_ip)
			return true;
	}
	return false;
}

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct crap_key);
	__type(value, struct crap_value);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__uint(max_entries, 8192);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} cilium_crap_map __section_maps_btf;
