/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/* Copyright Authors of Cilium */

#pragma once

#include <bpf/ctx/skb.h>
#include <bpf/api.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>

#include "lib/common.h"
#include "lib/config.h"
#include "lib/eps.h"
#include "lib/ipv4.h"
#include "lib/ipv6.h"
#include "lib/identity.h"

struct strict_egress_key {
	struct bpf_lpm_trie_key lpm;
	__u8 family;
	__u8 pad[3];
	union {
		union v4addr ip4;
		union v6addr ip6;
	};
};

#define STRICT_EGRESS_STATIC_PREFIX						\
	(8 * (sizeof(struct strict_egress_key) - sizeof(struct bpf_lpm_trie_key) \
	      - sizeof(union v6addr)))

struct strict_egress_value {
	__u8 flags;
};

struct strict_encryption_cfg {
	/* Whether strict encryption mode is enabled for egress traffic. */
	bool enabled;
	/* The primary IPv4 address of the local node. Used as an exception to
	 * allow host-originated egress traffic in strict mode.
	 */
	union v4addr ipv4_encrypt_iface;
	/* The primary IPv6 address of the local node. Used as an exception to
	 * allow host-originated egress traffic in strict mode.
	 */
	union v6addr ipv6_encrypt_iface;
	/* Whether unencrypted traffic to remote nodes within the strict
	 * CIDR is allowed.
	 */
	bool allow_remote_nodes;
};

#ifdef IS_BPF_HOST
struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__type(key, struct strict_egress_key);
	__type(value, struct strict_egress_value);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	/* Resized by the agent to the number of configured CIDRs. The default
	 * fits the one CIDR per address family used by the BPF tests.
	 */
	__uint(max_entries, 2);
	__uint(map_flags, BPF_F_NO_PREALLOC | BPF_F_RDONLY_PROG_COND);
} cilium_encrypt_strict_egress __section_maps_btf;

DECLARE_CONFIG(struct strict_encryption_cfg, strict_egress_encryption,
	       "Strict encryption mode drops all unencrypted pod-to-pod egress traffic")
#endif

DECLARE_CONFIG(bool, enable_node_encryption, "Encrypt host-originated, non-pod traffic")

static __always_inline void
set_decrypt_mark(struct __ctx_buff *ctx, __u16 node_id)
{
	/* Decrypt "key" is determined by SPI and originating node */
	ctx->mark = MARK_MAGIC_DECRYPT | node_id << 16;
}

#ifdef IS_BPF_HOST
static __always_inline bool strict_egress_lookup4(__be32 addr)
{
	struct strict_egress_key key = {
		.lpm.prefixlen = STRICT_EGRESS_STATIC_PREFIX + 32,
		.family = ENDPOINT_KEY_IPV4,
		.ip4.be32 = addr,
	};

	return map_lookup_elem(&cilium_encrypt_strict_egress, &key);
}

static __always_inline bool strict_egress_lookup6(const union v6addr *addr)
{
	struct strict_egress_key key = {
		.lpm.prefixlen = STRICT_EGRESS_STATIC_PREFIX + 128,
		.family = ENDPOINT_KEY_IPV6,
		.ip6 = *addr,
	};

	return map_lookup_elem(&cilium_encrypt_strict_egress, &key);
}

/* strict_allow checks whether the packet is allowed to pass through the strict mode. */
static __always_inline bool
strict_allow(struct __ctx_buff *ctx, __be16 proto) {
	const struct remote_endpoint_info *dest_info;
	bool in_strict_cidr = false;
	struct iphdr *ip4;
	struct ipv6hdr *ip6;
	void *data, *data_end;

	switch (proto) {
	case bpf_htons(ETH_P_IP):
		if (!CONFIG(enable_ipv4))
			return true;

		if (!revalidate_data(ctx, &data, &data_end, &ip4))
			return true;

		/* Allow traffic that is sent from the node:
		 * (1) When encapsulation is used and the destination is a remote pod.
		 * (2) When the destination is a remote-node.
		 */
		if (ip4->saddr == CONFIG(router_ipv4).be32 ||
		    ip4->saddr == CONFIG(strict_egress_encryption).ipv4_encrypt_iface.be32)
			return true;

		in_strict_cidr = strict_egress_lookup4(ip4->daddr) &&
				 strict_egress_lookup4(ip4->saddr);

		if (CONFIG(enable_tunnel_mode) ||
		    CONFIG(strict_egress_encryption).allow_remote_nodes) {
			/* Allow pod to remote-node communication */
			dest_info = lookup_ip4_remote_endpoint(ip4->daddr, 0);
			if (dest_info && identity_is_remote_node(dest_info->sec_identity))
				return true;
		}
		return !in_strict_cidr;
	case bpf_htons(ETH_P_IPV6): {
		union v6addr router_ip = CONFIG(router_ipv6);
		union v6addr encrypt_iface =
			CONFIG(strict_egress_encryption).ipv6_encrypt_iface;

		if (!CONFIG(enable_ipv6))
			return true;

		if (!revalidate_data(ctx, &data, &data_end, &ip6))
			return true;

		/* Allow traffic that is sent from the node. */
		if (ipv6_addr_equals((union v6addr *)&ip6->saddr, &router_ip) ||
		    ipv6_addr_equals((union v6addr *)&ip6->saddr, &encrypt_iface))
			return true;

		in_strict_cidr = strict_egress_lookup6((union v6addr *)&ip6->daddr) &&
				 strict_egress_lookup6((union v6addr *)&ip6->saddr);

		if (CONFIG(enable_tunnel_mode) ||
		    CONFIG(strict_egress_encryption).allow_remote_nodes) {
			/* Allow pod to remote-node communication. */
			dest_info = lookup_ip6_remote_endpoint((union v6addr *)&ip6->daddr, 0);
			if (dest_info && identity_is_remote_node(dest_info->sec_identity))
				return true;
		}
		return !in_strict_cidr;
	}
	default:
		return true;
	}
}
#endif /* IS_BPF_HOST */

/* checks whether the source endpoint matches the encryption policy */
static __always_inline bool
encrypt_src_matches_policy(__u32 src_sec_identity) {
	/* Unless node encryption is enabled, we don't want to encrypt
	 * traffic from the hostns.
	 *
	 * NB: if iptables has SNAT-ed the packet, its sec id is HOST_ID.
	 * This means that the packet won't be encrypted. This is fine,
	 * as with --encrypt-node=false we encrypt only pod-to-pod packets.
	 */
	if (!CONFIG(enable_node_encryption) && src_sec_identity == HOST_ID)
		return false;

	/* We don't want to encrypt any traffic that originates from outside
	 * the cluster. This check excludes DSR traffic from the LB node to a remote backend.
	 */
	if (!identity_is_cluster(src_sec_identity))
		return false;

	/* If source is remote node we should treat it like outside traffic.
	 * This is possible when connection is done from pod to load balancer with DSR enabled.
	 */
	if (identity_is_remote_node(src_sec_identity))
		return false;

	return true;
}
