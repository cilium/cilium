/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/* Copyright Authors of Cilium */

#pragma once

#include <linux/ip.h>

#include "common.h"
#include "overloadable.h"

#define IP_BYPASS_MAP_SIZE 1024

/* Host addresses that are not processed by Cilium on native devices. Written
 * by external tooling, the value is unused.
 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, union v4addr);
	__type(value, __u8);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__uint(max_entries, IP_BYPASS_MAP_SIZE);
	__uint(map_flags, BPF_F_NO_PREALLOC | BPF_F_RDONLY_PROG_COND);
} cilium_ip_bypass_v4 __section_maps_btf;

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, union v6addr);
	__type(value, __u8);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__uint(max_entries, IP_BYPASS_MAP_SIZE);
	__uint(map_flags, BPF_F_NO_PREALLOC | BPF_F_RDONLY_PROG_COND);
} cilium_ip_bypass_v6 __section_maps_btf;

DECLARE_CONFIG(bool, enable_ip_bypass, "Skip processing for addresses in the IP bypass maps")

static __always_inline bool
ip_bypass_match(const struct __ctx_buff *ctx, __be16 proto, bool ingress)
{
	union v4addr addr4;
	union v6addr addr6;
	__u32 off;

	switch (proto) {
	case bpf_htons(ETH_P_IP):
		if (!CONFIG(enable_ipv4))
			return false;
		off = ingress ? offsetof(struct iphdr, daddr) : offsetof(struct iphdr, saddr);
		if (ctx_load_bytes(ctx, ETH_HLEN + off, &addr4, sizeof(addr4)) < 0)
			return false;
		return map_lookup_elem(&cilium_ip_bypass_v4, &addr4);
	case bpf_htons(ETH_P_IPV6):
		if (!is_defined(ENABLE_IPV6))
			return false;
		off = ingress ? offsetof(struct ipv6hdr, daddr) : offsetof(struct ipv6hdr, saddr);
		if (ctx_load_bytes(ctx, ETH_HLEN + off, &addr6, sizeof(addr6)) < 0)
			return false;
		return map_lookup_elem(&cilium_ip_bypass_v6, &addr6);
	}

	return false;
}

/* Packets to a bypassed address, except IPsec packets that Cilium decrypted. */
static __always_inline bool
ip_bypass_ingress(const struct __ctx_buff *ctx, __be16 proto)
{
	return !ctx_is_decrypt(ctx) && ip_bypass_match(ctx, proto, true);
}

/* Packets from a bypassed address, except those marked by Cilium (pod, proxy,
 * overlay, encryption, NAT), whose source can be a bypassed address too.
 */
static __always_inline bool
ip_bypass_egress(const struct __ctx_buff *ctx, __be16 proto)
{
	__u32 magic = ctx->mark & MARK_MAGIC_HOST_MASK;

	return (magic == 0 || magic == MARK_MAGIC_HOST) &&
	       ip_bypass_match(ctx, proto, false);
}
