/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/* Copyright Authors of Cilium */

#pragma once

#include "common.h"
#include "static_data.h"

DECLARE_CONFIG(bool, enable_conntrack_telemetry, "Enable per flow directional conntrack statistics")

/*
 * Connection tracking telemetry (packet-level statistics).
 * Implemented as side maps keyed by the same tuple as the CT maps.
 *
 * As for CT maps, the same packets can be accounted by two entries at the same time:
 * 1. a TUPLE_F_SERVICE entry and the CT_EGRESS/CT_INGRESS one of the post-DNAT flow;
 * 2. a TUPLE_F_IN and a TUPLE_F_OUT entry for pod-to-pod traffic within the same
 *    node, with RX and TX swapped.
 */

struct ct_stats {
	__u64		rx_packets;
	__u64		rx_bytes;
	__u64		tx_packets;
	__u64		tx_bytes;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__type(key, struct ipv6_ct_tuple);
	__type(value, struct ct_stats);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__uint(max_entries, CT_DEFAULT_MAX_ENTRIES);
	__uint(map_flags, LRU_MEM_FLAVOR);
} cilium_global_ct_stats_tcp6 __section_maps_btf;

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__type(key, struct ipv6_ct_tuple);
	__type(value, struct ct_stats);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__uint(max_entries, CT_DEFAULT_MAX_ENTRIES);
	__uint(map_flags, LRU_MEM_FLAVOR);
} cilium_global_ct_stats_any6 __section_maps_btf;

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__type(key, struct ipv4_ct_tuple);
	__type(value, struct ct_stats);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__uint(max_entries, CT_DEFAULT_MAX_ENTRIES);
	__uint(map_flags, LRU_MEM_FLAVOR);
} cilium_global_ct_stats_tcp4 __section_maps_btf;

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__type(key, struct ipv4_ct_tuple);
	__type(value, struct ct_stats);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__uint(max_entries, CT_DEFAULT_MAX_ENTRIES);
	__uint(map_flags, LRU_MEM_FLAVOR);
} cilium_global_ct_stats_any4 __section_maps_btf;

/**
 * Get the appropriate CT stats map based on the IP version and protocol.
 * @is_ipv6: Whether the connection is IPv6.
 * @is_tcp: Whether the connection is TCP.
 */
static __always_inline void *
__get_ct_stats_map(bool is_ipv6, bool is_tcp)
{
	if (is_ipv6) {
		if (is_tcp)
			return &cilium_global_ct_stats_tcp6;
		return &cilium_global_ct_stats_any6;
	}
	if (is_tcp)
		return &cilium_global_ct_stats_tcp4;
	return &cilium_global_ct_stats_any4;
}

/**
 * Look up the stats of an IPv4 connection.
 * @tuple: Pointer to the connection tracking tuple.
 */
static __always_inline struct ct_stats *
ct_stats_lookup4(const struct ipv4_ct_tuple *tuple)
{
	return map_lookup_elem(__get_ct_stats_map(false, tuple->nexthdr == IPPROTO_TCP), tuple);
}

/**
 * Look up the stats of an IPv6 connection.
 * @tuple: Pointer to the connection tracking tuple.
 */
static __always_inline struct ct_stats *
ct_stats_lookup6(const struct ipv6_ct_tuple *tuple)
{
	return map_lookup_elem(__get_ct_stats_map(true, tuple->nexthdr == IPPROTO_TCP), tuple);
}

/**
 * Length to account for a packet, including the headers GSO/GRO segmentation
 * adds on the wire. Falls back to the skb length if wire_len is not set.
 * @ctx: Packet context.
 */
static __always_inline __u64
ct_stats_len(const struct __ctx_buff *ctx)
{
	__u32 wire_len = ctx_wire_len(ctx);

	return wire_len > ctx_full_len(ctx) ? wire_len : ctx_full_len(ctx);
}

/**
 * Add bytes and packets to the stats for the given direction.
 * @value: Pointer to the ct_stats structure to update.
 * @packets: Number of packets to add.
 * @bytes: Number of bytes to add.
 * @dir: Direction of the traffic (CT_INGRESS, CT_EGRESS, or CT_SERVICE).
 */
static __always_inline void
__ct_stats_add(struct ct_stats *value, __u64 packets, __u64 bytes, enum ct_dir dir)
{
	switch (dir) {
	case CT_INGRESS:
		__sync_fetch_and_add(&value->rx_packets, packets);
		__sync_fetch_and_add(&value->rx_bytes, bytes);
		break;
	case CT_EGRESS:
		fallthrough;
	case CT_SERVICE:
		__sync_fetch_and_add(&value->tx_packets, packets);
		__sync_fetch_and_add(&value->tx_bytes, bytes);
		break;
	default:
		__throw_build_bug();
	}
}

/**
 * Create a new stats entry for the given tuple and direction.
 * @tuple: Pointer to the connection tracking tuple.
 * @is_ipv6: Whether @tuple is an IPv6 CT tuple.
 * @is_tcp: Whether @tuple is a TCP one.
 * @packets: Number of packets to add.
 * @bytes: Number of bytes to add.
 * @dir: Direction of the traffic (CT_INGRESS, CT_EGRESS, or CT_SERVICE).
 */
static __always_inline void
ct_stats_create(const void *tuple, bool is_ipv6, bool is_tcp, __u64 packets,
		__u64 bytes,
		enum ct_dir dir)
{
	struct ct_stats newval = {};

	if (!CONFIG(enable_conntrack_telemetry))
		return;

	__ct_stats_add(&newval, packets, bytes, dir);
	map_update_elem(__get_ct_stats_map(is_ipv6, is_tcp), tuple, &newval, BPF_ANY);
}

/*
 * Update the stats for the given tuple and direction.
 * If the entry does not exist (LRU eviction occurred), ignore it.
 * @tuple: Pointer to the connection tracking tuple.
 * @is_ipv6: Whether @tuple is an IPv6 CT tuple.
 * @is_tcp: Whether @tuple is a TCP one.
 * @packets: Number of packets to add.
 * @bytes: Number of bytes to add.
 * @dir: Direction of the traffic (CT_INGRESS, CT_EGRESS, or CT_SERVICE).
 */
static __always_inline void
ct_stats_update(const void *tuple, bool is_ipv6, bool is_tcp, __u64 packets,
		__u64 bytes,
		enum ct_dir dir)
{
	struct ct_stats *value;

	if (!CONFIG(enable_conntrack_telemetry))
		return;

	value = map_lookup_elem(__get_ct_stats_map(is_ipv6, is_tcp), tuple);
	if (value)
		__ct_stats_add(value, packets, bytes, dir);
}
