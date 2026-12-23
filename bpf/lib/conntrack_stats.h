/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/* Copyright Authors of Cilium */

#pragma once

#include "common.h"
#include "clustermesh.h"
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
	__uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
	__type(key, __u32);
	__type(value, __u32);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__uint(max_entries, 256); /* Keep this sync with ClusterIDMax */
	__array(values, struct {
		__uint(type, BPF_MAP_TYPE_LRU_HASH);
		__type(key, struct ipv6_ct_tuple);
		__type(value, struct ct_stats);
		__uint(max_entries, CT_DEFAULT_MAX_ENTRIES);
		__uint(map_flags, LRU_MEM_FLAVOR);
	});
} cilium_per_cluster_ct_stats_tcp6 __section_maps_btf;

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
	__type(key, __u32);
	__type(value, __u32);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__uint(max_entries, 256); /* Keep this sync with ClusterIDMax */
	__array(values, struct {
		__uint(type, BPF_MAP_TYPE_LRU_HASH);
		__type(key, struct ipv6_ct_tuple);
		__type(value, struct ct_stats);
		__uint(max_entries, CT_DEFAULT_MAX_ENTRIES);
		__uint(map_flags, LRU_MEM_FLAVOR);
	});
} cilium_per_cluster_ct_stats_any6 __section_maps_btf;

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

struct per_cluster_ct_stats_map4_inner_map {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__type(key, struct ipv4_ct_tuple);
	__type(value, struct ct_stats);
	__uint(max_entries, CT_DEFAULT_MAX_ENTRIES);
	__uint(map_flags, LRU_MEM_FLAVOR);
#ifndef BPF_TEST
};
#else
} per_cluster_ct_stats_tcp4_2 __section_maps_btf;
#endif

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
	__type(key, __u32);
	__type(value, __u32);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__uint(max_entries, 256); /* Keep this sync with ClusterIDMax */
	__array(values, struct per_cluster_ct_stats_map4_inner_map);
#ifndef BPF_TEST
} cilium_per_cluster_ct_stats_tcp4 __section_maps_btf;
#else
} cilium_per_cluster_ct_stats_tcp4 __section_maps_btf = {
	.values = {
		[2] = &per_cluster_ct_stats_tcp4_2,
	},
};
#endif

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
	__type(key, __u32);
	__type(value, __u32);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__uint(max_entries, 256); /* Keep this sync with ClusterIDMax */
	__array(values, struct {
		__uint(type, BPF_MAP_TYPE_LRU_HASH);
		__type(key, struct ipv4_ct_tuple);
		__type(value, struct ct_stats);
		__uint(max_entries, CT_DEFAULT_MAX_ENTRIES);
		__uint(map_flags, LRU_MEM_FLAVOR);
	});
} cilium_per_cluster_ct_stats_any4 __section_maps_btf;

/* The CT helpers take a cluster ID instead of the stats map itself: either the
 * ID of the cluster whose stats maps to use (CT_STATS_LOCAL for the global
 * ones), or CT_STATS_SKIP. The stats map is then only resolved right before
 * accessing it. Passing the map pointer down instead makes the verifier carry
 * one more map pointer through the whole CT lookup/create, which it cannot
 * correlate with the CT map one (both depend on the L4 protocol) and which
 * prevents pruning between states holding different maps.
 */
#define CT_STATS_LOCAL	0
#define CT_STATS_SKIP	0xffffffffU

/**
 * Get the appropriate CT stats map based on the IP version, protocol, and cluster ID.
 * @is_ipv6: Whether the connection is IPv6.
 * @is_tcp: Whether the connection is TCP.
 * @cluster_id: Cluster ID of the stats maps (or CT_STATS_LOCAL), or CT_STATS_SKIP.
 */
static __always_inline void *
__get_ct_stats_map(bool is_ipv6, bool is_tcp, __u32 cluster_id)
{
	if (ENABLE_CLUSTER_AWARE_ADDRESSING &&
	    cluster_id != CT_STATS_LOCAL &&
	    cluster_id != CT_STATS_SKIP &&
	    cluster_id != CONFIG(cluster_id)) {
		if (is_ipv6) {
			if (is_tcp)
				return map_lookup_elem(&cilium_per_cluster_ct_stats_tcp6, &cluster_id);
			return map_lookup_elem(&cilium_per_cluster_ct_stats_any6, &cluster_id);
		}
		if (is_tcp)
			return map_lookup_elem(&cilium_per_cluster_ct_stats_tcp4, &cluster_id);
		return map_lookup_elem(&cilium_per_cluster_ct_stats_any4, &cluster_id);
	}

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
 * Add byte and one packet to the stats for the given direction.
 * @value: Pointer to the ct_stats structure to update.
 * @bytes: Number of bytes to add.
 * @dir: Direction of the traffic (CT_INGRESS, CT_EGRESS, or CT_SERVICE).
 */
static __always_inline void
__ct_stats_add(struct ct_stats *value, __u64 bytes, enum ct_dir dir)
{
	switch (dir) {
	case CT_INGRESS:
		__sync_fetch_and_add(&value->rx_packets, 1);
		__sync_fetch_and_add(&value->rx_bytes, bytes);
		break;
	case CT_EGRESS:
		fallthrough;
	case CT_SERVICE:
		__sync_fetch_and_add(&value->tx_packets, 1);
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
<<<<<<< HEAD
=======
 * @cluster_id: Cluster ID of the stats maps (or CT_STATS_LOCAL), or CT_STATS_SKIP.
 * @tuple: Pointer to the connection tracking tuple.
>>>>>>> 528277144e (bpf: add the per-cluster CT stats maps)
 * @bytes: Number of bytes to add.
 * @dir: Direction of the traffic (CT_INGRESS, CT_EGRESS, or CT_SERVICE).
 */
static __always_inline void
<<<<<<< HEAD
ct_stats_create(const void *tuple, bool is_ipv6, bool is_tcp, __u64 bytes,
		enum ct_dir dir)
=======
ct_stats_create(bool is_ipv6, bool is_tcp, __u32 cluster_id, const void *tuple,
		__u64 bytes, enum ct_dir dir)
>>>>>>> 528277144e (bpf: add the per-cluster CT stats maps)
{
	struct ct_stats newval = {};
	void *map;

	if (!CONFIG(enable_conntrack_telemetry) || cluster_id == CT_STATS_SKIP)
		return;

	/* A missing per-cluster stats map only skips the accounting. */
	map = __get_ct_stats_map(is_ipv6, is_tcp, cluster_id);
	if (!map)
		return;

	__ct_stats_add(&newval, bytes, dir);
	map_update_elem(map, tuple, &newval, BPF_ANY);
}

/*
 * Update the stats for the given tuple and direction.
 * If the entry does not exist (LRU eviction occurred), ignore it.
 * @tuple: Pointer to the connection tracking tuple.
 * @is_ipv6: Whether @tuple is an IPv6 CT tuple.
 * @is_tcp: Whether @tuple is a TCP one.
<<<<<<< HEAD
=======
 * @cluster_id: Cluster ID of the stats maps (or CT_STATS_LOCAL), or CT_STATS_SKIP.
 * @tuple: Pointer to the connection tracking tuple.
>>>>>>> 528277144e (bpf: add the per-cluster CT stats maps)
 * @bytes: Number of bytes to add.
 * @dir: Direction of the traffic (CT_INGRESS, CT_EGRESS, or CT_SERVICE).
 */
static __always_inline void
<<<<<<< HEAD
ct_stats_update(const void *tuple, bool is_ipv6, bool is_tcp, __u64 bytes,
		enum ct_dir dir)
=======
ct_stats_update(bool is_ipv6, bool is_tcp, __u32 cluster_id, const void *tuple,
		__u64 bytes, enum ct_dir dir)
>>>>>>> 528277144e (bpf: add the per-cluster CT stats maps)
{
	struct ct_stats *value;
	void *map;

	if (!CONFIG(enable_conntrack_telemetry) || cluster_id == CT_STATS_SKIP)
		return;

	map = __get_ct_stats_map(is_ipv6, is_tcp, cluster_id);
	if (!map)
		return;

	value = map_lookup_elem(map, tuple);
	if (value)
		__ct_stats_add(value, bytes, dir);
}
