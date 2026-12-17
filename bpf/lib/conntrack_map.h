/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/* Copyright Authors of Cilium */

#pragma once

#include "common.h"
#include "config.h"
#include "clustermesh.h"

/*
 * This value is mainly used for BPF tests.
 * The userspace will override this default value at load time.
 */
#define CT_DEFAULT_MAX_ENTRIES 4096

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__type(key, struct ipv6_ct_tuple);
	__type(value, struct ct_entry);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__uint(max_entries, CT_DEFAULT_MAX_ENTRIES);
	__uint(map_flags, 0);
} cilium_ct6_global __section_maps_btf;

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__type(key, struct ipv6_ct_tuple);
	__type(value, struct ct_entry);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__uint(max_entries, CT_DEFAULT_MAX_ENTRIES);
	__uint(map_flags, 0);
} cilium_ct_any6_global __section_maps_btf;

/*
 * Per-cluster conntrack map
 *
 * When we have an overlapping IPs among cluster, we need to
 * identify the network endpoints using IP address + ClusterID.
 * We wanted to add cluster_id field to struct ip{v4,v6}_ct_tuple,
 * but there were no enough bit. Since we cannot change the type
 * of conntrack map, we decided to separate the conntrack instance
 * per cluster. So that we can distinguish the network endpoints
 * with the same IP but belong to the different clusters by the
 * conntrack instance we are using.
 */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
	__type(key, __u32);
	__type(value, __u32);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__uint(max_entries, 256);
	__array(values, struct {
		__uint(type, BPF_MAP_TYPE_LRU_HASH);
		__type(key, struct ipv6_ct_tuple);
		__type(value, struct ct_entry);
		__uint(max_entries, CT_DEFAULT_MAX_ENTRIES);
		__uint(map_flags, 0);
	});
} cilium_per_cluster_ct_tcp6 __section_maps_btf;

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
	__type(key, __u32);
	__type(value, __u32);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__uint(max_entries, 256);
	__array(values, struct {
		__uint(type, BPF_MAP_TYPE_LRU_HASH);
		__type(key, struct ipv6_ct_tuple);
		__type(value, struct ct_entry);
		__uint(max_entries, CT_DEFAULT_MAX_ENTRIES);
		__uint(map_flags, 0);
	});
} cilium_per_cluster_ct_any6 __section_maps_btf;

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__type(key, struct ipv4_ct_tuple);
	__type(value, struct ct_entry);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__uint(max_entries, CT_DEFAULT_MAX_ENTRIES);
	__uint(map_flags, 0);
} cilium_ct4_global __section_maps_btf;

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__type(key, struct ipv4_ct_tuple);
	__type(value, struct ct_entry);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__uint(max_entries, CT_DEFAULT_MAX_ENTRIES);
	__uint(map_flags, 0);
} cilium_ct_any4_global __section_maps_btf;

struct per_cluster_ct_map4_inner_map {
		__uint(type, BPF_MAP_TYPE_LRU_HASH);
		__type(key, struct ipv4_ct_tuple);
		__type(value, struct ct_entry);
		__uint(max_entries, CT_DEFAULT_MAX_ENTRIES);
		__uint(map_flags, 0);
#ifndef BPF_TEST
};
#else
} per_cluster_ct_tcp4_1 __section_maps_btf,
  per_cluster_ct_tcp4_2 __section_maps_btf,
  per_cluster_ct_any4_1 __section_maps_btf,
  per_cluster_ct_any4_2 __section_maps_btf;
#endif

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
	__type(key, __u32);
	__type(value, __u32);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__uint(max_entries, 256); /* Keep this sync with ClusterIDMax */
	__array(values, struct per_cluster_ct_map4_inner_map);
#ifndef BPF_TEST
} cilium_per_cluster_ct_tcp4 __section_maps_btf;
#else
} cilium_per_cluster_ct_tcp4 __section_maps_btf = {
	.values = {
		[1] = &per_cluster_ct_tcp4_1,
		[2] = &per_cluster_ct_tcp4_2,
	},
};
#endif

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
	__type(key, __u32);
	__type(value, __u32);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__uint(max_entries, 256); /* Keep this sync with ClusterIDMax */
	__array(values, struct per_cluster_ct_map4_inner_map);
#ifndef BPF_TEST
} cilium_per_cluster_ct_any4 __section_maps_btf;
#else
} cilium_per_cluster_ct_any4 __section_maps_btf = {
	.values = {
		[1] = &per_cluster_ct_any4_1,
		[2] = &per_cluster_ct_any4_2,
	},
};
#endif

/**
 * Get the CT map for the given IP version, L4 protocol and cluster.
 *
 * The map is resolved by the CT helpers right where they use it, instead of
 * being passed around by the callers: carrying a map pointer, which depends on
 * the L4 protocol, through the whole CT lookup/create path makes the verifier
 * unable to prune states, and it increases the complexity significantly in
 * older kernels.
 *
 * @is_ipv6: Whether the connection is IPv6.
 * @is_tcp: Whether the connection is TCP, otherwise the "any" map is used.
 * @cluster_id: Cluster ID of the per-cluster map, or CT_CLUSTER_LOCAL for the
 *	global one. It may return NULL if the per-cluster map is missing.
 */
static __always_inline void *
get_ct_map(bool is_ipv6, bool is_tcp, __u32 cluster_id)
{
	if (ENABLE_CLUSTER_AWARE_ADDRESSING &&
	    cluster_id != CT_CLUSTER_LOCAL &&
	    cluster_id != CONFIG(cluster_id)) {
		if (is_ipv6) {
			if (is_tcp)
				return map_lookup_elem(&cilium_per_cluster_ct_tcp6, &cluster_id);
			return map_lookup_elem(&cilium_per_cluster_ct_any6, &cluster_id);
		}
		if (is_tcp)
			return map_lookup_elem(&cilium_per_cluster_ct_tcp4, &cluster_id);
		return map_lookup_elem(&cilium_per_cluster_ct_any4, &cluster_id);
	}

	if (is_ipv6) {
		if (is_tcp)
			return &cilium_ct6_global;
		return &cilium_ct_any6_global;
	}
	if (is_tcp)
		return &cilium_ct4_global;
	return &cilium_ct_any4_global;
}
