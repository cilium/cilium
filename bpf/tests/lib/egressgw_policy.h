/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/* Copyright Authors of Cilium */

static __always_inline void add_egressgw_policy_entry(__be32 saddr, __be32 daddr, __u8 cidr,
						      __be32 gateway_ip, __be32 egress_ip,
						      __u32 egress_ifindex)
{
	struct egress_gw_policy_key in_key = {
		.lpm_key = { EGRESS_PREFIX_LEN_V4(cidr), {} },
		.saddr   = saddr,
		.daddr   = daddr,
	};

	struct egress_gw_policy_entry_v2 in_val = {
		.egress_ip  = egress_ip,
		.gateway_ip = { .ip4 = { .be32 = gateway_ip } },
		.egress_ifindex = egress_ifindex,
	};

	map_update_elem(&cilium_egress_gw_policy_v4_v2, &in_key, &in_val, 0);
}

static __always_inline void add_egressgw_policy_entry_v6_gw(__be32 saddr, __be32 daddr, __u8 cidr,
							    const union v6addr *gateway_ip,
							    __be32 egress_ip, __u32 egress_ifindex)
{
	struct egress_gw_policy_key in_key = {
		.lpm_key = { EGRESS_PREFIX_LEN_V4(cidr), {} },
		.saddr   = saddr,
		.daddr   = daddr,
	};

	struct egress_gw_policy_entry_v2 in_val = {
		.egress_ip  = egress_ip,
		.gateway_ip = { .ip6 = *gateway_ip },
		.egress_ifindex = egress_ifindex,
		.flags = EGRESS_GW_FLAG_IPV6_GATEWAY,
	};

	map_update_elem(&cilium_egress_gw_policy_v4_v2, &in_key, &in_val, 0);
}

static __always_inline void del_egressgw_policy_entry(__be32 saddr, __be32 daddr, __u8 cidr)
{
	struct egress_gw_policy_key in_key = {
		.lpm_key = { EGRESS_PREFIX_LEN_V4(cidr), {} },
		.saddr   = saddr,
		.daddr   = daddr,
	};

	map_delete_elem(&cilium_egress_gw_policy_v4_v2, &in_key);
}

static __always_inline void add_egressgw_policy_entry_v6(const union v6addr *saddr,
							 const union v6addr *daddr,
							 __u8 cidr,
							 __be32 gateway_ip,
							 const union v6addr *egress_ip,
							 __u32 egress_ifindex)
{
	struct egress_gw_policy_key6 in_key = {
		.lpm_key = { EGRESS_PREFIX_LEN_V6(cidr), {} },
		.saddr   = *saddr,
		.daddr   = *daddr,
	};

	struct egress_gw_policy_entry6 in_val = {
		.egress_ip  = *egress_ip,
		.gateway_ip = { .ip4 = { .be32 = gateway_ip } },
		.egress_ifindex = egress_ifindex,
	};

	map_update_elem(&cilium_egress_gw_policy_v6, &in_key, &in_val, 0);
}

static __always_inline void add_egressgw_policy_entry_v6_v6_gw(const union v6addr *saddr,
							       const union v6addr *daddr,
							       __u8 cidr,
							       const union v6addr *gateway_ip,
							       const union v6addr *egress_ip,
							       __u32 egress_ifindex)
{
	struct egress_gw_policy_key6 in_key = {
		.lpm_key = { EGRESS_PREFIX_LEN_V6(cidr), {} },
		.saddr   = *saddr,
		.daddr   = *daddr,
	};

	struct egress_gw_policy_entry6 in_val = {
		.egress_ip  = *egress_ip,
		.gateway_ip = { .ip6 = *gateway_ip },
		.egress_ifindex = egress_ifindex,
		.flags = EGRESS_GW_FLAG_IPV6_GATEWAY,
	};

	map_update_elem(&cilium_egress_gw_policy_v6, &in_key, &in_val, 0);
}

static __always_inline void del_egressgw_policy_entry_v6(const union v6addr *saddr,
							 const union v6addr *daddr,
							 __u8 cidr)
{
	struct egress_gw_policy_key6 in_key = {
		.lpm_key = { EGRESS_PREFIX_LEN_V6(cidr), {} },
		.saddr   = *saddr,
		.daddr   = *daddr,
	};

	map_delete_elem(&cilium_egress_gw_policy_v6, &in_key);
}
