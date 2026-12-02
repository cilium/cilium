/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/* Copyright Authors of Cilium */

static __always_inline void
ip_bypass_v4_add_entry(__be32 addr)
{
	union v4addr key = { .be32 = addr };
	__u8 value = 1;

	map_update_elem(&cilium_ip_bypass_v4, &key, &value, BPF_ANY);
}

static __always_inline void
ip_bypass_v6_add_entry(const union v6addr *addr)
{
	__u8 value = 1;

	map_update_elem(&cilium_ip_bypass_v6, addr, &value, BPF_ANY);
}
