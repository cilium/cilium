/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/* Copyright Authors of Cilium */

/* Runs the tests in encrypt_host.h with strict egress encryption enabled. */
#include "encrypt_host.h"

ASSIGN_CONFIG(struct strict_encryption_cfg, strict_egress_encryption, {
	.enabled = true,
});

/* Strict mode CIDRs containing both the source and destination pods, but not
 * the nodes.
 */
#define STRICT_CIDR_V4			IPV4(192, 168, 0, 0)
#define STRICT_CIDR_V4_SIZE		16
#define STRICT_CIDR_V6			{ .addr = { 0xfd, 0x04 } }
#define STRICT_CIDR_V6_SIZE		64

/* Tests run in alphabetical order, so this populates the strict mode CIDRs
 * before any of the tests in encrypt_host.h run.
 */
CHECK(PROG_TYPE, "00_strict_egress_setup")
int strict_egress_setup_check(__maybe_unused struct __ctx_buff *ctx)
{
	struct strict_egress_key key4 = {
		.lpm.prefixlen = STRICT_EGRESS_STATIC_PREFIX + STRICT_CIDR_V4_SIZE,
		.family = ENDPOINT_KEY_IPV4,
		.ip4.be32 = STRICT_CIDR_V4,
	};
	struct strict_egress_key key6 = {
		.lpm.prefixlen = STRICT_EGRESS_STATIC_PREFIX + STRICT_CIDR_V6_SIZE,
		.family = ENDPOINT_KEY_IPV6,
		.ip6 = STRICT_CIDR_V6,
	};
	struct strict_egress_value value = {};

	test_init();

	assert(map_update_elem(&cilium_encrypt_strict_egress, &key4, &value, BPF_ANY) == 0);
	assert(map_update_elem(&cilium_encrypt_strict_egress, &key6, &value, BPF_ANY) == 0);

	test_finish();
}
