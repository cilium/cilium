// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Cilium */

#include "host_ip_bypass.h"

ASSIGN_CONFIG(bool, enable_ip_bypass, true)
ASSIGN_CONFIG(bool, enable_ipsec, true)

/* packets defined in ./scapy/host_ip_bypass_pkt_defs.py */
const __u8 ip_bypass_ingress_esp_v4[] = {
	SCAPY_BUF_BYTES(ip_bypass_ingress_esp_v4)
};

const __u8 ip_bypass_ingress_esp_v6[] = {
	SCAPY_BUF_BYTES(ip_bypass_ingress_esp_v6)
};

static __always_inline int esp_check(const struct __ctx_buff *ctx, bool v4)
{
	void *data = (void *)(long)ctx_data(ctx);
	void *data_end = (void *)(long)ctx->data_end;
	__u32 *status_code = data;

	test_init();

	if ((void *)(status_code + 1) > data_end)
		test_fatal("status code out of bounds");
	assert(*status_code == CTX_ACT_OK);

	if (v4) {
		ASSERT_CTX_BUF_OFF("esp_v4_unchanged", "Ether", ctx, sizeof(__u32),
				   ip_bypass_ingress_esp_v4, sizeof(ip_bypass_ingress_esp_v4));
	} else {
		ASSERT_CTX_BUF_OFF("esp_v6_unchanged", "Ether", ctx, sizeof(__u32),
				   ip_bypass_ingress_esp_v6, sizeof(ip_bypass_ingress_esp_v6));
	}
	assert(no_state());

	test_finish();
}

static __always_inline int encrypt_check(const struct __ctx_buff *ctx)
{
	void *data = (void *)(long)ctx_data(ctx);
	void *data_end = (void *)(long)ctx->data_end;
	__u32 *status_code = data;
	struct metrics_key key = {
		.reason = REASON_ENCRYPT,
		.dir = METRIC_EGRESS,
	};

	test_init();

	if ((void *)(status_code + 1) > data_end)
		test_fatal("status code out of bounds");
	assert(*status_code == CTX_ACT_OK);
	assert_metrics_count(key, 1);

	test_finish();
}

/* Packets that Cilium decrypted are processed (here: DNATed) as usual. */
PKTGEN(PROG_TYPE, "ingress_v4_decrypted")
int ingress_v4_decrypted_pktgen(struct __ctx_buff *ctx)
{
	return ingress_pktgen(ctx, true);
}

SETUP(PROG_TYPE, "ingress_v4_decrypted")
int ingress_v4_decrypted_setup(struct __ctx_buff *ctx)
{
	ctx->mark = MARK_MAGIC_DECRYPT;
	return ingress_setup(ctx, true, false);
}

CHECK(PROG_TYPE, "ingress_v4_decrypted")
int ingress_v4_decrypted_check(const struct __ctx_buff *ctx)
{
	return ingress_check(ctx, true, false);
}

PKTGEN(PROG_TYPE, "ingress_v6_decrypted")
int ingress_v6_decrypted_pktgen(struct __ctx_buff *ctx)
{
	return ingress_pktgen(ctx, false);
}

SETUP(PROG_TYPE, "ingress_v6_decrypted")
int ingress_v6_decrypted_setup(struct __ctx_buff *ctx)
{
	ctx->mark = MARK_MAGIC_DECRYPT;
	return ingress_setup(ctx, false, false);
}

CHECK(PROG_TYPE, "ingress_v6_decrypted")
int ingress_v6_decrypted_check(const struct __ctx_buff *ctx)
{
	return ingress_check(ctx, false, false);
}

/* ESP from a peer that is not a Cilium node passes to the stack, instead of
 * being dropped by do_decrypt().
 */
PKTGEN(PROG_TYPE, "ingress_v4_esp")
int ingress_v4_esp_pktgen(struct __ctx_buff *ctx)
{
	return push_packet(ctx, ip_bypass_ingress_esp_v4, sizeof(ip_bypass_ingress_esp_v4));
}

SETUP(PROG_TYPE, "ingress_v4_esp")
int ingress_v4_esp_setup(struct __ctx_buff *ctx)
{
	return receive_setup(ctx, true);
}

CHECK(PROG_TYPE, "ingress_v4_esp")
int ingress_v4_esp_check(const struct __ctx_buff *ctx)
{
	return esp_check(ctx, true);
}

PKTGEN(PROG_TYPE, "ingress_v6_esp")
int ingress_v6_esp_pktgen(struct __ctx_buff *ctx)
{
	return push_packet(ctx, ip_bypass_ingress_esp_v6, sizeof(ip_bypass_ingress_esp_v6));
}

SETUP(PROG_TYPE, "ingress_v6_esp")
int ingress_v6_esp_setup(struct __ctx_buff *ctx)
{
	return receive_setup(ctx, false);
}

CHECK(PROG_TYPE, "ingress_v6_esp")
int ingress_v6_esp_check(const struct __ctx_buff *ctx)
{
	return esp_check(ctx, false);
}

/* Encrypted packets are not bypassed. */
PKTGEN(PROG_TYPE, "egress_v4_encrypt_mark")
int egress_v4_encrypt_mark_pktgen(struct __ctx_buff *ctx)
{
	return egress_pktgen(ctx, true);
}

SETUP(PROG_TYPE, "egress_v4_encrypt_mark")
int egress_v4_encrypt_mark_setup(struct __ctx_buff *ctx)
{
	return egress_setup(ctx, true, false, MARK_MAGIC_ENCRYPT);
}

CHECK(PROG_TYPE, "egress_v4_encrypt_mark")
int egress_v4_encrypt_mark_check(const struct __ctx_buff *ctx)
{
	return encrypt_check(ctx);
}

PKTGEN(PROG_TYPE, "egress_v6_encrypt_mark")
int egress_v6_encrypt_mark_pktgen(struct __ctx_buff *ctx)
{
	return egress_pktgen(ctx, false);
}

SETUP(PROG_TYPE, "egress_v6_encrypt_mark")
int egress_v6_encrypt_mark_setup(struct __ctx_buff *ctx)
{
	return egress_setup(ctx, false, false, MARK_MAGIC_ENCRYPT);
}

CHECK(PROG_TYPE, "egress_v6_encrypt_mark")
int egress_v6_encrypt_mark_check(const struct __ctx_buff *ctx)
{
	return encrypt_check(ctx);
}
