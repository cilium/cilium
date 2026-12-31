// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Cilium */

/* Shared by the service ICMP PMTU relay tests: the include-chain plumbing they
 * all need. The test packets are defined in
 * ./scapy/svc_icmp_pmtu_relay_pkt_defs.py.
 */

#pragma once

#include "common.h"
#include "pktgen.h"

/* The relay only compiles into the host/XDP programs. */
#define IS_BPF_HOST 1
#define ENABLE_NODEPORT 1

#define TEST_LB_MAGLEV_MAP_MAX_ENTRIES 65536
#define TEST_CONDITIONAL_PREALLOC      0
#define TEST_REVNAT		       1
#define LB_MAGLEV_EXTERNAL

/* Satisfy the nat.h -> egress_gateway.h -> encap.h include chain; the relay
 * itself does not use encap. */
#define ENCAP_IFINDEX	42
#define ENCAP4_IFINDEX	42
#define ENCAP6_IFINDEX	42
