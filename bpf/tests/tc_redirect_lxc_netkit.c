// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Cilium */

#define __CONFIG_ENABLE_NETKIT
#define __CONFIG_ENABLE_BPF_HOST_ROUTING
#undef __CONFIG_ENABLE_ENDPOINT_ROUTES

#include "tc_redirect_lxc.h"

TEST_CHECKSUM_COMPLETE();
