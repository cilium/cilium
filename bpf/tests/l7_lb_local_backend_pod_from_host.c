// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Cilium */

/* Per-endpoint routes: the egress policy program is tail called from
 * cil_from_host, which the MARK_MAGIC_PROXY_EGRESS_EPID ip rule pulls the
 * traffic into.
 */

#define PER_ENDPOINT_ROUTES	1

#include "l7_lb_local_backend.h"
