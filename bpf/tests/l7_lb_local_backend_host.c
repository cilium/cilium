// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Cilium */

/* BPF routing: the egress policy program is tail called from cil_from_host. */

#define PER_ENDPOINT_ROUTES	0

#include "l7_lb_local_backend.h"
