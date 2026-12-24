# Copyright Authors of Cilium
# SPDX-License-Identifier: Apache-2.0

from scapy.all import *

from pkt_defs_common import *

# Test packet/buffer definitions
from selftest_pkt_defs import *
from ipsec_from_netdev_pkt_defs import *
from ipv6_ndp_pkt_defs import *
from lxc_policy_reject_defs import *
from tc_l2_announce_pkt_defs import *
from tc_l2_announce6_pkt_defs import *
from wg_from_netdev_pkt_defs import *
from wg_from_overlay_pkt_defs import *
from icmp_err_revnat_pkt_defs import *
from lb_pkt_defs import *
from tc_redirect_pkt_defs import *
from xdp_nodeport_lb4_nat_lb_tun_dynamic_pkt_defs import *
from tc_nodeport_lb4_nat_lb_dynamic_pkt_defs import *
from tc_nodeport_lb6_nat_lb_dynamic_pkt_defs import *
from kpr_dsr_pkt_defs import *
from svc_icmp_pmtu_relay_pkt_defs import *
