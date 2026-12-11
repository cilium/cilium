# Copyright Authors of Cilium
# SPDX-License-Identifier: Apache-2.0

from scapy.all import *

from pkt_defs_common import *

## IP bypass (host_ip_bypass.h)

ip_bypass_egress_v4 = (
    Ether(src=mac_one, dst=mac_two) /
    IP(src=v4_node_two, dst=v4_ext_one) /
    TCP(sport=tcp_svc_one, dport=tcp_src_one) /
    Raw(default_data)
)

ip_bypass_egress_v6 = (
    Ether(src=mac_one, dst=mac_two) /
    IPv6(src=v6_node_two, dst=v6_ext_node_one) /
    TCP(sport=tcp_svc_one, dport=tcp_src_one) /
    Raw(default_data)
)

ip_bypass_ingress_v4 = (
    Ether(src=mac_two, dst=mac_one) /
    IP(src=v4_ext_one, dst=v4_node_two) /
    TCP(sport=tcp_src_one, dport=tcp_svc_one) /
    Raw(default_data)
)

ip_bypass_ingress_v6 = (
    Ether(src=mac_two, dst=mac_one) /
    IPv6(src=v6_ext_node_one, dst=v6_node_two) /
    TCP(sport=tcp_src_one, dport=tcp_svc_one) /
    Raw(default_data)
)

ip_bypass_ingress_frag_v4 = (
    Ether(src=mac_two, dst=mac_one) /
    IP(src=v4_ext_one, dst=v4_node_two, frag=5, id=256, proto=6) /
    Raw(default_data)
)

ip_bypass_ingress_frag_v6 = (
    Ether(src=mac_two, dst=mac_one) /
    IPv6(src=v6_ext_node_one, dst=v6_node_two, nh=44) /
    IPv6ExtHdrFragment(offset=5, m=0, id=256, nh=6) /
    Raw(default_data)
)

# Truncated before the destination address
ip_bypass_ingress_trunc_v4 = (
    Ether(src=mac_two, dst=mac_one, type=ETH_P_IP) /
    Raw(bytes(ip_bypass_ingress_v4[IP])[:16])
)

ip_bypass_ingress_trunc_v6 = (
    Ether(src=mac_two, dst=mac_one, type=ETH_P_IPV6) /
    Raw(bytes(ip_bypass_ingress_v6[IPv6])[:24])
)

ip_bypass_ingress_esp_v4 = (
    Ether(src=mac_two, dst=mac_one) /
    IP(src=v4_ext_one, dst=v4_node_two) /
    ESP(spi=0x1, seq=1)
)

ip_bypass_ingress_esp_v6 = (
    Ether(src=mac_two, dst=mac_one) /
    IPv6(src=v6_ext_node_one, dst=v6_node_two) /
    ESP(spi=0x1, seq=1)
)

ip_bypass_from_host_v4 = (
    Ether(src=mac_one, dst=mac_two) /
    IP(src=v4_node_two, dst=v4_pod_one) /
    TCP(sport=tcp_svc_one, dport=tcp_src_one) /
    Raw(default_data)
)

ip_bypass_from_host_v6 = (
    Ether(src=mac_one, dst=mac_two) /
    IPv6(src=v6_node_two, dst=v6_pod_one) /
    TCP(sport=tcp_svc_one, dport=tcp_src_one) /
    Raw(default_data)
)

# Without L2 header (host_ip_bypass_l3_dev.c)
ip_bypass_egress_l3_v4 = ip_bypass_egress_v4[IP]
ip_bypass_egress_l3_v6 = ip_bypass_egress_v6[IPv6]
ip_bypass_ingress_l3_v4 = ip_bypass_ingress_v4[IP]
ip_bypass_ingress_l3_v6 = ip_bypass_ingress_v6[IPv6]
