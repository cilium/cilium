# Copyright Authors of Cilium
# SPDX-License-Identifier: Apache-2.0

from scapy.all import *

from pkt_defs_common import *

## Service ICMP PMTU relay (svc_icmp_pmtu_relay.c, svc_icmp_pmtu_relay6.c)
#
# A router (v*_ext_two) on the client's return path reports that the DSR
# backend's reply VIP:tcp_svc_one -> client:tcp_src_one did not fit. The relay
# rewrites the error to the backend (v*_pod_one:tcp_dst_one) that owns the
# connection: outer destination, embedded source address and embedded source
# port, keeping every checksum valid.

svc_icmp_pmtu_relay_v4 = (
    Ether(src=mac_one, dst=mac_two) /
    IP(src=v4_ext_two, dst=v4_svc_one) /
    ICMP(type="dest-unreach", code="fragmentation-needed", nexthopmtu=1400) /
    IPerror(src=v4_svc_one, dst=v4_ext_one) /
    TCPerror(sport=tcp_svc_one, dport=tcp_src_one)
)

svc_icmp_pmtu_relay_v4_relayed = (
    Ether(src=mac_one, dst=mac_two) /
    IP(src=v4_ext_two, dst=v4_pod_one) /
    ICMP(type="dest-unreach", code="fragmentation-needed", nexthopmtu=1400) /
    IPerror(src=v4_pod_one, dst=v4_ext_one) /
    TCPerror(sport=tcp_dst_one, dport=tcp_src_one)
)

svc_icmp_pmtu_relay_v6 = (
    Ether(src=mac_one, dst=mac_two) /
    IPv6(src=v6_ext_node_two, dst=v6_svc_one) /
    ICMPv6PacketTooBig(mtu=1400) /
    IPerror6(src=v6_svc_one, dst=v6_ext_node_one) /
    TCPerror(sport=tcp_svc_one, dport=tcp_src_one)
)

svc_icmp_pmtu_relay_v6_relayed = (
    Ether(src=mac_one, dst=mac_two) /
    IPv6(src=v6_ext_node_two, dst=v6_pod_one) /
    ICMPv6PacketTooBig(mtu=1400) /
    IPerror6(src=v6_pod_one, dst=v6_ext_node_one) /
    TCPerror(sport=tcp_dst_one, dport=tcp_src_one)
)
