// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Cilium */
//go:build ignore

#include <bpf/ctx/skb.h>
#include <bpf/api.h>

#include <bpf/config/node.h>
#include <bpf/config/global.h>
#include <bpf/config/overlay.h>
#include <netdev_config.h>

#define IS_BPF_OVERLAY 1

/* WORLD_IPV{4,6}_ID varies based on dualstack being enabled. Real values are
 * written into node_config.h at runtime.
 */
#define SECLABEL WORLD_ID
#define SECLABEL_IPV4 world_ipv4_id()
#define SECLABEL_IPV6 world_ipv6_id()

/* Controls the inclusion of the CILIUM_CALL_HANDLE_ICMP6_NS section in the
 * object file.
 */
#define SKIP_ICMPV6_NS_HANDLING

/* Controls the inclusion of the CILIUM_CALL_SRV6 section in the object file.
 */
#define SKIP_SRV6_HANDLING

#include "lib/common.h"
#include "lib/edt.h"
#include "lib/eps.h"
#include "lib/ipv6.h"
#include "lib/eth.h"
#include "lib/dbg.h"
#include "lib/trace.h"
#include "lib/l3.h"
#include "lib/local_delivery.h"
#include "lib/drop.h"
#include "lib/identity.h"
#include "lib/mcast.h"
#include "lib/nodeport.h"
#include "lib/nodeport_egress.h"
#include "lib/clustermesh.h"
#include "lib/egress_gateway.h"
#include "lib/tailcall.h"
#include "lib/crap.h"
#include "lib/vtep.h"
#include "lib/arp.h"
#include "lib/encap.h"

static __always_inline int handle_ipv6(struct __ctx_buff *ctx,
				       __u32 *identity,
				       __s8 *ext_err __maybe_unused)
{
	int ret, l3_off = ETH_HLEN;
	void *data_end, *data;
	struct ipv6hdr *ip6;
	const struct endpoint_info *ep;
	bool is_dsr = false;

	/* verifier workaround (dereference of modified ctx ptr) */
	if (!revalidate_data(ctx, &data, &data_end, &ip6))
		return DROP_INVALID;

	if (!CONFIG(enable_ipv6_fragments)) {
		fraginfo_t fraginfo = ipv6_get_fraginfo(ctx, ip6);

		if (fraginfo < 0)
			return (int)fraginfo;
		if (ipfrag_is_fragment(fraginfo))
			return DROP_FRAG_NOSUPPORT;
	}

	if (NODEPORT_ENABLED && !ctx_skip_nodeport(ctx)) {
		bool punt_to_stack = false;

		ret = nodeport_lb6(ctx, ip6, *identity, &punt_to_stack,
				   ext_err, &is_dsr);
		/* nodeport_lb6() returns with TC_ACT_REDIRECT for
		 * traffic to L7 LB. Policy enforcement needs to take
		 * place after L7 LB has processed the packet, so we
		 * return to stack immediately here with
		 * TC_ACT_REDIRECT.
		 */
		if (ret < 0 || ret == TC_ACT_REDIRECT)
			return ret;
		if (punt_to_stack)
			return ret;
	}

	if (!revalidate_data(ctx, &data, &data_end, &ip6))
		return DROP_INVALID;

	/* Maybe overwrite the REMOTE_NODE_ID with
	 * KUBE_APISERVER_NODE_ID to support upgrade. After v1.12,
	 * identity_is_remote_node() should be removed.
	 *
	 * A packet that has DSR info and comes from `world` may have specific identity when
	 * a CNP that is using CIDR rules is applied.
	 */
	if (identity_is_remote_node(*identity) ||
	    (is_dsr && identity_is_world_ipv6(*identity))) {
		const struct remote_endpoint_info *info;

		info = lookup_ip6_remote_endpoint((union v6addr *)&ip6->saddr, 0);
		if (info)
			*identity = info->sec_identity;
	}

	if (ENABLE_EGRESS_GATEWAY_COMMON) {
		__u32 egress_ifindex = 0;
		union v6addr snat_addr, daddr;

		ipv6_addr_copy(&daddr, (union v6addr *)&ip6->daddr);
		if (egress_gw_snat_needed_hook_v6((union v6addr *)&ip6->saddr,
						  &daddr, &snat_addr,
						  &egress_ifindex)) {
			__u32 tbid = EGRESS_GATEWAY_RT_TBID;

			if (ipv6_addr_equals(&snat_addr, &EGRESS_GATEWAY_NO_EGRESS_IP_V6))
				return DROP_NO_EGRESS_IP;

			ret = ipv6_l3(ctx, ETH_HLEN, NULL, NULL, METRIC_INGRESS);
			if (unlikely(ret != CTX_ACT_OK))
				return ret;

			set_identity_mark(ctx, *identity, MARK_MAGIC_EGW_DONE);

			/* to-netdev@bpf_host handles SNAT, so no need to do it here. */
			return egress_gw_fib_lookup_and_redirect_v6(ctx, &snat_addr,
								    &daddr, egress_ifindex,
								    tbid, ext_err);
		}
	}

	if (CONFIG(dsr_cfg).dispatch_mode == DSR_DISPATCH_GENEVE) {
		/* Pass incoming packets which will be returned using Geneve DSR
		 * to host-stack for conntrack entry insertion.
		 * Geneve DSR reply packets are processed by the host-stack,
		 * so this logic is needed to prevent the packets from being handled
		 * by netfilter in an unintended way.
		 */
		if (!CONFIG(enable_bpf_host_routing) && is_dsr) {
			ctx_change_type(ctx, PACKET_HOST);
			return CTX_ACT_OK;
		}
	}

	/* Deliver to local (non-host) endpoint: */
	ep = lookup_ip6_endpoint(ip6);
	if (ep && !(ep->flags & ENDPOINT_MASK_HOST_DELIVERY))
		return ipv6_local_delivery(ctx, l3_off, *identity, MARK_MAGIC_IDENTITY,
					   ep, METRIC_INGRESS, false, true);

	/* A packet entering the node from the tunnel and not going to a local
	 * endpoint has to be going to the local host.
	 */
	set_identity_mark(ctx, *identity, MARK_MAGIC_IDENTITY);
	return ipv6_host_delivery(ctx, ETH_HLEN);
}

__declare_tail(CILIUM_CALL_IPV6_FROM_OVERLAY)
int tail_handle_ipv6(struct __ctx_buff *ctx)
{
	__u32 src_sec_identity = ctx_load_and_clear_meta(ctx, CB_SRC_LABEL);
	__s8 ext_err = 0;
	int ret;

	ret = handle_ipv6(ctx, &src_sec_identity, &ext_err);

	if (IS_ERR(ret))
		return send_drop_notify_error_ext(ctx, src_sec_identity, ret, ext_err,
						  METRIC_INGRESS);
	return ret;
}

static __always_inline __maybe_unused int handle_inter_cluster_revsnat(struct __ctx_buff *ctx,
								       __u32 src_sec_identity)
{
	int ret;
	struct iphdr *ip4;
	__u32 cluster_id = 0;
	void *data_end, *data;
	const struct endpoint_info *ep;
	__u32 cluster_id_from_identity =
		extract_cluster_id_from_identity(src_sec_identity);
	struct ipv4_nat_target target = {
	       .min_port = NODEPORT_PORT_MIN_NAT,
	       .max_port = NODEPORT_PORT_MAX_NAT,
	       .cluster_id = cluster_id_from_identity,
	};
	struct trace_ctx trace;

	ret = snat_v4_rev_nat(ctx, &target, &trace);
	if (CONFIG(nodeport_port_max_nat_ext) && ret == NAT_PUNT_TO_STACK) {
		swap_nat_port_range_ipv4(&target);
		ret = snat_v4_rev_nat(ctx, &target, &trace);
	}
	if (ret != NAT_PUNT_TO_STACK && ret != DROP_NAT_NO_MAPPING) {
		if (IS_ERR(ret))
			return ret;

		/*
		 * RevSNAT succeeded. Identify the remote host using
		 * cluster_id in the rest of the datapath logic.
		 */
		cluster_id = cluster_id_from_identity;
	}

	/* Theoretically, we only need to revalidate data after we
	 * perform revSNAT. However, we observed the mysterious
	 * verifier error in the kernel 4.19 that when we only do
	 * revalidate after the revSNAT, verifier detects an error
	 * for the subsequent read for ip4 pointer. To avoid that,
	 * we always revalidate data here.
	 */
	if (!revalidate_data(ctx, &data, &data_end, &ip4))
		return DROP_INVALID;

	ep = lookup_ip4_endpoint(ip4);
	if (ep) {
		/* We don't support inter-cluster SNAT from host */
		if (ep->flags & ENDPOINT_MASK_HOST_DELIVERY)
			return ipv4_host_delivery(ctx, ETH_HLEN, ip4);

		return ipv4_local_delivery(ctx, ETH_HLEN, src_sec_identity,
					   MARK_MAGIC_IDENTITY, ip4, ep,
					   METRIC_INGRESS, false, true,
					   cluster_id);
	}

	return DROP_UNROUTABLE;
}

__declare_tail(CILIUM_CALL_IPV4_INTER_CLUSTER_REVSNAT)
int tail_handle_inter_cluster_revsnat(struct __ctx_buff *ctx)
{
	int ret;
	__u32 src_sec_identity = ctx_load_and_clear_meta(ctx, CB_SRC_LABEL);

	ret = handle_inter_cluster_revsnat(ctx, src_sec_identity);
	if (IS_ERR(ret))
		return send_drop_notify_error(ctx, src_sec_identity, ret,
						  METRIC_INGRESS);
	return ret;
}

static __always_inline int handle_ipv4(struct __ctx_buff *ctx,
				       __u32 *identity,
				       __s8 *ext_err __maybe_unused)
{
	void *data_end, *data;
	struct iphdr *ip4;
	const struct endpoint_info *ep;
	bool is_dsr = false;
	int ret;

	/* verifier workaround (dereference of modified ctx ptr) */
	if (!revalidate_data(ctx, &data, &data_end, &ip4))
		return DROP_INVALID;

	struct crap_key key;
	struct crap_value *tv;

	key.dst_ip = ip4->daddr;

	tv = map_lookup_elem(&cilium_crap_map, &key);
	if (tv) {
		__u16 dport;

		if (!crap_check_proto_and_load_dport(ctx, ip4, &dport))
			goto skip_crap;

#pragma unroll
		for (int i = 0; i < MAX_CRAP_RULES_PER_IP; i++) {
			struct crap_rule *rule = &tv->rules[i];

			if (!crap_rule_is_valid(rule))
				break;

			if (!crap_rule_port_match(dport, rule))
				continue;

			ep = __lookup_ip4_endpoint(rule->pod_ip);
			if (ep) {
				int l3_off = ETH_HLEN;

				return ipv4_local_delivery(ctx, l3_off, *identity,
							   MARK_MAGIC_IDENTITY, ip4, ep,
							   METRIC_INGRESS, false, true, 0);
			}
		}
	}

skip_crap:

	/* If IPv4 fragmentation is disabled AND an IPv4 fragmented packet is
	 * received, then drop the packet.
	 */
	if (!CONFIG(enable_ipv4_fragments)) {
		fraginfo_t fraginfo = ipfrag_encode_ipv4(ip4);

		if (ipfrag_is_fragment(fraginfo))
			return DROP_FRAG_NOSUPPORT;
	}

	if (CONFIG(enable_multicast) && IN_MULTICAST(bpf_ntohl(ip4->daddr))) {
		if (mcast_lookup_subscriber_map(&ip4->daddr))
			return tail_call_internal(ctx,
						  CILIUM_CALL_MULTICAST_EP_DELIVERY,
						  ext_err);
	}

	if (NODEPORT_ENABLED && !ctx_skip_nodeport(ctx)) {
		bool punt_to_stack = false;

		ret = nodeport_lb4(ctx, ip4, *identity, &punt_to_stack,
				   ext_err, &is_dsr);
		/* nodeport_lb4() returns with TC_ACT_REDIRECT for
		 * traffic to L7 LB. Policy enforcement needs to take
		 * place after L7 LB has processed the packet, so we
		 * return to stack immediately here with
		 * TC_ACT_REDIRECT.
		 */
		if (ret < 0 || ret == TC_ACT_REDIRECT)
			return ret;
		if (punt_to_stack)
			return ret;
	}

	if (!revalidate_data(ctx, &data, &data_end, &ip4))
		return DROP_INVALID;

	if (CONFIG(enable_vtep)) {
		struct vtep_key vkey = {
			.vtep_ip = ip4->saddr & CONFIG(vtep_mask),
		};
		const struct vtep_value *vtep;

		vtep = map_lookup_elem(&cilium_vtep_map, &vkey);
		if (vtep && vtep->tunnel_endpoint) {
			if (!identity_is_world_ipv4(*identity))
				return DROP_INVALID_VNI;
		}
	}

	if (ENABLE_CLUSTER_AWARE_ADDRESSING && ENABLE_INTER_CLUSTER_SNAT) {
		__u32 cluster_id_from_identity =
			extract_cluster_id_from_identity(*identity);

		/* When we see inter-cluster communication and if
		 * the destination is the configured inter-cluster
		 * SNAT address, try to perform revSNAT. We tailcall
		 * from here since we saw the complexity issue when
		 * we added this logic in-line.
		 */
		if (cluster_id_from_identity != 0 &&
		    cluster_id_from_identity != CONFIG(cluster_id) &&
		    ip4->daddr == CONFIG(ipv4_inter_cluster_snat).be32) {
			ctx_store_meta(ctx, CB_SRC_LABEL, *identity);
			return tail_call_internal(ctx,
						  CILIUM_CALL_IPV4_INTER_CLUSTER_REVSNAT,
						  ext_err);
		}
	}

	/* See comment at equivalent code in handle_ipv6() */
	if (identity_is_remote_node(*identity) ||
	    (is_dsr && identity_is_world_ipv4(*identity))) {
		const struct remote_endpoint_info *info;

		info = lookup_ip4_remote_endpoint(ip4->saddr, 0);
		if (info)
			*identity = info->sec_identity;
	}

	if (ENABLE_EGRESS_GATEWAY_COMMON) {
		__u32 egress_ifindex = 0;
		__be32 snat_addr, daddr;

		daddr = ip4->daddr;
		if (egress_gw_snat_needed_hook(ctx, ip4->saddr, daddr, &snat_addr,
					       &egress_ifindex, false)) {
			__u32 tbid = EGRESS_GATEWAY_RT_TBID;

			if (snat_addr == EGRESS_GATEWAY_NO_EGRESS_IP)
				return DROP_NO_EGRESS_IP;

			ret = ipv4_l3(ctx, ETH_HLEN, NULL, NULL, ip4);
			if (unlikely(ret != CTX_ACT_OK))
				return ret;

			set_identity_mark(ctx, *identity, MARK_MAGIC_EGW_DONE);

			/* to-netdev@bpf_host handles SNAT, so no need to do it here. */
			return egress_gw_fib_lookup_and_redirect(ctx, snat_addr,
								 daddr, egress_ifindex,
								 tbid, ext_err);
		}
	}

	if (CONFIG(dsr_cfg).dispatch_mode == DSR_DISPATCH_GENEVE) {
		/* Pass incoming packets which will be returned using Geneve DSR
		 * to host-stack for conntrack entry insertion.
		 * Geneve DSR reply packets are processed by the host-stack,
		 * so this logic is needed to prevent the packets from being handled
		 * by netfilter in an unintended way.
		 */
		if (!CONFIG(enable_bpf_host_routing) && is_dsr) {
			ctx_change_type(ctx, PACKET_HOST);
			return CTX_ACT_OK;
		}
	}

	/* Deliver to local (non-host) endpoint: */
	ep = lookup_ip4_endpoint(ip4);
	if (ep && !(ep->flags & ENDPOINT_MASK_HOST_DELIVERY))
		return ipv4_local_delivery(ctx, ETH_HLEN, *identity, MARK_MAGIC_IDENTITY,
					   ip4, ep, METRIC_INGRESS, false, true, 0);

	/* A packet entering the node from the tunnel and not going to a local
	 * endpoint has to be going to the local host.
	 */
	set_identity_mark(ctx, *identity, MARK_MAGIC_IDENTITY);
	return ipv4_host_delivery(ctx, ETH_HLEN, ip4);
}

__declare_tail(CILIUM_CALL_IPV4_FROM_OVERLAY)
int tail_handle_ipv4(struct __ctx_buff *ctx)
{
	__u32 src_sec_identity = ctx_load_and_clear_meta(ctx, CB_SRC_LABEL);
	__s8 ext_err = 0;
	int ret;

	ret = handle_ipv4(ctx, &src_sec_identity, &ext_err);
	if (IS_ERR(ret))
		return send_drop_notify_error_ext(ctx, src_sec_identity, ret, ext_err,
						  METRIC_INGRESS);
	return ret;
}

/*
 * ARP responder for ARP requests from VTEP
 * Respond to remote VTEP endpoint with cilium_vxlan MAC
 */
__declare_tail(CILIUM_CALL_ARP)
int tail_handle_arp(struct __ctx_buff *ctx)
{
	struct remote_endpoint_info fake_info = {0};
	union macaddr mac = CONFIG(interface_mac);
	union macaddr smac;
	struct trace_ctx trace = {
		.reason = TRACE_REASON_CT_REPLY,
		.monitor = TRACE_PAYLOAD_LEN,
	};
	__be32 sip;
	__be32 tip;
	int ret;
	struct bpf_tunnel_key key = {};
	struct vtep_key vkey = {};
	const struct vtep_value *info;
	__u32 key_size;

	key_size = TUNNEL_KEY_WITHOUT_SRC_IP;
	if (unlikely(ctx_get_tunnel_key(ctx, &key, key_size, 0) < 0))
		return send_drop_notify_error(ctx, UNKNOWN_ID, DROP_NO_TUNNEL_KEY, METRIC_INGRESS);

	if (!arp_validate(ctx, &mac, &smac, &sip, &tip) || !__lookup_ip4_endpoint(tip))
		goto pass_to_stack;
	vkey.vtep_ip = sip & CONFIG(vtep_mask);
	info = map_lookup_elem(&cilium_vtep_map, &vkey);
	if (!info)
		goto pass_to_stack;

	ret = arp_prepare_response(ctx, &mac, tip, &smac, sip);
	if (unlikely(ret != 0))
		return send_drop_notify_error(ctx, UNKNOWN_ID, ret, METRIC_EGRESS);
	if (info->tunnel_endpoint) {
		fake_info.tunnel_endpoint.ip4.be32 = info->tunnel_endpoint;
		fake_info.flag_has_tunnel_ep = true;
		ret = __encap_and_redirect_with_nodeid(ctx, &fake_info,
						       LOCAL_NODE_ID, world_ipv4_id(),
						       world_ipv4_id(), &trace,
						       bpf_htons(ETH_P_ARP));
		if (IS_ERR(ret))
			goto drop_err;

		return ret;
	}

	ret = DROP_UNKNOWN_L3;
drop_err:
	return send_drop_notify_error(ctx, UNKNOWN_ID, ret, METRIC_EGRESS);

pass_to_stack:
	send_trace_notify(ctx, TRACE_TO_STACK, UNKNOWN_ID, UNKNOWN_ID,
			  TRACE_EP_ID_UNKNOWN, ctx->ingress_ifindex,
			  trace.reason, trace.monitor, bpf_htons(ETH_P_ARP));
	return CTX_ACT_OK;
}

static __always_inline int
resolve_srcid_from_tunnel(struct __ctx_buff *ctx, __be16 proto,
			  __u32 *src_sec_identity)
{
	struct bpf_tunnel_key key = {};
	int ret;

	ret = get_tunnel_key(ctx, &key);
	if (unlikely(ret < 0))
		return ret;
	cilium_dbg(ctx, DBG_DECAP, key.tunnel_id, key.tunnel_label);

	*src_sec_identity = get_id_from_tunnel_id(key.tunnel_id, proto);

	/* Any node encapsulating will map any HOST_ID source to be
	 * presented as REMOTE_NODE_ID, therefore any attempt to signal
	 * HOST_ID as source from a remote node can be dropped.
	 */
	if (*src_sec_identity == HOST_ID)
		return DROP_INVALID_IDENTITY;

	ctx_store_meta(ctx, CB_SRC_LABEL, *src_sec_identity);
	return CTX_ACT_OK;
}

/* Attached to the ingress of cilium_vxlan/cilium_geneve to execute on packets
 * entering the node via the tunnel.
 */
__section_entry
int cil_from_overlay(struct __ctx_buff *ctx)
{
	enum trace_reason reason = ctx_is_decrypt(ctx) ? TRACE_REASON_ENCRYPTED : TRACE_REASON_UNKNOWN;
	__u32 src_sec_identity = 0;
	__s8 ext_err = 0;
	__be16 proto;
	int ret;

	bpf_clear_meta(ctx);
	ctx_skip_nodeport_clear(ctx);
	check_and_store_ip_trace_id(ctx);

	if (!validate_ethertype(ctx, &proto)) {
		/* Pass unknown traffic to the stack */
		ret = CTX_ACT_OK;
		goto out;
	}

	ret = pull_l3_hdr(ctx, proto);
	if (ret < 0)
		goto out;

	if (CONFIG(enable_wireguard) && CONFIG(enable_identity_mark)) {
		/* When wireguard is enabled we should drop any traffic coming through the tunnel
		 * that previously wasn't marked as decrypted by cilium.
		 */
		if (CONFIG(encryption_strict_ingress) && !ctx_is_decrypt(ctx)) {
			ret = DROP_UNENCRYPTED_TRAFFIC;
			goto out;
		}
		/* We only needed the mark to decide if we need to drop the packet here.
		 * To not cause any further collision with the `decrypted` variable,
		 * clear the decrypted bit.
		 */
		ctx->mark &= ~MARK_MAGIC_HOST_MASK;
	}

	switch (proto) {
	case bpf_htons(ETH_P_IPV6):
		if (!CONFIG(enable_ipv6))
			break;

		ret = resolve_srcid_from_tunnel(ctx, proto, &src_sec_identity);
		if (IS_ERR(ret))
			goto out;
		break;
	case bpf_htons(ETH_P_IP):
		if (!CONFIG(enable_ipv4))
			break;

		ret = resolve_srcid_from_tunnel(ctx, proto, &src_sec_identity);
		if (IS_ERR(ret))
			goto out;
		break;
	default:
		break;
	}

	send_trace_notify(ctx, TRACE_FROM_OVERLAY, src_sec_identity, UNKNOWN_ID,
			  TRACE_EP_ID_UNKNOWN, ctx->ingress_ifindex,
			  reason, TRACE_PAYLOAD_LEN, proto);

	switch (proto) {
	case bpf_htons(ETH_P_IPV6):
		if (CONFIG(enable_ipv6))
			ret = tail_call_internal(ctx, CILIUM_CALL_IPV6_FROM_OVERLAY, &ext_err);
		else
			ret = DROP_UNKNOWN_L3;
		break;

	case bpf_htons(ETH_P_IP):
		if (CONFIG(enable_ipv4))
			ret = tail_call_internal(ctx, CILIUM_CALL_IPV4_FROM_OVERLAY, &ext_err);
		else
			ret = DROP_UNKNOWN_L3;
		break;

	case bpf_htons(ETH_P_ARP):
		if (CONFIG(enable_vtep)) {
			ret = tail_call_internal(ctx,
						 CILIUM_CALL_ARP,
						 &ext_err);
			break;
		}
		fallthrough;
	default:
		/* Pass unknown traffic to the stack */
		ret = CTX_ACT_OK;
	}
out:
	if (IS_ERR(ret))
		return send_drop_notify_error_ext(ctx, src_sec_identity, ret,
						  ext_err, METRIC_INGRESS);
	return ret;
}

/* Attached to the egress of cilium_vxlan/cilium_geneve to execute on packets
 * leaving the node via the tunnel.
 */
__section_entry
int cil_to_overlay(struct __ctx_buff *ctx)
{
	bool snat_done = ctx_snat_done(ctx);
	struct trace_ctx trace;
	struct bpf_tunnel_key tunnel_key = {};
	__u32 src_sec_identity = UNKNOWN_ID;
	int ret = TC_ACT_OK;
	__u32 cluster_id = 0;
	__be16 proto = 0;
	__s8 ext_err = 0;

	bpf_clear_meta(ctx);
	check_and_store_ip_trace_id(ctx);

	/* Load the ethertype just once: */
	validate_ethertype(ctx, &proto);

	if (CONFIG(enable_bandwidth_manager)) {
		/* In tunneling mode, we should do this as close as possible to the
		 * phys dev where FQ runs, but the issue is that the aggregate state
		 * (in queue_mapping) is overridden on tunnel xmit. Hence set the
		 * timestamp already here. The tunnel dev has noqueue qdisc, so as
		 * tradeoff it's close enough.
		 */
		ret = edt_sched_departure(ctx, proto);
		/* No send_drop_notify_error() here given we're rate-limiting. */
		if (ret < 0) {
			update_metrics(ctx_full_len(ctx), METRIC_EGRESS, (__u8)-ret);
			return CTX_ACT_DROP;
		}
	}

	/* This must be after above ctx_snat_done, since the MARK_MAGIC_CLUSTER_ID
	 * is a super set of the MARK_MAGIC_SNAT_DONE. They will never be used together,
	 * but SNAT check should always take presedence.
	 */
	if (ENABLE_CLUSTER_AWARE_ADDRESSING)
		cluster_id = ctx_get_cluster_id_mark(ctx);

	/* We might see some unexpected packets without tunnel_key (eg. IPv6 ND).
	 * No need to worry, the geneve/vxlan kernel drivers will drop them.
	 */
	if (!ctx_get_tunnel_key(ctx, &tunnel_key, TUNNEL_KEY_WITHOUT_SRC_IP, 0))
		src_sec_identity = get_id_from_tunnel_id(tunnel_key.tunnel_id,
							 ctx_get_protocol(ctx));

	set_identity_mark(ctx, src_sec_identity, MARK_MAGIC_OVERLAY);

	if (NODEPORT_ENABLED) {
		if (snat_done) {
			ret = CTX_ACT_OK;
			goto out;
		}

		ret = handle_nat_fwd(ctx, cluster_id, src_sec_identity, proto, false, &trace,
				     &ext_err);
	}

out:
	if (IS_ERR(ret))
		return send_drop_notify_error_ext(ctx, src_sec_identity, ret, ext_err,
						  METRIC_EGRESS);
	return ret;
}

BPF_LICENSE("Dual BSD/GPL");
