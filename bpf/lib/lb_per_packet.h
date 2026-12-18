/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/* Copyright Authors of Cilium */

#pragma once

#include "auxvars.h"
#include "conntrack_map.h"
#include "lb.h"
#include "lrp.h"
#include "nodeport.h"
#include "socket_lb.h"
#include "tailcall.h"

/* Per-packet LB is needed if all LB cases can not be handled in bpf_sock.
 * Most services with L7 LB flag can not be redirected to their proxy port
 * in bpf_sock, so we must check for those via per packet LB as well.
 * Furthermore, since SCTP cannot be handled as part of bpf_sock, also
 * enable per-packet LB is SCTP is enabled.
 */
#define ENABLE_PER_PACKET_LB (!CONFIG(socket_lb).enable_full || \
    CONFIG(socket_lb).hostns_only          || \
    CONFIG(enable_l7_lb)                   || \
    CONFIG(enable_sctp)                    || \
    ENABLE_CLUSTER_AWARE_ADDRESSING)

struct nodeport_nat_info {
	union v6addr nat_addr;
	__be16 nat_port;
};

DEFINE_AUX(struct nodeport_nat_info, nodeport_nat_info);

/* lb4_ctx_restore_state() restores per packet load balancing state from the
 * previous tail call.
 * tuple->flags does not need to be restored, as it will be reinitialized from
 * the packet.
 */
static __always_inline void
lb4_ctx_restore_state(struct __ctx_buff *ctx, struct ct_state *state,
		      __u16 *proxy_port, __u32 *cluster_id, bool clear)
{
	__u32 meta = clear ? ctx_load_and_clear_meta(ctx, CB_CT_STATE) :
			     ctx_load_meta(ctx, CB_CT_STATE);

	if (meta & 1)
		state->loopback = 1;

	state->rev_nat_index = meta >> 16;

	*proxy_port = clear ? (ctx_load_and_clear_meta(ctx, CB_PROXY_MAGIC) >> 16) :
			      (ctx_load_meta(ctx, CB_PROXY_MAGIC) >> 16);

	if (ENABLE_CLUSTER_AWARE_ADDRESSING)
		*cluster_id = clear ? ctx_load_and_clear_meta(ctx, CB_CLUSTER_ID_EGRESS) :
				      ctx_load_meta(ctx, CB_CLUSTER_ID_EGRESS);
}

/* lb4_ctx_store_state() stores per packet load balancing state to be picked
 * up on the continuation tail call.
 */
static __always_inline void
lb4_ctx_store_state(struct __ctx_buff *ctx, const struct ct_state *state,
		    __u16 proxy_port, __u32 cluster_id)
{
	ctx_store_meta(ctx, CB_PROXY_MAGIC, (__u32)proxy_port << 16);
	ctx_store_meta(ctx, CB_CT_STATE, (__u32)state->rev_nat_index << 16 |
		       state->loopback);
	ctx_store_meta(ctx, CB_CLUSTER_ID_EGRESS, cluster_id);
}

static __always_inline int __per_packet_lb_svc_xlate_4(void *ctx, struct iphdr *ip4,
						       __s8 *ext_err)
{
	struct nodeport_nat_info *nat_info = AUX(nodeport_nat_info);
	struct ipv4_ct_tuple tuple = {};
	struct ct_state ct_state_new = {};
	fraginfo_t fraginfo;
	const struct lb4_service *svc;
	struct lb4_key key = {};
	__u16 proxy_port = 0;
	__u32 cluster_id = 0;
	int l4_off;
	int ret = 0;

	fraginfo = ipfrag_encode_ipv4(ip4);
	l4_off = ETH_HLEN + ipv4_hdrlen(ip4);

	ret = lb4_extract_tuple(ctx, ip4, fraginfo, l4_off, &tuple);
	if (IS_ERR(ret)) {
		if (ret == DROP_UNSUPP_SERVICE_PROTO || ret == DROP_UNKNOWN_L4)
			goto skip_service_lookup;
		else
			return ret;
	}

	lb4_fill_key(&key, &tuple);

	svc = lb4_lookup_service(&key, CONFIG(enable_nodeport));

	if (CONFIG(enable_nodeport)) {
		if (!svc) {
			struct ipv4_ct_tuple tmp = tuple;

			/* look up with SCOPE_FORWARD: */
			__ipv4_ct_tuple_reverse(&tmp);

			/* If a CT_EGRESS entry exists, it indicates the connection was
			 * established via the legacy path. Preserve this behavior (skip
			 * wildcard lookup) to maintain consistency for existing flows.
			 * Wildcard lookup is applied only for new connections.
			 */
			if (!ct_has_egress_entry4(get_ct_map4(&tmp), &tmp))
				svc = lb4_lookup_wildcard_service(&key);
		}
	}

	if (svc) {
		const struct lb4_backend *backend;

		nat_info->nat_addr.p4 = tuple.daddr;
		nat_info->nat_port = tuple.sport;

		if (CONFIG(enable_l7_lb)) {
			if (lb4_svc_is_l7_loadbalancer(svc)) {
				proxy_port = (__u16)svc->l7_lb_proxy_port;
				goto skip_service_lookup;
			}
		}

		/* Don't perform service translation for E/W traffic to services
		 * with host proxy delegation. Let the fabric hairpin into N/S
		 * entry points.
		 */
		if (lb4_svc_is_l7_punt_proxy(svc))
			goto skip_service_lookup;

		/* When socket-LB is enabled, local-redirect services are load-balanced in
		 * bpf_sock. In some cases, load-balancing can be skipped for certain local
		 * redirect services based on user configured policies. Per packet LB should
		 * not override LB decisions made for local-redirect services in bpf_sock.
		 */
		if (CONFIG(enable_lrp) && CONFIG(socket_lb).enable_full &&
		    unlikely(lb4_svc_is_localredirect(svc)))
			goto skip_service_lookup;

		ret = lb4_local(get_ct_map4(&tuple), ctx, fraginfo,
				l4_off, &key, &tuple, svc, &ct_state_new,
				&backend, NULL, ext_err, NULL);

		if (IS_ERR(ret)) {
			if (ret == DROP_NO_SERVICE) {
				if (!CONFIG(enable_no_service_endpoints_routable))
					return handle_nonroutable_endpoints_v4(svc);
				if (CONFIG(enable_service_no_backend_response)) {
					ctx_store_meta(ctx, CB_SRC_LABEL, SECLABEL_IPV4);
					ret = tail_call_internal(ctx, CILIUM_CALL_IPV4_NO_SERVICE,
								 ext_err);
				}
			}
			return ret;
		}

		if (ENABLE_CLUSTER_AWARE_ADDRESSING)
			cluster_id = backend->cluster_id;

		if (tuple.saddr == backend->address &&
		    /* Additionally check the cluster ID if cluster aware addressing is enabled,
		     * to not mistakenly hairpin a remote backend with a matching IP. In that case,
		     * the source address will be NATted before crossing the cluster boundary.
		     */
		    (cluster_id == 0 || cluster_id == CONFIG(cluster_id))) {
			if (CONFIG(enable_lrp)) {
				__net_cookie netns_cookie = CONFIG(endpoint_netns_cookie);

				if (netns_cookie > 0 && unlikely(lb4_svc_is_localredirect(svc)) &&
				    lrp_v4_skip_xlate_from_ctx_to_svc(netns_cookie, tuple.daddr,
								      tuple.sport))
					goto skip_service_lookup;
			}

			/* Special loopback case: The origin endpoint has transmitted to a
			 * service which is being translated back to the source. This would
			 * result in a packet with identical source and destination address.
			 * Linux considers such packets as martian source and will drop unless
			 * received on a loopback device. Perform NAT on the source address
			 * to make it appear from an outside address.
			 */
			ct_state_new.loopback = 1;
		}

		ret = lb4_dnat_request(ctx, backend, ETH_HLEN, fraginfo,
				       l4_off, &tuple, ct_state_new.loopback);
		if (IS_ERR(ret))
			return ret;
	}
skip_service_lookup:
	/* Store state to be picked up on the continuation tail call. */
	lb4_ctx_store_state(ctx, &ct_state_new, proxy_port, cluster_id);
	return tail_call_internal(ctx, CILIUM_CALL_IPV4_CT_EGRESS, ext_err);
}

/* lb6_ctx_restore_state() restores per packet load balancing state from the
 * previous tail call.
 * tuple->flags does not need to be restored, as it will be reinitialized from
 * the packet.
 */
static __always_inline void
lb6_ctx_restore_state(struct __ctx_buff *ctx, struct ct_state *state,
		      __u16 *proxy_port,  bool clear)
{
	__u32 meta = clear ? ctx_load_and_clear_meta(ctx, CB_CT_STATE) :
				       ctx_load_meta(ctx, CB_CT_STATE);

	if (meta & 1)
		state->loopback = 1;

	state->rev_nat_index = meta >> 16;

	*proxy_port = clear ? (ctx_load_and_clear_meta(ctx, CB_PROXY_MAGIC) >> 16) :
			      (ctx_load_meta(ctx, CB_PROXY_MAGIC) >> 16);
}

/* lb6_ctx_store_state() stores per packet load balancing state to be picked
 * up on the continuation tail call.
 */
static __always_inline void
lb6_ctx_store_state(struct __ctx_buff *ctx, const struct ct_state *state,
		    __u16 proxy_port)
{
	ctx_store_meta(ctx, CB_PROXY_MAGIC, (__u32)proxy_port << 16);
	ctx_store_meta(ctx, CB_CT_STATE, (__u32)state->rev_nat_index << 16 |
		       state->loopback);
}

static __always_inline int __per_packet_lb_svc_xlate_6(void *ctx, struct ipv6hdr *ip6,
						       __s8 *ext_err)
{
	struct nodeport_nat_info *nat_info = AUX(nodeport_nat_info);
	struct ipv6_ct_tuple tuple __align_stack_8 = {};
	struct ct_state ct_state_new = {};
	const struct lb6_service *svc;
	fraginfo_t fraginfo = 0;
	struct lb6_key key = {};
	__u16 proxy_port = 0;
	int l4_off;
	int ret;

	tuple.nexthdr = ip6->nexthdr;
	ret = ipv6_hdrlen_with_fraginfo(ctx, &tuple.nexthdr, &fraginfo);
	if (ret < 0)
		return ret;

	l4_off = ETH_HLEN + ret;

	ret = lb6_extract_tuple(ctx, ip6, fraginfo, l4_off, &tuple);
	if (IS_ERR(ret)) {
		if (ret == DROP_UNSUPP_SERVICE_PROTO || ret == DROP_UNKNOWN_L4)
			goto skip_service_lookup;
		else
			return ret;
	}

	lb6_fill_key(&key, &tuple);

	/*
	 * Check if the destination address is among the address that should
	 * be load balanced. This operation is performed before we go through
	 * the connection tracker to allow storing the reverse nat index in
	 * the CT entry for destination endpoints where we can't encode the
	 * state in the address.
	 */
	svc = lb6_lookup_service(&key, CONFIG(enable_nodeport));

	if (CONFIG(enable_nodeport)) {
		if (!svc) {
			struct ipv6_ct_tuple tmp = tuple;

			/* look up with SCOPE_FORWARD: */
			__ipv6_ct_tuple_reverse(&tmp);

			/* If a CT_EGRESS entry exists, it indicates the connection was
			 * established via the legacy path. Preserve this behavior (skip
			 * wildcard lookup) to maintain consistency for existing flows.
			 * Wildcard lookup is applied only for new connections.
			 */
			if (!ct_has_egress_entry6(get_ct_map6(&tmp), &tmp))
				svc = lb6_lookup_wildcard_service(&key);
		}
	}

	if (svc) {
		const struct lb6_backend *backend;

		ipv6_addr_copy(&nat_info->nat_addr, &tuple.daddr);
		nat_info->nat_port = tuple.sport;

		if (CONFIG(enable_l7_lb)) {
			if (lb6_svc_is_l7_loadbalancer(svc)) {
				proxy_port = (__u16)svc->l7_lb_proxy_port;
				goto skip_service_lookup;
			}
		}

		/* See comment in __per_packet_lb_svc_xlate_4. */
		if (lb6_svc_is_l7_punt_proxy(svc))
			goto skip_service_lookup;

		/* See comment in __per_packet_lb_svc_xlate_4. */
		if (CONFIG(enable_lrp) && CONFIG(socket_lb).enable_full &&
		    unlikely(lb6_svc_is_localredirect(svc)))
			goto skip_service_lookup;

		ret = lb6_local(get_ct_map6(&tuple), ctx, fraginfo,
				l4_off, &key, &tuple, svc, &ct_state_new,
				&backend, NULL, ext_err, NULL);

		if (IS_ERR(ret)) {
			if (ret == DROP_NO_SERVICE) {
				if (!CONFIG(enable_no_service_endpoints_routable))
					return handle_nonroutable_endpoints_v6(svc);
				if (CONFIG(enable_service_no_backend_response)) {
					ctx_store_meta(ctx, CB_SRC_LABEL, SECLABEL_IPV6);
					ret = tail_call_internal(ctx, CILIUM_CALL_IPV6_NO_SERVICE,
								 ext_err);
				}
			}
			return ret;
		}

		if (ipv6_addr_equals(&tuple.saddr, &backend->address)) {
			if (CONFIG(enable_lrp)) {
				__net_cookie netns_cookie = CONFIG(endpoint_netns_cookie);

				if (netns_cookie > 0 && unlikely(lb6_svc_is_localredirect(svc)) &&
				    lrp_v6_skip_xlate_from_ctx_to_svc(netns_cookie, tuple.daddr,
								      tuple.sport))
					goto skip_service_lookup;
			}

			ct_state_new.loopback = 1;
		}

		ret = lb6_dnat_request(ctx, backend, ETH_HLEN, fraginfo,
				       l4_off, &tuple, ct_state_new.loopback);
		if (IS_ERR(ret))
			return ret;
	}

skip_service_lookup:
	/* Store state to be picked up on the continuation tail call. */
	lb6_ctx_store_state(ctx, &ct_state_new, proxy_port);
	return tail_call_internal(ctx, CILIUM_CALL_IPV6_CT_EGRESS, ext_err);
}
