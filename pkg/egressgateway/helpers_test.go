// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package egressgateway

import (
	"context"
	"errors"
	"net/netip"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"

	iputil "github.com/cilium/cilium/pkg/ip"
	v2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	"github.com/cilium/cilium/pkg/k8s/resource"
	slimv1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
	"github.com/cilium/cilium/pkg/policy/api"
	policyTypes "github.com/cilium/cilium/pkg/policy/types"
)

type fakeResource[T runtime.Object] chan resource.Event[T]

func (fr fakeResource[T]) Observe(ctx context.Context, next func(event resource.Event[T]), complete func(error)) {
	complete(errors.New("not implemented"))
}

func (fr fakeResource[T]) Events(ctx context.Context, opts ...resource.EventsOpt) <-chan resource.Event[T] {
	if len(opts) > 1 {
		// Ideally we'd only ignore resource.WithRateLimit here, but that
		// isn't possible.
		panic("more than one option is not supported")
	}
	return fr
}

func (fr fakeResource[T]) Store(context.Context) (resource.Store[T], error) {
	return nil, errors.New("not implemented")
}

type policyGatewayParams struct {
	nodeLabels map[string]string
	iface      string
	egressIP   string
}

type policyParams struct {
	name             string
	endpointLabels   map[string]string
	namespaceLabels  map[string]string
	nodeSelectors    map[string]string
	destinationCIDRs []string
	excludedCIDRs    []string
	policyGwParams   []policyGatewayParams
}

func newCEGP(params *policyParams) (*v2.CiliumEgressGatewayPolicy, *PolicyConfig) {
	// Create destination CIDRs list
	var destinationCIDRs []iputil.Prefix
	parsedDestinationCIDRs := make([]netip.Prefix, 0, len(params.destinationCIDRs))
	for _, destCIDR := range params.destinationCIDRs {
		parsedDestinationCIDR, _ := netip.ParsePrefix(destCIDR)
		parsedDestinationCIDRs = append(parsedDestinationCIDRs, parsedDestinationCIDR)
		destinationCIDRs = append(destinationCIDRs, iputil.PrefixFrom(parsedDestinationCIDR))
	}

	// Create excluded CIDRs list
	excludedCIDRs := []iputil.Prefix{}
	parsedExcludedCIDRs := make([]netip.Prefix, 0, len(params.excludedCIDRs))
	for _, excludedCIDR := range params.excludedCIDRs {
		parsedExcludedCIDR, _ := netip.ParsePrefix(excludedCIDR)
		parsedExcludedCIDRs = append(parsedExcludedCIDRs, parsedExcludedCIDR)
		excludedCIDRs = append(excludedCIDRs, iputil.PrefixFrom(parsedExcludedCIDR))
	}

	policy := &PolicyConfig{
		id: types.NamespacedName{
			Name: params.name,
		},
		dstCIDRs:      parsedDestinationCIDRs,
		excludedCIDRs: parsedExcludedCIDRs,
		endpointSelectors: []*policyTypes.LabelSelector{
			policyTypes.NewLabelSelector(api.EndpointSelector{
				LabelSelector: &slimv1.LabelSelector{
					MatchLabels: params.endpointLabels,
				},
			}),
		},
	}
	for _, gwParams := range params.policyGwParams {
		addr, _ := netip.ParseAddr(gwParams.egressIP)
		pwc := policyGatewayConfig{
			iface:    gwParams.iface,
			egressIP: addr,
		}
		if len(gwParams.nodeLabels) != 0 {
			pwc.nodeSelector = policyTypes.NewLabelSelector(api.EndpointSelector{
				LabelSelector: &slimv1.LabelSelector{
					MatchLabels: gwParams.nodeLabels,
				},
			})
		}
		policy.policyGwConfigs = append(policy.policyGwConfigs, pwc)
	}
	if len(params.nodeSelectors) != 0 {
		policy.nodeSelectors = []*policyTypes.LabelSelector{
			policyTypes.NewLabelSelector(api.EndpointSelector{
				LabelSelector: &slimv1.LabelSelector{
					MatchLabels: params.nodeSelectors,
				},
			}),
		}
	}
	if len(params.endpointLabels) != 0 {
		policy.endpointSelectors = []*policyTypes.LabelSelector{
			policyTypes.NewLabelSelector(api.EndpointSelector{
				LabelSelector: &slimv1.LabelSelector{
					MatchLabels: params.endpointLabels,
				},
			}),
		}
	}

	cegp := &v2.CiliumEgressGatewayPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name: params.name,
		},
		Spec: v2.CiliumEgressGatewayPolicySpec{
			DestinationCIDRs: destinationCIDRs,
			ExcludedCIDRs:    excludedCIDRs,
			EgressGateway: &v2.EgressGateway{
				NodeSelector: &slimv1.LabelSelector{
					MatchLabels: params.policyGwParams[0].nodeLabels,
				},
				Interface: params.policyGwParams[0].iface,
				EgressIP:  params.policyGwParams[0].egressIP,
			},
		},
	}

	if len(params.namespaceLabels) != 0 {
		cegp.Spec.Selectors = []v2.EgressRule{
			{
				NamespaceSelector: &slimv1.LabelSelector{
					MatchLabels: params.namespaceLabels,
				},
			},
		}
	} else {
		cegp.Spec.Selectors = []v2.EgressRule{
			{
				PodSelector: &slimv1.LabelSelector{
					MatchLabels: params.endpointLabels,
				},
			},
		}
	}

	// Only populate the list if there is more than one gateway.
	if len(params.policyGwParams) > 1 {
		// EgressGateways contains all the gateways.
		for _, gwParams := range params.policyGwParams {
			gateway := v2.EgressGateway{
				NodeSelector: &slimv1.LabelSelector{
					MatchLabels: gwParams.nodeLabels,
				},
				Interface: gwParams.iface,
				EgressIP:  gwParams.egressIP,
			}
			cegp.Spec.EgressGateways = append(cegp.Spec.EgressGateways, gateway)
		}
	}

	if len(params.nodeSelectors) != 0 {
		cegp.Spec.Selectors[0].NodeSelector = &slimv1.LabelSelector{
			MatchLabels: params.nodeSelectors,
		}
	}

	return cegp, policy
}
