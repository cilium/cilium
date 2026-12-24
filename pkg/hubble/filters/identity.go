// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Hubble

package filters

import (
	"context"
	"slices"

	flowpb "github.com/cilium/cilium/api/v1/flow"
	v1 "github.com/cilium/cilium/pkg/hubble/api/v1"
)

func sourceEndpoint(ev *v1.Event) *flowpb.Endpoint {
	return ev.GetFlow().GetSource()
}

func destinationEndpoint(ev *v1.Event) *flowpb.Endpoint {
	return ev.GetFlow().GetDestination()
}

func filterByIdentity(identities []uint32, getEndpoint func(*v1.Event) *flowpb.Endpoint) FilterFunc {
	return func(ev *v1.Event) bool {
		if endpoint := getEndpoint(ev); endpoint != nil {
			return slices.Contains(identities, endpoint.Identity)
		}
		return false
	}
}

// IdentityFilter implements filtering based on security identity
type IdentityFilter struct{}

// OnBuildFilter builds a security identity filter
func (i *IdentityFilter) OnBuildFilter(ctx context.Context, ff *flowpb.FlowFilter, b *Budget) ([]FilterFunc, error) {
	var fs []FilterFunc

	if identities := ff.GetSourceIdentity(); identities != nil {
		if err := b.Charge(CheapCost(len(identities))); err != nil {
			return nil, err
		}
		fs = append(fs, filterByIdentity(identities, sourceEndpoint))
	}

	if identities := ff.GetDestinationIdentity(); identities != nil {
		if err := b.Charge(CheapCost(len(identities))); err != nil {
			return nil, err
		}
		fs = append(fs, filterByIdentity(identities, destinationEndpoint))
	}

	return fs, nil
}
