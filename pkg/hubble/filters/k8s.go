// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Hubble

package filters

import (
	"context"
	"fmt"
	"slices"
	"strings"

	flowpb "github.com/cilium/cilium/api/v1/flow"
	v1 "github.com/cilium/cilium/pkg/hubble/api/v1"
	"github.com/cilium/cilium/pkg/hubble/k8s"
)

func sourcePod(ev *v1.Event) (ns, pod string) {
	ep := ev.GetFlow().GetSource()
	return ep.GetNamespace(), ep.GetPodName()
}

func destinationPod(ev *v1.Event) (ns, pod string) {
	ep := ev.GetFlow().GetDestination()
	return ep.GetNamespace(), ep.GetPodName()
}

func sourceService(ev *v1.Event) (ns, svc string) {
	s := ev.GetFlow().GetSourceService()
	return s.GetNamespace(), s.GetName()
}

func destinationService(ev *v1.Event) (ns, svc string) {
	s := ev.GetFlow().GetDestinationService()
	return s.GetNamespace(), s.GetName()
}

func filterByNamespacedName(names []string, getName func(*v1.Event) (ns, name string)) (FilterFunc, error) {
	type nameFilter struct{ ns, prefix string }
	nameFilters := make([]nameFilter, 0, len(names))
	for _, name := range names {
		if name == "" {
			return nil, fmt.Errorf("invalid filter, name must not be empty")
		}
		ns, prefix := k8s.ParseNamespaceName(name)
		nameFilters = append(nameFilters, nameFilter{ns, prefix})
	}

	return func(ev *v1.Event) bool {
		eventNs, eventName := getName(ev)
		if eventNs == "" && eventName == "" {
			return false
		}

		return slices.ContainsFunc(nameFilters, func(f nameFilter) bool {
			return (f.prefix == "" || strings.HasPrefix(eventName, f.prefix)) && (f.ns == "" || f.ns == eventNs)
		})
	}, nil
}

// PodFilter implements filtering based on Kubernetes pod names
type PodFilter struct{}

// OnBuildFilter builds a Kubernetes pod name filter
func (p *PodFilter) OnBuildFilter(ctx context.Context, ff *flowpb.FlowFilter, b *Budget) ([]FilterFunc, error) {
	var fs []FilterFunc

	if pods := ff.GetSourcePod(); pods != nil {
		if err := b.Charge(CheapCost(len(pods))); err != nil {
			return nil, err
		}
		pf, err := filterByNamespacedName(pods, sourcePod)
		if err != nil {
			return nil, err
		}
		fs = append(fs, pf)
	}

	if pods := ff.GetDestinationPod(); pods != nil {
		if err := b.Charge(CheapCost(len(pods))); err != nil {
			return nil, err
		}
		pf, err := filterByNamespacedName(pods, destinationPod)
		if err != nil {
			return nil, err
		}
		fs = append(fs, pf)
	}

	return fs, nil
}

// ServiceFilter implements filtering based on Kubernetes service names
type ServiceFilter struct{}

// OnBuildFilter builds a Kubernetes service name filter
func (s *ServiceFilter) OnBuildFilter(ctx context.Context, ff *flowpb.FlowFilter, b *Budget) ([]FilterFunc, error) {
	var fs []FilterFunc

	if services := ff.GetSourceService(); services != nil {
		if err := b.Charge(CheapCost(len(services))); err != nil {
			return nil, err
		}
		ssf, err := filterByNamespacedName(services, sourceService)
		if err != nil {
			return nil, fmt.Errorf("invalid source service filter: %w", err)
		}
		fs = append(fs, ssf)
	}

	if services := ff.GetDestinationService(); services != nil {
		if err := b.Charge(CheapCost(len(services))); err != nil {
			return nil, err
		}
		dsf, err := filterByNamespacedName(services, destinationService)
		if err != nil {
			return nil, fmt.Errorf("invalid destination service filter: %w", err)
		}
		fs = append(fs, dsf)
	}

	return fs, nil
}
