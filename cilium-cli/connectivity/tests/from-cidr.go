// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package tests

import (
	"context"
	"net"
	"strconv"

	"github.com/cilium/cilium/cilium-cli/connectivity/check"
	"github.com/cilium/cilium/cilium-cli/utils/features"
)

// FromCIDRToPodOption configures the FromCIDRToPod scenario.
type FromCIDRToPodOption func(*fromCIDRToPod)

// FromCIDRToPodWithRetry sets the retry conditions for FromCIDRToPod.
func FromCIDRToPodWithRetry(opts ...RetryOption) FromCIDRToPodOption {
	return func(s *fromCIDRToPod) {
		for _, opt := range opts {
			opt(&s.retry)
		}
	}
}

// FromCIDRToPod sends HTTP requests from a node without Cilium to the
// echo pods within the cluster.
func FromCIDRToPod(opts ...FromCIDRToPodOption) check.Scenario {
	scenario := &fromCIDRToPod{ScenarioBase: check.NewScenarioBase()}
	for _, opt := range opts {
		opt(scenario)
	}
	return scenario
}

// fromCIDRToPod implements a Scenario.
type fromCIDRToPod struct {
	check.ScenarioBase

	retry retryCondition
}

func (f *fromCIDRToPod) Name() string {
	return "from-cidr-to-pod"
}

func (f *fromCIDRToPod) Run(ctx context.Context, t *check.Test) {
	clientPod := t.Context().HostNetNSPodsByNode()[t.NodesWithoutCilium()[0]]
	i := 0

	for _, pod := range t.Context().EchoPods() {
		t.ForEachIPFamily(func(ipFam features.IPFamily) {
			ep := check.HTTPEndpoint(
				"http-endpoint",
				// scheme://[ip:port]/path
				pod.Scheme()+"://"+net.JoinHostPort(pod.Address(ipFam), strconv.FormatUint(uint64(pod.Port()), 10))+pod.Path(),
			)

			t.NewAction(f, "host-netns-to-pod", &clientPod, pod, ipFam).Run(func(a *check.Action) {
				opts := f.retry.CurlOptions(ep, ipFam, clientPod, t.Context().Params(), a.ExpectingSuccess())
				a.ExecInPod(ctx, a.CurlCommand(ep, opts...))
			})
			i++
		})
	}
}
