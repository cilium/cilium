// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package tests

import (
	"encoding/json"
	"fmt"
	"net/netip"

	"github.com/cilium/cilium/cilium-cli/connectivity/check"
	"github.com/cilium/cilium/pkg/ip"
)

// extractClientIPFromResponse extracts the client IP from the response of the echo-external service.
func extractClientIPFromResponse(res string) (netip.Addr, error) {
	var clientIP struct {
		ClientIP string `json:"client-ip"`
	}

	if err := json.Unmarshal([]byte(res), &clientIP); err != nil {
		return netip.Addr{}, fmt.Errorf("decode response: %w", err)
	}

	ip, err := netip.ParseAddr(clientIP.ClientIP)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("parse client IP %q: %w", clientIP.ClientIP, err)
	}

	return ip.Unmap(), nil
}

// getClientIP returns the client IP from the output of the last command run by a. It returns false
// if a has already failed, or after failing a if the output has no valid client IP.
func getClientIP(a *check.Action) (netip.Addr, bool) {
	// ExecInPod has already recorded a useful command failure. Avoid turning its
	// empty or partial output into additional, misleading client-IP failures.
	if a.Failed() {
		return netip.Addr{}, false
	}

	clientIP, err := extractClientIPFromResponse(a.CmdOutput())
	if err != nil {
		a.Failf("Cannot extract client IP from response %q: %s", a.CmdOutput(), err)
		return netip.Addr{}, false
	}

	return clientIP, true
}

func validateClientIP(a *check.Action, expectedIP netip.Addr) {
	clientIP, ok := getClientIP(a)
	if !ok {
		return
	}

	if ip.CompareUnmap(clientIP, expectedIP) != 0 {
		a.Failf(
			"Request reached external echo service with wrong source IP: expected: %s, actual %s",
			expectedIP.String(), clientIP.String(),
		)
	}
}
