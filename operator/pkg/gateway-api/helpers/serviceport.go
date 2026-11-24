// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package helpers

import corev1 "k8s.io/api/core/v1"

// MatchServicePort returns a copy of the first ServicePort matching the
// requested number and protocol, or nil if none matches. An empty ServicePort
// protocol matches any requested protocol.
func MatchServicePort(ports []corev1.ServicePort, want uint16, proto corev1.Protocol) *corev1.ServicePort {
	for i := range ports {
		p := ports[i]
		if uint16(p.Port) != want {
			continue
		}
		if p.Protocol != "" && p.Protocol != proto {
			continue
		}
		return &p
	}
	return nil
}
