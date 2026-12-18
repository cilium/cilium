// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package helpers

import (
	"testing"

	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
)

func TestMatchServicePort(t *testing.T) {
	ports := []corev1.ServicePort{
		{Name: "http", Protocol: corev1.ProtocolTCP, Port: 80},
		{Name: "dns", Protocol: corev1.ProtocolUDP, Port: 53},
		{Name: "noproto", Port: 8080},
	}

	tests := []struct {
		name  string
		want  uint16
		proto corev1.Protocol
		found bool
	}{
		{name: "matches port and proto", want: 80, proto: corev1.ProtocolTCP, found: true},
		{name: "matches udp", want: 53, proto: corev1.ProtocolUDP, found: true},
		{name: "proto mismatch", want: 80, proto: corev1.ProtocolUDP, found: false},
		{name: "empty service proto matches any", want: 8080, proto: corev1.ProtocolTCP, found: true},
		{name: "no such port", want: 9999, proto: corev1.ProtocolTCP, found: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := MatchServicePort(ports, tt.want, tt.proto)
			if tt.found {
				require.NotNil(t, got)
				require.Equal(t, int32(tt.want), got.Port)
			} else {
				require.Nil(t, got)
			}
		})
	}
}
