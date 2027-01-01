// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package resource

const (
	gatewayClassConfigPriority = 100
	gatewayPriority            = 200
	listenerSetPriority        = 300

	httpRoutePriority        = 1000
	grpcRoutePriority        = 2000
	tlsRoutePriority         = 3000
	tcpRoutePriority         = 4000
	udpRoutePriority         = 5000
	backendTLSPolicyPriority = 6000
	referenceGrantPriority   = 7000

	serviceImportPriority = 50000
	servicePriority       = 51000
	namespacePriority     = 52000
	inferencePoolPriority = 53000
)
