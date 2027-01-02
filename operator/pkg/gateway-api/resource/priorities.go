// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package resource

const (
	priorityGatewayClassConfig = 100
	priorityGateway            = 200
	priorityListenerSet        = 300

	priorityHTTPRoute        = 1000
	priorityGRPCRoute        = 2000
	priorityTLSRoute         = 3000
	priorityTCPRoute         = 4000
	priorityUDPRoute         = 5000
	priorityBackendTLSPolicy = 6000
	priorityReferenceGrant   = 7000

	priorityServiceImport = 50000
	priorityService       = 51000
	priorityNamespace     = 52000
	priorityInferencePool = 53000
)
