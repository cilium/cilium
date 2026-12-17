// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package tables

import (
	"fmt"

	"github.com/cilium/statedb"

	cilium_v2alpha1 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2alpha1"
)

// CoreCiliumEndpoint is a table row wrapping a core cilium endpoint.
//
// It is populated regardless of whether CiliumEndpoint or CiliumEndpointSlices are active.
//
// For more details, see pkg/k8s/factory_functions.go
type CoreCiliumEndpoint struct {
	Namespace string
	*cilium_v2alpha1.CoreCiliumEndpoint
}

func (cce CoreCiliumEndpoint) GetNamespace() string {
	return cce.Namespace
}

func (cce CoreCiliumEndpoint) GetName() string {
	return cce.Name
}

var (
	EndpointNameIndex = newNameIndex[CoreCiliumEndpoint]()
)

func EndpointByName(namespace, name string) statedb.Query[CoreCiliumEndpoint] {
	return EndpointNameIndex.Query(namespace + "/" + name)
}

func (e CoreCiliumEndpoint) TableHeader() []string {
	return []string{
		"Name",
		"Namespace",
		"ID",
		"PodUID",
		"IPv4",
		"IPv6",
	}
}

func (e CoreCiliumEndpoint) TableRow() []string {
	out := make([]string, 6)
	out[0] = e.Namespace
	out[1] = e.Name
	out[2] = fmt.Sprintf("%d", e.IdentityID)
	out[3] = e.PodUID
	if e.Networking != nil && len(e.Networking.Addressing) > 0 {
		out[3] = e.Networking.Addressing[0].IPV4
		out[4] = e.Networking.Addressing[0].IPV6
	}
	return out
}

func NewCiliumEndpointTable(db *statedb.DB) (statedb.RWTable[CoreCiliumEndpoint], error) {
	return statedb.NewTable(
		db,
		"k8s-ciliumendpoint",
		EndpointNameIndex,
	)
}
