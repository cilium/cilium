// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package qosmap

import (
	"encoding"
	"strconv"

	"github.com/cilium/statedb"
	"github.com/cilium/statedb/index"
	"github.com/cilium/statedb/reconciler"

	"github.com/cilium/cilium/pkg/bpf"
)

const TableName = "qos-endpoints"

// Endpoint is the QoS marking of one local endpoint. It is stored in
// Table[Endpoint] and reconciled to the cilium_qos_ep BPF map.
type Endpoint struct {
	EndpointID uint16

	// DSCP is the codepoint to mark the endpoint's egress traffic with.
	DSCP uint8

	// Status is the BPF map reconciliation status of the entry.
	Status reconciler.Status
}

// NewEndpoint returns a pending entry marking the egress traffic of an
// endpoint with a DSCP codepoint.
func NewEndpoint(endpointID uint16, dscp uint8) Endpoint {
	return Endpoint{
		EndpointID: endpointID,
		DSCP:       dscp,
		Status:     reconciler.StatusPending(),
	}
}

var (
	endpointIDIndex = statedb.Index[Endpoint, uint16]{
		Name: "endpoint-id",
		FromObject: func(e Endpoint) index.KeySet {
			return index.NewKeySet(index.Uint16(e.EndpointID))
		},
		FromKey: index.Uint16,
		FromString: func(key string) (index.Key, error) {
			id, err := strconv.ParseUint(key, 10, 16)
			if err != nil {
				return index.Key{}, err
			}
			return index.Uint16(uint16(id)), nil
		},
		Unique: true,
	}

	// EndpointByID queries the table by endpoint ID.
	EndpointByID = endpointIDIndex.Query
)

func NewTable(db *statedb.DB) (statedb.RWTable[Endpoint], error) {
	return statedb.NewTable(
		db,
		TableName,
		endpointIDIndex,
	)
}

func (e Endpoint) BinaryKey() encoding.BinaryMarshaler {
	k := QoSEPKey{EndpointID: uint32(e.EndpointID)}
	return bpf.StructBinaryMarshaler{Target: &k}
}

func (e Endpoint) BinaryValue() encoding.BinaryMarshaler {
	v := QoSEPInfo{DSCP: e.DSCP, Flags: FlagDSCP}
	return bpf.StructBinaryMarshaler{Target: &v}
}

func (e Endpoint) TableHeader() []string {
	return []string{"EndpointID", "DSCP", "Status"}
}

func (e Endpoint) TableRow() []string {
	return []string{
		strconv.FormatUint(uint64(e.EndpointID), 10),
		strconv.FormatUint(uint64(e.DSCP), 10),
		e.Status.String(),
	}
}
