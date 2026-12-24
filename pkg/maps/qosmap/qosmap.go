// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package qosmap

import (
	"fmt"
	"log/slog"

	"github.com/cilium/cilium/pkg/bpf"
	"github.com/cilium/cilium/pkg/maps/lxcmap"
)

const (
	MapName = "cilium_qos_ep"
	// Markings are per endpoint, so the map has the size of the endpoint map.
	MapSize = lxcmap.MaxEntries
)

// FlagDSCP marks a QoSEPInfo whose DSCP field is set.
const FlagDSCP uint8 = 1 << 0

type QoSEPKey struct {
	EndpointID uint32 `align:"ep_id"`
}

func (k *QoSEPKey) String() string { return fmt.Sprintf("%d", k.EndpointID) }

func (k *QoSEPKey) New() bpf.MapKey { return &QoSEPKey{} }

type QoSEPInfo struct {
	DSCP  uint8    `align:"dscp"`
	Flags uint8    `align:"flags"`
	Pad   [6]uint8 `align:"pad"`
}

func (v *QoSEPInfo) String() string {
	return fmt.Sprintf("dscp=%d flags=%#x", v.DSCP, v.Flags)
}

func (v *QoSEPInfo) New() bpf.MapValue { return &QoSEPInfo{} }

type qosMap struct {
	m *bpf.Map
}

func (qm *qosMap) IsOpen() bool {
	return qm.m.IsOpen()
}

func (qm *qosMap) PressureMetricName() string {
	return bpf.NonPrefixedMapName(MapName)
}

func (qm *qosMap) MaxEntries() uint32 {
	return qm.m.MaxEntries()
}

// OpenMap opens an already initialized cilium_qos_ep map. Direct use of this
// outside of this package is solely for cilium-dbg.
func OpenMap(logger *slog.Logger) (*bpf.Map, error) {
	return bpf.OpenMap(bpf.MapPath(logger, MapName), &QoSEPKey{}, &QoSEPInfo{})
}
