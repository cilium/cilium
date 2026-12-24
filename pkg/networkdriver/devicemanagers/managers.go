// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package devicemanagers

import (
	"log/slog"

	"github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2alpha1"
	"github.com/cilium/cilium/pkg/networkdriver/dummy"
	"github.com/cilium/cilium/pkg/networkdriver/eswitch"
	"github.com/cilium/cilium/pkg/networkdriver/rxqueue"
	"github.com/cilium/cilium/pkg/networkdriver/sriov"
	"github.com/cilium/cilium/pkg/networkdriver/types"
)

func InitManagers(logger *slog.Logger, managerConfigs *v2alpha1.CiliumNetworkDriverDeviceManagerConfig) (map[types.DeviceManagerType]types.DeviceManager, error) {
	result := make(map[types.DeviceManagerType]types.DeviceManager)

	if managerConfigs == nil {
		return nil, nil
	}

	if managerConfigs.Dummy != nil && managerConfigs.Dummy.Enabled {
		dummyMgr, err := dummy.NewManager(logger, managerConfigs.Dummy)
		if err != nil {
			return nil, err
		}

		result[types.DeviceManagerTypeDummy] = dummyMgr
	}
	if managerConfigs.SRIOV != nil && managerConfigs.SRIOV.Enabled {
		sriovMgr, err := sriov.NewManager(logger, managerConfigs.SRIOV)
		if err != nil {
			return nil, err
		}

		result[types.DeviceManagerTypeSRIOV] = sriovMgr
	}

	if managerConfigs.EswitchSRIOV != nil && managerConfigs.EswitchSRIOV.Enabled {
		eswitchMgr, err := eswitch.NewManager(logger, managerConfigs.EswitchSRIOV)
		if err != nil {
			return nil, err
		}

		result[types.DeviceManagerTypeEswitchSRIOV] = eswitchMgr
	}

	if managerConfigs.RXQueue != nil && managerConfigs.RXQueue.Enabled {
		rxQueueMgr, err := rxqueue.NewManager(logger, managerConfigs.RXQueue)
		if err != nil {
			return nil, err
		}

		result[types.DeviceManagerTypeRXQueue] = rxQueueMgr
	}

	return result, nil
}
