// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package metadata

import (
	"errors"
	"strings"
	"testing"

	"github.com/cilium/hive/hivetest"
	"github.com/cilium/statedb"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/util/validation"

	"github.com/cilium/cilium/daemon/k8s"
	"github.com/cilium/cilium/pkg/annotation"
	"github.com/cilium/cilium/pkg/ipam"
	slim_core_v1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/api/core/v1"
	slim_meta_v1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
)

func TestManager_GetIPPoolForPod(t *testing.T) {
	db := statedb.New()
	pods, err := k8s.NewPodTable(db)
	require.NoError(t, err, "NewPodTable")
	namespaces, err := k8s.NewNamespaceTable(db)
	require.NoError(t, err, "NewNamespaceTable")
	m := &manager{
		logger:     hivetest.Logger(t),
		db:         db,
		namespaces: namespaces,
		pods:       pods,
	}

	txn := db.WriteTxn(pods, namespaces)
	newPod := func(namespace, name string, annotations map[string]string) k8s.LocalPod {
		return k8s.LocalPod{Pod: &slim_core_v1.Pod{
			ObjectMeta: slim_meta_v1.ObjectMeta{
				Namespace:   namespace,
				Name:        name,
				Annotations: annotations,
			},
		}}
	}
	pods.Insert(txn, newPod("default", "client", nil))
	pods.Insert(txn, newPod("default", "custom-workload",
		map[string]string{
			annotation.IPAMPoolKey: "custom-pool",
		}))
	pods.Insert(txn, newPod("default", "custom-workload2",
		map[string]string{
			annotation.IPAMIPv4PoolKey: "ipv4-pool",
		}))
	pods.Insert(txn, newPod("default", "custom-workload3",
		map[string]string{
			annotation.IPAMIPv4PoolKey: "ipv4-pool",
			annotation.IPAMPoolKey:     "custom-pool",
		}))
	pods.Insert(txn, newPod("default", "custom-workload4",
		map[string]string{
			annotation.IPAMIPv4PoolKey: "ipv4-pool",
			annotation.IPAMIPv6PoolKey: "ipv6-pool",
		}))
	pods.Insert(txn, newPod("default", "custom-workload5",
		map[string]string{
			annotation.IPAMIPv4PoolKey: "ipv4-pool",
			annotation.IPAMIPv6PoolKey: "ipv6-pool",
			annotation.IPAMPoolKey:     "custom-pool",
		}))

	pods.Insert(txn, newPod("special", "server", nil))
	pods.Insert(txn, newPod("special", "server2",
		map[string]string{
			annotation.IPAMPoolKey: "pod-pool",
		}))
	pods.Insert(txn, newPod("missing-ns", "pod", nil))

	namespaces.Insert(
		txn,
		k8s.Namespace{
			Name: "default",
		})
	namespaces.Insert(
		txn,
		k8s.Namespace{
			Name: "special",
			Annotations: map[string]string{
				annotation.IPAMPoolKey: "namespace-pool",
			},
		})

	txn.Commit()

	tests := []struct {
		name     string
		owner    string
		ipfamily ipam.Family
		wantPool string
		wantErr  error
	}{
		{
			name:     "no annotations",
			owner:    "default/client",
			ipfamily: ipam.IPv4,
			wantPool: ipam.PoolDefault().String(),
		},
		{
			name:     "not a pod name",
			owner:    "router",
			ipfamily: ipam.IPv4,
			wantPool: ipam.PoolDefault().String(),
		},
		{
			name:     "also not a pod name (due to underline)",
			owner:    "default/xwing_net2",
			ipfamily: ipam.IPv4,
			wantPool: ipam.PoolDefault().String(),
		},
		{
			name:     "pod annotation",
			owner:    "default/custom-workload",
			ipfamily: ipam.IPv4,
			wantPool: "custom-pool",
		},
		{
			name:     "pod annotation only ipv4 pool request ipv4",
			owner:    "default/custom-workload2",
			ipfamily: ipam.IPv4,
			wantPool: "ipv4-pool",
		},
		{
			name:     "pod annotation only ipv4 pool request ipv6",
			owner:    "default/custom-workload2",
			ipfamily: ipam.IPv6,
			wantPool: ipam.PoolDefault().String(),
		},
		{
			name:     "pod annotation ipv4 and custom pool request ipv4",
			owner:    "default/custom-workload3",
			ipfamily: ipam.IPv4,
			wantPool: "ipv4-pool",
		},
		{
			name:     "pod annotation ipv4 and custom pool request ipv6",
			owner:    "default/custom-workload3",
			ipfamily: ipam.IPv6,
			wantPool: "custom-pool",
		},
		{
			name:     "pod annotation ipv4 and ipv6 pool request ipv4",
			owner:    "default/custom-workload4",
			ipfamily: ipam.IPv4,
			wantPool: "ipv4-pool",
		},
		{
			name:     "pod annotation ipv4 and ipv6 pool request ipv6",
			owner:    "default/custom-workload4",
			ipfamily: ipam.IPv6,
			wantPool: "ipv6-pool",
		},
		{
			name:     "pod annotation ipv4, ipv6 and custom pool request ipv4",
			owner:    "default/custom-workload3",
			ipfamily: ipam.IPv4,
			wantPool: "ipv4-pool",
		},
		{
			name:     "pod annotation ipv4, ipv6 and custom pool request ipv6",
			owner:    "default/custom-workload5",
			ipfamily: ipam.IPv6,
			wantPool: "ipv6-pool",
		},
		{
			name:     "missing pod",
			owner:    "does-not/exist",
			ipfamily: ipam.IPv4,
			wantErr:  &ResourceNotFound{Resource: "Pod"},
		},
		{
			name:     "missing namespace",
			owner:    "missing-ns/pod",
			ipfamily: ipam.IPv4,
			wantErr:  &ResourceNotFound{Resource: "Namespace"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotPool, err := m.GetIPPoolForPod(tt.owner, tt.ipfamily)
			if !errors.Is(err, tt.wantErr) {
				t.Errorf("GetIPPoolForPod() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if gotPool != tt.wantPool {
				t.Errorf("GetIPPoolForPod() gotPool = %v, want %v", gotPool, tt.wantPool)
			}
		})
	}

	txn = db.WriteTxn(pods, namespaces)

	pods.Insert(txn, newPod("default", "uppercase", map[string]string{
		annotation.IPAMPoolKey: "Test-pool",
	}))
	pods.Insert(txn, newPod("default", "underscore", map[string]string{
		annotation.IPAMPoolKey: "test_pool",
	}))
	pods.Insert(txn, newPod("default", "slash", map[string]string{
		annotation.IPAMPoolKey: "test/pool",
	}))
	pods.Insert(txn, newPod("default", "space", map[string]string{
		annotation.IPAMPoolKey: "test pool",
	}))
	pods.Insert(txn, newPod("default", "non-ascii", map[string]string{
		annotation.IPAMPoolKey: "p\u00f6\u00f6l",
	}))

	pods.Insert(txn, newPod("default", "leading-hyphen", map[string]string{
		annotation.IPAMPoolKey: "-testpool",
	}))
	pods.Insert(txn, newPod("default", "trailing-hyphen", map[string]string{
		annotation.IPAMPoolKey: "testpool-",
	}))

	pods.Insert(txn, newPod("default", "too-long",
		map[string]string{
			annotation.IPAMPoolKey: strings.Repeat("a", validation.DNS1123SubdomainMaxLength+1),
		}))

	namespaces.Insert(
		txn,
		k8s.Namespace{
			Name: "uppercase",
			Annotations: map[string]string{
				annotation.IPAMPoolKey: "Test-pool",
			},
		})
	namespaces.Insert(
		txn,
		k8s.Namespace{
			Name: "underscore",
			Annotations: map[string]string{
				annotation.IPAMPoolKey: "test_pool",
			},
		})
	namespaces.Insert(
		txn,
		k8s.Namespace{
			Name: "slash",
			Annotations: map[string]string{
				annotation.IPAMPoolKey: "test/pool",
			},
		})
	namespaces.Insert(
		txn,
		k8s.Namespace{
			Name: "space",
			Annotations: map[string]string{
				annotation.IPAMPoolKey: "test pool",
			},
		})
	namespaces.Insert(
		txn,
		k8s.Namespace{
			Name: "non-ascii",
			Annotations: map[string]string{
				annotation.IPAMPoolKey: "p\u00f6\u00f6l",
			},
		})
	namespaces.Insert(
		txn,
		k8s.Namespace{
			Name: "leading-hyphen",
			Annotations: map[string]string{
				annotation.IPAMPoolKey: "-testpool",
			},
		})
	namespaces.Insert(
		txn,
		k8s.Namespace{
			Name: "trailing-hyphen",
			Annotations: map[string]string{
				annotation.IPAMPoolKey: "testpool-",
			},
		})
	namespaces.Insert(
		txn,
		k8s.Namespace{
			Name: "too-long",
			Annotations: map[string]string{
				annotation.IPAMPoolKey: strings.Repeat("a", validation.DNS1123SubdomainMaxLength+1),
			},
		})
	for _, namespace := range []string{
		"too-long",
		"uppercase",
		"underscore",
		"slash",
		"space",
		"non-ascii",
		"leading-hyphen",
		"trailing-hyphen",
	} {
		pods.Insert(txn, newPod(namespace, "workload", nil))
	}

	txn.Commit()

	validationTests := []struct {
		name  string
		owner string
	}{
		{
			name:  "pod annotation uppercase",
			owner: "default/uppercase",
		},
		{
			name:  "pod annotation underscore",
			owner: "default/underscore",
		},
		{
			name:  "pod annotation slash",
			owner: "default/slash",
		},
		{
			name:  "pod annotation space",
			owner: "default/space",
		},
		{
			name:  "pod annotation non-ASCII",
			owner: "default/non-ascii",
		},
		{
			name:  "pod annotation leading hyphen",
			owner: "default/leading-hyphen",
		},
		{
			name:  "pod annotation trailing hyphen",
			owner: "default/trailing-hyphen",
		},
		{
			name:  "pod annotation too long",
			owner: "default/too-long",
		},
		{
			name:  "namespace annotation uppercase",
			owner: "uppercase/workload",
		},
		{
			name:  "namespace annotation underscore",
			owner: "underscore/workload",
		},
		{
			name:  "namespace annotation slash",
			owner: "slash/workload",
		},
		{
			name:  "namespace annotation space",
			owner: "space/workload",
		},
		{
			name:  "namespace annotation non-ASCII",
			owner: "non-ascii/workload",
		},
		{
			name:  "namespace annotation leading hyphen",
			owner: "leading-hyphen/workload",
		},
		{
			name:  "namespace annotation trailing hyphen",
			owner: "trailing-hyphen/workload",
		},
		{
			name:  "namespace annotation too long",
			owner: "too-long/workload",
		},
	}

	for _, tt := range validationTests {
		t.Run(tt.name, func(t *testing.T) {
			for _, family := range []ipam.Family{ipam.IPv4, ipam.IPv6} {
				if _, err := m.GetIPPoolForPod(tt.owner, family); err == nil {
					t.Errorf("GetIPPoolForPod() error = nil but expected an error for family %v", family)
				}
			}
		})
	}
}

func TestDefaultManager_DefaultPool(t *testing.T) {
	defaultPoolManager := defaultIPPoolManager{}

	ipv4Pool, err := defaultPoolManager.GetIPPoolForPod("", ipam.IPv4)
	require.NoError(t, err)
	require.Equal(t, ipam.PoolDefault(), ipam.Pool(ipv4Pool))

	ipv6Pool, err := defaultPoolManager.GetIPPoolForPod("", ipam.IPv6)
	require.NoError(t, err)
	require.Equal(t, ipam.PoolDefault(), ipam.Pool(ipv6Pool))
}
