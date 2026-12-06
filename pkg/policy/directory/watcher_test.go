// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package directory

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/require"

	ipcacheTypes "github.com/cilium/cilium/pkg/ipcache/types"
	cilium_v2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	"github.com/cilium/cilium/pkg/lock"
	"github.com/cilium/cilium/pkg/logging"
	policytypes "github.com/cilium/cilium/pkg/policy/types"
)

var policy1 = `
apiVersion: cilium.io/v2
kind: CiliumClusterwideNetworkPolicy
metadata:
  name: deny-egress-to-ip
spec:
  endpointSelector: {}
  egressDeny:
    - toCIDR:
        - "11.1.0.4/32"
  enableDefaultDeny:
    egress: false
`

var policy2 = `
apiVersion: cilium.io/v2
kind: CiliumClusterwideNetworkPolicy
metadata:
  name: deny-egress-to-ip
spec:
  endpointSelector: {}
  egressDeny:
    - toCIDR:
        - "10.0.0.5/32"
  enableDefaultDeny:
    egress: false
`

var invalidPolicy = `
apiVersion: cilium.io/v2
kind: CiliumClusterwideNetworkPolicy
metadata:
  name: deny-egress-to-ip
spec:
  endpointSelector:{}
  - 
  egressDeny:
    - toCIDR:
        - "68.63.129.16/32"
  enableDefaultDeny:
    egress: false
`

type policyMananger struct {
}

func newPolicyManager() *policyMananger {
	return &policyMananger{}
}

func (p *policyMananger) UpdatePolicy(u *policytypes.PolicyUpdate) {
	if u.DoneChan != nil {
		u.DoneChan <- 42
	}
}

func TestTranslateToCNPObject(t *testing.T) {
	policyMgr := newPolicyManager()
	p, err := newPolicyWatcher(PolicyWatcherParams{Logger: hivetest.Logger(t), Importer: policyMgr}, defaultConfig)
	require.NoError(t, err)

	// valid yaml to cnp object
	data := []byte(policy1)
	cnpObj, err := p.translateToCNPObject(data)
	require.NoError(t, err, "Expected no error but got:%v", err)
	require.NotNil(t, cnpObj, "Expected cnp object to be non nil")

	// invalid yaml to throw error
	data = []byte(invalidPolicy)
	cnpObj, err = p.translateToCNPObject(data)
	require.Error(t, err, "Expected error but its nil")
	require.Nil(t, cnpObj, "Expected cnp object to be nil but its non nil")
}

func TestTranslateToCNPObjectSchemaValidation(t *testing.T) {
	tests := []struct {
		name        string
		spec        string
		errContains string
	}{
		{
			name: "valid spec",
			spec: `spec:
  endpointSelector: {}
  ingress:
  - {}
`,
		},
		{
			name: "valid specs",
			spec: `specs:
- endpointSelector: {}
  egress:
  - toEntities:
    - world
`,
		},
		{
			name: "missing selector",
			spec: `spec:
  ingress:
  - {}
`,
			errContains: "spec.endpointSelector",
		},
		{
			name: "invalid protocol",
			spec: `spec:
  endpointSelector: {}
  egress:
  - toPorts:
    - ports:
      - port: "80"
        protocol: INVALID
`,
			errContains: "spec.egress[0].toPorts[0].ports[0].protocol",
		},
		{
			name: "numeric port",
			spec: `spec:
  endpointSelector: {}
  egress:
  - toPorts:
    - ports:
      - port: 80
`,
			errContains: "spec.egress[0].toPorts[0].ports[0].port",
		},
		{
			name: "unknown field",
			spec: `spec:
  endpointSelector: {}
  ingress:
  - fromEndponts:
    - matchLabels:
        app: test
`,
			errContains: "fromEndponts",
		},
		{
			name: "invalid specs",
			spec: `specs:
- endpointSelector:
    matchExpressions:
    - operator: Exists
  ingress:
  - {}
`,
			errContains: "specs[0].endpointSelector.matchExpressions[0].key",
		},
		{
			name:        "null rule",
			spec:        "specs:\n- null\n",
			errContains: "specs[0]",
		},
	}

	for _, kind := range []string{cilium_v2.CNPKindDefinition, cilium_v2.CCNPKindDefinition} {
		t.Run(kind, func(t *testing.T) {
			p, err := newPolicyWatcher(PolicyWatcherParams{Logger: hivetest.Logger(t)}, defaultConfig)
			require.NoError(t, err)
			for _, tt := range tests {
				t.Run(tt.name, func(t *testing.T) {
					metadata := "metadata:\n  name: test-policy\n"
					if kind == cilium_v2.CNPKindDefinition {
						metadata += "  namespace: default\n"
					}
					data := fmt.Sprintf("apiVersion: cilium.io/v2\nkind: %s\n%s%s", kind, metadata, tt.spec)
					cnp, err := p.translateToCNPObject([]byte(data))
					if tt.errContains != "" {
						require.ErrorContains(t, err, tt.errContains)
						require.Nil(t, cnp)
					} else {
						require.NoError(t, err)
						require.NotNil(t, cnp)
						require.Equal(t, kind, cnp.Kind)
					}
				})
			}
		})
	}
}

func TestTranslateToCNPObjectTypeMeta(t *testing.T) {
	p, err := newPolicyWatcher(PolicyWatcherParams{Logger: hivetest.Logger(t)}, defaultConfig)
	require.NoError(t, err)
	for _, tt := range []struct {
		name        string
		data        string
		errContains string
	}{
		{
			name:        "unknown kind",
			data:        strings.Replace(policy1, cilium_v2.CCNPKindDefinition, "NetworkPolicy", 1),
			errContains: "NetworkPolicy",
		},
		{
			name:        "missing kind",
			data:        strings.Replace(policy1, "kind: "+cilium_v2.CCNPKindDefinition+"\n", "", 1),
			errContains: "Kind",
		},
		{
			name:        "unsupported version",
			data:        strings.Replace(policy1, "cilium.io/v2", "cilium.io/v1", 1),
			errContains: "cilium.io/v1",
		},
		{
			name:        "namespaced policy without namespace",
			data:        strings.Replace(policy1, cilium_v2.CCNPKindDefinition, cilium_v2.CNPKindDefinition, 1),
			errContains: "must have a namespace",
		},
		{
			name:        "clusterwide policy with namespace",
			data:        strings.Replace(policy1, "metadata:\n", "metadata:\n  namespace: default\n", 1),
			errContains: "must not have a namespace",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cnp, err := p.translateToCNPObject([]byte(tt.data))
			require.ErrorContains(t, err, tt.errContains)
			require.Nil(t, cnp)
		})
	}
}

func TestAddToPolicyEngine(t *testing.T) {
	policyMgr := newPolicyManager()

	p, err := newPolicyWatcher(PolicyWatcherParams{Logger: hivetest.Logger(t), Importer: policyMgr}, defaultConfig)
	require.NoError(t, err)

	// validate addToPolicyEngine returns no error and updates map entry
	data := []byte(policy1)
	cnp, err := p.translateToCNPObject(data)
	require.NoError(t, err)
	err = p.addToPolicyEngine(cnp, "test.yaml")
	require.NoError(t, err)
	require.Len(t, p.fileNameToCnpCache, 1)
	val := p.fileNameToCnpCache["test.yaml"]
	require.NotNil(t, val)
	require.Equal(t, cnp, val)

	// validate updating policy should be allowed and update same map entry
	data = []byte(policy2)
	cnp, err = p.translateToCNPObject(data)
	require.NoError(t, err)
	err = p.addToPolicyEngine(cnp, "test.yaml")
	require.NoError(t, err, "Expect no error while add policy but got error:%v", err)
	val = p.fileNameToCnpCache["test.yaml"]
	require.NotNil(t, val)
	require.Equal(t, cnp, val)
}

// TestAddToPolicyEngineNodeSelector verifies that directory policies preserve
// the distinction that only cluster-wide policies may use nodeSelector.
func TestAddToPolicyEngineNodeSelector(t *testing.T) {
	for _, kind := range []string{cilium_v2.CNPKindDefinition, cilium_v2.CCNPKindDefinition} {
		t.Run(kind, func(t *testing.T) {
			p, err := newPolicyWatcher(PolicyWatcherParams{
				Logger:   hivetest.Logger(t),
				Importer: newPolicyManager(),
			}, defaultConfig)
			require.NoError(t, err)

			data := strings.Replace(policy1, "endpointSelector", "nodeSelector", 1)
			if kind == cilium_v2.CNPKindDefinition {
				data = strings.Replace(data, cilium_v2.CCNPKindDefinition, kind, 1)
				data = strings.Replace(data, "metadata:\n", "metadata:\n  namespace: default\n", 1)
			}
			cnp, err := p.translateToCNPObject([]byte(data))
			require.NoError(t, err)

			err = p.addToPolicyEngine(cnp, "test.yaml")
			if kind == cilium_v2.CNPKindDefinition {
				require.ErrorContains(t, err, "rule cannot have NodeSelector")
				require.Empty(t, p.fileNameToCnpCache)
			} else {
				require.NoError(t, err)
				require.Contains(t, p.fileNameToCnpCache, "test.yaml")
			}
		})
	}
}

// TestWatchDirectoryFatalOnInvalidPolicy verifies that an invalid policy file
// is fatal both during the initial directory scan and when written at runtime.
func TestWatchDirectoryFatalOnInvalidPolicy(t *testing.T) {
	// logging.Fatal is called from the watcher goroutine. Stop only that
	// goroutine instead of exiting the test process.
	fatal := make(chan struct{}, 1)
	logging.RegisterExitHandler(func() {
		fatal <- struct{}{}
		runtime.Goexit()
	})
	t.Cleanup(func() { logging.RegisterExitHandler(func() {}) })

	invalid := []byte(strings.Replace(policy1, "egressDeny", "egresDeny", 1))
	waitForFatal := func(t *testing.T) {
		select {
		case <-fatal:
		case <-time.After(5 * time.Second):
			t.Fatal("expected invalid policy file to be fatal")
		}
	}

	t.Run("startup", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, "invalid.yaml"), invalid, 0o600))
		importer := &recordingPolicyManager{}
		p, err := newPolicyWatcher(PolicyWatcherParams{
			Logger:   hivetest.Logger(t),
			Importer: importer,
		}, Config{StaticCNPPath: dir})
		require.NoError(t, err)

		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		p.watchDirectory(ctx)

		waitForFatal(t)
		require.Empty(t, importer.files())
	})

	t.Run("runtime", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, "valid.yaml"), []byte(policy1), 0o600))
		importer := &recordingPolicyManager{}
		p, err := newPolicyWatcher(PolicyWatcherParams{
			Logger:   hivetest.Logger(t),
			Importer: importer,
		}, Config{StaticCNPPath: dir})
		require.NoError(t, err)

		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		p.watchDirectory(ctx)
		p.Wait()

		require.NoError(t, os.WriteFile(filepath.Join(dir, "invalid.yaml"), invalid, 0o600))

		waitForFatal(t)
		require.Equal(t,
			[]ipcacheTypes.ResourceID{ipcacheTypes.NewResourceID(ipcacheTypes.ResourceKindFile, dir, "valid.yaml")},
			importer.files(),
		)
	})
}

type recordingPolicyManager struct {
	mu        lock.Mutex
	resources []ipcacheTypes.ResourceID
}

func (p *recordingPolicyManager) UpdatePolicy(u *policytypes.PolicyUpdate) {
	p.mu.Lock()
	p.resources = append(p.resources, u.Resource)
	p.mu.Unlock()
	if u.DoneChan != nil {
		u.DoneChan <- 42
	}
}

func (p *recordingPolicyManager) files() []ipcacheTypes.ResourceID {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]ipcacheTypes.ResourceID(nil), p.resources...)
}

func TestDeleteFromPolicyEngine(t *testing.T) {
	policyMgr := newPolicyManager()
	p, err := newPolicyWatcher(PolicyWatcherParams{Logger: hivetest.Logger(t), Importer: policyMgr}, defaultConfig)
	require.NoError(t, err)

	// validate deleteFromPolicyEngine returns no error and clears map entry
	data := []byte(policy1)
	cnp, err := p.translateToCNPObject(data)
	require.NoError(t, err)
	err = p.addToPolicyEngine(cnp, "test.yaml")
	require.NoError(t, err)
	require.Len(t, p.fileNameToCnpCache, 1)
	err = p.deleteFromPolicyEngine("test.yaml")
	require.NoError(t, err)
	require.Empty(t, p.fileNameToCnpCache)

	// Delete non existent entry and validate if appropriate error returned
	p.addToPolicyEngine(cnp, "test2.yaml")
	err = p.deleteFromPolicyEngine("test.yaml")
	require.ErrorContains(t, err, "fileNameToCnp map entry doesn't exist",
		"Expected error `fileNameToCnp map entry doesn't exist` but got:%v", err)
	require.Len(t, p.fileNameToCnpCache, 1)
	err = p.deleteFromPolicyEngine("test2.yaml")
	require.NoError(t, err, "Expect no error while delete policy but got error:%v", err)
	require.Empty(t, p.fileNameToCnpCache)
}
