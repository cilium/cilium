// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package infraendpoints

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/containernetworking/cni/libcni"
	cnicoretypes "github.com/containernetworking/cni/pkg/types"
	cnitypesv1 "github.com/containernetworking/cni/pkg/types/100"
	"github.com/containernetworking/cni/pkg/version"
	"github.com/stretchr/testify/require"

	"github.com/cilium/cilium/daemon/cmd/cni/fake"
	iputil "github.com/cilium/cilium/pkg/ip"
	ipamOption "github.com/cilium/cilium/pkg/ipam/option"
	"github.com/cilium/cilium/pkg/node"
	nodefake "github.com/cilium/cilium/pkg/node/fake"
	nodetypes "github.com/cilium/cilium/pkg/node/types"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/testutils"
	"github.com/cilium/cilium/pkg/testutils/netns"
	cnitypes "github.com/cilium/cilium/plugins/cilium-cni/types"
)

// fakeDelegatedIPAMNetNS is a delegatedIPAMNetNS that doesn't touch the kernel. It lets
// unit tests exercise the delegated IPAM flow unprivileged.
type fakeDelegatedIPAMNetNS struct {
	path   string
	closed bool
}

func (f *fakeDelegatedIPAMNetNS) Path() string { return f.path }
func (f *fakeDelegatedIPAMNetNS) Close() error { f.closed = true; return nil }
func newFakeNetNS() *fakeDelegatedIPAMNetNS {
	return &fakeDelegatedIPAMNetNS{path: "/proc/self/fd/1234"}
}

// mockCNIExec implements cniInvoke.Exec for testing.
type mockCNIExec struct {
	version.PluginDecoder
	execResult []byte
	execErr    error
	// cmdErr, if set for a CNI command, is returned for that command instead of
	// execResult and execErr.
	cmdErr   map[string]error
	findErr  error
	commands []string
}

func (m *mockCNIExec) ExecPlugin(_ context.Context, _ string, _ []byte, env []string) ([]byte, error) {
	for _, kv := range env {
		if cmd, ok := strings.CutPrefix(kv, "CNI_COMMAND="); ok {
			m.commands = append(m.commands, cmd)
			if err := m.cmdErr[cmd]; err != nil {
				return nil, err
			}
			break
		}
	}
	return m.execResult, m.execErr
}

func (m *mockCNIExec) FindInPath(plugin string, paths []string) (string, error) {
	if m.findErr != nil {
		return "", m.findErr
	}
	if len(paths) > 0 {
		return filepath.Join(paths[0], plugin), nil
	}
	return "", errors.New("no paths provided")
}

func TestNewDelegatedIPAMArgs(t *testing.T) {
	args := newDelegatedIPAMArgs("ADD", "cilium-ingress-node-a", "/opt/cni/bin")
	require.Equal(t, "ADD", args.Command)
	require.Equal(t, "cilium-ingress-node-a", args.ContainerID)
	require.Equal(t, "eth0", args.IfName)
	require.Equal(t, "/opt/cni/bin", args.Path)
	require.Empty(t, args.PluginArgs)

	delArgs := newDelegatedIPAMArgs("DEL", "cilium-ingress-node-a", "/opt/cni/bin")
	require.Equal(t, "DEL", delArgs.Command)
	require.Equal(t, args.ContainerID, delArgs.ContainerID)
	require.Equal(t, args.IfName, delArgs.IfName)
}

func TestDelegatedIPAMContainerID(t *testing.T) {
	require.Equal(t, "cilium-test-node-a", delegatedIPAMContainerID("test", "node-a"))
}

func TestDelegatedIPAMPluginConfig(t *testing.T) {
	tests := []struct {
		name      string
		netConf   *cnitypes.NetConf
		expectErr string
		expectOK  bool
	}{
		{
			name:      "nil netConf",
			netConf:   nil,
			expectErr: "no CNI configuration available",
		},
		{
			name:      "nil PluginConfig",
			netConf:   &cnitypes.NetConf{NetConf: cnicoretypes.NetConf{CNIVersion: "1.0.0", Name: "test"}},
			expectErr: "no plugin config",
		},
		{
			name: "PluginConfig with nil Network",
			netConf: &cnitypes.NetConf{
				NetConf:      cnicoretypes.NetConf{CNIVersion: "1.0.0", Name: "test"},
				PluginConfig: &libcni.PluginConfig{Network: nil, Bytes: []byte("{}")},
			},
			expectErr: "no parsed network section",
		},
		{
			name: "PluginConfig with empty Bytes",
			netConf: &cnitypes.NetConf{
				NetConf: cnicoretypes.NetConf{CNIVersion: "1.0.0", Name: "test"},
				PluginConfig: &libcni.PluginConfig{
					Network: &cnicoretypes.PluginConf{IPAM: cnicoretypes.IPAM{Type: "host-local"}},
					Bytes:   nil,
				},
			},
			expectErr: "no preserved raw bytes",
		},
		{
			name: "PluginConfig with empty IPAM type",
			netConf: &cnitypes.NetConf{
				NetConf: cnicoretypes.NetConf{CNIVersion: "1.0.0", Name: "test"},
				PluginConfig: &libcni.PluginConfig{
					Network: &cnicoretypes.PluginConf{},
					Bytes:   []byte(`{"cniVersion":"1.0.0","name":"test"}`),
				},
			},
			expectErr: "does not specify an IPAM type",
		},
		{
			name: "valid PluginConfig",
			netConf: &cnitypes.NetConf{
				NetConf: cnicoretypes.NetConf{CNIVersion: "1.0.0", Name: "test"},
				PluginConfig: &libcni.PluginConfig{
					Network: &cnicoretypes.PluginConf{IPAM: cnicoretypes.IPAM{Type: "host-local"}},
					Bytes:   []byte(`{"cniVersion":"1.0.0","name":"test","ipam":{"type":"host-local"}}`),
				},
			},
			expectOK: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := &infraIPAllocator{
				cniConfigManager: &fake.FakeCNIConfigManager{CustomNetConf: tt.netConf},
			}
			pc, err := r.delegatedIPAMPluginConfig()
			if tt.expectOK {
				require.NoError(t, err)
				require.NotNil(t, pc)
				return
			}
			require.Error(t, err)
			require.Contains(t, err.Error(), tt.expectErr)
		})
	}
}

func newTestAllocator(t *testing.T, netConf *cnitypes.NetConf, cniBinPath string, enableIPv4, enableIPv6 bool) *infraIPAllocator {
	t.Helper()
	// Seed PluginConfig with raw bytes so delegatedIPAMPluginConfig can forward
	// them to the plugin.
	if netConf != nil && netConf.PluginConfig == nil && netConf.IPAM.Type != "" {
		raw := fmt.Sprintf(
			`{"cniVersion":"%s","name":"%s","type":"cilium-cni","ipam":{"type":"%s"}}`,
			netConf.CNIVersion, netConf.Name, netConf.IPAM.Type,
		)
		pc, err := libcni.NetworkPluginConfFromBytes([]byte(raw))
		require.NoError(t, err)
		netConf.PluginConfig = pc
	}

	localNodeStore := node.NewTestLocalNodeStore(node.LocalNode{Node: nodetypes.Node{Name: "node-a"}})
	return &infraIPAllocator{
		logger: slog.Default(),
		daemonConfig: &option.DaemonConfig{
			EnableIPv4: enableIPv4,
			EnableIPv6: enableIPv6,
			StateDir:   t.TempDir(),
		},
		localNodeStore: localNodeStore,
		cniConfigManager: &fake.FakeCNIConfigManager{
			CustomNetConf:           netConf,
			DelegatedIPAMCNIBinPath: cniBinPath,
		},
		cniExec:  &mockCNIExec{},
		newNetNS: func() (delegatedIPAMNetNS, error) { return newFakeNetNS(), nil },
	}
}

func makeCNIResult(t testing.TB, ips ...string) []byte {
	t.Helper()
	result := &cnitypesv1.Result{
		CNIVersion: "1.0.0",
	}
	for _, ip := range ips {
		hostIP, ipNet, err := net.ParseCIDR(ip)
		require.NoError(t, err)
		// Use host IP, not network IP
		ipNet.IP = hostIP
		result.IPs = append(result.IPs, &cnitypesv1.IPConfig{
			Address: *ipNet,
		})
	}
	b, err := json.Marshal(result)
	require.NoError(t, err)
	return b
}

func TestAllocateDelegatedIPs(t *testing.T) {
	tests := []struct {
		name       string
		netConf    *cnitypes.NetConf
		execIPs    []string
		execErr    error
		enableIPv4 bool
		enableIPv6 bool
		expectErr  bool
		expectV4   netip.Addr
		expectV6   netip.Addr
	}{
		{
			name:       "IPv4 allocation",
			netConf:    validDelegatedIPAMNetConf(),
			execIPs:    []string{"10.0.0.1/24"},
			enableIPv4: true,
			expectV4:   netip.MustParseAddr("10.0.0.1"),
		},
		{
			name:       "IPv6 allocation",
			netConf:    validDelegatedIPAMNetConf(),
			execIPs:    []string{"fd00::1/128"},
			enableIPv6: true,
			expectV6:   netip.MustParseAddr("fd00::1"),
		},
		{
			name:       "dual stack allocation",
			netConf:    validDelegatedIPAMNetConf(),
			execIPs:    []string{"10.0.0.1/24", "fd00::1/128"},
			enableIPv4: true,
			enableIPv6: true,
			expectV4:   netip.MustParseAddr("10.0.0.1"),
			expectV6:   netip.MustParseAddr("fd00::1"),
		},
		{
			name:       "dual stack missing IPv6 fails",
			netConf:    validDelegatedIPAMNetConf(),
			execIPs:    []string{"10.0.0.1/24"},
			enableIPv4: true,
			enableIPv6: true,
			expectErr:  true,
		},
		{
			name:       "dual stack missing IPv4 fails",
			netConf:    validDelegatedIPAMNetConf(),
			execIPs:    []string{"fd00::1/128"},
			enableIPv4: true,
			enableIPv6: true,
			expectErr:  true,
		},
		{
			name:       "IPv4-only ignores IPv6 from plugin",
			netConf:    validDelegatedIPAMNetConf(),
			execIPs:    []string{"10.0.0.1/24", "fd00::1/128"},
			enableIPv4: true,
			enableIPv6: false,
			expectV4:   netip.MustParseAddr("10.0.0.1"),
		},
		{
			name:       "plugin exec error",
			netConf:    validDelegatedIPAMNetConf(),
			execErr:    errors.New("exec failed"),
			enableIPv4: true,
			enableIPv6: true,
			expectErr:  true,
		},
		{
			name:       "no CNI config",
			netConf:    nil,
			enableIPv4: true,
			enableIPv6: true,
			expectErr:  true,
		},
		{
			name: "no IPAM type",
			netConf: &cnitypes.NetConf{
				NetConf: cnicoretypes.NetConf{
					CNIVersion: "1.0.0",
					Name:       "test",
					Type:       "cilium-cni",
				},
			},
			enableIPv4: true,
			enableIPv6: true,
			expectErr:  true,
		},
		{
			name:       "empty result",
			netConf:    validDelegatedIPAMNetConf(),
			enableIPv4: true,
			enableIPv6: true,
			expectErr:  true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			exec := &mockCNIExec{
				execResult: makeCNIResult(t, tt.execIPs...),
				execErr:    tt.execErr,
			}
			alloc := newTestAllocator(t, tt.netConf, "/opt/cni/bin", tt.enableIPv4, tt.enableIPv6)
			alloc.cniExec = exec
			ipv4, ipv6, err := alloc.allocateDelegatedIPs(t.Context(), "test")
			if tt.expectErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)

			require.Equal(t, tt.expectV4, ipv4)
			require.Equal(t, tt.expectV6, ipv6)
		})
	}
}

// TestAllocateDelegatedIPsDELOnError asserts that when an ADD succeeds at the
// plugin layer but allocation later fails due to a missing required family, an
// offsetting DEL is issued so the plugin's lease is not orphaned.
func TestAllocateDelegatedIPsDELOnError(t *testing.T) {
	netConf := &cnitypes.NetConf{
		NetConf: cnicoretypes.NetConf{CNIVersion: "1.0.0", Name: "test", Type: "cilium-cni"},
		IPAM:    cnitypes.IPAM{IPAM: cnicoretypes.IPAM{Type: "host-local"}},
	}
	exec := &mockCNIExec{
		// Plugin returns only IPv4 even though dual-stack is required. This
		// triggers the post-ADD validation error path.
		execResult: makeCNIResult(t, "10.0.0.1/24"),
	}
	alloc := newTestAllocator(t, netConf, "/opt/cni/bin", true, true)
	alloc.cniExec = exec
	_, _, err := alloc.allocateDelegatedIPs(t.Context(), "test")
	require.Error(t, err)
	require.Equal(t, []string{"ADD", "DEL"}, exec.commands,
		"failed allocation must issue a compensating DEL to release the plugin lease")
}

// currentDelegatedIPAMConfigHash returns the hash of the plugin config alloc sends.
func currentDelegatedIPAMConfigHash(t *testing.T, alloc *infraIPAllocator) string {
	t.Helper()
	conf, err := alloc.delegatedIPAMPluginConfig()
	require.NoError(t, err)
	return delegatedIPAMConfigHash(conf)
}

// TestAllocateDelegatedIPsCache asserts that, without a reusable cached lease, the
// plugin is called once and its lease is cached and reused on the next call.
func TestAllocateDelegatedIPsCache(t *testing.T) {
	v4 := netip.MustParseAddr("10.0.0.1")
	v6 := netip.MustParseAddr("fd00::1")
	staleV4 := netip.MustParseAddr("10.0.0.9")
	staleV6 := netip.MustParseAddr("fd00::9")

	tests := []struct {
		name string
		// seed prepares the cache before the allocation, if set.
		seed func(t *testing.T, alloc *infraIPAllocator)
	}{
		{
			name: "no cached lease",
		},
		{
			name: "plugin config changed",
			seed: func(t *testing.T, alloc *infraIPAllocator) {
				err := alloc.saveDelegatedIPAMLease("test", delegatedIPAMLease{
					IPs:        []netip.Addr{staleV4, staleV6},
					ConfigHash: "sha256:other",
				})
				require.NoError(t, err)
			},
		},
		{
			name: "enabled family missing",
			seed: func(t *testing.T, alloc *infraIPAllocator) {
				err := alloc.saveDelegatedIPAMLease("test", delegatedIPAMLease{
					IPs:        []netip.Addr{staleV4},
					ConfigHash: currentDelegatedIPAMConfigHash(t, alloc),
				})
				require.NoError(t, err)
			},
		},
		{
			name: "corrupted lease file",
			seed: func(t *testing.T, alloc *infraIPAllocator) {
				path := alloc.delegatedIPAMLeasePath("test")
				require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
				require.NoError(t, os.WriteFile(path, []byte("not json"), 0o600))
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			exec := &mockCNIExec{execResult: makeCNIResult(t, "10.0.0.1/24", "fd00::1/128")}
			alloc := newTestAllocator(t, validDelegatedIPAMNetConf(), "/opt/cni/bin", true, true)
			alloc.cniExec = exec
			if tt.seed != nil {
				tt.seed(t, alloc)
			}

			for range 2 {
				ipv4, ipv6, err := alloc.allocateDelegatedIPs(t.Context(), "test")
				require.NoError(t, err)
				require.Equal(t, v4, ipv4)
				require.Equal(t, v6, ipv6)
			}
			require.Equal(t, []string{"ADD"}, exec.commands, "the cached lease must be reused without another ADD")

			lease := alloc.loadDelegatedIPAMLease("test")
			require.NotNil(t, lease)
			require.Equal(t, []netip.Addr{v4, v6}, lease.IPs)
			require.Equal(t, currentDelegatedIPAMConfigHash(t, alloc), lease.ConfigHash)
		})
	}
}

// TestAllocateDelegatedIPsADDFailure asserts that a failed ADD is followed by a DEL
// and drops the cached lease, so a stale reservation the cache doesn't know about
// (e.g. host-local rejecting a repeated ADD) doesn't block the next attempt.
func TestAllocateDelegatedIPsADDFailure(t *testing.T) {
	exec := &mockCNIExec{cmdErr: map[string]error{"ADD": errors.New("duplicate allocation is not allowed")}}
	alloc := newTestAllocator(t, validDelegatedIPAMNetConf(), "/opt/cni/bin", true, true)
	alloc.cniExec = exec
	require.NoError(t, alloc.saveDelegatedIPAMLease("test", delegatedIPAMLease{
		IPs:        []netip.Addr{netip.MustParseAddr("10.0.0.9")},
		ConfigHash: "sha256:other",
	}))

	_, _, err := alloc.allocateDelegatedIPs(t.Context(), "test")
	require.Error(t, err)
	require.Equal(t, []string{"ADD", "DEL"}, exec.commands)
	require.False(t, alloc.hasDelegatedIPAMLease("test"))
}

// TestDeallocateDelegatedIPsCache asserts that the cached lease is only removed once
// the DEL succeeds, so a failed DEL is retried on the next start.
func TestDeallocateDelegatedIPsCache(t *testing.T) {
	tests := []struct {
		name      string
		execErr   error
		keepLease bool
	}{
		{
			name: "successful DEL removes the cached lease",
		},
		{
			name:      "failed DEL keeps the cached lease",
			execErr:   errors.New("exec failed"),
			keepLease: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			exec := &mockCNIExec{execErr: tt.execErr}
			alloc := newTestAllocator(t, validDelegatedIPAMNetConf(), "/opt/cni/bin", true, true)
			alloc.cniExec = exec
			require.NoError(t, alloc.saveDelegatedIPAMLease("test", delegatedIPAMLease{
				IPs:        []netip.Addr{netip.MustParseAddr("10.0.0.1")},
				ConfigHash: currentDelegatedIPAMConfigHash(t, alloc),
			}))

			err := alloc.deallocateDelegatedIPs(t.Context(), "test")
			require.Equal(t, []string{"DEL"}, exec.commands)
			if tt.keepLease {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			require.Equal(t, tt.keepLease, alloc.hasDelegatedIPAMLease("test"))
		})
	}
}

func TestDeallocateDelegatedIPs(t *testing.T) {
	tests := []struct {
		name       string
		netConf    *cnitypes.NetConf
		cniBinPath string
		exec       *mockCNIExec
		// Substrings expected in the returned error message.
		wantErrContains []string
		// CNI commands expected to reach the plugin.
		wantCommands []string
	}{
		{
			// Real plugins print nothing on DEL, which must not be treated as an error.
			name:         "successful deallocation with empty plugin output",
			netConf:      validDelegatedIPAMNetConf(),
			cniBinPath:   "/opt/cni/bin",
			exec:         &mockCNIExec{},
			wantCommands: []string{"DEL"},
		},
		{
			name:            "no CNI config",
			netConf:         nil,
			cniBinPath:      "/opt/cni/bin",
			exec:            &mockCNIExec{},
			wantErrContains: []string{"no CNI configuration available"},
		},
		{
			// Both the conflist and the CNI bin path are unusable. The function
			// short-circuits at the conflist read, the bin path is never consulted.
			name:            "neither conflist nor CNI bin readable",
			netConf:         nil,
			cniBinPath:      "/does/not/exist",
			exec:            &mockCNIExec{findErr: errors.New("not found")},
			wantErrContains: []string{"no CNI configuration available"},
		},
		{
			name:            "plugin find error",
			netConf:         validDelegatedIPAMNetConf(),
			cniBinPath:      "/opt/cni/bin",
			exec:            &mockCNIExec{findErr: errors.New("not found")},
			wantErrContains: []string{"failed to find IPAM plugin"},
		},
		{
			name:            "plugin exec error",
			netConf:         validDelegatedIPAMNetConf(),
			cniBinPath:      "/opt/cni/bin",
			exec:            &mockCNIExec{execErr: errors.New("exec failed")},
			wantErrContains: []string{"failed to execute IPAM plugin"},
			wantCommands:    []string{"DEL"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			alloc := newTestAllocator(t, tt.netConf, tt.cniBinPath, true, true)
			alloc.cniExec = tt.exec
			err := alloc.deallocateDelegatedIPs(t.Context(), "test")

			if len(tt.wantErrContains) > 0 {
				require.Error(t, err)
				for _, want := range tt.wantErrContains {
					require.Containsf(t, err.Error(), want, "expected error substring %q in: %v", want, err)
				}
			} else {
				require.NoError(t, err)
			}
			require.Equal(t, tt.wantCommands, tt.exec.commands)
		})
	}
}

func TestAllocateIngressIPsWithDelegatedIPAM(t *testing.T) {
	alloc := newTestAllocator(t, validDelegatedIPAMNetConf(), "/opt/cni/bin", true, true)
	alloc.cniExec = &mockCNIExec{execResult: makeCNIResult(t, "10.0.0.1/24", "fd00::1/128")}
	require.NoError(t, alloc.allocateIngressIPsWithDelegatedIPAM(t.Context()))

	localNode, err := alloc.localNodeStore.Get(t.Context())
	require.NoError(t, err)
	require.Equal(t, "10.0.0.1", localNode.IPv4IngressIP.String())
	require.Equal(t, "fd00::1", localNode.IPv6IngressIP.String())
}

func TestDeallocateIngressIPsWithDelegatedIPAM(t *testing.T) {
	v4Ingress := netip.MustParseAddr("10.0.0.1")
	v6Ingress := netip.MustParseAddr("fd00::1")

	tests := []struct {
		name string
		exec *mockCNIExec
		// keepIPs is true when the local node ingress IPs must survive the call.
		keepIPs bool
	}{
		{
			name: "successful deallocation clears the local node IPs",
			exec: &mockCNIExec{},
		},
		{
			name:    "failed deallocation keeps the local node IPs",
			exec:    &mockCNIExec{execErr: errors.New("exec failed")},
			keepIPs: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			alloc := newTestAllocator(t, validDelegatedIPAMNetConf(), "/opt/cni/bin", true, true)
			alloc.localNodeStore.Update(func(n *node.LocalNode) {
				n.IPv4IngressIP = iputil.AddrFrom(v4Ingress)
				n.IPv6IngressIP = iputil.AddrFrom(v6Ingress)
			})
			alloc.cniExec = tt.exec

			err := alloc.deallocateIngressIPsWithDelegatedIPAM(t.Context())

			localNode, getErr := alloc.localNodeStore.Get(t.Context())
			require.NoError(t, getErr)
			if tt.keepIPs {
				require.Error(t, err)
				require.Equal(t, v4Ingress, localNode.IPv4IngressIP.Addr)
				require.Equal(t, v6Ingress, localNode.IPv6IngressIP.Addr)
			} else {
				require.NoError(t, err)
				require.False(t, localNode.IPv4IngressIP.IsValid())
				require.False(t, localNode.IPv6IngressIP.IsValid())
			}
		})
	}
}

// TestAllocateIngressIPsCleanupTrigger asserts that, with envoy config disabled, a
// cached ingress lease is released even if no ingress IP was restored.
func TestAllocateIngressIPsCleanupTrigger(t *testing.T) {
	tests := []struct {
		name         string
		cachedLease  bool
		wantCommands []string
	}{
		{
			name:         "cached lease is released",
			cachedLease:  true,
			wantCommands: []string{"DEL"},
		},
		{
			name: "nothing to release",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			exec := &mockCNIExec{}
			alloc := newTestAllocator(t, validDelegatedIPAMNetConf(), "/opt/cni/bin", true, true)
			alloc.cniExec = exec
			alloc.daemonConfig.IPAM = ipamOption.IPAMDelegatedPlugin
			alloc.daemonConfig.EnableEnvoyConfig = false
			if tt.cachedLease {
				require.NoError(t, alloc.saveDelegatedIPAMLease(delegatedIPAMOwnerIngress, delegatedIPAMLease{
					IPs:        []netip.Addr{netip.MustParseAddr("10.0.0.1")},
					ConfigHash: currentDelegatedIPAMConfigHash(t, alloc),
				}))
			}

			require.NoError(t, alloc.allocateIngressIPs(t.Context(), netip.Addr{}, netip.Addr{}))
			require.Equal(t, tt.wantCommands, exec.commands)
			require.False(t, alloc.hasDelegatedIPAMLease(delegatedIPAMOwnerIngress))
		})
	}
}

func validDelegatedIPAMNetConf() *cnitypes.NetConf {
	return &cnitypes.NetConf{
		NetConf: cnicoretypes.NetConf{
			CNIVersion: "1.0.0",
			Name:       "test",
			Type:       "cilium-cni",
		},
		IPAM: cnitypes.IPAM{
			IPAM: cnicoretypes.IPAM{Type: "host-local"},
		},
	}
}

func TestPrivilegedAllocateRouterIPsDelegatedIPAM(t *testing.T) {
	testutils.PrivilegedTest(t)

	staticV4 := netip.MustParseAddr("169.254.23.0")
	staticV6 := netip.MustParseAddr("fe80::1")
	leasedV4 := netip.MustParseAddr("10.0.0.1")
	leasedV6 := netip.MustParseAddr("fd00::1")

	tests := []struct {
		name        string
		enableIPv4  bool
		enableIPv6  bool
		staticIPv4  bool
		staticIPv6  bool
		cachedLease bool
		// wantCommands are the CNI commands sent to the plugin.
		wantCommands []string
		wantV4       netip.Addr
		wantV6       netip.Addr
		// wantLease is whether a router lease is cached after the call.
		wantLease bool
	}{
		{
			name:         "IPv4 without static router IP leases it",
			enableIPv4:   true,
			wantCommands: []string{"ADD"},
			wantV4:       leasedV4,
			wantLease:    true,
		},
		{
			name:         "IPv6 without static router IP leases it",
			enableIPv6:   true,
			wantCommands: []string{"ADD"},
			wantV6:       leasedV6,
			wantLease:    true,
		},
		{
			name:         "IPv4 static router IP releases a previous lease",
			enableIPv4:   true,
			staticIPv4:   true,
			cachedLease:  true,
			wantCommands: []string{"DEL"},
			wantV4:       staticV4,
		},
		{
			name:         "IPv6 static router IP releases a previous lease",
			enableIPv6:   true,
			staticIPv6:   true,
			cachedLease:  true,
			wantCommands: []string{"DEL"},
			wantV6:       staticV6,
		},
		{
			name:         "dual stack static router IPs release a previous lease",
			enableIPv4:   true,
			enableIPv6:   true,
			staticIPv4:   true,
			staticIPv6:   true,
			cachedLease:  true,
			wantCommands: []string{"DEL"},
			wantV4:       staticV4,
			wantV6:       staticV6,
		},
		{
			name:       "dual stack static router IPs without a lease don't call the plugin",
			enableIPv4: true,
			enableIPv6: true,
			staticIPv4: true,
			staticIPv6: true,
			wantV4:     staticV4,
			wantV6:     staticV6,
		},
		{
			name:        "IPv4 static router IP keeps the lease for IPv6",
			enableIPv4:  true,
			enableIPv6:  true,
			staticIPv4:  true,
			cachedLease: true,
			wantV4:      staticV4,
			wantV6:      leasedV6,
			wantLease:   true,
		},
		{
			name:        "IPv6 static router IP keeps the lease for IPv4",
			enableIPv4:  true,
			enableIPv6:  true,
			staticIPv6:  true,
			cachedLease: true,
			wantV4:      leasedV4,
			wantV6:      staticV6,
			wantLease:   true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			exec := &mockCNIExec{execResult: makeCNIResult(t, "10.0.0.1/24", "fd00::1/128")}
			alloc := newTestAllocator(t, validDelegatedIPAMNetConf(), "/opt/cni/bin", tt.enableIPv4, tt.enableIPv6)
			alloc.cniExec = exec
			alloc.daemonConfig.IPAM = ipamOption.IPAMDelegatedPlugin
			alloc.nodeAddressing = nodefake.NewAddressing()
			if tt.staticIPv4 {
				alloc.daemonConfig.LocalRouterIPv4 = staticV4.String()
			}
			if tt.staticIPv6 {
				alloc.daemonConfig.LocalRouterIPv6 = staticV6.String()
			}
			if tt.cachedLease {
				var ips []netip.Addr
				if tt.enableIPv4 {
					ips = append(ips, leasedV4)
				}
				if tt.enableIPv6 {
					ips = append(ips, leasedV6)
				}
				require.NoError(t, alloc.saveDelegatedIPAMLease(delegatedIPAMOwnerRouter, delegatedIPAMLease{
					IPs:        ips,
					ConfigHash: currentDelegatedIPAMConfigHash(t, alloc),
				}))
			}

			// allocateRouterIPs also removes stale addresses from cilium_host: run it in a
			// new network namespace so it can't touch the host's.
			ns := netns.NewNetNS(t)
			require.NoError(t, ns.Do(func() error {
				return alloc.allocateRouterIPs(t.Context(), nil, nil, nil, nil)
			}))

			require.Equal(t, tt.wantCommands, exec.commands)
			require.Equal(t, tt.wantLease, alloc.hasDelegatedIPAMLease(delegatedIPAMOwnerRouter))
			localNode, err := alloc.localNodeStore.Get(t.Context())
			require.NoError(t, err)
			require.Equal(t, tt.wantV4, localNode.GetCiliumInternalIPv4())
			require.Equal(t, tt.wantV6, localNode.GetCiliumInternalIPv6())
		})
	}
}
