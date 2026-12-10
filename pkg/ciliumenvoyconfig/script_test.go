// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package ciliumenvoyconfig

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"iter"
	"log/slog"
	"maps"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/hivetest"
	"github.com/cilium/hive/job"
	"github.com/cilium/hive/script"
	"github.com/cilium/hive/script/scripttest"
	"github.com/cilium/statedb"
	envoy_config_cluster "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	envoy_config_endpoint "github.com/envoyproxy/go-control-plane/envoy/config/endpoint/v3"
	envoy_config_listener "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	envoy_config_route "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	envoy_config_tls "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	"github.com/pmezard/go-difflib/difflib"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/proto"

	daemonk8s "github.com/cilium/cilium/daemon/k8s"
	cmtypes "github.com/cilium/cilium/pkg/clustermesh/types"
	"github.com/cilium/cilium/pkg/completion"
	"github.com/cilium/cilium/pkg/container/set"
	iptables "github.com/cilium/cilium/pkg/datapath/iptables/fake"
	"github.com/cilium/cilium/pkg/datapath/tables"
	"github.com/cilium/cilium/pkg/endpoint/regeneration"
	"github.com/cilium/cilium/pkg/envoy"
	envoyCfg "github.com/cilium/cilium/pkg/envoy/config"
	"github.com/cilium/cilium/pkg/envoy/xds"
	"github.com/cilium/cilium/pkg/hive"
	k8sClient "github.com/cilium/cilium/pkg/k8s/client/testutils"
	"github.com/cilium/cilium/pkg/k8s/synced"
	k8sTables "github.com/cilium/cilium/pkg/k8s/tables"
	k8sTestutils "github.com/cilium/cilium/pkg/k8s/testutils"
	"github.com/cilium/cilium/pkg/k8s/version"
	"github.com/cilium/cilium/pkg/kpr"
	"github.com/cilium/cilium/pkg/lbipamconfig"
	"github.com/cilium/cilium/pkg/loadbalancer"
	lbcell "github.com/cilium/cilium/pkg/loadbalancer/cell"
	lbmaps "github.com/cilium/cilium/pkg/loadbalancer/maps"
	"github.com/cilium/cilium/pkg/lock"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/maglev"
	"github.com/cilium/cilium/pkg/maps/registry"
	"github.com/cilium/cilium/pkg/metrics"
	"github.com/cilium/cilium/pkg/node"
	"github.com/cilium/cilium/pkg/nodeipamconfig"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/promise"
	"github.com/cilium/cilium/pkg/proxy/proxyports"
	"github.com/cilium/cilium/pkg/source"
	"github.com/cilium/cilium/pkg/time"
	"github.com/cilium/cilium/pkg/u8proto"
)

var debug = flag.Bool("debug", false, "Enable debug logging")

func TestScript(t *testing.T) {
	version.Force(k8sTestutils.DefaultVersion)
	setup := func(t testing.TB, args []string) *script.Engine {
		fakeEnvoy := &fakeEnvoySyncerAndPolicyTrigger{
			store: resourceStore{},
		}
		var lns *node.LocalNodeStore
		var ports *proxyports.ProxyPorts
		var allocator *staticPortAllocator
		var datapath *recordedProxyRules
		var redirectHistory *recordedServiceRedirect
		type listenerUpdate struct {
			port uint32
			done *completion.Completion
		}
		var awaitingACK chan listenerUpdate
		const (
			listenerName    = "test/gateway-cec/listener"
			restoredPort    = 1000
			replacementPort = 1001
		)
		restoreRedirects := slices.Contains(args, "--restore-cec-redirects")
		gateServing := restoreRedirects || slices.Contains(args, "--gate-xds")
		serving := make(chan struct{})
		if !gateServing {
			close(serving)
		}
		if restoreRedirects {
			key := lbmaps.NewService4Key(netip.MustParseAddr("10.96.50.104"), 80, u8proto.TCP, loadbalancer.ScopeExternal, 0)
			redirectHistory = &recordedServiceRedirect{key: *key.ToNetwork().(*lbmaps.Service4Key)}
			awaitingACK = make(chan listenerUpdate)
			initialized := false
			fakeEnvoy.registerWait = func(ctx context.Context, next xds.Resources, wg *completion.WaitGroup) error {
				listener := next.Listeners[listenerName]
				if listener == nil {
					return nil
				}
				if !initialized {
					initialized = true
					if wg != nil {
						return errors.New("initial xDS resources must skip ACK waits")
					}
					return nil
				}
				select {
				case <-serving:
				default:
					return errors.New("per-resource update started before xDS serving")
				}
				if wg == nil {
					return nil // Updates to a confirmed allocation need no further port confirmation.
				}
				port := listener.GetAddress().GetSocketAddress().GetPortValue()
				select {
				case awaitingACK <- listenerUpdate{port, wg.AddCompletion(nil)}:
					return nil
				case <-ctx.Done():
					return ctx.Err()
				}
			}
		}

		bindRetry := slices.Contains(args, "--bind-retry")
		if bindRetry {
			fakeEnvoy.beforeUpdate = func(_ context.Context, _, resources xds.Resources) error {
				for _, listener := range resources.Listeners {
					// Reject the first port assigned by MockPortAllocator.
					if listener.GetAddress().GetSocketAddress().GetPortValue() == 1025 {
						return &xds.ProxyError{Err: xds.ErrNackReceived, Detail: "cannot bind: address already in use"}
					}
				}
				return nil
			}
		}

		for _, arg := range args {
			if listener, ok := strings.CutPrefix(arg, "--reject-listener="); ok {
				fakeEnvoy.beforeUpdate = func(_ context.Context, _, resources xds.Resources) error {
					if _, found := resources.Listeners[listener]; found {
						return &xds.ProxyError{Err: xds.ErrNackReceived, Detail: "listener rejected"}
					}
					return nil
				}
				break
			}
		}

		h := hive.New(
			k8sClient.FakeClientCell(),
			synced.Cell,
			daemonk8s.ResourcesCell,
			k8sTables.TablesCell,
			metrics.Cell,
			registry.Cell,
			maglev.Cell,
			cell.Config(CECConfig{}),
			cell.Config(envoyCfg.SecretSyncConfig{}),
			cell.Config(envoyCfg.ProxyConfig{}),

			lbipamconfig.Cell,
			nodeipamconfig.Cell,

			cell.DecorateAll(func(m lbmaps.LBMaps) lbmaps.LBMaps {
				if redirectHistory == nil {
					return m
				}
				redirectHistory.LBMaps = m
				return redirectHistory
			}),
			cell.Invoke(func(lc cell.Lifecycle, m lbmaps.LBMaps) {
				if restoreRedirects {
					lc.Append(cell.Hook{OnStart: func(cell.HookContext) error {
						for i, servicePort := range []uint16{80, 443} {
							key := lbmaps.NewService4Key(netip.MustParseAddr("10.96.50.104"), servicePort, u8proto.TCP, loadbalancer.ScopeExternal, 0)
							value := &lbmaps.Service4Value{}
							value.SetRevNat(i + 1)
							value.SetFlags(loadbalancer.NewSvcFlag(&loadbalancer.SvcFlagParam{
								SvcType: loadbalancer.SVCTypeClusterIP, L7LoadBalancer: true,
							}).UInt16())
							value.SetL7LBProxyPort(restoredPort + uint16(i))
							if err := m.UpdateService(key.ToNetwork(), value.ToNetwork()); err != nil {
								return err
							}
						}
						return nil
					}})
				}
			}),
			lbcell.Cell,

			cell.Provide(
				func() envoy.XDSServing { return serving },
				tables.NewNodeAddressTable,
				statedb.RWTable[tables.NodeAddress].ToTable,
				source.NewSources,
				regeneration.NewFence,
				func() *option.DaemonConfig {
					return &option.DaemonConfig{
						EnableIPv4:        true,
						EnableIPv6:        true,
						EnableL7Proxy:     true,
						EnableEnvoyConfig: true,
					}
				},
				func() kpr.KPRConfig {
					return kpr.KPRConfig{
						KubeProxyReplacement: true,
					}
				},
				func() *loadbalancer.TestConfig {
					return &loadbalancer.TestConfig{}
				},
			),

			// cecResourceParser and its friends.
			cell.Group(
				cell.Provide(
					newCECResourceParser,
					func(log *slog.Logger) PortAllocator {
						if bindRetry {
							return NewMockPortAllocator()
						}
						if !restoreRedirects {
							allocator = &staticPortAllocator{log: log}
							return allocator
						}
						datapath = &recordedProxyRules{
							Manager:        iptables.NewManager(),
							startupPorts:   map[string]uint16{listenerName: restoredPort},
							installedPorts: map[string]uint16{listenerName: restoredPort},
						}
						ports = proxyports.NewProxyPorts(log, proxyports.ProxyPortsConfig{
							ProxyPortrangeMin: restoredPort,
							ProxyPortrangeMax: replacementPort,
						}, datapath)
						ports.Trigger = job.NewTrigger()
						health, _ := cell.NewSimpleHealth()
						require.Error(t, ports.RestoreProxyPorts(t.Context(), health), "restore from existing datapath rules")
						return ports
					},
					func() FeatureMetrics {
						return mockFeatureMetrics{}
					},
				),
				node.LocalNodeStoreTestCell,
				cell.Provide(func() cmtypes.ClusterInfo { return cmtypes.ClusterInfo{} }),
				cell.Invoke(func(lns_ *node.LocalNodeStore) { lns = lns_ }),
			),
			tableCells,
			controllerCells,

			cell.ProvidePrivate(
				func() promise.Promise[synced.CRDSync] {
					r, p := promise.New[synced.CRDSync]()
					r.Resolve(synced.CRDSync{})
					return p
				},
				func() resourceMutator { return fakeEnvoy },
				func() policyTrigger { return fakeEnvoy },
			),

			// Add an assertion on stop to validate that the CEC resources have been
			// marked synced after each test.
			cell.Invoke(func(lc cell.Lifecycle, res *synced.Resources) {
				lc.Append(cell.Hook{
					OnStop: func(ctx cell.HookContext) error {
						return res.WaitForCacheSyncWithTimeout(
							ctx, time.Second,
							k8sAPIGroupCiliumClusterwideEnvoyConfigV2,
							k8sAPIGroupCiliumEnvoyConfigV2,
						)
					},
				})
			}),
		)

		flags := pflag.NewFlagSet("", pflag.ContinueOnError)
		h.RegisterFlags(flags)

		var opts []hivetest.LogOption
		if *debug {
			opts = append(opts, hivetest.LogLevel(slog.LevelDebug))
		}
		log := hivetest.Logger(t, opts...)

		t.Cleanup(func() {
			assert.NoError(t, h.Stop(log, context.TODO()))
		})
		cmds, err := h.ScriptCommands(log)
		require.NoError(t, err, "ScriptCommands")
		maps.Insert(cmds, maps.All(script.DefaultCmds()))

		cmds["envoy/empty"] = script.Command(
			script.CmdUsage{Summary: "Check that Envoy has no resources"},
			func(*script.State, ...string) (script.WaitFunc, error) {
				fakeEnvoy.Lock()
				defer fakeEnvoy.Unlock()
				if n := len(fakeEnvoy.store); n != 0 {
					return nil, fmt.Errorf("%d Envoy resources remain", n)
				}
				return nil, nil
			},
		)
		cmds["envoy/cmp"] = script.Command(
			script.CmdUsage{
				Summary: "Compare Envoy resources",
				Args:    "file",
				Detail: []string{
					"The expected file is a simple sectioned text file with the format:",
					"section1:",
					"__section1_line1",
					"__section1_line2",
					"section2:",
					"__section2_line2",
					"",
					"Each section (except policy-trigger-count) is unmarshalled using",
					"prototext into a Envoy protobuf message and these are then compared",
					"using proto.Equal to the current resources.",
					"",
					"You are not supposed to maintain the expected file by hand, instead",
					"if the test case is new/changed you should run with '-scripttest.update'",
					"to update the expected file.",
					"",
					"For a new test case just add an empty file to the end of the txtar",
					"and run once with '-scripttest.update'.",
					"",
					"Do remember to verify the expected content carefully!",
				},
			},
			func(s *script.State, args ...string) (script.WaitFunc, error) {
				if len(args) != 1 {
					return nil, fmt.Errorf("expected filename")
				}
				b, err := os.ReadFile(s.Path(args[0]))
				if err != nil {
					return nil, fmt.Errorf("failed to read %q: %w", args[0], err)
				}

				if s.DoUpdate {
					// To avoid comparing too early when doing expected file updates
					// sleep a bit to make it much more likely that we'll get the
					// version we actually want.
					time.Sleep(500 * time.Millisecond)
				}

				expected, err := fakeEnvoy.compare(b)
				if err != nil && s.DoUpdate {
					// If -scripttest.update is set provide the expected output
					s.FileUpdates[args[0]] = expected
					return nil, nil
				}
				if err != nil {
					s.Logf("%s\n", err)
					diff, _ := difflib.GetUnifiedDiffString(difflib.UnifiedDiff{
						A:        difflib.SplitLines(expected),
						FromFile: "<actual>",
						B:        difflib.SplitLines(string(b)),
						ToFile:   args[0],
						Context:  4,
					})
					s.Logf("%s\n", diff)
					s.Logf("(to update expected files run test again with -scripttest.update)\n")
				}
				return nil, err
			},
		)
		if gateServing {
			cmds["envoy/serve"] = script.Command(
				script.CmdUsage{Summary: "Unblock per-resource reconciliation"},
				func(*script.State, ...string) (script.WaitFunc, error) {
					close(serving)
					return nil, nil
				},
			)
		}
		if restoreRedirects {
			var pending *completion.Completion
			waitForPort := func(ctx context.Context, want uint32) error {
				select {
				case update := <-awaitingACK:
					port := update.port
					pending = update.done
					if port != want {
						return fmt.Errorf("listener update port %d, want %d", port, want)
					}
					return nil
				case <-ctx.Done():
					return ctx.Err()
				}
			}
			cmds["envoy/await-restored-port"] = script.Command(
				script.CmdUsage{Summary: "Wait for Envoy to be asked to confirm the restored port"},
				func(s *script.State, _ ...string) (script.WaitFunc, error) {
					return nil, waitForPort(s.Context(), restoredPort)
				},
			)
			cmds["envoy/nack-bind"] = script.Command(
				script.CmdUsage{Summary: "Reject the restored port and wait for the retry"},
				func(s *script.State, _ ...string) (script.WaitFunc, error) {
					nack := &xds.ProxyError{Err: xds.ErrNackReceived, Detail: "cannot bind: address already in use"}
					if err := pending.Complete(nack); !errors.Is(err, nack) {
						return nil, fmt.Errorf("rejecting the restored port: %w", err)
					}
					return nil, waitForPort(s.Context(), replacementPort)
				},
			)
			cmds["envoy/ack"] = script.Command(
				script.CmdUsage{Summary: "Complete the pending listener update"},
				func(*script.State, ...string) (script.WaitFunc, error) {
					// Order the ACK against writes to the frontend entry.
					redirectHistory.mu.Lock()
					defer redirectHistory.mu.Unlock()
					if err := pending.Complete(nil); err != nil {
						return nil, err
					}
					redirectHistory.events = append(redirectHistory.events, "ack")
					return nil, nil
				},
			)
			cmds["lb/redirect-history"] = script.Command(
				script.CmdUsage{Summary: "Show writes and deletions for the restored service frontend"},
				func(*script.State, ...string) (script.WaitFunc, error) {
					return func(*script.State) (string, string, error) {
						redirectHistory.mu.Lock()
						defer redirectHistory.mu.Unlock()
						return strings.Join(redirectHistory.events, " ") + "\n", "", nil
					}, nil
				},
			)
			cmds["envoy/proxy-state"] = script.Command(
				script.CmdUsage{Summary: "Show the policy redirect and TPROXY rule ports"},
				func(*script.State, ...string) (script.WaitFunc, error) {
					port, err := ports.GetRedirectPort(listenerName)
					if err != nil && !errors.Is(err, proxyports.ErrProxyNotConfigured) {
						return nil, err
					}
					rulePort := datapath.installedPort(listenerName)
					return func(*script.State) (string, string, error) {
						return fmt.Sprintf("redirect=%d tproxy=%d\n", port, rulePort), "", nil
					}, nil
				},
			)
		}
		cmds["envoy/ports"] = script.Command(
			script.CmdUsage{Summary: "Check which listener ports are reserved", Args: "listener..."},
			func(_ *script.State, args ...string) (script.WaitFunc, error) {
				if allocator == nil {
					return nil, errors.New("envoy/ports requires the static test allocator")
				}
				allocator.mu.Lock()
				defer allocator.mu.Unlock()
				if got := set.NewSet(args...); !allocator.allocated.Equal(got) {
					return nil, fmt.Errorf("reserved listeners %v, want %v", slices.Sorted(allocator.allocated.Members()), args)
				}
				return nil, nil
			},
		)
		cmds["set-node-labels"] = script.Command(
			script.CmdUsage{Summary: "Set local node labels", Args: "key=value..."},
			func(s *script.State, args ...string) (script.WaitFunc, error) {
				labels := map[string]string{}
				for _, arg := range args {
					key, value, found := strings.Cut(arg, "=")
					if !found {
						return nil, fmt.Errorf("bad key=value: %q", arg)
					}
					labels[key] = value
				}
				lns.Update(func(n *node.LocalNode) {
					n.Labels = labels
					s.Logf("Labels set to %v\n", labels)
				})
				return nil, nil
			})

		return &script.Engine{
			Cmds:             cmds,
			RetryInterval:    100 * time.Millisecond,
			MaxRetryInterval: time.Second,
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)

	scripttest.Test(t,
		ctx,
		setup,
		[]string{},
		"testdata/*.txtar")
}

type resourceKey struct {
	kind string // kind is listener/secret/etc.
	name string
}

func (k resourceKey) String() string {
	return k.kind + ":" + k.name
}

type resourceStore map[string]proto.Message

const (
	listenerKey  = "listener"
	secretKey    = "secret"
	routeKey     = "route"
	clustersKey  = "clusters"
	endpointsKey = "endpoints"
)

func (rs resourceStore) equal(other resourceStore) bool {
	return maps.EqualFunc(rs, other, proto.Equal)
}

// Retain independent snapshots: the reconciler may reuse and modify its
// protobufs after this call returns, outside the fake server's lock.
func (rs resourceStore) update(res *xds.Resources) {
	for _, l := range res.Listeners {
		rs[resourceKey{kind: listenerKey, name: l.Name}.String()] = proto.Clone(l)
	}
	for _, s := range res.Secrets {
		rs[resourceKey{kind: secretKey, name: s.Name}.String()] = proto.Clone(s)
	}
	for _, r := range res.Routes {
		rs[resourceKey{kind: routeKey, name: r.Name}.String()] = proto.Clone(r)
	}
	for _, c := range res.Clusters {
		rs[resourceKey{kind: clustersKey, name: c.Name}.String()] = proto.Clone(c)
	}
	for _, e := range res.Endpoints {
		rs[resourceKey{kind: endpointsKey, name: e.ClusterName}.String()] = proto.Clone(e)
	}
}

func (rs resourceStore) delete(res *xds.Resources) {
	for _, l := range res.Listeners {
		delete(rs, resourceKey{kind: listenerKey, name: l.Name}.String())
	}
	for _, s := range res.Secrets {
		delete(rs, resourceKey{kind: secretKey, name: s.Name}.String())
	}
	for _, r := range res.Routes {
		delete(rs, resourceKey{kind: routeKey, name: r.Name}.String())
	}
	for _, c := range res.Clusters {
		delete(rs, resourceKey{kind: clustersKey, name: c.Name}.String())
	}
	for _, e := range res.Endpoints {
		delete(rs, resourceKey{kind: endpointsKey, name: e.ClusterName}.String())
	}
}

type fakeEnvoySyncerAndPolicyTrigger struct {
	lock.Mutex
	store              resourceStore
	policyTriggerCount int
	beforeUpdate       func(context.Context, xds.Resources, xds.Resources) error
	registerWait       func(context.Context, xds.Resources, *completion.WaitGroup) error
}

type section struct {
	name    string
	content []byte
}

func (s section) String() string {
	return fmt.Sprintf("%s: %q", s.name, s.content)
}

// parseSections parses a file formatted into indented sections:
//
//	section1:
//	  s1line1
//	  s1line2
//	section2:
//	  s2line1
//
// This returns: [{"section1", "s1line1\ns1line2"}, "section2", "s2line1\n"}]
func parseSections(b []byte) (sections []section, err error) {
	var currentName string
	var contentBuilder bytes.Buffer
	for line := range bytes.SplitSeq(b, []byte{'\n'}) {
		switch {
		case len(line) == 0:
			contentBuilder.WriteRune('\n')
		case line[0] == ' ':
			if line[1] != ' ' {
				return nil, fmt.Errorf("bad section format, expected double space on line: %q", line)
			}
			contentBuilder.Write(line[2:])
			contentBuilder.WriteRune('\n')
		default:
			if currentName != "" {
				sections = append(sections, section{currentName, contentBuilder.Bytes()})
				contentBuilder = bytes.Buffer{}
			}
			currentName, _ = strings.CutSuffix(string(line), ":")
		}
	}
	if currentName != "" {
		sections = append(sections, section{currentName, contentBuilder.Bytes()})
	}
	return sections, nil
}

func sectionToMessage(sectionName string) proto.Message {
	switch {
	case strings.HasPrefix(sectionName, listenerKey):
		return &envoy_config_listener.Listener{}
	case strings.HasPrefix(sectionName, secretKey):
		return &envoy_config_tls.Secret{}
	case strings.HasPrefix(sectionName, routeKey):
		return &envoy_config_route.RouteConfiguration{}
	case strings.HasPrefix(sectionName, clustersKey):
		return &envoy_config_cluster.Cluster{}
	case strings.HasPrefix(sectionName, endpointsKey):
		return &envoy_config_endpoint.ClusterLoadAssignment{}
	default:
		return nil
	}
}

func (f *fakeEnvoySyncerAndPolicyTrigger) compare(b []byte) (expected string, err error) {
	f.Lock()
	defer f.Unlock()

	expected = f.summary()

	resources := resourceStore{}
	sections, err := parseSections(b)
	if err != nil {
		return expected, err
	}

	triggerCount := 0

	for _, section := range sections {
		if strings.HasPrefix("policy-trigger-count", section.name) {
			if c, err := strconv.ParseInt(strings.TrimSpace(string(section.content)), 10, 64); err == nil {
				triggerCount = int(c)
			} else {
				return expected, err
			}
			continue
		}
		msg := sectionToMessage(section.name)
		if msg == nil {
			err = fmt.Errorf("unhandled section %s", section.name)
			return
		}
		if err = prototext.Unmarshal(section.content, msg); err != nil {
			err = fmt.Errorf("unmarshaling %q failed: %w", section.name, err)
			return
		}
		resources[section.name] = msg
	}

	// Compare the resources using proto.Equal. This way we do not rely on stability of prototext
	// (it inserts spaces randomly to stop this sort of thing).
	if triggerCount != f.policyTriggerCount || !resources.equal(f.store) {
		// The resources are not equal, return the expected output.
		return expected, errors.New("resources not equal")
	}
	return expected, nil
}

func (f *fakeEnvoySyncerAndPolicyTrigger) summary() string {
	var b strings.Builder

	fmt.Fprintf(&b, "policy-trigger-count:\n  %d\n", f.policyTriggerCount)

	for _, k := range slices.Sorted(maps.Keys(f.store)) {
		v := f.store[k]
		fmt.Fprintf(&b, "%s:\n  %s\n", k, indentLines(prototext.Format(v)))
	}
	return b.String()
}

func indentLines(s string) string {
	return strings.ReplaceAll(s, "\n", "\n  ")
}

// DeleteResources implements envoySyncer.
func (f *fakeEnvoySyncerAndPolicyTrigger) DeleteEnvoyResources(ctx context.Context, res xds.Resources, waitGroup *completion.WaitGroup) error {
	f.Lock()
	defer f.Unlock()
	f.store.delete(&res)

	return nil
}

// UpdateResources implements envoySyncer.
func (f *fakeEnvoySyncerAndPolicyTrigger) UpdateEnvoyResources(ctx context.Context, old xds.Resources, new xds.Resources, waitGroup *completion.WaitGroup) error {
	f.Lock()
	defer f.Unlock()
	if f.beforeUpdate != nil {
		if err := f.beforeUpdate(ctx, old, new); err != nil {
			return err
		}
	}
	if f.registerWait != nil {
		if err := f.registerWait(ctx, new, waitGroup); err != nil {
			return err
		}
	}
	f.store.delete(&old)
	f.store.update(&new)

	return nil
}

var _ resourceMutator = &fakeEnvoySyncerAndPolicyTrigger{}

// TriggerPolicyUpdates implements policyTrigger.
func (f *fakeEnvoySyncerAndPolicyTrigger) TriggerPolicyUpdates() {
	f.Lock()
	defer f.Unlock()
	f.policyTriggerCount++
}

var _ policyTrigger = &fakeEnvoySyncerAndPolicyTrigger{}

// recordedServiceRedirect records changes to one frontend's master BPF entry.
type recordedServiceRedirect struct {
	lbmaps.LBMaps
	key    lbmaps.Service4Key
	mu     lock.Mutex
	events []string
}

func (r *recordedServiceRedirect) UpdateService(key lbmaps.ServiceKey, value lbmaps.ServiceValue) error {
	k, ok := key.(*lbmaps.Service4Key)
	if !ok || *k != r.key {
		return r.LBMaps.UpdateService(key, value)
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.LBMaps.UpdateService(key, value); err != nil {
		return err
	}
	var port uint16
	if loadbalancer.ServiceFlags(value.GetFlags()).IsL7LB() {
		port = value.GetL7LBProxyPort()
	}
	r.events = append(r.events, strconv.Itoa(int(port)))
	return nil
}

func (r *recordedServiceRedirect) DeleteService(key lbmaps.ServiceKey) error {
	k, ok := key.(*lbmaps.Service4Key)
	if !ok || *k != r.key {
		return r.LBMaps.DeleteService(key)
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.LBMaps.DeleteService(key); err != nil {
		return err
	}
	r.events = append(r.events, "delete")
	return nil
}

// recordedProxyRules keeps the startup snapshot separate from subsequent installs.
type recordedProxyRules struct {
	*iptables.Manager
	mu             lock.Mutex
	startupPorts   map[string]uint16
	installedPorts map[string]uint16
}

func (r *recordedProxyRules) InstallProxyRules(port uint16, name string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.installedPorts[name] = port
}

func (r *recordedProxyRules) RestoredProxyPorts() iter.Seq2[string, uint16] {
	return maps.All(r.startupPorts)
}

func (r *recordedProxyRules) RestoredProxyPort(name string) uint16 {
	return r.startupPorts[name]
}

func (r *recordedProxyRules) installedPort(name string) uint16 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.installedPorts[name]
}

type staticPortAllocator struct {
	log       *slog.Logger
	mu        lock.Mutex
	allocated set.Set[string]
}

func (*staticPortAllocator) RestoreCRDProxyPort(string, uint16) {}

// RestoreComplete implements PortAllocator
func (s *staticPortAllocator) RestoreComplete() <-chan struct{} {
	ch := make(chan struct{})
	close(ch)
	return ch
}

func (s *staticPortAllocator) GetRedirectPort(name string) (uint16, error) {
	port, acked := s.AllocatedCRDProxyPort(name)
	if !acked {
		return 0, proxyports.ErrProxyNotConfigured
	}
	return port, nil
}

func (s *staticPortAllocator) AllocatedCRDProxyPort(name string) (uint16, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.allocated.Has(name) {
		return 1000, true
	}
	return 0, false
}

// AckCRDProxyPort implements PortAllocator.
func (s *staticPortAllocator) AckCRDProxyPort(ctx context.Context, name string, expectedPort uint16) error {
	s.log.Info("AckCRDProxyPort", logfields.Listener, name)
	return nil
}

// AllocateCRDProxyPort implements PortAllocator.
func (s *staticPortAllocator) AllocateCRDProxyPort(name string) (uint16, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.allocated.Insert(name)
	return 1000, nil
}

// ReallocateCRDProxyPort implements PortAllocator.
func (s *staticPortAllocator) ReallocateCRDProxyPort(name string, expectedPort uint16) (uint16, error) {
	return 1001, nil
}

// ReleaseCRDProxyPort implements PortAllocator.
func (s *staticPortAllocator) ReleaseCRDProxyPort(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.allocated.Remove(name)
	s.log.Info("ReleaseCRDProxyPort", logfields.Listener, name)
	return nil
}

var _ PortAllocator = (*staticPortAllocator)(nil)

type mockFeatureMetrics struct{}

// AddCCEC implements CECMetrics.
func (m mockFeatureMetrics) AddCCEC() {
}

// AddCEC implements CECMetrics.
func (m mockFeatureMetrics) AddCEC() {
}

// DelCCEC implements CECMetrics.
func (m mockFeatureMetrics) DelCCEC() {
}

// DelCEC implements CECMetrics.
func (m mockFeatureMetrics) DelCEC() {
}

var _ FeatureMetrics = mockFeatureMetrics{}
