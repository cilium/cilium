// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package proxyports

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"log/slog"
	"math/rand/v2"
	"os"
	"path/filepath"

	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/job"
	"github.com/google/renameio/v2"
	jsoniter "github.com/json-iterator/go"
	"github.com/spf13/pflag"

	"github.com/cilium/cilium/pkg/datapath/iptables"
	"github.com/cilium/cilium/pkg/lock"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/proxy/types"
	"github.com/cilium/cilium/pkg/time"
)

// field names used while logging
const (
	fieldProxyRedirectID = "id"

	// portReuseDelay is the delay until a port is being reused
	portReuseDelay = 5 * time.Minute

	// The filename for the allocated proxy ports. This is periodically
	// written, and restored on restart.
	// The full path is, by default, /run/cilium/state/proxy_ports_state.json
	proxyPortsFile = "proxy_ports_state.json"
)

type DatapathUpdater interface {
	InstallProxyRules(proxyPort uint16, name string)
	RestoredProxyPorts() iter.Seq2[string, uint16]
	RestoredProxyPort(name string) uint16
}

type state uint8

const (
	stateNone         state = iota // No previous datapath port or configured listener.
	stateReserved                  // rulesPort is a candidate for allocation.
	stateConfigured                // proxyPort is allocated and awaiting acknowledgment.
	stateRecovered                 // Previous datapath port still useful for redirects.
	stateAcknowledged              // Acknowledged with datapath rules installed.
)

type ProxyPort struct {
	// proxy type this port applies to (immutable)
	ProxyType types.ProxyType
	// 'true' for Ingress, 'false' for egress (immutable)
	// 'false' for CRD redirects, which are accessed by name only.
	Ingress bool

	// All fields below are protected by ProxyPorts.mutex.

	// state of this proxy port
	state state
	// isStatic is true when the listener on the proxy port is incapable
	// of stopping and/or being reconfigured with a new proxy port once it has been
	// first started. Set 'true' by SetProxyPort(), which is only called for
	// static listeners (currently only DNS proxy).
	isStatic bool
	// proxyPort is the allocated listening port. It can remain allocated
	// after CEC withdrawal while existing redirects still reference it.
	proxyPort uint16
	// rulesPort is the most recent datapath port, acknowledged locally or
	// recovered at startup. Another listener may have since allocated it.
	rulesPort uint16
	// nRedirects is the number of redirects using this proxy port, plus the
	// permanent reference held by the DNS proxy.
	nRedirects int
	// cancel for delayed release. Call if non-nil when a new reference is taken to cancel out a pending delayed release
	releaseCancel func()
}

func (pp *ProxyPort) canRedirectCRD() bool {
	return pp.ProxyType == types.ProxyTypeCRD && !pp.Ingress && pp.state >= stateRecovered
}

type proxyPortsMap map[string]*ProxyPort

// proxyPort is the persisted port snapshot, without mutable allocator state.
type proxyPort struct {
	Type    types.ProxyType `json:"type"`
	Ingress bool            `json:"ingress"`
	Port    uint16          `json:"port"`
}

type ProxyPorts struct {
	logger *slog.Logger

	// rangeMin is the minimum port used for proxy port allocation
	rangeMin uint16

	// rangeMax is the maximum port used for proxy port allocation.
	// If port is unspecified, the proxy will automatically allocate
	// ports out of the rangeMin-rangeMax range.
	rangeMax uint16

	restoredProxyPortsStaleLimit uint

	// restoreComplete is closed when previous ports have been restored
	restoreComplete chan struct{}

	// Datapath updater for installing and removing proxy rules for a single
	// proxy port
	datapathUpdater DatapathUpdater

	// path where the set of proxyPorts is persisted on the filesystem for restoration on
	// restart
	proxyPortsPath string

	// Trigger for storing proxy ports on to file
	Trigger job.Trigger

	// mutex is the lock required when accessing fields below or
	// any of the mutable fields of a specific ProxyPort.
	mutex lock.RWMutex

	// allocatedPorts is the map of all allocated proxy ports
	// 'true' - port is currently in use
	// 'false' - port has been used the past, and can be reused if needed
	allocatedPorts map[uint16]bool

	// proxyPorts defaults to a map of all supported proxy ports.
	// In addition, it also manages dynamically created proxy ports (e.g. CEC).
	proxyPorts proxyPortsMap
}

func NewProxyPorts(
	logger *slog.Logger,
	config ProxyPortsConfig,
	datapathUpdater iptables.Manager,
) *ProxyPorts {
	return &ProxyPorts{
		logger:                       logger,
		rangeMin:                     config.ProxyPortrangeMin,
		rangeMax:                     config.ProxyPortrangeMax,
		restoredProxyPortsStaleLimit: config.RestoredProxyPortsAgeLimit,
		restoreComplete:              make(chan struct{}),
		datapathUpdater:              datapathUpdater,
		proxyPortsPath:               filepath.Join(option.Config.StateDir, proxyPortsFile),
		allocatedPorts:               make(map[uint16]bool),
		proxyPorts:                   defaultProxyPortMap(),
	}
}

type ProxyPortsConfig struct {
	ProxyPortrangeMin          uint16
	ProxyPortrangeMax          uint16
	RestoredProxyPortsAgeLimit uint
}

// Validate checks that the configured allocation range contains only valid ports.
func (c ProxyPortsConfig) Validate() error {
	minPort, maxPort := c.ProxyPortrangeMin, c.ProxyPortrangeMax
	if minPort == 0 || minPort > maxPort {
		return fmt.Errorf("proxy-portrange-min and proxy-portrange-max must satisfy 1 <= min <= max (got %d and %d)", minPort, maxPort)
	}
	return nil
}

func (r ProxyPortsConfig) Flags(flags *pflag.FlagSet) {
	flags.Uint16("proxy-portrange-min", 10000, "Start of port range that is used to allocate ports for L7 proxies.")
	flags.Uint16("proxy-portrange-max", 20000, "End of port range that is used to allocate ports for L7 proxies.")
	flags.Uint("restored-proxy-ports-age-limit", 15, "Time after which a restored proxy ports file is considered stale (in minutes)")
}

func (p *ProxyPorts) GetStatusInfo() (rangeMin, rangeMax, nPorts uint16) {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	for _, pp := range p.proxyPorts {
		if pp.nRedirects > 0 {
			nPorts++
		}
	}
	return p.rangeMin, p.rangeMax, nPorts
}

func defaultProxyPortMap() proxyPortsMap {
	return proxyPortsMap{
		"cilium-http-egress": {
			ProxyType: types.ProxyTypeHTTP,
			Ingress:   false,
		},
		"cilium-http-ingress": {
			ProxyType: types.ProxyTypeHTTP,
			Ingress:   true,
		},
		"cilium-tls-egress": {
			ProxyType: types.ProxyTypeTLS,
			Ingress:   false,
		},
		"cilium-tls-ingress": {
			ProxyType: types.ProxyTypeTLS,
			Ingress:   true,
		},
		types.DNSProxyName: {
			ProxyType: types.ProxyTypeDNS,
			Ingress:   false,
		},
	}
}

// allocatePort selects and claims a port under p.mutex. The previous port can still be
// bound by the listener that is being restored. A bind failure can retry
// without that preference.
func (p *ProxyPorts) allocatePort(previous uint16) (uint16, error) {
	if previous != 0 && !p.allocatedPorts[previous] {
		p.allocatedPorts[previous] = true
		return previous, nil
	}
	// Get a snapshot of the TCP and UDP ports already open locally.
	openLocalPorts := p.GetOpenLocalPorts()

	// TODO: Maybe not create a large permutation each time?
	portRange := rand.Perm(int(p.rangeMax-p.rangeMin) + 1)

	// Keep the first released port as a fallback while looking for a fresh one.
	var selected uint16
	for _, offset := range portRange {
		port := p.rangeMin + uint16(offset)
		inUse, used := p.allocatedPorts[port]
		if inUse || (used && selected != 0) {
			continue
		}
		if _, open := openLocalPorts[port]; open {
			continue
		}

		selected = port
		if !used {
			break
		}
	}
	if selected == 0 {
		return 0, fmt.Errorf("no available proxy ports")
	}
	p.allocatedPorts[selected] = true
	return selected, nil
}

func (p *ProxyPorts) AllocatePort(pp *ProxyPort, retry bool) (uint16, error) {
	p.mutex.Lock()
	defer p.mutex.Unlock()

	if pp.ProxyType == types.ProxyTypeCRD {
		return 0, errors.New("CRD proxy ports must be allocated by CEC reconciliation")
	}

	if pp.state >= stateConfigured {
		return pp.proxyPort, nil
	}

	previous := pp.rulesPort
	if retry {
		previous = 0
	}
	port, err := p.allocatePort(previous)
	if err != nil {
		return 0, err
	}
	pp.proxyPort = port
	pp.state = stateConfigured
	return port, nil
}

// AllocateCRDProxyPort reserves a listener port, or returns its current port.
// Confirm the returned port with AckCRDProxyPort after a successful proxy
// wait. Release CEC ownership with ReleaseCRDProxyPort when withdrawing the listener.
func (p *ProxyPorts) AllocateCRDProxyPort(name string) (uint16, error) {
	p.mutex.Lock()
	defer p.mutex.Unlock()

	pp := p.proxyPorts[name]
	if pp == nil || pp.Ingress {
		pp = &ProxyPort{ProxyType: types.ProxyTypeCRD, Ingress: false}
	}

	if pp.state >= stateConfigured {
		return pp.proxyPort, nil
	}

	// If old redirects still hold this listener's port, reclaim it.
	if pp.proxyPort == 0 {
		port, err := p.allocatePort(pp.rulesPort)
		if err != nil {
			return 0, err
		}
		pp.proxyPort = port
	}
	p.proxyPorts[name] = pp
	pp.state = stateConfigured

	p.logger.Debug("AllocateProxyPort: allocated proxy port",
		fieldProxyRedirectID, name,
		logfields.ProxyPort, pp.proxyPort,
	)

	return pp.proxyPort, nil
}

// AllocatedCRDProxyPort returns the current reservation and its ACK status.
// A zero port means the CEC controller holds no reservation for the listener.
func (p *ProxyPorts) AllocatedCRDProxyPort(name string) (uint16, bool) {
	p.mutex.RLock()
	defer p.mutex.RUnlock()

	pp := p.proxyPorts[name]
	if pp == nil || pp.ProxyType != types.ProxyTypeCRD || pp.state < stateConfigured {
		return 0, false
	}
	return pp.proxyPort, pp.state == stateAcknowledged
}

// ReallocateCRDProxyPort() reallocates a new port for listener 'name'.
// The listener must still use expectedPort.
func (p *ProxyPorts) ReallocateCRDProxyPort(name string, expectedPort uint16) (uint16, error) {
	p.mutex.Lock()
	defer p.mutex.Unlock()

	pp := p.proxyPorts[name]
	if pp == nil || pp.ProxyType != types.ProxyTypeCRD ||
		pp.state < stateConfigured || pp.proxyPort != expectedPort {
		return 0, fmt.Errorf("%w: port for %s changed", ErrProxyNotConfigured, name)
	}

	pp.rulesPort = 0
	p.reset(pp)

	port, err := p.allocatePort(0)
	if err != nil {
		return 0, err
	}
	pp.proxyPort = port
	pp.state = stateConfigured

	p.logger.Debug("ReallocateProxyPort: reallocated proxy port",
		fieldProxyRedirectID, name,
		logfields.ProxyPort, pp.proxyPort,
	)

	return pp.proxyPort, nil
}

func (pp *ProxyPort) addReference() {
	pp.nRedirects++
	if pp.releaseCancel != nil {
		pp.releaseCancel()
		pp.releaseCancel = nil
	}
}

// RestoreCRDProxyPort reuses a previously active CEC listener for
// endpoint policy during initial xDS seeding. For iptables TPROXY, the port
// must match the startup rule and seeding must finish during its grace period.
func (p *ProxyPorts) RestoreCRDProxyPort(name string, expectedPort uint16) {
	p.mutex.Lock()
	defer p.mutex.Unlock()

	requiresIptablesRules := option.Config.InstallIptRules && !option.Config.EnableBPFTProxy
	pp := p.proxyPorts[name]
	if pp != nil && pp.ProxyType == types.ProxyTypeCRD && !pp.Ingress &&
		pp.state == stateConfigured && pp.proxyPort == expectedPort && pp.rulesPort == expectedPort &&
		(!requiresIptablesRules || p.datapathUpdater.RestoredProxyPort(name) == expectedPort) {
		pp.state = stateRecovered
	}
}

// AckCRDProxyPort() marks the CRD proxy acknowledged
// and creates or updates the datapath rules accordingly.
// Does not take a reference on the proxy port. The listener must still use
// expectedPort, so a delayed ACK cannot confirm a different listening port.
func (p *ProxyPorts) AckCRDProxyPort(ctx context.Context, name string, expectedPort uint16) error {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	pp := p.proxyPorts[name]
	if pp == nil {
		return proxyNotFoundError(name)
	}
	if pp.ProxyType != types.ProxyTypeCRD {
		return fmt.Errorf("non CRD proxy port %s", name)
	}
	if pp.state < stateConfigured || pp.proxyPort != expectedPort {
		return fmt.Errorf("%w: port for %s changed", ErrProxyNotConfigured, name)
	}
	return p.ackProxyPort(name, pp)
}

// ReleaseCRDProxyPort withdraws the proxy port from new redirects.
// Its allocation remains reserved until the last existing redirect releases it.
func (p *ProxyPorts) ReleaseCRDProxyPort(name string) error {
	// Accessing p.proxyPorts requires the lock
	p.mutex.Lock()
	defer p.mutex.Unlock()

	pp := p.proxyPorts[name]
	if pp == nil {
		return fmt.Errorf("failed to find proxy port %s", name)
	}

	if pp.ProxyType != types.ProxyTypeCRD {
		return fmt.Errorf("non CRD proxy port %s", name)
	}
	// Withdraw CEC ownership. Existing redirects retain the reservation
	// until the last reference is released.
	if pp.nRedirects == 0 {
		p.reset(pp)
	} else {
		pp.unconfigure()
	}
	return nil
}

// AckProxyPortWithReference() marks the proxy of the given type as successfully
// created and creates or updates the datapath rules accordingly.
// Takes a reference on the proxy port.
func (p *ProxyPorts) AckProxyPortWithReference(ctx context.Context, name string) error {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	pp := p.proxyPorts[name]
	if pp == nil {
		return proxyNotFoundError(name)
	}
	if pp.ProxyType == types.ProxyTypeCRD {
		return fmt.Errorf("CRD proxy port not supported: %s", name)
	}
	err := p.ackProxyPort(name, pp) // creates datapath rules
	if err == nil {
		pp.addReference()
	}
	return err
}

// AckProxyPort() marks the proxy of the given type as successfully
// created and creates or updates the datapath rules accordingly.
// Does NOT take a reference on the proxy port.
func (p *ProxyPorts) AckProxyPort(ctx context.Context, name string) error {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	pp := p.proxyPorts[name]
	if pp == nil {
		return proxyNotFoundError(name)
	}
	if pp.ProxyType == types.ProxyTypeCRD {
		return fmt.Errorf("CRD proxy port not supported: %s", name)
	}
	return p.ackProxyPort(name, pp)
}

// ackProxyPort marks the allocation acknowledged and installs datapath rules.
// It does not change the reference count.
// Must be called with mutex held!
func (p *ProxyPorts) ackProxyPort(name string, pp *ProxyPort) error {
	if pp.state == stateAcknowledged {
		return nil
	}
	scopedLog := p.logger.With(fieldProxyRedirectID, name)

	if pp.proxyPort == 0 {
		return fmt.Errorf("ackProxyPort: zero port on %s not allowed", name)
	}

	// Datapath rules are added only after we know the proxy configuration
	// with the actual port number has succeeded. Deletion of the rules
	// is delayed after the redirects have been removed to the point
	// when we know the port number changes. This is to reduce the churn
	// in the datapath, but means that the datapath rules may exist even
	// if the proxy is not currently configured.

	if pp.rulesPort != pp.proxyPort {
		scopedLog.Info("Adding new proxy port rules",
			logfields.Name, name,
			logfields.ProxyPort, pp.proxyPort,
		)
	}
	// A checkpoint is only a port hint. Confirm the rules with this agent's
	// datapath reconciler even if the port number was reused.
	p.datapathUpdater.InstallProxyRules(pp.proxyPort, name)
	pp.rulesPort = pp.proxyPort
	pp.state = stateAcknowledged
	p.Trigger.Trigger()
	scopedLog.Debug("AckProxyPort: acked proxy port", logfields.ProxyPort, pp.proxyPort)
	return nil
}

// releaseProxyPort() decreases the use count and frees the port if no users remain
// Must be called with mutex held!
func (p *ProxyPorts) releaseProxyPort(name string, portReuseWait time.Duration) error {
	pp := p.proxyPorts[name]
	if pp == nil {
		return fmt.Errorf("failed to find proxy port %s", name)
	}

	if pp.nRedirects <= 0 {
		nRedirects := pp.nRedirects
		pp.nRedirects = 0
		return fmt.Errorf("failed to release proxy port with has non-positive reference count: %d", nRedirects)
	}

	pp.nRedirects--

	// A configured CRD port belongs to the CEC even without endpoint redirects.
	if pp.ProxyType == types.ProxyTypeCRD {
		if pp.nRedirects == 0 && pp.state < stateConfigured && pp.proxyPort != 0 {
			p.reset(pp)
		}
		return nil
	}

	// Check the last reference and reset under the same lock. A failed endpoint
	// must not reset an allocation still used by another endpoint awaiting ACK.
	if pp.nRedirects == 0 && !pp.isStatic && pp.state < stateAcknowledged {
		if pp.proxyPort != 0 {
			p.reset(pp)
		}
		return nil
	}

	// Acknowledged dynamic ports are released after a delay if no users return.
	// Static ports remain configured.
	if !pp.isStatic && pp.nRedirects == 0 && pp.releaseCancel == nil {
		ctx, cancel := context.WithCancel(context.Background())
		pp.releaseCancel = cancel

		go func() {
			select {
			case <-time.After(portReuseWait):
				p.mutex.Lock()
				defer p.mutex.Unlock()

				if pp.nRedirects == 0 {
					pp.releaseCancel = nil
					p.logger.Debug("Delayed release of proxy port",
						fieldProxyRedirectID, name,
						logfields.ProxyPort, pp.proxyPort,
					)
					p.reset(pp)

					// Leave the datapath rules behind on the hope that they get reused
					// later.  This becomes possible when we are able to keep the proxy
					// listeners configured also when there are no redirects.
				}
			case <-ctx.Done():
			}
		}()
	}

	return nil
}

func (p *ProxyPorts) GetRulesPort(name string) (uint16, error) {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	pp := p.proxyPorts[name]
	if pp == nil {
		return 0, proxyNotFoundError(name)
	}
	return pp.rulesPort, nil
}

// unconfigure clears listener readiness while retaining the last datapath port
// as a candidate. Callers hold ProxyPorts.mutex.
func (pp *ProxyPort) unconfigure() {
	pp.state = stateNone
	if pp.rulesPort != 0 {
		pp.state = stateReserved
	}
}

// reset frees the allocation. Callers hold p.mutex.
func (p *ProxyPorts) reset(pp *ProxyPort) {
	if pp.proxyPort != 0 {
		p.allocatedPorts[pp.proxyPort] = false
		pp.proxyPort = 0
	}
	pp.unconfigure()
}

// FindByType returns a ProxyPort matching the given type, listener name, and direction, if
// found.
// Adds reference bound to the returned ProxyPort to prevent it being concurrently released.
// Reference must be released with ReleaseProxyPort.
// Must NOT be called with mutex held!
func (p *ProxyPorts) FindByTypeWithReference(l7Type types.ProxyType, listener string, ingress bool) (string, *ProxyPort) {
	p.mutex.Lock()
	defer p.mutex.Unlock()

	portType := l7Type
	switch l7Type {
	case types.ProxyTypeCRD:
		// CRD proxy ports are dynamically created, look up by name
		// 'ingress' is always false for CRD type
		if pp, ok := p.proxyPorts[listener]; ok && pp.canRedirectCRD() {
			pp.addReference()
			return listener, pp
		}
		p.logger.Debug("findProxyPortByType: can not find crd listener",
			logfields.Listener, listener,
			logfields.ProxyPort, p.proxyPorts,
		)
		return "", nil
	case types.ProxyTypeDNS, types.ProxyTypeHTTP, types.ProxyTypeTLS:
		// Look up by the given type
	}
	// proxyPorts is small enough to not bother indexing it.
	for name, pp := range p.proxyPorts {
		if pp.ProxyType == portType && pp.Ingress == ingress {
			pp.addReference()
			return name, pp
		}
	}
	return "", nil
}

var ErrProxyNotConfigured = errors.New("proxy not configured")

func proxyNotFoundError(name string) error {
	return fmt.Errorf("unrecognized proxy: %s", name)
}

// must be called with mutex NOT held via p.proxyPortsTrigger
func (p *ProxyPorts) StoreProxyPorts(ctx context.Context) error {
	if p.proxyPortsPath == "" {
		return nil // this is a unit test
	}
	scopedLogger := p.logger.With(logfields.Path, p.proxyPortsPath)

	// use renameio to prevent partial writes
	out, err := renameio.NewPendingFile(p.proxyPortsPath, renameio.WithExistingPermissions(), renameio.WithPermissions(0o600))
	if err != nil {
		scopedLogger.Error("failed to prepare proxy ports file", logfields.Error, err)
		return err
	}
	defer out.Cleanup()

	jw := jsoniter.ConfigFastest.NewEncoder(out)

	portsMap := make(map[string]proxyPort)
	p.mutex.Lock()
	// Snapshot while holding the lock; encoding must not read mutable allocator fields.
	for name, pp := range p.proxyPorts {
		// A restored redirect may still need the same port if the agent
		// restarts again while waiting for its first ACK.
		if pp.proxyPort != 0 && pp.state >= stateRecovered {
			portsMap[name] = proxyPort{Type: pp.ProxyType, Ingress: pp.Ingress, Port: pp.proxyPort}
		}
	}
	p.mutex.Unlock()

	if err := jw.Encode(portsMap); err != nil {
		scopedLogger.Error("failed to marshal proxy ports state", logfields.Error, err)
		return err
	}
	if err := out.CloseAtomicallyReplace(); err != nil {
		scopedLogger.Error("failed to write proxy ports file", logfields.Error, err)
		return err
	}
	scopedLogger.Debug("Wrote proxy ports state")
	return nil
}

var errStaleProxyPortsFile = errors.New("proxy ports file is too old")

// restore proxy ports from file created earlier by storeProxyPorts
// must be called with mutex held
func (p *ProxyPorts) restoreProxyPortsFromFile(restoredProxyPortsStaleLimit uint) error {
	scopedLogger := p.logger.With(logfields.Path, p.proxyPortsPath)

	// Check that the file exists and is not too old
	stat, err := os.Stat(p.proxyPortsPath)
	if err != nil {
		return err
	}
	if time.Since(stat.ModTime()) > time.Duration(restoredProxyPortsStaleLimit)*time.Minute {
		return errStaleProxyPortsFile
	}

	// Read in checkpoint file
	fp, err := os.Open(p.proxyPortsPath)
	if err != nil {
		return err
	}
	defer fp.Close()

	jr := jsoniter.ConfigFastest.NewDecoder(fp)
	var portsMap map[string]proxyPort
	if err := jr.Decode(&portsMap); err != nil {
		return err
	}

	for name, pp := range portsMap {
		if pp.Port == 0 {
			return fmt.Errorf("restored proxy port %q is zero", name)
		}
		if existing := p.proxyPorts[name]; existing != nil {
			if existing.proxyPort != 0 {
				continue // do not overwrite explicitly set port
			}
		}
		port := &ProxyPort{
			ProxyType: pp.Type,
			Ingress:   pp.Ingress,
			rulesPort: pp.Port,
			state:     stateReserved,
		}
		p.proxyPorts[name] = port
		if _, used := p.allocatedPorts[pp.Port]; !used {
			p.allocatedPorts[pp.Port] = false
		}
		scopedLogger.Debug("RestoreProxyPorts: preallocated proxy port",
			fieldProxyRedirectID, name,
			logfields.ProxyPort, pp.Port)
	}
	return nil
}

// restoreProxyPortsFromIptables tries to find earlier port numbers from datapath and use them
// as defaults for proxy ports
// must be called with mutex held
func (p *ProxyPorts) restoreProxyPortsFromIptables() {
	for name, port := range p.datapathUpdater.RestoredProxyPorts() {
		if port == 0 {
			continue
		}
		pp := p.proxyPorts[name]
		if pp != nil {
			if pp.proxyPort != 0 {
				continue // do not overwrite explicitly set port
			}
			pp.state = stateReserved
			pp.rulesPort = port
		} else {
			// Only CRD type proxy ports can be dynamically allocated. Assume a port
			// from datapath with an unknown name was for a dynamically allocated CRD
			// proxy and pre-allocate a proxy port for it.
			// CRD proxy ports always have 'ingress' as 'false'.
			pp = &ProxyPort{
				ProxyType: types.ProxyTypeCRD,
				Ingress:   false,
				rulesPort: port,
				state:     stateReserved,
			}
			p.proxyPorts[name] = pp
		}
		if _, used := p.allocatedPorts[port]; !used {
			p.allocatedPorts[port] = false
		}
		p.logger.Debug("RestoreProxyPorts: preallocated proxy port from iptables",
			fieldProxyRedirectID, name,
			logfields.ProxyPort, port)
	}
}

// Exported API

// RestoreProxyPorts reserves earlier port numbers, preferring the checkpoint.
// It reports a checkpoint failure after falling back to the startup rules.
func (p *ProxyPorts) RestoreProxyPorts(_ context.Context, health cell.Health) error {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	defer close(p.restoreComplete)

	if err := p.restoreProxyPortsFromFile(p.restoredProxyPortsStaleLimit); err != nil {
		p.logger.Info("Restoring proxy ports from file failed, falling back to restoring from iptables rules",
			logfields.Path, p.proxyPortsPath,
			logfields.Error, err,
		)
		p.restoreProxyPortsFromIptables()

		restoreErr := fmt.Errorf("failed to restore proxy ports from file - fallback to restore from iptables rules: %w", err)
		health.Degraded("restore from file failed", restoreErr)
		return restoreErr
	}
	return nil
}

// RestoreComplete returns a chan that is closed when port restoration is complete.
func (p *ProxyPorts) RestoreComplete() <-chan struct{} {
	return p.restoreComplete
}

// GetProxyPort returns an allocated port, or an error if it is unavailable.
// CRD ports require acknowledgment. DNS bootstrap can also read its previous
// port before binding the new listener.
func (p *ProxyPorts) GetProxyPort(name string) (port uint16, isStatic bool, err error) {
	return p.getProxyPort(name, false)
}

// GetRedirectPort includes CEC allocations restored for policy redirects.
func (p *ProxyPorts) GetRedirectPort(name string) (uint16, error) {
	port, _, err := p.getProxyPort(name, true)
	return port, err
}

func (p *ProxyPorts) getProxyPort(name string, forRedirect bool) (uint16, bool, error) {
	// Accessing pp.proxyPort requires the lock
	p.mutex.RLock()
	defer p.mutex.RUnlock()

	pp := p.proxyPorts[name]
	if pp == nil {
		return 0, false, proxyNotFoundError(name)
	}
	if !forRedirect && pp.ProxyType == types.ProxyTypeDNS && pp.state == stateReserved &&
		!p.allocatedPorts[pp.rulesPort] {
		return pp.rulesPort, false, nil
	}
	if pp.proxyPort == 0 || pp.ProxyType == types.ProxyTypeCRD &&
		(pp.Ingress || pp.state < stateAcknowledged && (!forRedirect || !pp.canRedirectCRD())) {
		return 0, false, fmt.Errorf("%w: %s", ErrProxyNotConfigured, name)
	}

	return pp.proxyPort, pp.isStatic, nil
}

// ReleaseProxyPort releases one redirect reference. Proxy-managed allocations
// reset immediately if unacknowledged, or after a delay if acknowledged, when
// their last reference is released. CRD allocations are freed once withdrawn
// and unreferenced. Static allocations remain configured.
func (p *ProxyPorts) ReleaseProxyPort(name string) error {
	// Accessing p.proxyPorts requires the lock
	p.mutex.Lock()
	defer p.mutex.Unlock()
	return p.releaseProxyPort(name, portReuseDelay)
}

// SetProxyPort() marks the proxy 'name' as successfully created with proxy port 'port'.
// Another call to AckProxyPort(name) is needed to update the datapath rules accordingly.
// This should only be called for proxies that have a static listener that is already listening on
// 'port'. May only be called once per proxy.
func (p *ProxyPorts) SetProxyPort(name string, proxyType types.ProxyType, port uint16, ingress bool) error {
	p.mutex.Lock()
	defer p.mutex.Unlock()

	pp := p.proxyPorts[name]
	if proxyType == types.ProxyTypeCRD || pp != nil && pp.ProxyType == types.ProxyTypeCRD {
		return fmt.Errorf("CRD proxy port not supported: %s", name)
	}
	if pp == nil {
		pp = &ProxyPort{ProxyType: proxyType, Ingress: ingress}
		p.proxyPorts[name] = pp
	}
	if pp.nRedirects > 0 {
		return fmt.Errorf("failed to set proxy port to %d: proxy %s is already configured on %d", port, name, pp.proxyPort)
	}
	if pp.proxyPort != port && p.allocatedPorts[port] {
		return fmt.Errorf("failed to set proxy port %d: port is already allocated", port)
	}
	pp.proxyPort = port
	pp.isStatic = true // prevents release of the proxy port
	p.allocatedPorts[port] = true
	pp.state = stateConfigured
	return nil
}
