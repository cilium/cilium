// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package pool

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"

	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/grpc/connectivity"

	peerpb "github.com/cilium/cilium/api/v1/peer"
	peerTypes "github.com/cilium/cilium/pkg/hubble/peer/types"
	poolTypes "github.com/cilium/cilium/pkg/hubble/relay/pool/types"
	"github.com/cilium/cilium/pkg/lock"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/time"
)

type peer struct {
	mu lock.Mutex
	peerTypes.Peer
	conn            poolTypes.ClientConn
	connAttempts    int
	nextConnAttempt time.Time
}

// PeerManager manages a pool of peers (Peer) and associated gRPC connections.
// Peers and peer change notifications are obtained from a peer gRPC service.
type PeerManager struct {
	opts                 options
	updated              chan string
	wg                   sync.WaitGroup
	stop                 chan struct{}
	peerServiceConnected atomic.Bool
	mu                   lock.RWMutex
	peers                map[string]*peer
	metrics              *PoolMetrics
}

type Status struct {
	PeerServiceConnected bool
	AvailablePeers       int
}

// NewPeerManager creates a new manager that connects to a peer gRPC service to
// manage peers and a connection to every peer's gRPC API.
func NewPeerManager(registry prometheus.Registerer, options ...Option) (*PeerManager, error) {
	opts := defaultOptions
	opts.backoff = defaultBackoff(opts.log)
	for _, opt := range options {
		if err := opt(&opts); err != nil {
			return nil, fmt.Errorf("failed to apply option: %w", err)
		}
	}
	metrics := NewPoolMetrics(registry)
	return &PeerManager{
		peers:                make(map[string]*peer),
		updated:              make(chan string, 100),
		stop:                 make(chan struct{}),
		opts:                 opts,
		metrics:              metrics,
		peerServiceConnected: atomic.Bool{},
	}, nil
}

// Start starts the manager.
func (m *PeerManager) Start() {
	m.wg.Add(3)
	go func() {
		defer m.wg.Done()
		m.watchNotifications()
	}()
	go func() {
		defer m.wg.Done()
		m.manageConnections()
	}()
	go func() {
		defer m.wg.Done()
		m.reportConnectionStatus()
	}()
}

func (m *PeerManager) watchNotifications() {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		<-m.stop
		cancel()
	}()
connect:
	for {
		cl, err := m.opts.peerClientBuilder.Client(m.opts.peerServiceAddress)
		if err != nil {
			m.opts.log.Info(
				"Failed to create peer client for peers synchronization; will try again after the timeout has expired",
				logfields.Error, err,
				logfields.Target, m.opts.peerServiceAddress,
			)
			select {
			case <-m.stop:
				return
			case <-time.After(m.opts.retryTimeout):
				continue
			}
		}
		client, err := cl.Notify(ctx, &peerpb.NotifyRequest{})
		if err != nil {
			cl.Close()
			m.opts.log.Info(
				"Failed to create peer notify client for peers change notification; will try again after the timeout has expired",
				logfields.Error, err,
				logfields.ConnectionTimeout, m.opts.retryTimeout,
			)
			select {
			case <-m.stop:
				return
			case <-time.After(m.opts.retryTimeout):
				continue
			}
		}
		m.peerServiceConnected.Store(true)
		// names of the peers that exist according to the current stream, only
		// kept until PEER_LIST_DONE has been handled
		current := make(map[string]struct{})
		for {
			select {
			case <-m.stop:
				cl.Close()
				return
			default:
			}
			cn, err := client.Recv()
			if err != nil {
				cl.Close()
				m.opts.log.Info(
					"Error while receiving peer change notification; will try again after the timeout has expired",
					logfields.Error, err,
					logfields.ConnectionTimeout, m.opts.retryTimeout,
				)
				m.peerServiceConnected.Store(false)
				select {
				case <-m.stop:
					return
				case <-time.After(m.opts.retryTimeout):
					continue connect
				}
			}
			m.opts.log.Info(
				"Received peer change notification",
				logfields.ChangeNotification, cn,
			)
			p := peerTypes.FromChangeNotification(cn)
			switch cn.GetType() {
			case peerpb.ChangeNotificationType_PEER_ADDED:
				if current != nil {
					current[p.Name] = struct{}{}
				}
				m.upsert(p)
			case peerpb.ChangeNotificationType_PEER_DELETED:
				delete(current, p.Name) // no-op once current is nil
				m.remove(p)
			case peerpb.ChangeNotificationType_PEER_UPDATED:
				if current != nil {
					current[p.Name] = struct{}{}
				}
				m.upsert(p)
			case peerpb.ChangeNotificationType_PEER_LIST_DONE:
				if current != nil {
					m.removeStale(current)
					current = nil
				}
			}
		}
	}
}

func (m *PeerManager) manageConnections() {
	for {
		select {
		case <-m.stop:
			return
		case name := <-m.updated:
			m.mu.RLock()
			p := m.peers[name]
			m.mu.RUnlock()
			m.wg.Add(1)
			go func(p *peer) {
				defer m.wg.Done()
				// a connection request has been made, make sure to attempt a connection
				m.connect(p, true)
			}(p)
		case <-time.After(m.opts.connCheckInterval):
			m.mu.RLock()
			for _, p := range m.peers {
				m.wg.Add(1)
				go func(p *peer) {
					defer m.wg.Done()
					m.connect(p, false)
				}(p)
			}
			m.mu.RUnlock()
		}
	}
}

func (m *PeerManager) reportConnectionStatus() {
	for {
		select {
		case <-m.stop:
			return
		case <-time.After(m.opts.connStatusInterval):
			m.mu.RLock()
			connStates := make(map[connectivity.State]uint32)
			var nilConnPeersNum uint32 = 0
			for _, p := range m.peers {
				p.mu.Lock()
				if p.conn == nil {
					nilConnPeersNum++
					p.mu.Unlock()
					continue
				}
				state := p.conn.GetState()
				connStates[state] = connStates[state] + 1
				p.mu.Unlock()
			}
			m.mu.RUnlock()
			m.metrics.ObservePeerConnectionStatus(connStates, nilConnPeersNum)
		}
	}
}

// Stop stops the manager.
func (m *PeerManager) Stop() {
	close(m.stop)
	m.wg.Wait()
}

// List implements observer.PeerLister.List.
func (m *PeerManager) List() []poolTypes.Peer {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if len(m.peers) == 0 {
		return nil
	}
	peers := make([]poolTypes.Peer, 0, len(m.peers))
	for _, v := range m.peers {
		// note: there shouldn't be null entries in the map
		v.mu.Lock()
		peers = append(peers, poolTypes.Peer{
			Peer: peerTypes.Peer{
				Name:          v.Name,
				Address:       v.Address,
				TLSEnabled:    v.TLSEnabled,
				TLSServerName: v.TLSServerName,
			},
			Conn: v.conn,
		})
		v.mu.Unlock()
	}
	return peers
}

// Status provides the status of the manager
func (m *PeerManager) Status() Status {
	m.mu.RLock()
	defer m.mu.RUnlock()
	availablePeers := 0
	for _, peer := range m.peers {
		peer.mu.Lock()
		if peer.conn != nil {
			state := peer.conn.GetState()
			if state != connectivity.TransientFailure && state != connectivity.Shutdown {
				availablePeers++
			}
		}
		peer.mu.Unlock()
	}
	return Status{
		PeerServiceConnected: m.peerServiceConnected.Load(),
		AvailablePeers:       availablePeers,
	}
}

func (m *PeerManager) upsert(hp *peerTypes.Peer) {
	if hp == nil {
		return
	}
	m.mu.Lock()

	p := m.peers[hp.Name]

	if p != nil && p.Peer.Equal(*hp) {
		// Nothing changed, we don't need to reconnect
		m.mu.Unlock()
		return
	}

	if p != nil {
		// Close old connection
		m.disconnect(p)
	}
	m.peers[hp.Name] = &peer{Peer: *hp}
	m.mu.Unlock()
	select {
	case <-m.stop:
	case m.updated <- hp.Name:
	}
}

func (m *PeerManager) remove(hp *peerTypes.Peer) {
	if hp == nil {
		return
	}
	m.mu.Lock()
	if p, ok := m.peers[hp.Name]; ok {
		m.disconnect(p)
		delete(m.peers, hp.Name)
	}
	m.mu.Unlock()
}

// removeStale removes the peers that are not in current. Their PEER_DELETED
// notification was missed, e.g. because the peer service was disconnected.
func (m *PeerManager) removeStale(current map[string]struct{}) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for name, p := range m.peers {
		if _, ok := current[name]; ok {
			continue
		}
		m.opts.log.Info("Removing stale peer", logfields.Peer, name)
		m.disconnect(p)
		delete(m.peers, name)
	}
}

func (m *PeerManager) connect(p *peer, ignoreBackoff bool) {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.conn != nil && p.conn.GetState() != connectivity.Shutdown {
		return // no need to attempt to connect
	}

	now := time.Now()
	if p.Address == nil || (p.nextConnAttempt.After(now) && !ignoreBackoff) {
		return
	}

	scopedLog := m.opts.log.With(
		logfields.Address, p.Address,
		logfields.TLS, p.TLSEnabled,
		logfields.Peer, p.Name,
	)

	scopedLog.Info("Connecting")
	conn, err := m.opts.clientConnBuilder.ClientConn(p.Address.String(), p.TLSServerName)
	if err != nil {
		duration := m.opts.backoff.Duration(p.connAttempts)
		p.nextConnAttempt = now.Add(duration)
		p.connAttempts++
		scopedLog.Warn(
			"Failed to create gRPC client",
			logfields.Error, err,
			logfields.NextTryIn, duration,
		)
		return
	}
	p.nextConnAttempt = time.Time{}
	p.connAttempts = 0
	p.conn = conn
	scopedLog.Info("Connected")
}

func (m *PeerManager) disconnect(p *peer) {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.conn == nil {
		return
	}

	scopedLog := m.opts.log.With(
		logfields.Address, p.Address,
		logfields.TLS, p.TLSEnabled,
		logfields.Peer, p.Name,
	)

	scopedLog.Info("Disconnecting")
	if err := p.conn.Close(); err != nil {
		scopedLog.Warn("Failed to properly close gRPC client connection", logfields.Error, err)
	}
	p.conn = nil
	scopedLog.Info("Disconnected")
}
