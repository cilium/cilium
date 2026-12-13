// Copyright (C) 2014-2021 Nippon Telegraph and Telephone Corporation.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//    http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
// implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dgryski/go-farm"
	"github.com/eapache/channels"
	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/osrg/gobgp/v4/api"
	"github.com/osrg/gobgp/v4/internal/pkg/debuglog"
	"github.com/osrg/gobgp/v4/internal/pkg/gr"
	"github.com/osrg/gobgp/v4/internal/pkg/netutils"
	"github.com/osrg/gobgp/v4/internal/pkg/table"
	"github.com/osrg/gobgp/v4/internal/pkg/version"
	"github.com/osrg/gobgp/v4/pkg/apiutil"
	"github.com/osrg/gobgp/v4/pkg/config/oc"
	"github.com/osrg/gobgp/v4/pkg/packet/bgp"
	"github.com/osrg/gobgp/v4/pkg/packet/bmp"
	"github.com/osrg/gobgp/v4/pkg/zebra"
)

type FSMOperation uint

const (
	FSMMgmtOp FSMOperation = iota
	FSMAccept
	FSMROAEvent
	FSMMessage

	FSMOperationTypeCount
)

// RFC 5881 requires the BFD server to listen on port 3784, and RFC 5883
// on port 4784 for multihop sessions. Per-peer BfdConfig.Port configures
// the destination port for outgoing packets and may differ, but the
// listen ports are not user-configurable.
const (
	BfdServerPort   = 3784
	bfdMultihopPort = 4784
)

type FSMTimingHook interface {
	Observe(op FSMOperation, tOp, tWait time.Duration)
}

type nopTimingHook struct{}

func (n nopTimingHook) Observe(op FSMOperation, tOp, tWait time.Duration) {}

type options struct {
	grpcAddress string
	grpcOption  []grpc.ServerOption
	logger      *slog.Logger
	logLevelVar *slog.LevelVar
	timingHook  FSMTimingHook
}

type ServerOption func(*options)

func GrpcListenAddress(addr string) ServerOption {
	return func(o *options) {
		o.grpcAddress = addr
	}
}

func GrpcOption(opt []grpc.ServerOption) ServerOption {
	return func(o *options) {
		o.grpcOption = opt
	}
}

func LoggerOption(logger *slog.Logger, levelVar *slog.LevelVar) ServerOption {
	return func(o *options) {
		o.logger = logger
		o.logLevelVar = levelVar
	}
}

func TimingHookOption(hook FSMTimingHook) ServerOption {
	return func(o *options) {
		o.timingHook = hook
	}
}

const propagateBucketCount = 2048

type sharedData struct {
	// mu is the server state lock. Serve takes it for writing around every
	// management operation, around passConnToPeer and around a ROA event. So
	// a management operation needs no further locking for the BgpServer
	// fields it touches. handleFSMMessage takes it for reading, which means
	// FSM callbacks run in parallel with each other but never with a
	// management operation.
	//
	// Code that runs in its own goroutine and reaches into BgpServer, such as
	// a BMP client, an MRT writer or the zebra client, must take mu before it
	// reads those fields. It must not hold mu while it calls a method that
	// runs a management operation, because the dispatcher needs the write
	// lock and that would deadlock. The pattern is to copy what is needed
	// under the lock and work on the copy.
	//
	// mu does not protect the RIB or the paths in it. TableManager and
	// RoutingPolicy have their own locks, GetDestinations hands out
	// snapshots, and attributes are rewritten on a clone rather than on a
	// stored path. A reader that has copied what it needs from BgpServer can
	// walk the RIB without mu.
	mu               sync.RWMutex
	propagateBuckets [propagateBucketCount]sync.Mutex
}

func newSharedData() *sharedData {
	return &sharedData{
		mu: sync.RWMutex{},
	}
}

func (d *sharedData) propagateBucket(path *table.Path) *sync.Mutex {
	if path == nil {
		return &d.propagateBuckets[0]
	}
	// An EVPN MAC/IP advertisement picks its bucket from its MAC address.
	// TableManager.Update can modify other destinations on MAC mobility: it
	// withdraws the local MAC/IP paths that carry the MAC of the received
	// path under other RDs, IP addresses and ESIs. All of them share the
	// bucket, so the modification and the notifications of one update stay
	// ordered against the other updates for the same MAC. The MAC is part of
	// the NLRI, so the bucket still depends only on the destination, as
	// peer.sentPaths requires, and a withdrawal lands in the bucket of the
	// advertisement it withdraws.
	if n, ok := path.GetNlri().(*bgp.EVPNNLRI); ok {
		if r, ok := n.RouteTypeData.(*bgp.EVPNMacIPAdvertisementRoute); ok {
			return d.bucketOf(r.MacAddress)
		}
	}
	// A VPN path picks its bucket from its NLRI without the RD and the MPLS
	// labels. A peer attached to a VRF gets the path converted by ToLocal,
	// which drops both, and its peer.sentPaths records the path under that
	// key. So paths of the same prefix with different RDs are different
	// destinations here, but they share one sentPaths entry of such a peer.
	// With one bucket for all of them, the entry is accessed under one
	// bucket only. The bucket still depends only on the destination, so a
	// peer without a VRF, which records the key with the RD, also gets one
	// bucket for each of its keys.
	switch f := path.GetFamily(); f {
	case bgp.RF_IPv4_VPN, bgp.RF_IPv6_VPN:
		if n, ok := path.GetNlri().(*bgp.LabeledVPNIPAddrPrefix); ok {
			return d.bucketOf([]byte(f.String() + n.Prefix.String()))
		}
	case bgp.RF_FS_IPv4_VPN, bgp.RF_FS_IPv6_VPN:
		if n, ok := path.GetNlri().(*bgp.FlowSpecNLRI); ok {
			var buf bytes.Buffer
			buf.WriteString(f.String())
			for _, v := range n.Value {
				buf.WriteString(v.String())
			}
			return d.bucketOf(buf.Bytes())
		}
	}
	// note: we can't use path.GetNlri().Serialize() here as peer.sentPaths is indexed by destLocalKey
	destLocalKey := path.GetDestLocalKey()
	return d.bucketOf([]byte(destLocalKey.Family.String() + destLocalKey.Prefix))
}

func (d *sharedData) bucketOf(key []byte) *sync.Mutex {
	return &d.propagateBuckets[farm.Hash64(key)%uint64(len(d.propagateBuckets))]
}

// BgpServer holds the BGP state. shared.mu covers every field below unless
// the field says otherwise, so read the comment on sharedData.mu before you
// touch one of them from outside a management operation.
type BgpServer struct {
	shared        *sharedData
	apiServer     *server
	bgpConfig     oc.Bgp
	acceptCh      chan net.Conn
	mgmtCh        chan *mgmtOp
	closeCh       chan struct{}
	policy        *table.RoutingPolicy // has its own lock
	listeners     []*netutils.TCPListener
	neighborMap   map[netip.Addr]*peer
	rrClusterIDs  map[netip.Addr]struct{}
	peerGroupMap  map[string]*peerGroup
	globalRib     *table.TableManager
	rsRib         *table.TableManager
	roaManager    *roaManager
	watcherMap    map[watchEventType][]*watcher // guarded by watcherMu
	watcherMu     sync.RWMutex
	zclient       *zebraClient
	bmpManager    *bmpClientManager
	mrtManager    *mrtManager
	roaTable      *table.ROATable // no lock of its own, so shared.mu covers it
	uuidMap       map[string]uuid.UUID
	bfdServer     *bfdServer // has its own lock
	keychainStore *tcpAoKeychainStore
	logger        *slog.Logger
	logLevelVar   *slog.LevelVar
	timingHook    FSMTimingHook
	// restart keeps our own graceful restart. restartMu protects it and the
	// timers that run for it. Like peer.grMu it is held only around a call
	// to restart and the Stop or AfterFunc of a timer: no other lock is
	// taken, no route is changed, and no mgmtOperation is queued while it
	// is held. FSM callbacks of different peers run in parallel under
	// shared.mu for reading, and all of them reach restart.
	restartMu     sync.Mutex
	restart       gr.Restart
	restartTimers map[gr.DeferralTimer]*time.Timer
	// manage lifecycle of the server
	// isServing is set by Serve and is never cleared. It says that Serve was
	// entered, not that it is still running. A server cannot be served twice:
	// closeCh is closed when Serve returns and a closed channel cannot be
	// reopened.
	isServing     atomic.Bool
	shutdownWG    *sync.WaitGroup
	runningCtx    context.Context
	runningCancel context.CancelFunc
}

func NewBgpServer(opt ...ServerOption) *BgpServer {
	opts := options{
		timingHook: nopTimingHook{},
	}
	for _, o := range opt {
		o(&opts)
	}
	logger := opts.logger
	lvl := opts.logLevelVar
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
		lvl = nil
	}
	roaTable := table.NewROATable(logger)
	shared := newSharedData()

	s := &BgpServer{
		shared:       shared,
		neighborMap:  make(map[netip.Addr]*peer),
		rrClusterIDs: make(map[netip.Addr]struct{}),
		peerGroupMap: make(map[string]*peerGroup),
		policy:       table.NewRoutingPolicy(logger),
		mgmtCh:       make(chan *mgmtOp),
		closeCh:      make(chan struct{}),
		watcherMap:   make(map[watchEventType][]*watcher),
		uuidMap:      make(map[string]uuid.UUID),
		roaManager:   newROAManager(roaTable, logger),
		roaTable:     roaTable,
		logger:       logger,
		logLevelVar:  lvl,
		timingHook:   opts.timingHook,
		shutdownWG:   &sync.WaitGroup{},
	}
	s.bmpManager = newBmpClientManager(s)
	s.mrtManager = newMrtManager(s)
	s.bfdServer = NewBfdServer(s, logger)
	s.keychainStore = newTcpAoKeychainStore()
	if len(opts.grpcAddress) != 0 {
		grpc.EnableTracing = false
		s.apiServer = newAPIserver(s, shared, grpc.NewServer(opts.grpcOption...), opts.grpcAddress)
		go func() {
			if err := s.apiServer.serve(); err != nil {
				logger.Error("failed to listen grpc port", slog.String("Error", err.Error()))
			}
		}()
	}
	return s
}

func (s *BgpServer) Stop() {
	if err := s.StopBgp(context.Background(), &api.StopBgpRequest{}); err != nil {
		s.logger.Error("failed to stop BGP server",
			slog.String("Topic", "BgpServer"),
			slog.Any("Error", err),
		)
	}

	if s.bfdServer != nil {
		s.bfdServer.Stop()
	}

	if s.apiServer != nil {
		s.apiServer.grpcServer.Stop()
	}
}

func (s *BgpServer) listListeners(addr string) []*net.TCPListener {
	list := make([]*net.TCPListener, 0, len(s.listeners))
	rhs := net.ParseIP(addr).To4() != nil
	for _, l := range s.listeners {
		host, _, _ := net.SplitHostPort(l.Addr().String())
		lhs := net.ParseIP(host).To4() != nil
		if lhs == rhs {
			list = append(list, l.Listener())
		}
	}
	return list
}

func (s *BgpServer) active() error {
	if s.bgpConfig.Global.Config.As == 0 {
		return fmt.Errorf("bgp server hasn't started yet")
	}
	return nil
}

type mgmtOp struct {
	f           func() error
	errCh       chan error
	checkActive bool // check BGP global setting is configured before calling f()
	timestamp   time.Time
}

func (s *BgpServer) handleMGMTOp(op *mgmtOp) {
	if op.checkActive {
		if err := s.active(); err != nil {
			op.errCh <- err
			return
		}
	}
	op.errCh <- op.f()
}

func (s *BgpServer) mgmtOperation(f func() error, checkActive bool) error {
	ch := make(chan error)
	op := &mgmtOp{
		f:           f,
		errCh:       ch,
		checkActive: checkActive,
		timestamp:   time.Now(),
	}
	select {
	case s.mgmtCh <- op:
		return <-ch
	case <-s.closeCh:
		return fmt.Errorf("server stopped")
	}
}

// startDeferralTimer starts the deferral timer of the session that has just
// reached Established. When the timer expires, the routes held back for the
// deferral are sent to the peer. The timer is stopped when the session ends
// (stopDeferralTimer) and when the peer is deleted: its context derives from
// the context of the FSM, which stopNeighbor cancels.
func (s *BgpServer) startDeferralTimer(peer *peer, d time.Duration) {
	ctx, cancel := context.WithCancel(peer.fsm.h.ctx)
	t := time.AfterFunc(d, func() {
		if ctx.Err() != nil {
			return
		}
		//nolint: errcheck // ignore error
		s.mgmtOperation(func() error {
			// The timer may expire just before it is stopped. Then this
			// function is already queued, so check again.
			if ctx.Err() != nil {
				return nil
			}
			s.softResetOutPeer(peer, bgp.Family(0), true)
			return nil
		}, false)
	})
	peer.fsm.lock.Lock()
	if peer.deferralCancel != nil {
		peer.deferralCancel()
	}
	peer.deferralCancel = func() {
		cancel()
		t.Stop()
	}
	peer.fsm.lock.Unlock()
}

// mgmtOperationWithContext permits cancellation while queueing or waiting for
// management. Recheck under shared.mu so canceled queued work has no effect.
// Cancellation cannot roll back an operation that has already started.
func (s *BgpServer) mgmtOperationWithContext(ctx context.Context, f func() error, checkActive bool) error {
	ch := make(chan error, 1)
	op := &mgmtOp{
		f: func() error {
			if err := ctx.Err(); err != nil {
				return err
			}
			return f()
		},
		errCh: ch, checkActive: checkActive, timestamp: time.Now(),
	}
	select {
	case s.mgmtCh <- op:
	case <-ctx.Done():
		return ctx.Err()
	case <-s.closeCh:
		return fmt.Errorf("server stopped")
	}
	select {
	case err := <-ch:
		return err
	case <-ctx.Done():
		return ctx.Err()
	case <-s.closeCh:
		return fmt.Errorf("server stopped")
	}
}

func (s *BgpServer) startFsmHandler(peer *peer) {
	callback := func(e *fsmMsg) {
		s.handleFSMMessage(peer, e)
	}
	peer.startFSM(s.shutdownWG, callback)
}

func (s *BgpServer) passConnToPeer(conn net.Conn) {
	remoteAddr := conn.RemoteAddr()
	tcpAddr, ok := remoteAddr.(*net.TCPAddr)
	if !ok {
		s.logger.Warn("Failed to get TCPAddr from RemoteAddr",
			slog.String("Topic", "Server"),
			slog.String("Remote Addr", remoteAddr.String()),
		)
		conn.Close()
		return
	}
	addr, _ := netip.AddrFromSlice(tcpAddr.IP)
	addr = addr.WithZone(tcpAddr.Zone)

	peer, found := s.neighborMap[addr]
	if found {
		adminStateNotUp := peer.AdminState() != adminStateUp
		if adminStateNotUp {
			debuglog.Log(peer.fsm.logger, "New connection for non admin-state-up peer", slog.Any("Admin State", debuglog.Lazy(peer.AdminState())))
			conn.Close()
			return
		}
		conf := peer.fsm.pConf.ReadOnly()
		localAddr := conf.Transport.Config.LocalAddress
		bindInterface := conf.Transport.Config.BindInterface
		localAddrValid := func(laddr netip.Addr) bool {
			if !laddr.IsValid() || laddr.IsUnspecified() {
				return true
			}
			l := conn.LocalAddr()
			if l == nil {
				// already closed
				return false
			}
			a, _ := l.(*net.TCPAddr)
			connLocalAddr, _ := netip.AddrFromSlice(a.IP)

			if connLocalAddr.WithZone(a.Zone).Unmap() != laddr.Unmap() && bindInterface == "" {
				peer.fsm.logger.Info("Mismatched local address",
					slog.String("Configured addr", laddr.String()),
					slog.String("Addr", connLocalAddr.String()),
					slog.String("BindInterface", bindInterface))
				return false
			}
			return true
		}(localAddr)

		if !localAddrValid {
			conn.Close()
			return
		}
		if keyBinding := peer.fsm.tcpAoKeyBinding.Load(); keyBinding != nil {
			tcpAoKeys, err := keyBinding.socketKeys()
			if err != nil {
				peer.fsm.logger.Warn("could not load TCP-AO keychain", slog.String("Error", err.Error()))
				conn.Close()
				return
			}
			if err := setTcpAoConnectionRNext(conn, tcpAoKeys); err != nil {
				peer.fsm.logger.Warn("could not configure TCP-AO for the connection", slog.String("Error", err.Error()))
				conn.Close()
				return
			}
		}

		debuglog.Log(peer.fsm.logger, "Accepted a new passive connection")
		peer.PassConn(conn)
	} else if pg := s.matchLongestDynamicNeighborPrefix(addr.WithZone("").String()); pg != nil {
		debuglog.Log(s.logger, "Accepted a new dynamic neighbor",
			slog.String("Topic", "Peer"),
			slog.Any("Key", debuglog.Lazy(addr)),
		)
		rib := s.globalRib
		if pg.Conf.RouteServer.Config.RouteServerClient {
			rib = s.rsRib
		}
		peer := newDynamicPeer(&s.bgpConfig.Global, addr.String(), pg.Conf, rib, s.policy, s.logger)
		if peer == nil {
			s.logger.Info("Can't create new Dynamic Peer",
				slog.String("Topic", "Peer"),
				slog.String("Key", addr.String()),
			)
			conn.Close()
			return
		}
		conf := peer.fsm.pConf.ReadOnly()
		policy := conf.ApplyPolicy
		if err := s.setPeerPolicy(peer, policy); err != nil {
			peer.fsm.logger.Error("Failed to set peer policy for dynamic peer", slog.Any("Error", err))
			conn.Close()
			return
		}

		s.neighborMap[addr] = peer
		s.rebuildLocalClusterIDs()
		// As with static peers, an unspecified source waits for Established.
		if s.bfdServer != nil && conf.Bfd.Config.Enabled {
			if err := s.addBFDPeer(conf); err != nil {
				s.logger.Warn("failed to add BFD peer for dynamic neighbor",
					slog.String("Topic", "Peer"),
					slog.String("Key", addr.String()),
					slog.String("Err", err.Error()))
			}
		}
		s.startFsmHandler(peer)
		peer.PassConn(conn)
	} else {
		s.logger.Info("Can't find configuration for a new passive connection",
			slog.String("Topic", "Server"),
			slog.String("Key", addr.String()),
		)
		conn.Close()
	}
}

func (s *BgpServer) Serve() {
	// Serve runs once per server. closeCh is closed when it returns, and a
	// closed channel cannot be reopened, so a second run would make every
	// management operation fail with "server stopped" and would close closeCh
	// a second time, which panics.
	if s.isServing.Swap(true) {
		s.logger.Warn("server is already serving",
			slog.String("Topic", "BgpServer"),
		)
		return
	}

	ctx, cancel := context.WithCancel(context.Background())
	s.runningCtx = ctx
	s.runningCancel = cancel
	s.shutdownWG.Add(1)
	s.listeners = make([]*netutils.TCPListener, 0, 2)

	defer func() {
		close(s.closeCh)
		s.shutdownWG.Done()
	}()

	for {
		select {
		case <-s.runningCtx.Done():
			s.logger.Info("shutting down",
				slog.String("Topic", "BgpServer"))
			return
		case op := <-s.mgmtCh:
			tStart := time.Now()
			tWait := tStart.Sub(op.timestamp)
			s.shared.mu.Lock()
			s.handleMGMTOp(op)
			s.shared.mu.Unlock()
			s.timingHook.Observe(FSMMgmtOp, time.Since(tStart), tWait)
		case conn := <-s.acceptCh:
			tStart := time.Now()
			// NOTE: it would be useful to use kernel metrics such as SO_TIMESTAMPING to record time we got
			// first SYN packet in TCP connection. For now we skip tWait for accept events, message/mgmt op
			// delays should be enough to analyze FSM loop.
			s.shared.mu.Lock()
			s.passConnToPeer(conn)
			s.shared.mu.Unlock()
			s.timingHook.Observe(FSMAccept, time.Since(tStart), 0)
		case ev := <-s.roaManager.ReceiveROA():
			tStart := time.Now()
			tWait := tStart.Sub(ev.timestamp)
			s.shared.mu.Lock()
			s.roaManager.HandleROAEvent(ev)
			s.shared.mu.Unlock()
			s.timingHook.Observe(FSMROAEvent, time.Since(tStart), tWait)
		}
	}
}

func (s *BgpServer) matchLongestDynamicNeighborPrefix(a string) *peerGroup {
	ipAddr := net.ParseIP(a)
	longestMask := net.CIDRMask(0, 32).String()
	var longestPG *peerGroup
	for _, pg := range s.peerGroupMap {
		for _, d := range pg.dynamicNeighbors {
			_, netAddr, err := net.ParseCIDR(d.Config.Prefix.String())
			if err != nil {
				continue
			}
			if netAddr.Contains(ipAddr) {
				if netAddr.Mask.String() > longestMask ||
					netAddr.Mask.String() == longestMask && longestMask == net.CIDRMask(0, 32).String() {
					longestMask = netAddr.Mask.String()
					longestPG = pg
				}
			}
		}
	}
	return longestPG
}

func sendfsmOutgoingMsg(peer *peer, paths []*table.Path) {
	peer.fsm.outgoingCh.In() <- &fsmOutgoingMsg{
		Paths: paths,
	}
}

func isASLoop(peer *peer, path *table.Path) bool {
	return slices.Contains(path.GetAsList(), peer.AS())
}

// rejectedByWellKnownCommunities reports whether RFC 1997 keeps path from
// being advertised to peer: NO_ADVERTISE keeps it from every peer,
// NO_EXPORT_SUBCONFED from every external peer, confederation members
// included, and NO_EXPORT from peers outside the confederation (for a
// stand-alone AS, every eBGP peer).
func rejectedByWellKnownCommunities(peer *peer, path *table.Path) bool {
	comms := path.GetCommunities()
	if len(comms) == 0 {
		return false
	}
	if slices.Contains(comms, uint32(bgp.COMMUNITY_NO_ADVERTISE)) {
		return true
	}
	if peer.isIBGPPeer() {
		return false
	}
	if slices.Contains(comms, uint32(bgp.COMMUNITY_NO_EXPORT_SUBCONFED)) {
		return true
	}
	info := peer.peerInfo.Load()
	return (info == nil || !info.Confederation) && slices.Contains(comms, uint32(bgp.COMMUNITY_NO_EXPORT))
}

// filterpath reports whether path may be advertised to peer. It returns nil
// when it may not. It does not decide whether a withdrawal has to be sent:
// the caller does, from what peer.sentPaths records.
func filterpath(peer *peer, path *table.Path) *table.Path {
	if path == nil {
		return nil
	}

	if y := peer.IsFamilyEnabled(path.GetFamily()); !y {
		return nil
	}

	// RFC4684 Constrained Route Distribution
	if y := peer.IsFamilyEnabled(bgp.RF_RTC_UC); y && path.GetFamily() != bgp.RF_RTC_UC {
		if !peer.interestedIn(path) {
			debuglog.Log(peer.fsm.logger, "Filtered by Route Target Constraint, ignore", slog.Any("Path", path))
			return nil
		}
	}

	// iBGP handling
	if peer.isIBGPPeer() {
		ignore := false
		if !path.IsLocal() {
			ignore = true
			info := path.GetSource()
			// if the path comes from eBGP peer
			if info.AS != peer.AS() {
				ignore = false
			}
			if info.RouteReflectorClient {
				ignore = false
			}
			if peer.isRouteReflectorClient() {
				// RFC4456 8. Avoiding Routing Information Loops
				// If the local CLUSTER_ID is found in the CLUSTER_LIST,
				// the advertisement received SHOULD be ignored.
				for _, clusterID := range path.GetClusterList() {
					conf := peer.fsm.pConf.ReadOnly()
					rrClusterID := net.ParseIP(conf.RouteReflector.State.RouteReflectorClusterId.String())
					if slices.Equal(clusterID.AsSlice(), rrClusterID.To4()) {
						debuglog.Log(peer.fsm.logger, "cluster list path attribute has local cluster id, ignore",
							slog.Any("ClusterID", debuglog.Lazy(clusterID)),
							slog.Any("Path", path))
						return nil
					}
				}
				ignore = false
			}
		}

		if ignore {
			// this line is in comment because it's on the hot path
			// peer.fsm.logger.Debug("From same AS, ignore", slog.Any("Path", path))
			return nil
		}
	}

	if path = peer.filterPathFromSourcePeer(path); path == nil {
		return nil
	}

	if !peer.isRouteServerClient() && isASLoop(peer, path) {
		// Do not filter local (static) routes with as-path loop
		// if configured to bypass these checks in the peer
		// as-path options config.
		if !path.IsLocal() || !peer.allowAsPathLoopLocal() {
			return nil
		}
	}

	// RFC 1997: the three well-known communities limit where a route may be
	// advertised. RFC 7947 2.2.4 says:
	//
	//   Transitive as well as non-transitive Communities attributes
	//   applied to an NLRI UPDATE sent to a route server SHOULD NOT be
	//   modified, processed, or removed, except as defined by local
	//   policy.
	//
	// So skip the check for route server clients. Locally originated paths
	// are skipped too: RFC 1997 defines the communities for received routes.
	if !peer.isRouteServerClient() && !path.IsLocal() && !path.IsWithdraw && rejectedByWellKnownCommunities(peer, path) {
		return nil
	}
	return path
}

// rtcPathForNonClient returns the RT membership path to advertise to peer,
// which is not a route reflector client, from the known paths of the
// destination in best path order. It is the best path not received from the
// peer, because a path is not sent back to its source, and the peer still has
// to learn that the other speakers are interested in the RT.
//
// RFC 4684 3.2 adds a rule for such a peer:
//
//	ii.  When advertising an RT membership NLRI to a non-client peer, if
//	     the best path as selected by the path selection procedure
//	     described in Section 9.1 of the base BGP specification [4] is a
//	     route received from a non-client peer, and if there is an
//	     alternative path to the same destination from a client, the
//	     attributes of the client path are advertised to the peer.
//
// So a client path is preferred only when the chosen path is received from a
// peer that is not a client. A locally originated path is advertised as is.
func rtcPathForNonClient(peer *peer, known []*table.Path) *table.Path {
	var best *table.Path
	for _, p := range known {
		if p.GetSource().Address.String() != peer.ID() {
			best = p
			break
		}
	}
	if best == nil || best.IsLocal() || best.GetSource().RouteReflectorClient {
		return best
	}
	for _, p := range known {
		if p.GetSource().RouteReflectorClient && p.GetSource().Address.String() != peer.ID() {
			return p
		}
	}
	return best
}

func (s *BgpServer) prePolicyFilterpath(peer *peer, path *table.Path) (*table.Path, *table.PolicyOptions, bool) {
	// Special handling for RTM NLRI.
	if path != nil && path.GetFamily() == bgp.RF_RTC_UC && !path.IsWithdraw {
		if peer.isRouteReflectorClient() {
			// We need to send the path even if the peer is originator of the
			// path in order to signal that the client should distribute route
			// with the given RT.
		} else {
			// We send a path even if it is not the best path. See comments in
			// (*Destination) GetChanges().
			var known []*table.Path
			if dst := peer.localRib.GetDestination(path); dst != nil {
				known = dst.GetKnownPathList(peer.TableID(), peer.AS())
			}
			// When only paths received from the peer are left, nothing is
			// chosen. The caller withdraws the path advertised before.
			if path = rtcPathForNonClient(peer, known); path == nil {
				return nil, nil, true
			}
		}
	}

	// only allow vpnv4 and vpnv6 paths to be advertised to VRFed neighbors.
	// also check we can import this path using table.CanImportToVrf()
	// if we can, make it local path by calling (*Path).ToLocal()
	conf := peer.fsm.pConf.ReadOnly()
	peerVrf := conf.Config.Vrf
	if path != nil && peerVrf != "" {
		if f := path.GetFamily(); f != bgp.RF_IPv4_VPN && f != bgp.RF_IPv6_VPN && f != bgp.RF_FS_IPv4_VPN && f != bgp.RF_FS_IPv6_VPN {
			return nil, nil, true
		}
		vrf, ok := peer.localRib.GetVrf(peerVrf)
		if !ok {
			return nil, nil, true
		}
		if table.CanImportToVrf(vrf, path) {
			path = path.ToLocal()
		} else {
			return nil, nil, true
		}
	}

	// replace-peer-as handling
	if path != nil && !path.IsWithdraw && conf.AsPathOptions.State.ReplacePeerAs {
		path = path.ReplaceAS(conf.Config.LocalAs, conf.Config.PeerAs)
	}

	if path = filterpath(peer, path); path == nil {
		return nil, nil, true
	}

	peerInfo := peer.peerInfo.Load()
	if peerInfo == nil {
		return nil, nil, true
	}

	options := &table.PolicyOptions{
		Info: peerInfo,
	}
	if path.IsLocal() && path.GetNexthop().IsUnspecified() {
		// We need a special treatment for the locally-originated path
		// with unspecified nexthop (0.0.0.0 or ::). In this case, the
		// OldNextHop option should be set to the local address.
		// Otherwise, we advertise the unspecified nexthop as is when
		// nexthop-unchanged is configured.
		//
		// When the local address contains zone, we need to strip it
		// because BGP nexthop cannot contain zone information.
		options.OldNextHop = peerInfo.LocalAddress.WithZone("")
	} else {
		options.OldNextHop = path.GetNexthop()
	}
	path = table.UpdatePathAttrs(peer.fsm.logger, peer.fsm.gConf, peerInfo, path)

	return path, options, false
}

// rejectedByCapabilities reports whether path must not be advertised to peer
// because peer did not advertise a capability that path needs. A withdrawal
// is never rejected. Whether to send a withdrawal for a rejected path is
// decided from peer.sentPaths by the caller.
func rejectedByCapabilities(peer *peer, path *table.Path) bool {
	if path.IsWithdraw {
		return false
	}
	// draft-uttaro-idr-bgp-persistence-02
	// 4.3.  Processing LLGR_STALE Routes
	//
	// The route SHOULD NOT be advertised to any neighbor from which the
	// Long-lived Graceful Restart Capability has not been received.  The
	// exception is described in the Optional Partial Deployment
	// Procedure section (Section 4.7).  Note that this requirement
	// implies that such routes should be withdrawn from any such neighbor.
	if !peer.isLLGREnabledFamily(path.GetFamily()) && path.IsLLGRStale() {
		return true
	}

	// RFC 8950 Section 4:
	//
	//   A BGP speaker MUST only advertise the IPv4 or VPN-IPv4 NLRI with an
	//   IPv6 next hop to a BGP peer if the BGP speaker has first ascertained
	//   via the BGP Capability Advertisement that the BGP peer supports the
	//   Extended Next Hop Encoding capability for the relevant AFI/SAFI pair.
	if needsExtendedNexthop(path) && !peer.extendedNexthopFamily(path.GetFamily()) {
		debuglog.Log(peer.fsm.logger, "Peer did not advertise the Extended Next Hop Encoding capability for the family, not sending the path with an IPv6 next hop",
			slog.Any("Path", path))
		return true
	}
	return false
}

// needsExtendedNexthop reports a path with an IPv6 next hop in one of the
// IPv4 families of RFC 8950 Section 4: unicast, multicast, labeled unicast,
// VPN and VPN multicast.
func needsExtendedNexthop(path *table.Path) bool {
	switch path.GetFamily() {
	case bgp.RF_IPv4_UC, bgp.RF_IPv4_MC, bgp.RF_IPv4_MPLS, bgp.RF_IPv4_VPN, bgp.RF_IPv4_VPN_MC:
		return path.GetNexthop().Is6()
	}
	return false
}

func (s *BgpServer) filterpath(peer *peer, path *table.Path) *table.Path {
	path, options, stop := s.prePolicyFilterpath(peer, path)
	if stop {
		return nil
	}
	options.Validate = s.roaTable.Validate
	path = peer.policy.ApplyPolicy(peer.exportPolicyID, table.POLICY_DIRECTION_EXPORT, path, options)
	if path == nil || rejectedByCapabilities(peer, path) {
		return nil
	}
	// remove local-pref attribute
	// we should do this after applying export policy since policy may
	// set local-preference
	//
	// RFC 4271 5.1.5: "A BGP speaker MUST NOT include this attribute in
	// UPDATE messages it sends to external peers, except in the case
	// of BGP Confederations". RFC 5065 5.2: "the restriction against
	// sending the LOCAL_PREF attribute to peers in a neighboring autonomous
	// system within the same confederation is removed." A peer in a
	// Member-AS of our confederation has PeerType external, so it is read
	// from PeerInfo, which the table layer uses for the same question.
	info := peer.peerInfo.Load()
	confed := info != nil && info.Confederation
	if !peer.isIBGPPeer() && !peer.isRouteServerClient() && !confed {
		path.RemoveLocalPref()
	}
	return path
}

// outgoingPath returns what to send to peer for path, the best path of a
// destination after a change: path itself after the filters, a withdrawal,
// or nil.
//
// Whether to withdraw is decided from peer.sentPaths, which records what was
// advertised to the peer. A withdrawal is sent if and only if the
// destination was advertised to the peer before. So a withdrawal of path
// goes through no filter: the filters decide what may be advertised now, not
// what the peer holds, and the configuration may have changed since the
// advertisement.
func (s *BgpServer) outgoingPath(peer *peer, path *table.Path) *table.Path {
	sent := pathForPeer(peer, path)
	if sent == nil {
		return nil
	}
	if !path.IsWithdraw {
		if p := s.filterpath(peer, path); p != nil {
			return p
		}
	}
	if !peer.hasPathAlreadyBeenSent(sent) {
		return nil
	}
	return sent.Clone(true)
}

// addPathSelect returns what to advertise to peer for one destination of
// family, for which peer has ADD-PATH send enabled. known is the known path
// list of the destination as peer sees it, best path first.
//
// The candidates are the first send-max paths of known. The best path is
// one of them. A path with an unreachable next hop is not a candidate. The
// paths are sorted so that such paths come last. advertise holds the
// candidates after the filters. A candidate that the filters reject is not
// replaced by the next path.
//
// The filters may return another path than the one given: for an RT
// membership path to a peer that is not a route reflector client, they
// return the path chosen for the peer from all the paths of the
// destination. So advertise holds one path for each local ID.
//
// rest holds the paths of known whose local ID is not in advertise, before
// the filters. The caller withdraws them if they were advertised before.
//
// It does not read peer.sentPaths, so the caller does not need the
// propagation bucket lock.
func (s *BgpServer) addPathSelect(peer *peer, family bgp.Family, known []*table.Path) (advertise, rest []*table.Path) {
	n := int(peer.getAddPathSendMax(family))
	ids := make(map[uint32]struct{}, n)
	for _, path := range known[:min(n, len(known))] {
		if path.IsNexthopInvalid {
			break
		}
		p := s.filterpath(peer, path)
		if p == nil {
			continue
		}
		if _, ok := ids[p.LocalID()]; ok {
			continue
		}
		ids[p.LocalID()] = struct{}{}
		advertise = append(advertise, p)
	}
	for _, path := range known {
		if _, ok := ids[path.LocalID()]; !ok {
			rest = append(rest, path)
		}
	}
	return advertise, rest
}

// addPathOutgoingPaths returns what to send to peer, which has ADD-PATH send
// enabled for family, after newPath changed the destination of u.
func (s *BgpServer) addPathOutgoingPaths(peer *peer, family bgp.Family, newPath *table.Path, u *table.Update) []*table.Path {
	known, gone := u.PeerView(peer.TableID(), peer.AS())
	var changed *table.Path
	if u.Changed {
		changed = newPath
	}
	return s.addPathDiff(peer, family, known, gone, changed)
}

// addPathDiff returns what to send to peer, which has ADD-PATH send enabled
// for family, for one destination. known is the known path list of the
// destination as peer sees it, best path first. gone holds the paths that
// left the destination.
//
// A path in gone, or a path that is no longer chosen by addPathSelect, is
// withdrawn if it was advertised before. A chosen path is advertised if it
// was not advertised before, or if it has the local ID of changed. changed
// is nil when no path has to be advertised again.
func (s *BgpServer) addPathDiff(peer *peer, family bgp.Family, known, gone []*table.Path, changed *table.Path) []*table.Path {
	advertise, rest := s.addPathSelect(peer, family, known)
	paths := make([]*table.Path, 0, len(gone)+len(rest)+len(advertise))
	for _, path := range slices.Concat(gone, rest) {
		if sent := pathForPeer(peer, path); sent != nil && peer.hasPathAlreadyBeenSent(sent) {
			paths = append(paths, sent.Clone(true))
		}
	}
	for _, path := range advertise {
		if !peer.hasPathAlreadyBeenSent(path) || changed != nil && path.LocalID() == changed.LocalID() {
			paths = append(paths, path)
		}
	}
	return paths
}

// addPathOverflow returns the paths of family that are not advertised to
// peer because of send-max: all the paths after the first send-max paths of
// each destination. It returns nil when peer does not have ADD-PATH send
// enabled for family.
func (s *BgpServer) addPathOverflow(peer *peer, family bgp.Family) []*table.Path {
	if !peer.isAddPathSendEnabled(family) || s.deferred(family) {
		return nil
	}
	n := int(peer.getAddPathSendMax(family))
	var overflow []*table.Path
	for _, known := range peer.localRib.GetPathListByDestination(peer.TableID(), peer.AS(), peer.toGlobalFamilies([]bgp.Family{family})) {
		if len(known) > n {
			overflow = append(overflow, known[n:]...)
		}
	}
	return overflow
}

func clonePathList(pathList []*table.Path) []*table.Path {
	l := make([]*table.Path, 0, len(pathList))
	for _, p := range pathList {
		if p != nil {
			l = append(l, p.Clone(p.IsWithdraw))
		}
	}
	return l
}

func (s *BgpServer) setPathVrfIdMap(paths []*table.Path, m map[uint32]bool) {
	for _, p := range paths {
		switch p.GetFamily() {
		case bgp.RF_IPv4_VPN, bgp.RF_IPv6_VPN:
			for _, vrf := range s.globalRib.GetAllVrfsMap() {
				if vrf.Id != 0 && table.CanImportToVrf(vrf, p) {
					m[vrf.Id] = true
				}
			}
		default:
			m[zebra.DefaultVrf] = true
		}
	}
}

// Note: the destination would be the same for all the paths passed here
// The wather (only zapi) needs a unique list of vrf IDs
func (s *BgpServer) notifyBestWatcher(best []*table.Path, multipath [][]*table.Path, multipathUpdate []*table.Path, multipathWithdraw []*table.Path) {
	if s.globalRib.DisableBestPathSelection() {
		// Note: If best path selection disabled, no best path to notify.
		return
	}
	m := make(map[uint32]bool)
	clonedM := make([][]*table.Path, len(multipath))
	for i, pathList := range multipath {
		clonedM[i] = clonePathList(pathList)
		if s.globalRib.UseMultiplePathsEnabled() {
			s.setPathVrfIdMap(clonedM[i], m)
		}
	}
	clonedB := clonePathList(best)
	clonedU := clonePathList(multipathUpdate)
	clonedW := clonePathList(multipathWithdraw)
	if !s.globalRib.UseMultiplePathsEnabled() {
		s.setPathVrfIdMap(clonedB, m)
	}
	w := &watchEventBestPath{
		PathList:         clonedB,
		MultiPathList:    clonedM,
		UpdatePathList:   clonedU,
		WithdrawPathList: clonedW,
		Timestamp:        time.Now(),
	}
	if len(m) > 0 {
		w.Vrf = m
	}
	s.notifyWatcher(watchEventTypeBestPath, w)
}

func (s *BgpServer) toConfig(peer *peer, getAdvertised bool) *oc.Neighbor {
	// create copy which can be accessed without mutex
	conf := peer.fsm.pConf.ReadCopy()

	// The graceful restart state comes from the Helper of the peer.
	peer.grMu.Lock()
	conf.GracefulRestart.State.PeerRestarting = peer.grHelper.Restarting()
	confAfiSafis := make([]oc.AfiSafi, len(conf.AfiSafis))
	for i, af := range conf.AfiSafis {
		confAfiSafis[i] = af
		confAfiSafis[i].AddPaths.State.Receive = peer.isAddPathReceiveEnabled(af.State.Family)
		if peer.isAddPathSendEnabled(af.State.Family) {
			confAfiSafis[i].AddPaths.State.SendMax = af.AddPaths.State.SendMax
		} else {
			confAfiSafis[i].AddPaths.State.SendMax = 0
		}
		phase := peer.grHelper.Phase(af.State.Family)
		confAfiSafis[i].MpGracefulRestart.State.Running = phase == gr.Stale
		confAfiSafis[i].LongLivedGracefulRestart.State.Running = phase == gr.LLGRStale
		confAfiSafis[i].LongLivedGracefulRestart.State.PeerRestartTimerExpired = false
	}
	peer.grMu.Unlock()
	conf.AfiSafis = confAfiSafis

	peer.fsm.lock.Lock()
	peerCapMap := peer.fsm.capMap
	remoteCap := make([]bgp.ParameterCapabilityInterface, 0, len(peerCapMap))
	for _, caps := range peerCapMap {
		for _, m := range caps {
			// need to copy all values here
			buf, _ := m.Serialize()
			c, _ := bgp.DecodeCapability(buf)
			remoteCap = append(remoteCap, c)
		}
	}
	peer.fsm.lock.Unlock()

	conf.State.RemoteCapabilityList = remoteCap
	conf.State.LocalCapabilityList = capabilitiesFromConfig(&conf)

	state := peer.State()
	conf.State.SessionState = oc.IntToSessionStateMap[int(state)]
	conf.State.AdminState = oc.IntToAdminStateMap[int(peer.AdminState())]
	if state == bgp.BGP_FSM_ESTABLISHED {
		peer.fsm.lock.Lock()
		buf, _ := peer.fsm.recvOpen.Serialize()
		peer.fsm.lock.Unlock()
		// need to copy all values here
		conf.State.ReceivedOpenMessage, _ = bgp.ParseBGPMessage(buf)
	}

	conf.State.Messages.Received.Total = atomic.LoadUint64(&peer.fsm.counterStats.Received.Total)
	conf.State.Messages.Received.Update = atomic.LoadUint64(&peer.fsm.counterStats.Received.Update)
	conf.State.Messages.Received.Notification = atomic.LoadUint64(&peer.fsm.counterStats.Received.Notification)
	conf.State.Messages.Received.Open = atomic.LoadUint64(&peer.fsm.counterStats.Received.Open)
	conf.State.Messages.Received.Refresh = atomic.LoadUint64(&peer.fsm.counterStats.Received.Refresh)
	conf.State.Messages.Received.Keepalive = atomic.LoadUint64(&peer.fsm.counterStats.Received.Keepalive)
	conf.State.Messages.Received.WithdrawUpdate = atomic.LoadUint32(&peer.fsm.counterStats.Received.WithdrawUpdate)
	conf.State.Messages.Received.WithdrawPrefix = atomic.LoadUint32(&peer.fsm.counterStats.Received.WithdrawPrefix)
	conf.State.Messages.Received.Discarded = atomic.LoadUint64(&peer.fsm.counterStats.Received.Discarded)
	conf.State.Messages.Sent.Total = atomic.LoadUint64(&peer.fsm.counterStats.Sent.Total)
	conf.State.Messages.Sent.Update = atomic.LoadUint64(&peer.fsm.counterStats.Sent.Update)
	conf.State.Messages.Sent.Notification = atomic.LoadUint64(&peer.fsm.counterStats.Sent.Notification)
	conf.State.Messages.Sent.Open = atomic.LoadUint64(&peer.fsm.counterStats.Sent.Open)
	conf.State.Messages.Sent.Refresh = atomic.LoadUint64(&peer.fsm.counterStats.Sent.Refresh)
	conf.State.Messages.Sent.Keepalive = atomic.LoadUint64(&peer.fsm.counterStats.Sent.Keepalive)
	conf.State.Messages.Sent.WithdrawUpdate = atomic.LoadUint32(&peer.fsm.counterStats.Sent.WithdrawUpdate)
	conf.State.Messages.Sent.WithdrawPrefix = atomic.LoadUint32(&peer.fsm.counterStats.Sent.WithdrawPrefix)
	conf.State.Messages.Sent.Discarded = atomic.LoadUint64(&peer.fsm.counterStats.Sent.Discarded)
	conf.Timers.State.UpdateRecvTime = atomic.LoadInt64(&peer.fsm.timerStats.State.UpdateRecvTime)

	if s.bfdServer != nil {
		bfdPeer, err := s.bfdServer.GetPeerState(conf.State.NeighborAddress)
		if err == nil {
			st := &bfdPeer.state
			conf.Bfd.State.SessionState = apiBfdSessionStateToOC(st.SessionState)
			conf.Bfd.State.LastFailureTime = st.LastFailureTime
			conf.Bfd.State.FailureTransitions = st.FailureTransitions
			conf.Bfd.State.LocalDiscriminator = st.LocalDiscriminator
			if st.BfdAsync != nil {
				conf.Bfd.State.BfdAsync.TransmittedPackets = st.BfdAsync.TransmittedPackets
				conf.Bfd.State.BfdAsync.ReceivedPackets = st.BfdAsync.ReceivedPackets
			}
		}
	}

	return &conf
}

func (s *BgpServer) notifyPrePolicyUpdateWatcher(peer *peer, pathList []*table.Path, msg *bgp.BGPMessage, timestamp time.Time, payload []byte) {
	if !s.isWatched(watchEventTypePreUpdate) || peer == nil {
		return
	}

	cloned := clonePathList(pathList)
	if len(cloned) == 0 {
		return
	}
	n := s.toConfig(peer, false)
	conf := peer.fsm.pConf.ReadOnly()
	peer.fsm.lock.Lock()
	_, y := peer.fsm.capMap[bgp.BGP_CAP_FOUR_OCTET_AS_NUMBER]
	peer.fsm.lock.Unlock()
	ev := &watchEventUpdate{
		Message:      msg,
		PeerAS:       conf.State.PeerAs,
		LocalAS:      conf.Config.LocalAs,
		PeerAddress:  conf.State.NeighborAddress,
		LocalAddress: conf.Transport.State.LocalAddress,
		PeerID:       conf.State.RemoteRouterId,
		FourBytesAs:  y,
		Timestamp:    timestamp,
		Payload:      payload,
		PostPolicy:   false,
		PathList:     cloned,
		Neighbor:     n,
	}
	s.notifyWatcher(watchEventTypePreUpdate, ev)
}

func (s *BgpServer) notifyPostPolicyUpdateWatcher(peer *peer, pathList []*table.Path) {
	if !s.isWatched(watchEventTypePostUpdate) || peer == nil {
		return
	}

	cloned := clonePathList(pathList)
	if len(cloned) == 0 {
		return
	}
	n := s.toConfig(peer, false)
	conf := peer.fsm.pConf.ReadOnly()
	peer.fsm.lock.Lock()
	_, y := peer.fsm.capMap[bgp.BGP_CAP_FOUR_OCTET_AS_NUMBER]
	peer.fsm.lock.Unlock()
	ev := &watchEventUpdate{
		PeerAS:       conf.State.PeerAs,
		LocalAS:      conf.Config.LocalAs,
		PeerAddress:  conf.State.NeighborAddress,
		LocalAddress: conf.Transport.State.LocalAddress,
		PeerID:       conf.State.RemoteRouterId,
		FourBytesAs:  y,
		Timestamp:    cloned[0].GetTimestamp(),
		PostPolicy:   true,
		PathList:     cloned,
		Neighbor:     n,
	}
	s.notifyWatcher(watchEventTypePostUpdate, ev)
}

// notifyAdjInWithdrawWatcher emits Adj-RIB-In withdrawals that gobgp generates
// internally (peer down, graceful-restart timer expiry, de-configuration)
// rather than receiving on the wire. Pre-policy route monitoring (BMP) needs
// these so that a peer's Adj-RIB-In view is cleared; without them a cached path
// would suppress an identical re-advertisement after the session comes back.
//
// The paths carry no BGP message payload (they were never on the wire), so the
// event is delivered on a dedicated watch type. Consumers regenerate a withdraw
// UPDATE from PathList. MRT deliberately does not subscribe to this type.
func (s *BgpServer) notifyAdjInWithdrawWatcher(peer *peer, pathList []*table.Path) {
	if !s.isWatched(watchEventTypeAdjInWithdraw) || peer == nil {
		return
	}

	withdrawals := make([]*table.Path, 0, len(pathList))
	for _, p := range pathList {
		if p != nil && p.IsWithdraw {
			withdrawals = append(withdrawals, p)
		}
	}
	if len(withdrawals) == 0 {
		return
	}

	cloned := clonePathList(withdrawals)
	n := s.toConfig(peer, false)
	conf := peer.fsm.pConf.ReadOnly()
	peer.fsm.lock.Lock()
	_, y := peer.fsm.capMap[bgp.BGP_CAP_FOUR_OCTET_AS_NUMBER]
	peer.fsm.lock.Unlock()
	ev := &watchEventUpdate{
		PeerAS:       conf.State.PeerAs,
		LocalAS:      conf.Config.LocalAs,
		PeerAddress:  conf.State.NeighborAddress,
		LocalAddress: conf.Transport.State.LocalAddress,
		PeerID:       conf.State.RemoteRouterId,
		FourBytesAs:  y,
		Timestamp:    time.Now(),
		PostPolicy:   false,
		PathList:     cloned,
		Neighbor:     n,
	}
	s.notifyWatcher(watchEventTypeAdjInWithdraw, ev)
}

func newWatchEventPeer(peer *peer, m *fsmMsg, newState, oldState bgp.FSMState, t apiutil.PeerEventType) *watchEventPeer {
	peer.fsm.lock.Lock()
	conf := peer.fsm.pConf.ReadCopy()
	// The negotiated graceful restart state is kept until the next session
	// is established.
	graceful := m != nil && oldState == bgp.BGP_FSM_ESTABLISHED && gracefulSessionEnd(m.StateReason, conf.GracefulRestart.State)
	sentOpen := buildopen(peer.fsm.gConf, &conf)
	capList := make([]bgp.ParameterCapabilityInterface, 0, len(peer.fsm.capMap))
	if newState >= bgp.BGP_FSM_OPENCONFIRM {
		// Adding peer remote capabilities to the event
		for code, caps := range peer.fsm.capMap {
			if code == bgp.BGP_CAP_FQDN {
				// skip FQDN capability as it generates errors when Marshalling
				continue
			}
			capList = append(capList, caps...)
		}
	}
	localCaps := capabilitiesFromConfig(&conf)
	// Publish conf only after buildopen and capabilitiesFromConfig finish mutating it
	// (capabilitiesFromConfig updates per-AFI GR advertised state).
	peer.fsm.pConf.Update(&conf)
	recvOpen := peer.fsm.recvOpen
	peer.fsm.lock.Unlock()

	e := &watchEventPeer{
		Type:          t,
		PeerAS:        conf.State.PeerAs,
		LocalAS:       conf.Config.LocalAs,
		PeerAddress:   conf.State.NeighborAddress,
		LocalAddress:  conf.Transport.State.LocalAddress,
		PeerPort:      conf.Transport.State.RemotePort,
		LocalPort:     conf.Transport.State.LocalPort,
		PeerID:        conf.State.RemoteRouterId,
		SentOpen:      sentOpen,
		RecvOpen:      recvOpen,
		State:         newState,
		OldState:      oldState,
		AdminState:    peer.AdminState(),
		Timestamp:     time.Now(),
		PeerInterface: conf.Config.NeighborInterface,
		RemoteCap:     capList,
		LocalCap:      localCaps,
		PeerGroup:     conf.Config.PeerGroup,
		Description:   conf.Config.Description,
	}

	if m != nil {
		e.StateReason = m.StateReason
		e.Graceful = graceful
	}
	return e
}

func (s *BgpServer) broadcastPeerState(peer *peer, newState, oldState bgp.FSMState, e *fsmMsg) {
	s.notifyWatcher(watchEventTypePeerState, newWatchEventPeer(peer, e, newState, oldState, apiutil.PEER_EVENT_STATE))
}

// notifyRecvMessageWatcher notifies a message received from peer to the
// watchers. The peer is guaranteed to be in ESTABLISHED state.
func (s *BgpServer) notifyRecvMessageWatcher(peer *peer, timestamp time.Time, payload []byte) {
	if peer == nil || !s.isWatched(watchEventTypeRecvMsg) {
		return
	}
	conf := peer.fsm.pConf.ReadOnly()
	s.notifyWatcher(watchEventTypeRecvMsg, &watchEventMessage{
		Payload:     payload,
		PeerAS:      conf.State.PeerAs,
		PeerAddress: conf.State.NeighborAddress,
		PeerID:      conf.State.RemoteRouterId,
		Timestamp:   timestamp,
	})
}

func (s *BgpServer) getPossibleBest(peer *peer, family bgp.Family) []*table.Path {
	if peer.isAddPathSendEnabled(family) {
		return peer.localRib.GetPathList(peer.TableID(), peer.AS(), []bgp.Family{family})
	}
	return peer.localRib.GetBestPathList(peer.TableID(), peer.AS(), []bgp.Family{family})
}

func (s *BgpServer) getBestFromLocalCallback(peer *peer, rfList []bgp.Family, addEOR bool, routeRefresh bool, fn func([]*table.Path, []*table.Path)) {
	if routeRefresh {
		peer.routeRefreshInProgress.Lock()
		defer peer.routeRefreshInProgress.Unlock()
	} else {
		peer.routeRefreshInProgress.RLock()
		defer peer.routeRefreshInProgress.RUnlock()
	}

	s.getBestFromLocalCallbackLocked(peer, rfList, addEOR, fn)
}

func (s *BgpServer) getBestFromLocalCallbackLocked(peer *peer, rfList []bgp.Family, addEOR bool, fn func([]*table.Path, []*table.Path)) {
	pathList := []*table.Path{}
	filtered := []*table.Path{}
	// The families of our own graceful restart that are not released yet
	// are not advertised. They are, with the End-of-RIB marker, when they
	// are released.
	rfList = slices.DeleteFunc(slices.Clone(rfList), s.deferred)

	if peer.isSecondaryRouteEnabled() {
		for _, family := range peer.toGlobalFamilies(rfList) {
			tbl, ok := s.rsRib.GetTable(family)
			if !ok {
				continue
			}
			dsts := tbl.GetDestinations()
			dl := make([]*table.Update, 0, len(dsts))
			for _, d := range dsts {
				u := &table.Update{
					KnownPathList: d.GetAllKnownPathList(),
				}
				dl = append(dl, u)
			}
			paths, rejected := s.sendSecondaryRoutes(peer, dl)
			pathList = append(pathList, paths...)
			filtered = append(filtered, rejected...)
		}
	} else {
		for _, family := range rfList {
			globalFamilies := peer.toGlobalFamilies([]bgp.Family{family})
			if peer.isAddPathSendEnabled(family) {
				for _, known := range peer.localRib.GetPathListByDestination(peer.TableID(), peer.AS(), globalFamilies) {
					advertise, rest := s.addPathSelect(peer, family, known)
					pathList = append(pathList, advertise...)
					for _, path := range rest {
						if p := pathForPeer(peer, path); p != nil {
							filtered = append(filtered, p)
						}
					}
				}
				continue
			}
			for _, path := range peer.localRib.GetBestPathList(peer.TableID(), peer.AS(), globalFamilies) {
				if p := s.filterpath(peer, path); p != nil {
					pathList = append(pathList, p)
				} else {
					filtered = append(filtered, filteredPathForPeer(peer, path))
				}
			}
		}
	}
	if addEOR {
		isGREnabled := peer.isGracefulRestartEnabled()
		for _, family := range rfList {
			// RFC 4684 6
			// As a hint that initial RT membership exchange is complete,
			// implementations SHOULD generate an End-of-RIB marker, as defined in
			// [8], for the Route Target membership (afi, safi), regardless of
			// whether graceful-restart is enabled on the BGP session.
			if isGREnabled || family == bgp.RF_RTC_UC {
				pathList = append(pathList, table.NewEOR(family))
			}
		}
	}
	fn(pathList, filtered)
}

func filteredPathForPeer(peer *peer, path *table.Path) *table.Path {
	if path == nil {
		return nil
	}
	conf := peer.fsm.pConf.ReadOnly()
	if conf.Config.Vrf == "" {
		return path
	}
	switch path.GetFamily() {
	case bgp.RF_IPv4_VPN, bgp.RF_IPv6_VPN, bgp.RF_FS_IPv4_VPN, bgp.RF_FS_IPv6_VPN:
		return path.ToLocal()
	default:
		return path
	}
}

// pathForPeer returns path in the form that peer gets it, which is also the
// form that peer.sentPaths records. A peer attached to a VRF gets a VPN path
// converted by ToLocal. It returns nil when path is never sent to peer: the
// family is not enabled, or the peer is attached to a VRF that does not
// import path.
//
// The converted path has no RD, so VPN paths of the same prefix with
// different RDs share one entry of sentPaths. When the VRF does not import
// path, the entry may hold a path of another RD that the VRF imports, so
// path must not withdraw it.
func pathForPeer(peer *peer, path *table.Path) *table.Path {
	if path == nil {
		return nil
	}
	conf := peer.fsm.pConf.ReadOnly()
	if conf.Config.Vrf != "" {
		switch path.GetFamily() {
		case bgp.RF_IPv4_VPN, bgp.RF_IPv6_VPN, bgp.RF_FS_IPv4_VPN, bgp.RF_FS_IPv6_VPN:
		default:
			return nil
		}
		vrf, ok := peer.localRib.GetVrf(conf.Config.Vrf)
		if !ok || !table.CanImportToVrf(vrf, path) {
			return nil
		}
		path = path.ToLocal()
	}
	if !peer.IsFamilyEnabled(path.GetFamily()) {
		return nil
	}
	return path
}

func needToAdvertise(peer *peer) bool {
	return peer.State() == bgp.BGP_FSM_ESTABLISHED
}

func (s *BgpServer) sendSecondaryRoutes(peer *peer, dsts []*table.Update) (paths, filtered []*table.Path) {
	for _, dst := range dsts {
		var best, old *table.Path
		if len(dst.KnownPathList) > 0 {
			best = dst.KnownPathList[0]
		}
		if len(dst.OldKnownPathList) > 0 {
			old = dst.OldKnownPathList[0]
		}
		if best != nil && rtcLocalPathAlreadySent(peer, best, old) {
			continue
		}
		// Advertise the first path that may be advertised.
		var path *table.Path
		for _, known := range dst.KnownPathList {
			if p := s.filterpath(peer, known); p != nil {
				path = p
				break
			}
		}
		if path != nil {
			paths = append(paths, path)
			continue
		}
		// No path can be advertised. Return one path of the destination, so
		// that the caller withdraws the destination if it was advertised to
		// the peer. The paths are gone if the destination was removed.
		if best == nil {
			best = old
		}
		if best != nil {
			filtered = append(filtered, filteredPathForPeer(peer, best))
		}
	}
	return paths, filtered
}

// sentWithdrawals returns the withdrawals of the paths in filtered, which
// cannot be advertised to peer any more, that were advertised to peer
// before.
func sentWithdrawals(peer *peer, filtered []*table.Path) []*table.Path {
	withdrawals := make([]*table.Path, 0, len(filtered))
	for _, path := range filtered {
		if path == nil || path.IsEOR() {
			continue
		}
		if !peer.IsFamilyEnabled(path.GetFamily()) {
			continue
		}
		if !peer.hasPathAlreadyBeenSent(path) {
			continue
		}
		withdrawals = append(withdrawals, path.Clone(true))
	}
	return withdrawals
}

// rtcLocalPathAlreadySent reports whether path is a local RT membership best
// path that did not change from old, the previous best path, and was
// advertised to peer.
//
// GetChanges returns the best RT membership path even when it did not
// change, because the path chosen for each peer can change. A local best
// path that did not change is not sent again to a peer that has it. This
// avoids an infinite UPDATE loop between a route reflector and its clients.
// peer.sentPaths has no attributes, so the old best path tells whether the
// path changed.
func rtcLocalPathAlreadySent(peer *peer, path, old *table.Path) bool {
	return path.GetFamily() == bgp.RF_RTC_UC && !path.IsWithdraw && path.IsLocal() && path.Equal(old) && peer.hasPathAlreadyBeenSent(path)
}

func (s *BgpServer) processOutgoingPaths(peer *peer, paths, olds []*table.Path) []*table.Path {
	if !needToAdvertise(peer) {
		return nil
	}

	outgoing := make([]*table.Path, 0, len(paths))
	for idx, path := range paths {
		// path is nil when nothing changed for the destination.
		if path == nil || s.deferred(path.GetFamily()) {
			continue
		}
		var old *table.Path
		if olds != nil {
			old = olds[idx]
		}
		if rtcLocalPathAlreadySent(peer, path, old) {
			debuglog.Log(s.logger, "given rtm nlri is already sent, skipping to advertise", slog.Any("Path", path))
			continue
		}
		if p := s.outgoingPath(peer, path); p != nil {
			outgoing = append(outgoing, p)
		}
	}
	return outgoing
}

func (s *BgpServer) handleRouteRefresh(peer *peer, e *fsmMsg) {
	m := e.MsgData.(*bgp.BGPMessage)
	rr := m.Body.(*bgp.BGPRouteRefresh)
	rf := bgp.NewFamily(rr.AFI, rr.SAFI)

	if y := peer.IsFamilyEnabled(rf); !y {
		peer.fsm.logger.Warn("Route family isn't supported", slog.String("Family", rf.String()))
		return
	}

	peer.fsm.lock.Lock()
	_, ok := peer.fsm.capMap[bgp.BGP_CAP_ROUTE_REFRESH]
	peer.fsm.lock.Unlock()
	if !ok {
		peer.fsm.logger.Warn("ROUTE_REFRESH received but the capability wasn't advertised")
		return
	}
	rfList := []bgp.Family{rf}
	s.getBestFromLocalCallback(peer, rfList, true, true, func(paths []*table.Path, filtered []*table.Path) {
		if len(paths) > 0 {
			peer.updateRoutes(paths...)
			sendfsmOutgoingMsg(peer, paths)
		}
	})
}

// dropAdjRIBIn removes the peer's Adj-RIB-In for the given families and
// propagates the resulting withdrawals. The withdrawals are also reported to
// pre-policy Adj-RIB-In watchers (BMP) before propagation so that the monitored
// view is cleared; propagateUpdate itself only reaches post-policy watchers.
func (s *BgpServer) dropAdjRIBIn(peer *peer, families []bgp.Family) {
	dropped := peer.DropAll(families)
	s.notifyAdjInWithdrawWatcher(peer, dropped)
	s.propagateUpdate(peer, dropped)
}

func (s *BgpServer) propagateUpdate(peer *peer, pathList []*table.Path) {
	rs := peer != nil && peer.isRouteServerClient()
	vrf := false
	var peerVrf string
	if peer != nil {
		conf := peer.fsm.pConf.ReadOnly()
		vrf = !rs && conf.Config.Vrf != ""
		if vrf {
			peerVrf = conf.Config.Vrf
		}
	}

	tableId := table.GLOBAL_RIB_NAME
	rib := s.globalRib
	if rs {
		tableId = peer.TableID()
		rib = s.rsRib
	}

	policyID := tableId
	if peer != nil {
		policyID = peer.importPolicyID
	}

	for _, path := range pathList {
		if vrf {
			vrfObj, ok := rib.GetVrf(peerVrf)
			if !ok {
				continue
			}
			path = path.ToGlobal(vrfObj)
			if s.zclient != nil {
				s.zclient.pathVrfMu.Lock()
				s.zclient.pathVrfMap[path] = vrfObj.Id
				s.zclient.pathVrfMu.Unlock()
			}
		}

		func(path *table.Path) {
			bucket := s.shared.propagateBucket(path)
			bucket.Lock()
			defer bucket.Unlock()

			policyOptions := &table.PolicyOptions{
				Validate: s.roaTable.Validate,
			}

			if !rs && peer != nil {
				policyOptions.Info = peer.peerInfo.Load()
			}

			if p := s.policy.ApplyPolicy(policyID, table.POLICY_DIRECTION_IMPORT, path, policyOptions); p != nil {
				path = p
			} else {
				path = path.Clone(true)
			}

			if !rs {
				// RFC4684 Constrained Route Distribution 6. Operation
				//
				// When a BGP speaker receives a BGP UPDATE that advertises or withdraws
				// a given Route Target membership NLRI, it should examine the RIB-OUTs
				// of VPN NLRIs and re-evaluate the advertisement status of routes that
				// match the Route Target in question.
				//
				// A BGP speaker should generate the minimum set of BGP VPN route
				// updates (advertisements and/or withdraws) necessary to transition
				// between the previous and current state of the route distribution
				// graph that is derived from Route Target membership information.
				if peer != nil && path != nil && path.GetFamily() == bgp.RF_RTC_UC {
					s.processRTCMembership(peer, path)
				}
			}

			if dsts := rib.Update(path); len(dsts) > 0 {
				// Report the path to the post-policy watchers only when it is
				// not the one the table already held. An inbound soft reset
				// replays the whole Adj-RIB-In, and a subscriber that got the
				// path once needs no second copy of it: the dump it starts from
				// and the live stream are registered in one management
				// operation, so nothing is lost in between and every subscriber
				// already holds the current value.
				//
				// dsts[0] is the update for path. Table.update returns nil only
				// for a withdrawal that removed nothing, and the extra updates
				// EVPN MAC mobility appends are never generated for a
				// withdrawal, so they cannot come first.
				if !rs && dsts[0].Changed {
					s.notifyPostPolicyUpdateWatcher(peer, []*table.Path{path})
				}

				// dsts[0] is the update for path. EVPN MAC mobility appends the
				// withdrawals of the local MAC/IP paths that path replaces.
				// Propagate each of them as a withdrawal of its own, so that
				// peers with ADD-PATH send enabled get them too.
				s.propagateUpdateToNeighbors(rib, peer, path, dsts[:1], true)
				for _, u := range dsts[1:] {
					if w := u.GetWithdrawnPath(); len(w) > 0 {
						s.propagateUpdateToNeighbors(rib, peer, w[0], []*table.Update{u}, true)
					}
				}
			}
		}(path)
	}
}

// processRTCMembership handles a single RTC NLRI path (announce or withdraw) received
// from peer, updating the membership index and sending the minimum necessary VPN route
// updates to the peer.
//
// RFC4684 Section 6: re-evaluate RIB-OUTs for VPN NLRIs matching the Route Target.
func (s *BgpServer) processRTCMembership(peer *peer, path *table.Path) {
	nlri, ok := path.GetNlri().(*bgp.RouteTargetMembershipNLRI)
	if !ok {
		peer.fsm.logger.Warn("Path is not a Route Target Membership NLRI", slog.Any("Path", path))
		return
	}

	peer.routeRefreshInProgress.Lock()
	defer peer.routeRefreshInProgress.Unlock()

	coveredBefore := peer.rtmHandler.Covers(nlri)

	peer.rtmHandler.SyncAfterImport(path)

	coveredAfter := peer.rtmHandler.Covers(nlri)

	// RFC 4684 Section 3 defines RT membership as {origin-as#, route-target},
	// so a new origin AS is a distinct RTM NLRI and remains in the RTC RIB.
	// RFC 4684 Section 6: "A BGP speaker should generate the minimum set of BGP
	// VPN route updates"; when other memberships of this peer already contain
	// every Route Target of this one, its VPN distribution state is unchanged,
	// so no additional VPN update is needed.
	if coveredBefore == coveredAfter {
		return
	}

	fs := peerNonRTCFamilies(peer)
	lists := s.rtcVPNDestinations(peer, path.IsWithdraw, nlri, fs)
	if path.IsWithdraw {
		// Withdraw only what this peer was sent and can no longer receive. A
		// path may still be eligible through another RT, and a path that was
		// rejected by the export policy or by RTC was never sent.
		var withdrawals []*table.Path
		for _, l := range lists {
			if f := l[0].GetFamily(); peer.isAddPathSendEnabled(f) {
				// The paths are chosen up to send-max, as for any other
				// update. Only the withdrawals are sent: the loss of a
				// membership does not make a path advertised.
				for _, p := range s.addPathDiff(peer, f, l, nil, nil) {
					if p.IsWithdraw {
						withdrawals = append(withdrawals, p)
					}
				}
				continue
			}
			for _, p := range l {
				if s.filterpath(peer, p) != nil {
					continue
				}
				p = filteredPathForPeer(peer, p)
				if !peer.hasPathAlreadyBeenSent(p) {
					continue
				}
				withdrawals = append(withdrawals, p.Clone(true))
			}
		}
		peer.updateRoutes(withdrawals...)
		sendfsmOutgoingMsg(peer, withdrawals)
		return
	}
	if peer.getRtcEORWait() {
		debuglog.Log(peer.fsm.logger, "Nothing sent in response to RT received. Waiting for RTC EOR.", slog.Any("Path", path))
		return
	}
	// RTC filters the paths chosen for the peer, as the export policy does.
	// A peer without ADD-PATH send gets the best path of each destination,
	// or nothing when RTC rejects it. A peer with ADD-PATH send gets the
	// paths that addPathSelect chooses, as for any other update.
	var paths, candidates []*table.Path
	for _, l := range lists {
		if f := l[0].GetFamily(); peer.isAddPathSendEnabled(f) {
			if needToAdvertise(peer) && !s.deferred(f) {
				paths = append(paths, s.addPathDiff(peer, f, l, nil, nil)...)
			}
		} else if !l[0].IsNexthopInvalid {
			candidates = append(candidates, l[0])
		}
	}
	// A path may have been sent through another membership already.
	paths = append(paths, slices.DeleteFunc(s.processOutgoingPaths(peer, candidates, nil), peer.hasPathAlreadyBeenSent)...)
	peer.updateRoutes(paths...)
	sendfsmOutgoingMsg(peer, paths)
}

// peerNonRTCFamilies returns the peer's negotiated families excluding RF_RTC_UC.
func peerNonRTCFamilies(peer *peer) []bgp.Family {
	negotiated := peer.negotiatedRFList()
	fs := make([]bgp.Family, 0, len(negotiated))
	for _, f := range negotiated {
		if f != bgp.RF_RTC_UC {
			fs = append(fs, f)
		}
	}
	return fs
}

// rtcVPNDestinations returns the known paths of each VPN destination that an
// RTC update for nlri can affect, as peer sees them, best path first. Each
// list holds all paths of the destination. For a whole Route Target it uses
// the VPN Route Target index. Otherwise nlri is a prefix of Route Targets, or
// the default RT, so it walks all destinations and keeps the ones with a
// path that nlri contains.
func (s *BgpServer) rtcVPNDestinations(peer *peer, isWithdraw bool, nlri *bgp.RouteTargetMembershipNLRI, fs []bgp.Family) [][]*table.Path {
	if s.globalRib.DisableBestPathSelection() {
		return nil
	}
	if nlri.Length == bgp.RouteTargetMembershipPrefixLen && nlri.RouteTarget != nil {
		return s.globalRib.GetPathListByRT(peer.TableID(), peer.AS(), nlri.RouteTarget, fs)
	}
	if isWithdraw {
		fs = peer.toGlobalFamilies(fs)
	}
	lists := s.globalRib.GetPathListByDestination(peer.TableID(), peer.AS(), fs)
	if nlri.Length <= 32 {
		return lists
	}
	return slices.DeleteFunc(lists, func(l []*table.Path) bool {
		return !slices.ContainsFunc(l, func(p *table.Path) bool {
			return table.RouteTargetMembershipContains(nlri, p)
		})
	})
}

func dstsToPaths(id string, as uint32, dsts []*table.Update, useMultiplePaths bool) ([]*table.Path, []*table.Path, [][]*table.Path, []*table.Path, []*table.Path) {
	bestList := make([]*table.Path, 0, len(dsts))
	oldList := make([]*table.Path, 0, len(dsts))
	mpathList := make([][]*table.Path, 0, len(dsts))
	multipathUpdate := make([]*table.Path, 0, len(dsts))
	multipathWithdraw := make([]*table.Path, 0, len(dsts))

	for _, dst := range dsts {
		best, old, mpath := dst.GetChanges(id, as, false, useMultiplePaths)
		bestList = append(bestList, best)
		oldList = append(oldList, old)
		if mpath != nil {
			mpathList = append(mpathList, mpath)
		}
		if id == table.GLOBAL_RIB_NAME && useMultiplePaths {
			u, w := dst.GetMultiBestPathDiff(id)
			multipathUpdate = append(multipathUpdate, u...)
			multipathWithdraw = append(multipathWithdraw, w...)
		}
	}
	return bestList, oldList, mpathList, multipathUpdate, multipathWithdraw
}

func (s *BgpServer) propagateUpdateToNeighbors(rib *table.TableManager, source *peer, newPath *table.Path, dsts []*table.Update, needOld bool) {
	if rib.DisableBestPathSelection() {
		return
	}
	useMultiplePaths := rib.UseMultiplePathsEnabled()
	var gBestList, gOldList []*table.Path
	var mpathList [][]*table.Path
	var multipathUpdate, multipathWithdraw []*table.Path
	if source == nil || !source.isRouteServerClient() {
		gBestList, gOldList, mpathList, multipathUpdate, multipathWithdraw = dstsToPaths(table.GLOBAL_RIB_NAME, 0, dsts, useMultiplePaths)
		s.notifyBestWatcher(gBestList, mpathList, multipathUpdate, multipathWithdraw)
	}
	family := newPath.GetFamily()
	for _, targetPeer := range s.neighborMap {
		if source == nil && targetPeer.isRouteServerClient() || source != nil && source.isRouteServerClient() != targetPeer.isRouteServerClient() {
			continue
		}
		f := func() bgp.Family {
			conf := targetPeer.fsm.pConf.ReadOnly()
			peerVrf := conf.Config.Vrf
			if peerVrf != "" {
				switch family {
				case bgp.RF_IPv4_VPN:
					return bgp.RF_IPv4_UC
				case bgp.RF_IPv6_VPN:
					return bgp.RF_IPv6_UC
				case bgp.RF_FS_IPv4_VPN:
					return bgp.RF_FS_IPv4_UC
				case bgp.RF_FS_IPv6_VPN:
					return bgp.RF_FS_IPv6_UC
				}
			}
			return family
		}()

		func() {
			targetPeer.routeRefreshInProgress.RLock()
			defer targetPeer.routeRefreshInProgress.RUnlock()
			// If the peer is not advertising, return early to avoid rebuilding RIB-out bookkeeping,
			// as it might have been already cleared by resetAdvertisedRoutes.
			if !needToAdvertise(targetPeer) || s.deferred(f) {
				return
			}
			var bestList, oldList []*table.Path
			if targetPeer.isAddPathSendEnabled(f) {
				if paths := s.addPathOutgoingPaths(targetPeer, f, newPath, dsts[0]); len(paths) > 0 {
					targetPeer.updateRoutes(paths...)
					sendfsmOutgoingMsg(targetPeer, paths)
				}
			} else {
				if targetPeer.isRouteServerClient() {
					if targetPeer.isSecondaryRouteEnabled() {
						if !needToAdvertise(targetPeer) {
							return
						}
						paths, filtered := s.sendSecondaryRoutes(targetPeer, dsts)
						if paths = append(sentWithdrawals(targetPeer, filtered), paths...); len(paths) > 0 {
							targetPeer.updateRoutes(paths...)
							sendfsmOutgoingMsg(targetPeer, paths)
						}
						return
					}
					bestList, oldList, _, _, _ = dstsToPaths(targetPeer.TableID(), targetPeer.AS(), dsts, useMultiplePaths)
				} else {
					bestList = gBestList
					oldList = gOldList
				}
				if !needOld {
					oldList = nil
				}
				if paths := s.processOutgoingPaths(targetPeer, bestList, oldList); len(paths) > 0 {
					targetPeer.updateRoutes(paths...)
					sendfsmOutgoingMsg(targetPeer, paths)
				}
			}
		}()
	}
}

func (s *BgpServer) stopNeighbor(peer *peer, oldState bgp.FSMState, e *fsmMsg) {
	peer.stopGRTimers()
	// Guard against the TOCTOU window between the RUnlock and write-Lock in
	// handleFSMMessage: only delete if the map still holds this exact peer
	key := peer.neighborAddress()
	ownsNeighbor := s.neighborMap[key] == peer
	if ownsNeighbor {
		delete(s.neighborMap, key)
		s.rebuildLocalClusterIDs()
		// Drop the policy assignment without touching the global assignment.
		s.policy.DeletePeerPolicy(peer.ID())
		s.restartEvent(func(r *gr.Restart) gr.RestartActions {
			return r.PeerRemoved(peer.ID())
		})
	}
	// deregister BFD here for both static peers (deleted) and dynamic peers (stopped on session loss);
	// Do not retire BFD belonging to a replacement neighbor after an old FSM stops.
	if s.bfdServer != nil && ownsNeighbor {
		if err := s.bfdServer.DeletePeer(context.Background(), key); err != nil {
			s.logger.Warn("failed to delete BFD peer",
				slog.String("Topic", "Peer"),
				slog.String("Key", key.String()),
				slog.String("Err", err.Error()))
		}
	}
	peer.stopFSM()
	s.broadcastPeerState(peer, bgp.BGP_FSM_IDLE, oldState, e)
}

// runGRActions runs the actions that the graceful restart Helper of the peer
// returned, in their order.
func (s *BgpServer) runGRActions(peer *peer, a gr.Actions) {
	if len(a.DropStale) > 0 {
		pathList := peer.adjRibIn.DropStale(a.DropStale)
		debuglog.Log(peer.fsm.logger, "withdraw stale routes",
			slog.Any("Families", a.DropStale),
			slog.Int("Numbers", len(pathList)))
		s.propagateUpdate(peer, pathList)
	}
	if len(a.MarkStale) > 0 {
		s.propagateUpdate(peer, peer.StaleAll(a.MarkStale))
	}
	if len(a.MarkLLGRStale) > 0 {
		// When a path with LLGR_STALE is chosen as the best path, a peer
		// that does not support LLGR does not get it. If the peer has the
		// path, it is withdrawn.
		s.propagateUpdate(peer, peer.markLLGRStale(a.MarkLLGRStale))
	}

	peer.grMu.Lock()
	defer peer.grMu.Unlock()
	if a.StopRestartTimer && peer.grRestartTimer != nil {
		peer.grRestartTimer.Stop()
		peer.grRestartTimer = nil
	}
	for _, f := range a.StopLLGRTimers {
		if t, ok := peer.grLLGRTimers[f]; ok {
			t.Stop()
			delete(peer.grLLGRTimers, f)
		}
	}
	if t := a.StartRestartTimer; t != nil {
		peer.fsm.logger.Info("graceful restart timer started", slog.Any("Duration", t.Duration))
		id := t.ID
		peer.grRestartTimer = time.AfterFunc(t.Duration, func() {
			s.grTimerExpired(peer, "graceful restart timer expired", nil, func(h *gr.Helper) gr.Actions {
				return h.TimerExpired(id)
			})
		})
	}
	for _, t := range a.StartLLGRTimers {
		peer.fsm.logger.Info("LLGR stale timer started",
			slog.String("Family", t.Family.String()),
			slog.Any("Duration", t.Duration))
		f, id := t.Family, t.ID
		if peer.grLLGRTimers == nil {
			peer.grLLGRTimers = make(map[bgp.Family]*time.Timer)
		}
		peer.grLLGRTimers[f] = time.AfterFunc(t.Duration, func() {
			s.grTimerExpired(peer, "LLGR stale timer expired", []any{slog.String("Family", f.String())}, func(h *gr.Helper) gr.Actions {
				return h.LLGRTimerExpired(f, id)
			})
		})
	}
}

// grTimerExpired passes the expiry of a graceful restart timer of the peer
// to its Helper, in the server loop. msg and attrs are logged with what the
// expiry did, unless the Helper ignored it.
func (s *BgpServer) grTimerExpired(peer *peer, msg string, attrs []any, event func(*gr.Helper) gr.Actions) {
	//nolint: errcheck // the server is stopping
	s.mgmtOperation(func() error {
		if s.neighborMap[peer.neighborAddress()] != peer {
			return nil
		}
		peer.grMu.Lock()
		was := peer.grHelper.Restarting()
		a := event(&peer.grHelper)
		restarting := peer.grHelper.Restarting()
		peer.grMu.Unlock()
		if len(a.DropStale) > 0 || len(a.MarkLLGRStale) > 0 {
			attrs = append(attrs, slog.Any("StaleRoutesRemoved", a.DropStale))
			if len(a.MarkLLGRStale) > 0 {
				attrs = append(attrs, slog.Any("LongLivedStale", a.MarkLLGRStale))
			}
			peer.fsm.logger.Info(msg, attrs...)
		}
		s.runGRActions(peer, a)
		// A dynamic neighbor exists for its session. It is kept while its
		// restart goes on, and deleted when the restart ends with no
		// session.
		if was && !restarting && peer.isDynamicNeighbor() && peer.State() != bgp.BGP_FSM_ESTABLISHED {
			s.stopNeighbor(peer, peer.State(), nil)
		}
		return nil
	}, false)
}

// grSessionEstablished passes the new session of the peer to its graceful
// restart Helper.
func (s *BgpServer) grSessionEstablished(peer *peer, n gr.Negotiated) {
	peer.grMu.Lock()
	restarting := peer.grHelper.Restarting()
	a := peer.grHelper.SessionEstablished(n)
	peer.grMu.Unlock()
	// RFC 4724 4.1
	// To re-establish the session with its peer, the Restarting Speaker
	// MUST set the "Restart State" bit in the Graceful Restart Capability
	// of the OPEN message.
	if restarting && n.GR != nil && n.GR.Flags&0x08 == 0 {
		peer.fsm.logger.Warn("restart flag is not set")
	}
	s.runGRActions(peer, a)
}

// grAbort gives up the graceful restart of a peer that is disabled with no
// session. Its routes are removed.
func (s *BgpServer) grAbort(peer *peer) {
	if peer.State() == bgp.BGP_FSM_ESTABLISHED {
		// The session ends, not as a graceful restart.
		return
	}
	peer.grMu.Lock()
	if !peer.grHelper.Restarting() {
		peer.grMu.Unlock()
		return
	}
	a := peer.grHelper.Abort()
	peer.grMu.Unlock()
	s.runGRActions(peer, a)
	s.dropAdjRIBIn(peer, peer.configuredRFlist())
}

// restartEvent passes an event of our own graceful restart to restart and
// runs the actions that come back. When the event ends the restart, the
// LocalRestarting state of every peer is cleared.
func (s *BgpServer) restartEvent(event func(*gr.Restart) gr.RestartActions) {
	s.restartMu.Lock()
	was := s.restart.Restarting()
	a := event(&s.restart)
	ended := was && !s.restart.Restarting()
	s.restartMu.Unlock()
	s.runRestartActions(a, 0)
	if ended {
		for _, p := range s.neighborMap {
			s.setLocalRestarting(p, false)
		}
	}
}

// deferred reports whether family f is not advertised yet because of our
// own graceful restart.
func (s *BgpServer) deferred(f bgp.Family) bool {
	s.restartMu.Lock()
	defer s.restartMu.Unlock()
	return s.restart.Deferred(f)
}

// restartPeerAdded makes the End-of-RIB marker of a new peer awaited by our
// own graceful restart, in the families it is configured with. It is called
// when the peer is added with LocalRestarting set: by the configuration
// file when gobgpd is started with -r, or through the API.
func (s *BgpServer) restartPeerAdded(peer *peer, c *oc.Neighbor) {
	families, _ := oc.AfiSafis(c.AfiSafis).ToRfList()
	deferral := time.Duration(c.GracefulRestart.Config.DeferralTime) * time.Second
	s.restartMu.Lock()
	a := s.restart.PeerAdded(peer.ID(), families)
	s.restartMu.Unlock()
	if len(a.StartTimers) == 0 {
		// Nothing is awaited: the restart is over, or every family of
		// the peer was released already.
		s.setLocalRestarting(peer, false)
	}
	s.runRestartActions(a, deferral)
}

// setLocalRestarting sets the LocalRestarting state of the peer. The state
// mirrors restart.Restarting() for the API and for the Restart State bit of
// the OPEN message that the FSM sends.
func (s *BgpServer) setLocalRestarting(peer *peer, v bool) {
	peer.fsm.lock.Lock()
	conf := peer.fsm.pConf.ReadCopy()
	if conf.GracefulRestart.State.LocalRestarting != v {
		conf.GracefulRestart.State.LocalRestarting = v
		peer.fsm.pConf.Update(&conf)
	}
	peer.fsm.lock.Unlock()
}

// runRestartActions runs the actions that restart returned, in their order.
// deferral is the duration of the timers to start: the deferral time of the
// peer that was added. Only PeerAdded returns timers to start.
func (s *BgpServer) runRestartActions(a gr.RestartActions, deferral time.Duration) {
	s.restartMu.Lock()
	for _, d := range a.StopTimers {
		if t, ok := s.restartTimers[d]; ok {
			t.Stop()
			delete(s.restartTimers, d)
		}
	}
	for _, d := range a.StartTimers {
		if s.restartTimers == nil {
			s.restartTimers = make(map[gr.DeferralTimer]*time.Timer)
		}
		s.restartTimers[d] = time.AfterFunc(deferral, func() {
			s.restartTimerExpired(d)
		})
	}
	s.restartMu.Unlock()
	if len(a.Released) > 0 {
		s.restartReleased(a.Released)
	}
}

// restartTimerExpired passes the expiry of a deferral timer of our own
// graceful restart to restart, in the server loop.
func (s *BgpServer) restartTimerExpired(d gr.DeferralTimer) {
	//nolint: errcheck // the server is stopping
	s.mgmtOperation(func() error {
		s.restartMu.Lock()
		delete(s.restartTimers, d)
		s.restartMu.Unlock()
		s.logger.Info("deferral timer expired",
			slog.String("Topic", "Server"),
			slog.String("Key", d.Peer),
			slog.String("Family", d.Family.String()))
		s.restartEvent(func(r *gr.Restart) gr.RestartActions {
			return r.TimerExpired(d.Peer, d.Family)
		})
		return nil
	}, false)
}

// restartReleased advertises the families that our own graceful restart
// released, with the End-of-RIB marker, to the peers that are established.
// RFC 4724 Section 4.1: "The Adj-RIB-Out can then be advertised to its
// peers. Once the initial update is complete for an address family
// (including the case that there is no routing update to send), the
// End-of-RIB marker MUST be sent."
func (s *BgpServer) restartReleased(released []bgp.Family) {
	s.logger.Info("sync finished",
		slog.String("Topic", "Server"),
		slog.Any("Families", released))
	for _, p := range s.neighborMap {
		s.restartReleasedPeer(p, released)
	}
}

// restartReleasedPeer advertises the released families to peer p.
//
// It runs on the goroutine of another peer, under s.shared.mu.RLock, so the
// session of p can end, and a new one can start, at the same time. The
// state and the families of p are read, and the routes are sent, under
// p.routeRefreshInProgress. PeerDown stores the down state before it resets
// the advertised routes under the same lock, so nothing is recorded as sent
// after the reset. The families of a new session are set before the session
// is established, so the families read here belong to the established
// session.
func (s *BgpServer) restartReleasedPeer(p *peer, released []bgp.Family) {
	p.routeRefreshInProgress.Lock()
	defer p.routeRefreshInProgress.Unlock()

	// PeerUp publishes Established before building its initial update.
	// A peer still being prepared catches up in that update.
	if !needToAdvertise(p) {
		return
	}
	families := make([]bgp.Family, 0, len(released))
	for _, f := range p.negotiatedRFList() {
		// The families other than route target are sent when the
		// route target End-of-RIB marker of the peer is received.
		if slices.Contains(released, f) && (f == bgp.RF_RTC_UC || !p.getRtcEORWait()) {
			families = append(families, f)
		}
	}
	if len(families) == 0 {
		return
	}
	s.getBestFromLocalCallbackLocked(p, families, true, func(paths []*table.Path, filtered []*table.Path) {
		if len(paths) > 0 {
			p.updateRoutes(paths...)
			sendfsmOutgoingMsg(p, paths)
		}
	})
}

// gracefulSessionEnd reports whether the end of an established session
// starts a graceful restart of the peer. reason is why the session ended,
// and state is the graceful restart state negotiated for the session.
func gracefulSessionEnd(reason *fsmStateReason, state oc.GracefulRestartState) bool {
	if !state.Enabled {
		return false
	}
	switch reason.Type {
	case fsmReadFailed, fsmWriteFailed:
		// RFC 4724 Section 4.2: "When the Receiving Speaker detects
		// termination of the TCP session for a BGP session with a peer
		// that has advertised the Graceful Restart Capability, it MUST
		// retain the routes received from the peer for all the address
		// families that were previously received in the Graceful Restart
		// Capability and MUST mark them as stale routing information."
		return true
	case fsmHoldTimerExpired:
		// RFC 8538 Section 4: "When a BGP speaker resets its session due
		// to a HOLDTIME expiry, it should generate the relevant BGP
		// NOTIFICATION message as mentioned in [RFC4271] but
		// subsequently MUST follow the rules for the Receiving Speaker
		// mentioned in Section 4.1."
		//
		// The RFC does not say whether this needs the "N" bit. We apply
		// it without the "N" bit (issue #2174).
		return true
	case fsmNewConnection:
		// RFC 4724 Section 4.2: "In case it does not detect the
		// termination of the old TCP session and still considers the BGP
		// session as being established, it MUST treat the subsequent open
		// connection from the peer as an indication of the termination of
		// the old TCP session and act accordingly (when the Graceful
		// Restart Capability has been received from the peer)."
		//
		// The FSM ends an established session with this reason only when
		// the peer advertised graceful restart for one or more families.
		return true
	case fsmNotificationRecv:
		// RFC 8538 Section 4: "When such a BGP speaker has received the
		// "N" bit from its peer, and receives from that peer a BGP
		// NOTIFICATION message other than a Hard Reset, it MUST follow
		// the rules for the Receiving Speaker mentioned in Section 4.1."
		// A Hard Reset is fsmHardReset.
		return state.NotificationEnabled
	}
	return false
}

func (s *BgpServer) handleFSMMessage(peer *peer, e *fsmMsg) {
	needStopNeighbor := false
	var oldState bgp.FSMState
	s.shared.mu.RLock()
	defer func() {
		s.shared.mu.RUnlock()
		if needStopNeighbor {
			s.shared.mu.Lock()
			s.stopNeighbor(peer, oldState, e)
			s.shared.mu.Unlock()
		}
	}()

	switch e.MsgType {
	case fsmMsgStateChange:
		nextState := e.MsgData.(bgp.FSMState)
		peer.fsm.lock.Lock()
		conf := peer.fsm.pConf.ReadCopy()
		oldState = bgp.FSMState(conf.State.SessionState.ToInt())
		conf.State.SessionState = oc.IntToSessionStateMap[int(nextState)]
		peer.fsm.pConf.Update(&conf)

		peer.fsm.lock.Unlock()

		// PeerDown
		if oldState == bgp.BGP_FSM_ESTABLISHED {
			t := time.Now()
			peer.fsm.lock.Lock()
			conf := peer.fsm.pConf.ReadCopy()
			if t.Sub(time.Unix(conf.Timers.State.Uptime, 0)) < flopThreshold {
				conf.State.Flops++
				peer.fsm.pConf.Update(&conf)
			}
			graceful := gracefulSessionEnd(e.StateReason, conf.GracefulRestart.State)
			peer.fsm.lock.Unlock()
			// Without the capabilities, no family is kept as stale.
			var n gr.Negotiated
			if graceful {
				n = peer.grNegotiated()
			}
			peer.grMu.Lock()
			a := peer.grHelper.SessionDown(n)
			peer.grMu.Unlock()
			s.runGRActions(peer, a)
			s.restartEvent(func(r *gr.Restart) gr.RestartActions {
				return r.PeerDown(peer.ID())
			})
			// The routes of the families that are not kept as stale are
			// removed below.
			_, dropFamilies := classifyFamilies(peer.configuredRFlist(), a.MarkStale)

			// Always clear EndOfRibReceived state on PeerDown
			peer.fsm.lock.Lock()
			conf = peer.fsm.pConf.ReadCopy()
			for i := range conf.AfiSafis {
				conf.AfiSafis[i].MpGracefulRestart.State.EndOfRibReceived = false
			}
			peer.fsm.pConf.Update(&conf)
			peer.prefixLimitWarned = make(map[bgp.Family]bool)
			peer.fsm.lock.Unlock()

			// Publish the down state before clearing advertised-route state.
			// This avoids rebuilding RIB-out bookkeeping by propagation that starts after the reset.
			peer.fsm.state.Store(nextState)
			s.resetAdvertisedRoutes(peer)
			s.dropAdjRIBIn(peer, dropFamilies)

			if conf.Config.PeerAs == 0 {
				peer.fsm.lock.Lock()
				conf = peer.fsm.pConf.ReadCopy()
				conf.State.PeerAs = 0
				peer.fsm.pConf.Update(&conf)
				peer.fsm.lock.Unlock()
			}

			// A dynamic neighbor exists for its session. It is kept only
			// while it restarts gracefully.
			if !peer.grRestarting() && peer.isDynamicNeighbor() {
				needStopNeighbor = true
				return
			}
		}
		// Drop the messages that the last session did not send. The
		// nonblocking drainChannel cannot be used here. It returns before
		// the InfiniteChannel worker moves the next item to the output.
		// No other goroutine reads or writes the queue at this point: the
		// send loop of the last session has exited, and the peer is not
		// established, so nothing new is queued. So Len() is exact.
		for peer.fsm.outgoingCh.Len() > 0 {
			<-peer.fsm.outgoingCh.Out()
		}
		// Drop any queued notification. Either it raced with the end of the
		// session it was meant for, or it was generated while no session was
		// up, e.g. by BFD detecting a failure while the peer was down. Only
		// the established loop reads this channel, so a leftover would kill
		// the next session right after it establishes.
		drainChannel(peer.fsm.notification)

		if nextState == bgp.BGP_FSM_ESTABLISHED {
			conf := peer.fsm.pConf.ReadOnly()
			// An explicit source already has its session and is left alone. An
			// inferred source is kept across reconnects; the BFD server replaces
			// it only when the established socket's source differs.
			if conf.Bfd.Config.Enabled && s.bfdServer != nil && s.neighborMap[conf.State.NeighborAddress] == peer {
				if err := s.addBFDPeer(conf); err != nil {
					peer.fsm.logger.Warn("failed to add established BFD session", slog.Any("Error", err))
				}
			}
			peerInfo := table.NewPeerInfo(peer.fsm.gConf, conf,
				conf.State.PeerAs, conf.Config.LocalAs,
				conf.State.RemoteRouterId,
				peer.fsm.gConf.Config.RouterId, conf.Transport.State.RemoteAddress, conf.Transport.State.LocalAddress)
			peer.peerInfo.Store(peerInfo)
			n := peer.grNegotiated()
			s.grSessionEstablished(peer, n)

			// When graceful-restart cap (which means intention
			// of sending EOR) and route-target address family are negotiated,
			// send route-target NLRIs first, and wait to send others
			// till receiving EOR of route-target address family.
			// This prevents sending uninterested routes to peers.
			//
			// However, when the peer is graceful restarting, give up
			// waiting sending non-route-target NLRIs since the peer won't send
			// any routes (and EORs) before we send ours (or deferral-timer expires).
			c := conf.GetAfiSafi(bgp.RF_RTC_UC)
			notPeerRestarting := !peer.grRestarting()
			waitRTC := peer.IsFamilyEnabled(bgp.RF_RTC_UC) && notPeerRestarting && c.RouteTargetMembership.Config.DeferralTime > 0
			peer.setRtcEORWait(waitRTC)
			// Publish Established after preparing the peer and before queuing
			// the initial update, so subsequent withdrawals are not suppressed
			// while the FSM is still returning from this callback.
			peer.fsm.state.Store(bgp.BGP_FSM_ESTABLISHED)
			s.restartEvent(func(r *gr.Restart) gr.RestartActions {
				return r.PeerEstablished(peer.ID(), n)
			})

			if waitRTC {
				s.getBestFromLocalCallback(peer, []bgp.Family{bgp.RF_RTC_UC}, true, true, func(paths []*table.Path, filtered []*table.Path) {
					if len(paths) > 0 {
						peer.updateRoutes(paths...)
						sendfsmOutgoingMsg(peer, paths)
					}
				})
				s.startDeferralTimer(peer, time.Second*time.Duration(c.RouteTargetMembership.Config.DeferralTime))
			} else {
				s.getBestFromLocalCallback(peer, peer.negotiatedRFList(), true, true, func(paths []*table.Path, filtered []*table.Path) {
					if len(paths) > 0 {
						peer.updateRoutes(paths...)
						sendfsmOutgoingMsg(peer, paths)
					}
				})
			}
		} else if oldState == bgp.BGP_FSM_ESTABLISHED {
			peer.stopDeferralTimer()
			peer.fsm.lock.Lock()
			conf := peer.fsm.pConf.ReadCopy()
			conf.Timers.State.Downtime = time.Now().Unix()
			peer.fsm.pConf.Update(&conf)
			peer.fsm.lock.Unlock()
		}
		// clear counter
		if peer.AdminState() == adminStateDown {
			peer.fsm.lock.Lock()
			conf := peer.fsm.pConf.ReadCopy()
			// Clear the operational fields only. The rest of
			// NeighborState mirrors NeighborConfig, and nothing puts
			// those values back, so zeroing the whole container makes
			// the neighbor report an empty description, peer group,
			// local AS and peer type for good.
			//
			// State.PeerAs and State.PeerType are left alone. The
			// session down path above already resets State.PeerAs when
			// the peer AS is learned, and for a configured peer both
			// fields hold the configured value.
			conf.State.SupportedCapabilitiesList = nil
			conf.State.RemoteCapabilityList = nil
			conf.State.LocalCapabilityList = nil
			conf.State.ReceivedOpenMessage = nil
			conf.State.Messages = oc.Messages{}
			conf.State.Queues = oc.Queues{}
			conf.State.AdjTable = oc.AdjTable{}
			conf.State.EstablishedCount = 0
			conf.State.Flops = 0
			conf.State.RemoteRouterId = netip.Addr{}
			conf.State.SessionState = ""
			conf.Timers.State = oc.TimersState{}
			peer.fsm.pConf.Update(&conf)
			peer.fsm.bgpMessageResetStats()
			peer.fsm.lock.Unlock()
		}
		s.broadcastPeerState(peer, nextState, oldState, e)
	case fsmMsgBGPMessage:
		m := e.MsgData.(*bgp.BGPMessage)
		if m.Header.Type == bgp.BGP_MSG_UPDATE {
			s.notifyRecvMessageWatcher(peer, e.timestamp, e.payload)
		}
		notEstablished := peer.State() != bgp.BGP_FSM_ESTABLISHED
		conf := peer.fsm.pConf.ReadOnly()
		beforeUptime := e.timestamp.Unix() < conf.Timers.State.Uptime
		if notEstablished || beforeUptime {
			return
		}
		switch m.Header.Type {
		case bgp.BGP_MSG_ROUTE_REFRESH:
			s.handleRouteRefresh(peer, e)
		case bgp.BGP_MSG_UPDATE:
			pathList, withdrawals, eor, isLimit := peer.handleUpdate(e, s.rrClusterIDs)
			if isLimit {
				_ = s.setAdminState(peer.ID(), "", adminStatePfxCt)
				return
			}
			if m.Header.Type == bgp.BGP_MSG_UPDATE {
				// The withdrawals are ours, not the peer's, so they are left
				// out of the pre-policy Adj-RIB-In.
				s.notifyPrePolicyUpdateWatcher(peer, pathList, m, e.timestamp, e.payload)
			}

			if len(withdrawals) > 0 {
				pathList = append(withdrawals, pathList...)
			}
			if len(pathList) > 0 {
				s.propagateUpdate(peer, pathList)
			}

			conf := peer.fsm.pConf.ReadOnly()
			peerAfiSafis := conf.AfiSafis
			if len(eor) > 0 {
				rtc := false
				for _, f := range eor {
					if f == bgp.RF_RTC_UC {
						rtc = true
					}
					peerInfo := *peer.peerInfo.Load()
					ev := &watchEventEor{
						Family:   f,
						PeerInfo: &peerInfo,
					}
					s.notifyWatcher(watchEventTypeEor, ev)
					peer.fsm.lock.Lock()
					conf := peer.fsm.pConf.ReadCopy()
					for i, a := range peerAfiSafis {
						if a.State.Family == f {
							conf.AfiSafis[i].MpGracefulRestart.State.EndOfRibReceived = true
						}
					}
					peer.fsm.pConf.Update(&conf)
					peer.fsm.lock.Unlock()
				}

				// Our own graceful restart waits for the marker.
				for _, f := range eor {
					s.restartEvent(func(r *gr.Restart) gr.RestartActions {
						return r.EORReceived(peer.ID(), f)
					})
				}
				if peer.grRestarting() {
					for _, f := range eor {
						peer.grMu.Lock()
						a := peer.grHelper.EORReceived(f)
						peer.grMu.Unlock()
						s.runGRActions(peer, a)
					}
					// we don't delay non-route-target NLRIs when peer is restarting
					peer.setRtcEORWait(false)
				}

				// received EOR of route-target address family
				// outbound filter is now ready, let's flash non-route-target NLRIs
				if rtc && peer.getRtcEORWait() {
					peer.setRtcEORWait(false)
					debuglog.Log(peer.fsm.logger, "received route-target eor. flash non-route-target NLRIs")

					families := make([]bgp.Family, 0, len(peer.negotiatedRFList()))
					for _, f := range peer.negotiatedRFList() {
						if f != bgp.RF_RTC_UC {
							families = append(families, f)
						}
					}
					s.getBestFromLocalCallback(peer, families, true, true, func(paths []*table.Path, filtered []*table.Path) {
						if len(paths) > 0 {
							peer.updateRoutes(paths...)
							sendfsmOutgoingMsg(peer, paths)
						}
					})
				}
			}
		}
	}
}

func (s *BgpServer) resetAdvertisedRoutes(peer *peer) {
	peer.routeRefreshInProgress.Lock()
	defer peer.routeRefreshInProgress.Unlock()
	peer.resetAdvertisedRoutes()
}

func (s *BgpServer) EnableZebra(ctx context.Context, r *api.EnableZebraRequest) error {
	if r == nil {
		return fmt.Errorf("nil request")
	}
	return s.mgmtOperation(func() error {
		if s.zclient != nil {
			return fmt.Errorf("already connected to Zebra")
		}
		software := zebra.NewSoftware(uint8(r.Version), r.SoftwareName)
		for _, p := range r.RouteTypes {
			if _, err := zebra.RouteTypeFromString(p, uint8(r.Version), software); err != nil {
				return err
			}
		}

		protos := make([]string, 0, len(r.RouteTypes))
		protos = append(protos, r.RouteTypes...)
		var err error
		s.zclient, err = newZebraClient(s, r.Url, protos, uint8(r.Version), r.NexthopTriggerEnable, uint8(r.NexthopTriggerDelay), r.MplsLabelRangeSize, software)
		return err
	}, false)
}

// bmpMonitoringPolicyFromAPI maps gRPC enum values to OpenConfig string policies.
// Do not use oc.IntToBmpRouteMonitoringPolicyTypeMap[int(policy)]: protobuf assigns
// MONITORING_POLICY_PRE=1..ALL=5 with UNSPECIFIED=0, while the OC map uses 0..4 only.
func bmpMonitoringPolicyFromAPI(p api.AddBmpRequest_MonitoringPolicy) oc.BmpRouteMonitoringPolicyType {
	switch p {
	case api.AddBmpRequest_MONITORING_POLICY_PRE:
		return oc.BMP_ROUTE_MONITORING_POLICY_TYPE_PRE_POLICY
	case api.AddBmpRequest_MONITORING_POLICY_POST:
		return oc.BMP_ROUTE_MONITORING_POLICY_TYPE_POST_POLICY
	case api.AddBmpRequest_MONITORING_POLICY_BOTH:
		return oc.BMP_ROUTE_MONITORING_POLICY_TYPE_BOTH
	case api.AddBmpRequest_MONITORING_POLICY_LOCAL:
		return oc.BMP_ROUTE_MONITORING_POLICY_TYPE_LOCAL_RIB
	case api.AddBmpRequest_MONITORING_POLICY_ALL:
		return oc.BMP_ROUTE_MONITORING_POLICY_TYPE_ALL
	default:
		return oc.BMP_ROUTE_MONITORING_POLICY_TYPE_PRE_POLICY
	}
}

func (s *BgpServer) AddBmp(ctx context.Context, r *api.AddBmpRequest) error {
	if r == nil {
		return fmt.Errorf("nil request")
	}
	return s.mgmtOperation(func() error {
		_, ok := api.AddBmpRequest_MonitoringPolicy_name[int32(r.Policy)]
		if !ok {
			return fmt.Errorf("invalid bmp route monitoring policy: %v", r.Policy)
		}
		port := r.Port
		if port == 0 {
			port = bmp.BMP_DEFAULT_PORT
		}
		sysname := r.SysName
		if sysname == "" {
			sysname = "GoBGP"
		}
		sysDescr := r.SysDescr
		if sysDescr == "" {
			sysDescr = version.Version()
		}
		debuglog.Log(s.logger, "add bmp server",
			slog.String("Topic", "Server"),
			slog.String("Key", r.Address),
			slog.Int("Port", int(port)),
			slog.Any("Policy", debuglog.Lazy(r.Policy)))

		return s.bmpManager.addServer(&oc.BmpServerConfig{
			Address:               netip.MustParseAddr(r.Address),
			Port:                  port,
			SysName:               sysname,
			SysDescr:              sysDescr,
			RouteMonitoringPolicy: bmpMonitoringPolicyFromAPI(r.Policy),
			StatisticsTimeout:     uint16(r.StatisticsTimeout),
		})
	}, true)
}

func (s *BgpServer) DeleteBmp(ctx context.Context, r *api.DeleteBmpRequest) error {
	if r == nil {
		return fmt.Errorf("nil request")
	}
	return s.mgmtOperation(func() error {
		return s.bmpManager.deleteServer(&oc.BmpServerConfig{
			Address: netip.MustParseAddr(r.Address),
			Port:    r.Port,
		})
	}, true)
}

func (s *BgpServer) ListBmp(ctx context.Context, req *api.ListBmpRequest, fn func(*api.ListBmpResponse_BmpStation)) error {
	if req == nil {
		return fmt.Errorf("null request")
	}
	var stations []*api.ListBmpResponse_BmpStation
	err := s.mgmtOperation(func() error {
		for _, s := range s.bmpManager.clientMap {
			stations = append(stations, &api.ListBmpResponse_BmpStation{
				Conf: &api.ListBmpResponse_BmpStation_Conf{
					Address: s.c.Address.String(),
					Port:    s.c.Port,
				},
				State: &api.ListBmpResponse_BmpStation_State{
					Uptime:   oc.ProtoTimestamp(atomic.LoadInt64(&s.uptime)),
					Downtime: oc.ProtoTimestamp(atomic.LoadInt64(&s.downtime)),
				},
			})
		}
		return nil
	}, false)
	if err != nil {
		return err
	}
	for _, rsp := range stations {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		fn(rsp)
	}
	return nil
}

func (s *BgpServer) StopBgp(ctx context.Context, r *api.StopBgpRequest) error {
	if r == nil {
		return fmt.Errorf("nil request")
	}
	if !s.isServing.Load() {
		return fmt.Errorf("BGP server is not running")
	}
	err := s.mgmtOperation(func() error {
		defer s.runningCancel()

		for address, neighbor := range s.neighborMap {
			c := &oc.Neighbor{Config: oc.NeighborConfig{
				NeighborAddress: address,
			}}
			sendNotification := !r.AllowGracefulRestart || !neighbor.isGracefulRestartEnabled()
			if err := s.deleteNeighbor(c, bgp.BGP_ERROR_CEASE, bgp.BGP_ERROR_SUB_PEER_DECONFIGURED, sendNotification); err != nil {
				return err
			}
		}
		for _, l := range s.listeners {
			l.Close()
		}
		s.keychainStore.clearAllKeychains()
		s.bgpConfig.Global = oc.Global{}
		return nil
	}, false)
	if err != nil {
		return err
	}

	s.shutdownWG.Wait()
	return nil
}

func (s *BgpServer) SetPolicies(ctx context.Context, r *api.SetPoliciesRequest) error {
	if r == nil {
		return fmt.Errorf("nil request")
	}
	rp, err := newRoutingPolicyFromApiStruct(r)
	if err != nil {
		return err
	}

	getConfig := func(id string, inheritGlobal bool) (*oc.ApplyPolicy, error) {
		f := func(id string, dir table.PolicyDirection) (oc.DefaultPolicyType, []string, error) {
			rt, policies, err := s.policy.GetPolicyAssignment(id, dir)
			if err != nil {
				return oc.DEFAULT_POLICY_TYPE_REJECT_ROUTE, nil, err
			}
			names := make([]string, 0, len(policies))
			for _, p := range policies {
				names = append(names, p.Name)
			}
			t := oc.DEFAULT_POLICY_TYPE_ACCEPT_ROUTE
			if inheritGlobal && rt == table.ROUTE_TYPE_NONE {
				t = ""
			}
			if rt == table.ROUTE_TYPE_REJECT {
				t = oc.DEFAULT_POLICY_TYPE_REJECT_ROUTE
			}
			return t, names, nil
		}

		c := &oc.ApplyPolicy{}
		rt, policies, err := f(id, table.POLICY_DIRECTION_IMPORT)
		if err != nil {
			return nil, err
		}
		c.Config.ImportPolicyList = policies
		c.Config.DefaultImportPolicy = rt
		rt, policies, err = f(id, table.POLICY_DIRECTION_EXPORT)
		if err != nil {
			return nil, err
		}
		c.Config.ExportPolicyList = policies
		c.Config.DefaultExportPolicy = rt
		return c, nil
	}

	return s.mgmtOperation(func() error {
		ap := make(map[string]oc.ApplyPolicy, len(s.neighborMap)+1)
		a, err := getConfig(table.GLOBAL_RIB_NAME, false)
		if err != nil {
			return err
		}
		ap[table.GLOBAL_RIB_NAME] = *a
		for _, peer := range s.neighborMap {
			peer.fsm.logger.Info("call set policy")

			a, err := getConfig(peer.ID(), !peer.isRouteServerClient())
			if err != nil {
				return err
			}
			ap[peer.ID()] = *a
		}
		if err := s.policy.Reset(rp, ap); err != nil {
			return err
		}
		for _, peer := range s.neighborMap {
			peer.updatePolicyIDs()
		}
		return nil
	}, false)
}

// EVPN MAC MOBILITY HANDLING
//
// We don't have multihoming function now, so ignore
// ESI comparison.
//
// RFC7432 15. MAC Mobility
//
// A PE detecting a locally attached MAC address for which it had
// previously received a MAC/IP Advertisement route with the same zero
// Ethernet segment identifier (single-homed scenarios) advertises it
// with a MAC Mobility extended community attribute with the sequence
// number set properly.  In the case of single-homed scenarios, there
// is no need for ESI comparison.

func getMacMobilityExtendedCommunity(etag uint32, mac net.HardwareAddr, evpnPaths []*table.Path) *bgp.MacMobilityExtended {
	seqs := make([]struct {
		seq     int
		isLocal bool
	}, 0)

	for _, path := range evpnPaths {
		if path == nil {
			continue
		}
		nlri := path.GetNlri().(*bgp.EVPNNLRI)
		target, ok := nlri.RouteTypeData.(*bgp.EVPNMacIPAdvertisementRoute)
		if !ok {
			continue
		}
		if target.ETag == etag && bytes.Equal(target.MacAddress, mac) {
			found := false
			for _, ec := range path.GetExtCommunities() {
				if t, st := ec.GetTypes(); t == bgp.EC_TYPE_EVPN && st == bgp.EC_SUBTYPE_MAC_MOBILITY {
					seqs = append(seqs, struct {
						seq     int
						isLocal bool
					}{int(ec.(*bgp.MacMobilityExtended).Sequence), path.IsLocal()})
					found = true
					break
				}
			}

			if !found {
				seqs = append(seqs, struct {
					seq     int
					isLocal bool
				}{-1, path.IsLocal()})
			}
		}
	}

	if len(seqs) > 0 {
		newSeq := -2
		var isLocal bool
		for _, seq := range seqs {
			if seq.seq > newSeq {
				newSeq = seq.seq
				isLocal = seq.isLocal
			}
		}

		if !isLocal {
			newSeq += 1
		}

		if newSeq != -1 {
			return &bgp.MacMobilityExtended{
				Sequence: uint32(newSeq),
			}
		}
	}
	return nil
}

func (s *BgpServer) fixupApiPath(vrfId string, pathList []*table.Path) error {
	for _, path := range pathList {
		if !path.IsWithdraw {
			if _, err := path.GetOrigin(); err != nil {
				return err
			}
		}

		if vrfId != "" {
			vrf, ok := s.globalRib.GetVrf(vrfId)
			if !ok {
				return fmt.Errorf("vrf %s not found", vrfId)
			}
			if err := vrf.ToGlobalPath(path); err != nil {
				return err
			}
		}

		// Address Family specific Handling
		switch nlri := path.GetNlri().(type) {
		case *bgp.EVPNNLRI:
			switch r := nlri.RouteTypeData.(type) {
			case *bgp.EVPNMacIPAdvertisementRoute:
				// MAC Mobility Extended Community
				//
				// RFC7432 15.2: a static MAC is not subjected to MAC
				// moves. It is advertised with the sticky flag and
				// sequence number zero, whatever the other routes of
				// the MAC carry.
				if path.IsStickyMac() {
					break
				}
				var paths []*table.Path
				for _, ec := range path.GetRouteTargets() {
					paths = append(paths, s.globalRib.GetPathListWithMac(table.GLOBAL_RIB_NAME, 0, []bgp.Family{bgp.RF_EVPN}, ec, r.MacAddress)...)
				}
				if m := getMacMobilityExtendedCommunity(r.ETag, r.MacAddress, paths); m != nil {
					pm := getMacMobilityExtendedCommunity(r.ETag, r.MacAddress, []*table.Path{path})
					if pm == nil {
						path.SetExtCommunities([]bgp.ExtendedCommunityInterface{m}, false)
					} else if pm != nil && pm.Sequence < m.Sequence {
						return fmt.Errorf("invalid MAC mobility sequence number")
					}
				}
			case *bgp.EVPNEthernetSegmentRoute:
				// RFC7432: BGP MPLS-Based Ethernet VPN
				// 7.6. ES-Import Route Target
				// The value is derived automatically for the ESI Types 1, 2,
				// and 3, by encoding the high-order 6-octet portion of the 9-octet ESI
				// Value, which corresponds to a MAC address, in the ES-Import Route
				// Target.
				// Note: If the given path already has the ES-Import Route Target,
				// skips deriving a new one.
				found := false
				for _, extComm := range path.GetExtCommunities() {
					if _, found = extComm.(*bgp.ESImportRouteTarget); found {
						break
					}
				}
				if !found {
					switch r.ESI.Type {
					case bgp.ESI_LACP, bgp.ESI_MSTP, bgp.ESI_MAC:
						mac := net.HardwareAddr(r.ESI.Value[:6])
						rt := &bgp.ESImportRouteTarget{ESImport: mac}
						path.SetExtCommunities([]bgp.ExtendedCommunityInterface{rt}, false)
					}
				}
			}
		}
	}
	return nil
}

func pathTokey(path *table.Path) string {
	return fmt.Sprintf("%d:%s", path.RemoteID(), path.GetPrefix())
}

func (s *BgpServer) addPathList(vrfId string, pathList []*table.Path) error {
	err := s.fixupApiPath(vrfId, pathList)
	if err == nil {
		if s.zclient != nil {
			s.zclient.cacheLock.Lock()
			s.zclient.nexthopCache.applyToNewPathList(pathList)
			s.zclient.cacheLock.Unlock()
		}
		s.propagateUpdate(nil, pathList)
	}
	return err
}

func (s *BgpServer) addPathStream(ctx context.Context, vrfId string, pathList []*table.Path) error {
	err := s.mgmtOperationWithContext(ctx, func() error {
		return s.addPathList(vrfId, pathList)
	}, true)
	return err
}

func apiutil2Path(path *apiutil.Path, isVRFTable bool, isWithdraw ...bool) (*table.Path, error) {
	var source *table.PeerInfo
	if path.PeerASN != 0 {
		source = &table.PeerInfo{
			AS:      path.PeerASN,
			ID:      path.PeerID,
			Address: path.PeerAddress,
		}
	}

	if path.Family == 0 {
		return nil, fmt.Errorf("address family is not set")
	}

	// TODO (sbezverk) At this poinnt nlri and path attributes are converted to native mode
	// need to check if update with SR Policy nlri comes with mandatory route distinguisher
	// extended community or NO_ADVERTISE community, with Tunnel Encapsulation Attribute 23
	// and tunnel type 15. If it is not the case ignore update and log an error.
	var nexthop netip.Addr
	isMPFlowSpec := false
	pattrs := make([]bgp.PathAttributeInterface, 0)
	seen := make(map[bgp.BGPAttrType]struct{})
	for _, a := range path.Attrs {
		aType := a.GetType()
		if _, ok := seen[aType]; ok {
			return nil, fmt.Errorf("duplicate path attribute %s", aType)
		}
		seen[aType] = struct{}{}
		switch aType {
		case bgp.BGP_ATTR_TYPE_NEXT_HOP:
			nexthop = a.(*bgp.PathAttributeNextHop).Value
		case bgp.BGP_ATTR_TYPE_MP_REACH_NLRI:
			mp := a.(*bgp.PathAttributeMpReachNLRI)
			if len(mp.Value) == 0 {
				return nil, fmt.Errorf("mp reach nlri value is empty")
			}
			isMPFlowSpec = mp.SAFI == bgp.SAFI_FLOW_SPEC_UNICAST || mp.SAFI == bgp.SAFI_FLOW_SPEC_VPN
			nexthop = mp.Nexthop
		default:
			pattrs = append(pattrs, a)
		}
	}
	if !path.Withdrawal && !nexthop.IsValid() && !isMPFlowSpec {
		return nil, fmt.Errorf("nexthop not found")
	}

	if !isVRFTable && path.Family == bgp.RF_IPv4_UC && nexthop.Is4() {
		attr, _ := bgp.NewPathAttributeNextHop(nexthop)
		pattrs = append(pattrs, attr)
	} else {
		attr, _ := bgp.NewPathAttributeMpReachNLRI(path.Family, []bgp.PathNLRI{{NLRI: path.Nlri}}, nexthop)
		pattrs = append(pattrs, attr)
	}

	doWithdraw := len(isWithdraw) > 0 && isWithdraw[0] || path.Withdrawal
	// A client that does not set the age gets the time the path is added,
	// not the Unix epoch.
	timestamp := time.Now()
	if path.Age != 0 {
		timestamp = time.Unix(path.Age, 0)
	}
	p := table.NewPath(path.Family, source, bgp.PathNLRI{NLRI: path.Nlri, ID: path.RemoteID}, doWithdraw, pattrs, timestamp, path.NoImplicitWithdraw)
	if p == nil {
		return nil, fmt.Errorf("invalid path: %v", path)
	}
	p.SetIsFromExternal(path.IsFromExternal)
	return p, nil
}

func (s *BgpServer) AddPath(req apiutil.AddPathRequest) ([]apiutil.AddPathResponse, error) {
	return s.addPath(context.Background(), req)
}

// addPath is AddPath bound to the context of the caller. A request whose
// context ends before the management loop runs it is not applied, and the
// context error is returned.
func (s *BgpServer) addPath(ctx context.Context, req apiutil.AddPathRequest) ([]apiutil.AddPathResponse, error) {
	if len(req.Paths) == 0 {
		return []apiutil.AddPathResponse{}, fmt.Errorf("no path(s) to add")
	}
	isVRF := false
	if req.VRFID != "" {
		if _, ok := s.globalRib.GetVrf(req.VRFID); !ok {
			return []apiutil.AddPathResponse{}, fmt.Errorf("vrf %s not found", req.VRFID)
		}
		isVRF = true
	}

	resps := make([]apiutil.AddPathResponse, len(req.Paths))
	var lastErr error
	err := s.mgmtOperationWithContext(ctx, func() error {
		for i, p := range req.Paths {
			if p == nil {
				lastErr = errors.New("path is nil")
				resps[i].Error = lastErr
				continue
			}
			path, err := apiutil2Path(p, isVRF)
			if err != nil {
				lastErr = err
				resps[i].Error = err
				continue
			}

			err = s.addPathList(req.VRFID, []*table.Path{path})
			if err != nil {
				lastErr = err
				resps[i].Error = err
				continue
			}

			id, err := uuid.NewRandom()
			if err != nil {
				lastErr = err
				resps[i].Error = err
				continue
			}
			s.uuidMap[pathTokey(path)] = id
			resps[i].UUID = id
		}
		return lastErr
	}, true)
	if err != nil {
		return []apiutil.AddPathResponse{}, err
	}
	return resps, err
}

// if deleteAll is true, it will delete all locally generated paths, if deleteFamily is set, then the whole family will be deleted
// if uuids is not empty, it will delete paths with the given UUIDs otherwise it will delete specified paths
// deleteAll == false and uuids is empty, paths must contain at least one path
func (s *BgpServer) DeletePath(req apiutil.DeletePathRequest) error {
	return s.deletePath(context.Background(), req)
}

// deletePath is DeletePath bound to the context of the caller, with the same
// rule as addPath.
func (s *BgpServer) deletePath(ctx context.Context, req apiutil.DeletePathRequest) error {
	isVRF := false
	if req.VRFID != "" {
		if _, ok := s.globalRib.GetVrf(req.VRFID); !ok {
			return fmt.Errorf("vrf %s not found", req.VRFID)
		}
		isVRF = true
	}
	return s.mgmtOperationWithContext(ctx, func() error {
		deletePathList := make([]*table.Path, 0)
		// delete by uuid
		if len(req.UUIDs) > 0 {
			for k, v := range s.uuidMap {
				if slices.Contains(req.UUIDs, v) {
					for _, path := range s.globalRib.GetPathList(table.GLOBAL_RIB_NAME, 0, s.globalRib.GetRFlist()) {
						if path.IsLocal() && k == pathTokey(path) {
							delete(s.uuidMap, k)
							deletePathList = append(deletePathList, path.Clone(true))
						}
					}
				}
			}
			if len(deletePathList) == 0 {
				return fmt.Errorf("can't find a specified path(s) with the given UUID(s)")
			}
		} else if req.DeleteAll {
			// Delete all locally generated paths
			families := s.globalRib.GetRFlist()
			if req.DeleteFamily != nil {
				families = []bgp.Family{*req.DeleteFamily}
			}
			for _, path := range s.globalRib.GetPathList(table.GLOBAL_RIB_NAME, 0, families) {
				if path.IsLocal() {
					deletePathList = append(deletePathList, path.Clone(true))
				}
			}
			s.uuidMap = make(map[string]uuid.UUID)
		} else {
			// Delete specified path(s)
			if len(req.Paths) == 0 {
				return errors.New("no path(s) to delete")
			}
			for _, p := range req.Paths {
				path, err := apiutil2Path(p, isVRF, true)
				if err != nil {
					return err
				}
				if err := s.fixupApiPath(req.VRFID, []*table.Path{path}); err != nil {
					return err
				}
				delete(s.uuidMap, pathTokey(path))
				deletePathList = append(deletePathList, path)
			}
		}
		s.propagateUpdate(nil, deletePathList)
		return nil
	}, true)
}

func (s *BgpServer) updatePath(vrfId string, pathList []*table.Path) error {
	err := s.mgmtOperation(func() error {
		if err := s.fixupApiPath(vrfId, pathList); err != nil {
			return err
		}
		s.propagateUpdate(nil, pathList)
		return nil
	}, true)
	return err
}

// locRibFamilies lists every address family gobgp can handle, in AFI/SAFI
// order. The Loc-RIB holds a table for each of them.
//
// global.afi-safis used to select this set, which made a family left out of
// it a silent hole. The session came up and the peer got the capability, but
// TableManager.Update drops a path whose family has no table. A table that
// never receives a route costs a few hundred bytes, so there is no reason to
// restrict the set.
func locRibFamilies() []bgp.Family {
	l := make([]bgp.Family, 0, len(bgp.AddressFamilyNameMap))
	for f := range bgp.AddressFamilyNameMap {
		l = append(l, f)
	}
	slices.Sort(l)
	return l
}

func (s *BgpServer) StartBgp(ctx context.Context, r *api.StartBgpRequest) error {
	if r == nil || r.Global == nil {
		return fmt.Errorf("nil request")
	}
	return s.mgmtOperation(func() error {
		g := r.Global
		routerAddr, err := netip.ParseAddr(g.RouterId)
		if err != nil {
			return fmt.Errorf("invalid router-id format: %s", g.RouterId)
		}
		if !routerAddr.Is4() {
			return fmt.Errorf("router-id must be an IPv4 address: %s", g.RouterId)
		}

		c := newGlobalFromAPIStruct(g)
		if err := oc.SetDefaultGlobalConfigValues(c); err != nil {
			return err
		}

		if c.Config.Port > 0 {
			acceptCh := make(chan net.Conn, 32)
			for _, addr := range c.Config.LocalAddressList {
				l, err := netutils.NewTCPListener(s.logger, addr.String(), uint32(c.Config.Port), g.BindToDevice, acceptCh)
				if err != nil {
					return err
				}
				s.listeners = append(s.listeners, l)
			}
			s.acceptCh = acceptCh
		}

		rfs := locRibFamilies()
		s.globalRib = table.NewTableManager(s.logger, rfs, c.RouteSelectionOptions.Config, c.UseMultiplePaths.Config)
		s.rsRib = table.NewTableManager(s.logger, rfs, c.RouteSelectionOptions.Config, c.UseMultiplePaths.Config)

		if err := s.policy.Initialize(); err != nil {
			return err
		}
		s.bgpConfig.Global = *c
		if s.bfdServer != nil {
			s.bfdServer.listenInterface = g.BindToDevice
			if err := s.bfdServer.Start(ctx, oc.BfdConfig{Port: BfdServerPort}); err != nil {
				return err
			}
		}
		return nil
	}, false)
}

func (s *BgpServer) ListVrf(ctx context.Context, r *api.ListVrfRequest, fn func(*api.Vrf)) error {
	if r == nil {
		return fmt.Errorf("nil request")
	}
	toApi := func(v *table.Vrf) *api.Vrf {
		d, _ := apiutil.MarshalRD(v.Rd)
		irt, _ := apiutil.MarshalRTs(v.ImportRt.ToSlice())
		ert, _ := apiutil.MarshalRTs(v.ExportRt)
		return &api.Vrf{
			Name:     v.Name,
			Rd:       d,
			Id:       v.Id,
			ImportRt: irt,
			ExportRt: ert,
		}
	}
	var l []*api.Vrf
	err := s.mgmtOperation(func() error {
		vrfs := s.globalRib.GetAllVrfsMap()
		l = make([]*api.Vrf, 0, len(vrfs))
		for name, vrf := range vrfs {
			if r.Name != "" && r.Name != name {
				continue
			}
			l = append(l, toApi(vrf.Clone()))
		}
		return nil
	}, true)
	if err != nil {
		return err
	}
	for _, v := range l {
		select {
		case <-ctx.Done():
			return nil
		default:
			fn(v)
		}
	}
	return nil
}

func (s *BgpServer) AddVrf(ctx context.Context, r *api.AddVrfRequest) error {
	if r == nil || r.Vrf == nil {
		return fmt.Errorf("nil request")
	}
	return s.mgmtOperation(func() error {
		name := r.Vrf.Name
		id := r.Vrf.Id

		rd, err := apiutil.UnmarshalRD(r.Vrf.Rd)
		if err != nil {
			return err
		}
		im, err := apiutil.UnmarshalRTs(r.Vrf.ImportRt)
		if err != nil {
			return err
		}
		ex, err := apiutil.UnmarshalRTs(r.Vrf.ExportRt)
		if err != nil {
			return err
		}

		pi := &table.PeerInfo{
			AS:      s.bgpConfig.Global.Config.As,
			LocalID: s.bgpConfig.Global.Config.RouterId,
		}

		if pathList, err := s.globalRib.AddVrf(name, id, rd, im, ex, pi); err != nil {
			return err
		} else if len(pathList) > 0 {
			s.propagateUpdate(nil, pathList)
		}
		if vrf, ok := s.globalRib.GetVrf(name); ok {
			if s.zclient != nil && s.zclient.mplsLabel.rangeSize > 0 {
				if err := s.zclient.assignAndSendVrfMplsLabel(vrf); err != nil {
					return fmt.Errorf("failed to assign MPLS label for VRF %s: %w", name, err)
				}
			}
		}
		return nil
	}, true)
}

func (s *BgpServer) DeleteVrf(ctx context.Context, r *api.DeleteVrfRequest) error {
	if r == nil || r.Name == "" {
		return fmt.Errorf("nil request")
	}
	return s.mgmtOperation(func() error {
		name := r.Name
		for _, n := range s.neighborMap {
			conf := n.fsm.pConf.ReadOnly()
			peerVrf := conf.Config.Vrf
			if peerVrf == name {
				return fmt.Errorf("failed to delete VRF %s: neighbor %s is in use", name, n.ID())
			}
		}

		if vrf, ok := s.globalRib.GetVrf(name); ok {
			if vrf.MplsLabel > 0 {
				s.zclient.releaseMplsLabel(vrf.MplsLabel)
			}
		}
		pathList, err := s.globalRib.DeleteVrf(name)
		if err != nil {
			return err
		}
		if len(pathList) > 0 {
			s.propagateUpdate(nil, pathList)
		}
		return nil
	}, true)
}

func familiesForSoftreset(peer *peer, family bgp.Family) []bgp.Family {
	if family == bgp.Family(0) {
		configured := peer.configuredRFlist()
		families := make([]bgp.Family, 0, len(configured))
		for _, f := range configured {
			if f != bgp.RF_RTC_UC {
				families = append(families, f)
			}
		}
		return families
	}
	return []bgp.Family{family}
}

func (s *BgpServer) softResetIn(addr string, family bgp.Family) error {
	peers, err := s.addrToPeers(addr)
	if err != nil {
		return err
	}
	for _, peer := range peers {
		paths := peer.adjRibIn.PathList(familiesForSoftreset(peer, family), false)
		pathList := make([]*table.Path, 0, len(paths))
		loopGlobals := peer.loopCheckGlobals(s.rrClusterIDs)
		info := peer.peerInfo.Load()
		for _, path := range paths {
			rejected := peer.detectsLoop(path, loopGlobals) || peer.hasOwnNexthop(path, info)
			path, withdrawals := peer.adjRibIn.SetRejected(path, rejected)
			pathList = append(pathList, withdrawals...)
			if !path.IsRejected() {
				pathList = append(pathList, path)
			}
		}
		s.propagateUpdate(peer, pathList)
	}
	return err
}

func (s *BgpServer) softResetOut(addr string, family bgp.Family, deferral bool) error {
	peers, err := s.addrToPeers(addr)
	if err != nil {
		return err
	}
	for _, peer := range peers {
		s.softResetOutPeer(peer, family, deferral)
	}
	return nil
}

func (s *BgpServer) softResetOutPeer(peer *peer, family bgp.Family, deferral bool) {
	notEstablished := peer.State() != bgp.BGP_FSM_ESTABLISHED
	if notEstablished {
		return
	}
	families := familiesForSoftreset(peer, family)

	if deferral {
		conf := peer.fsm.pConf.ReadOnly()
		c := conf.GetAfiSafi(bgp.RF_RTC_UC)
		if peer.IsFamilyEnabled(bgp.RF_RTC_UC) && !c.MpGracefulRestart.State.EndOfRibReceived {
			peer.setRtcEORWait(false)
			debuglog.Log(peer.fsm.logger, "route-target deferral timer expired", slog.Any("Families", families))
			if family == bgp.Family(0) {
				families = make([]bgp.Family, 0, len(peer.negotiatedRFList())-1)
				for _, f := range peer.negotiatedRFList() {
					if f != bgp.RF_RTC_UC {
						families = append(families, f)
					}
				}
			}
		} else {
			return
		}
	}

	s.getBestFromLocalCallback(peer, families, true, true, func(paths []*table.Path, filtered []*table.Path) {
		if len(filtered) > 0 && !deferral {
			// withdraw paths that export policy now rejects
			paths = append(sentWithdrawals(peer, filtered), paths...)
		}
		if len(paths) > 0 {
			if deferral {
				paths = func() []*table.Path {
					l := make([]*table.Path, 0, len(paths))
					for _, p := range paths {
						if !p.IsWithdraw {
							l = append(l, p)
						}
					}
					return l
				}()
			}
			peer.updateRoutes(paths...)
			sendfsmOutgoingMsg(peer, paths)
		}
	})
}

func (s *BgpServer) sResetIn(addr string, family bgp.Family) error {
	s.logger.Info("Neighbor soft reset in",
		slog.String("Topic", "Operation"),
		slog.String("Key", addr))
	return s.softResetIn(addr, family)
}

func (s *BgpServer) sResetOut(addr string, family bgp.Family) error {
	s.logger.Info("Neighbor soft reset out",
		slog.String("Topic", "Operation"),
		slog.String("Key", addr))
	return s.softResetOut(addr, family, false)
}

func (s *BgpServer) sReset(addr string, family bgp.Family) error {
	s.logger.Info("Neighbor soft reset",
		slog.String("Topic", "Operation"),
		slog.String("Key", addr))
	err := s.softResetIn(addr, family)
	if err != nil {
		return err
	}
	return s.softResetOut(addr, family, false)
}

func (s *BgpServer) validateTable(r *table.Table) (v map[*table.Path]*table.Validation) {
	if s.roaManager.enabled() {
		v = make(map[*table.Path]*table.Validation, len(r.GetDestinations()))
		for _, d := range r.GetDestinations() {
			for _, p := range d.GetAllKnownPathList() {
				v[p] = s.roaTable.Validate(p)
			}
		}
	}
	return v
}

func (s *BgpServer) getRib(addr string, family bgp.Family, prefixes []*apiutil.LookupPrefix) (rib *table.Table, v map[*table.Path]*table.Validation, err error) {
	err = s.mgmtOperation(func() error {
		m := s.globalRib
		id := table.GLOBAL_RIB_NAME
		as := uint32(0)
		if len(addr) > 0 {
			remoteAddr, err := netip.ParseAddr(addr)
			if err != nil {
				return fmt.Errorf("failed to parse address: %v", err)
			}
			peer, ok := s.neighborMap[remoteAddr]
			if !ok {
				return fmt.Errorf("neighbor that has %v doesn't exist", addr)
			}
			if !peer.isRouteServerClient() {
				return fmt.Errorf("neighbor %v doesn't have local rib", addr)
			}
			id = peer.ID()
			as = peer.AS()
			m = s.rsRib
		}
		af := family
		tbl, ok := m.GetTable(af)
		if !ok {
			return fmt.Errorf("address family: %s not supported", af)
		}
		rib, err = tbl.Select(table.TableSelectOption{ID: id, AS: as, LookupPrefixes: prefixes})
		if err != nil {
			return err
		}
		v = s.validateTable(rib)
		return nil
	}, true)
	return rib, v, err
}

func (s *BgpServer) getVrfRib(name string, family bgp.Family, prefixes []*apiutil.LookupPrefix) (rib *table.Table, err error) {
	err = s.mgmtOperation(func() error {
		m := s.globalRib
		vrf, ok := m.GetVrf(name)
		if !ok {
			return fmt.Errorf("vrf %s not found", name)
		}
		var af bgp.Family
		switch family {
		case bgp.RF_IPv4_UC:
			af = bgp.RF_IPv4_VPN
		case bgp.RF_IPv6_UC:
			af = bgp.RF_IPv6_VPN
		case bgp.RF_FS_IPv4_UC:
			af = bgp.RF_FS_IPv4_VPN
		case bgp.RF_FS_IPv6_UC:
			af = bgp.RF_FS_IPv6_VPN
		case bgp.RF_EVPN:
			af = bgp.RF_EVPN
		}
		tbl, ok := m.GetTable(af)
		if !ok {
			return fmt.Errorf("address family: %s not supported", af)
		}
		rib, err = tbl.Select(table.TableSelectOption{VRF: vrf, LookupPrefixes: prefixes})
		return err
	}, true)
	return rib, err
}

func (s *BgpServer) adjRibInForListPath(peer *peer, family bgp.Family, enableFiltered bool, filtered map[table.PathLocalKey]table.FilteredType) *table.AdjRib {
	if !enableFiltered {
		return peer.adjRibIn
	}

	adjRib := table.NewAdjRib(s.logger, peer.configuredRFlist())
	adjRib.Update(peer.adjRibIn.PathList([]bgp.Family{family}, false))
	adjRib.Update(s.policyAcceptedAdjRibInPaths(peer, family, filtered))
	return adjRib
}

func (s *BgpServer) policyAcceptedAdjRibInPaths(peer *peer, family bgp.Family, filtered map[table.PathLocalKey]table.FilteredType) []*table.Path {
	pathList := peer.adjRibIn.PathList([]bgp.Family{family}, true)
	toUpdate := make([]*table.Path, 0, len(pathList))
	for _, path := range pathList {
		pathLocalKey := path.GetLocalKey()
		options := &table.PolicyOptions{
			Validate: s.roaTable.Validate,
		}
		p := s.policy.ApplyPolicy(peer.importPolicyID, table.POLICY_DIRECTION_IMPORT, path, options)
		if p == nil {
			filtered[pathLocalKey] = table.PolicyFiltered
		} else {
			toUpdate = append(toUpdate, p)
		}
	}
	return toUpdate
}

func (s *BgpServer) adjRibOutForListPath(peer *peer, family bgp.Family, enableFiltered bool, filtered map[table.PathLocalKey]table.FilteredType) *table.AdjRib {
	adjRib := table.NewAdjRib(s.logger, peer.configuredRFlist())
	var toUpdate []*table.Path
	if enableFiltered {
		toUpdate = s.policyEvaluatedAdjRibOutPaths(peer, family, filtered)
	} else {
		families := adjRibOutFamilies(peer, family)
		s.getBestFromLocalCallback(peer, families, true, false, func(paths []*table.Path, _ []*table.Path) {
			toUpdate = adjRibOutPathsToUpdate(paths)
		})
		if len(families) > 0 {
			// Show the paths that send-max keeps from the peer too, as
			// they would be sent without the limit.
			for _, path := range s.addPathOverflow(peer, family) {
				p := s.filterpath(peer, path)
				// The filters may choose another path, which is shown
				// already. See addPathSelect.
				if p == nil || p.LocalID() != path.LocalID() {
					continue
				}
				filtered[p.GetLocalKey()] |= table.SendMaxFiltered
				toUpdate = append(toUpdate, p)
			}
		}
	}
	adjRib.UpdateAdjRibOut(toUpdate)
	return adjRib
}

// adjRibOutFamilies returns the configured families of the peer that match
// the family an adj-out read asks for, keeping duplicates. The read selects
// that family only, so the export policy is not run on the paths of the
// other families.
func adjRibOutFamilies(peer *peer, family bgp.Family) []bgp.Family {
	return slices.DeleteFunc(peer.configuredRFlist(), func(f bgp.Family) bool {
		return f != family
	})
}

func (s *BgpServer) policyEvaluatedAdjRibOutPaths(peer *peer, family bgp.Family, filtered map[table.PathLocalKey]table.FilteredType) []*table.Path {
	pathList := make([]*table.Path, 0)
	for _, path := range s.getPossibleBest(peer, family) {
		pathLocalKey := path.GetLocalKey()
		p, options, stop := s.prePolicyFilterpath(peer, path)
		if stop {
			continue
		}
		options.Validate = s.roaTable.Validate
		if p = peer.policy.ApplyPolicy(peer.exportPolicyID, table.POLICY_DIRECTION_EXPORT, p, options); p == nil {
			filtered[pathLocalKey] = table.PolicyFiltered
		}
		pathList = append(pathList, path)
	}
	for _, path := range s.addPathOverflow(peer, family) {
		filtered[path.GetLocalKey()] |= table.SendMaxFiltered
	}
	return adjRibOutPathsToUpdate(pathList)
}

func adjRibOutPathsToUpdate(pathList []*table.Path) []*table.Path {
	return slices.DeleteFunc(pathList, (*table.Path).IsEOR)
}

func (s *BgpServer) getAdjRib(addr string, family bgp.Family, in bool, enableFiltered bool, prefixes []*apiutil.LookupPrefix) (rib *table.Table, filtered map[table.PathLocalKey]table.FilteredType, v map[*table.Path]*table.Validation, err error) {
	err = s.mgmtOperation(func() error {
		remoteAddr, err := netip.ParseAddr(addr)
		if err != nil {
			return fmt.Errorf("failed to parse address: %v", err)
		}
		peer, ok := s.neighborMap[remoteAddr]
		if !ok {
			return fmt.Errorf("neighbor that has %v doesn't exist", addr)
		}

		filtered = make(map[table.PathLocalKey]table.FilteredType)
		var adjRib *table.AdjRib
		if in {
			adjRib = s.adjRibInForListPath(peer, family, enableFiltered, filtered)
		} else {
			adjRib = s.adjRibOutForListPath(peer, family, enableFiltered, filtered)
		}

		rib, err = adjRib.Select(family, false, table.TableSelectOption{ID: peer.ID(), AS: peer.AS(), LookupPrefixes: prefixes})
		v = s.validateTable(rib)
		return err
	}, true)
	return rib, filtered, v, err
}

func (s *BgpServer) ListPath(r apiutil.ListPathRequest, fn func(prefix bgp.NLRI, paths []*apiutil.Path)) error {
	in := false
	family := r.Family

	var filtered map[table.PathLocalKey]table.FilteredType
	var v map[*table.Path]*table.Validation
	var tbl *table.Table
	var err error
	switch r.TableType {
	case api.TableType_TABLE_TYPE_UNSPECIFIED:
		return errors.New("unspecified table type")
	case api.TableType_TABLE_TYPE_LOCAL, api.TableType_TABLE_TYPE_GLOBAL:
		tbl, v, err = s.getRib(r.Name, family, r.Prefixes)
	case api.TableType_TABLE_TYPE_ADJ_IN:
		in = true
		fallthrough
	case api.TableType_TABLE_TYPE_ADJ_OUT:
		tbl, filtered, v, err = s.getAdjRib(r.Name, family, in, r.EnableFiltered, r.Prefixes)
	case api.TableType_TABLE_TYPE_VRF:
		tbl, err = s.getVrfRib(r.Name, family, []*apiutil.LookupPrefix{})
	default:
		return fmt.Errorf("unknown table type %d", r.TableType)
	}
	if err != nil {
		return err
	}

	err = func() error {
		for _, dst := range tbl.GetDestinations() {
			prefix := dst.GetNlri()
			knownPathList := dst.GetAllKnownPathList()
			paths := make([]*apiutil.Path, len(knownPathList))

			for i, path := range knownPathList {
				p := toPathApiUtil(path)
				if validation := getValidation(v, path); validation != nil {
					p.Validation = newValidationFromTableStruct(validation)
				}
				if !s.globalRib.DisableBestPathSelection() {
					if i == 0 {
						switch r.TableType {
						case api.TableType_TABLE_TYPE_LOCAL, api.TableType_TABLE_TYPE_GLOBAL:
							p.Best = true
						}
					} else if s.globalRib.UseMultiplePathsEnabled() && path.Compare(knownPathList[0]) == 0 {
						p.Best = true
					}
				}
				if r.EnableFiltered && filtered[path.GetLocalKey()]&table.PolicyFiltered > 0 {
					p.Filtered = true
				}
				// we always want to know that some paths are filtered out
				// by send-max attribute
				if filtered[path.GetLocalKey()]&table.SendMaxFiltered > 0 {
					p.SendMaxFiltered = true
				}
				paths[i] = p
			}

			fn(prefix, paths)
		}
		return nil
	}()
	return err
}

func (s *BgpServer) getRibInfo(addr string, family bgp.Family) (info *table.TableInfo, err error) {
	err = s.mgmtOperation(func() error {
		m := s.globalRib
		id := table.GLOBAL_RIB_NAME
		as := uint32(0)
		if len(addr) > 0 {
			remoteAddr, err := netip.ParseAddr(addr)
			if err != nil {
				return fmt.Errorf("failed to parse address: %v", err)
			}
			peer, ok := s.neighborMap[remoteAddr]
			if !ok {
				return fmt.Errorf("neighbor that has %v doesn't exist", remoteAddr)
			}
			if !peer.isRouteServerClient() {
				return fmt.Errorf("neighbor %v doesn't have local rib", remoteAddr)
			}
			id = peer.ID()
			as = peer.AS()
			m = s.rsRib
		}

		af := family
		tbl, ok := m.GetTable(af)
		if !ok {
			return fmt.Errorf("address family: %s not supported", af)
		}

		info = tbl.Info(table.TableInfoOptions{ID: id, AS: as})

		return err
	}, true)
	return info, err
}

func (s *BgpServer) getAdjRibInfo(addr string, family bgp.Family, in bool) (info *table.TableInfo, err error) {
	err = s.mgmtOperation(func() error {
		remoteAddr, err := netip.ParseAddr(addr)
		if err != nil {
			return fmt.Errorf("failed to parse address: %v", err)
		}
		peer, ok := s.neighborMap[remoteAddr]
		if !ok {
			return fmt.Errorf("neighbor that has %v doesn't exist", remoteAddr)
		}

		var adjRib *table.AdjRib
		if in {
			adjRib = peer.adjRibIn
		} else {
			adjRib = table.NewAdjRib(s.logger, peer.configuredRFlist())
			s.getBestFromLocalCallback(peer, adjRibOutFamilies(peer, family), false, false, func(paths []*table.Path, filtered []*table.Path) {
				adjRib.UpdateAdjRibOut(paths)
			})
		}
		info, err = adjRib.TableInfo(family)
		return err
	}, true)
	return info, err
}

func (s *BgpServer) getVrfRibInfo(name string, family bgp.Family) (info *table.TableInfo, err error) {
	err = s.mgmtOperation(func() error {
		m := s.globalRib
		vrf, ok := m.GetVrf(name)
		if !ok {
			return fmt.Errorf("vrf %s not found", name)
		}

		var af bgp.Family
		switch family {
		case bgp.RF_IPv4_UC:
			af = bgp.RF_IPv4_VPN
		case bgp.RF_IPv6_UC:
			af = bgp.RF_IPv6_VPN
		case bgp.RF_FS_IPv4_UC:
			af = bgp.RF_FS_IPv4_VPN
		case bgp.RF_FS_IPv6_UC:
			af = bgp.RF_FS_IPv6_VPN
		case bgp.RF_EVPN:
			af = bgp.RF_EVPN
		}

		tbl, ok := m.GetTable(af)
		if !ok {
			return fmt.Errorf("address family: %s not supported", af)
		}

		info = tbl.Info(table.TableInfoOptions{VRF: vrf})

		return err
	}, true)
	return info, err
}

func (s *BgpServer) GetTable(ctx context.Context, r *api.GetTableRequest) (*api.GetTableResponse, error) {
	if r == nil || r.Family == nil {
		return nil, fmt.Errorf("nil request")
	}
	family := bgp.Family(0)
	if r.Family != nil {
		family = bgp.NewFamily(uint16(r.Family.Afi), uint8(r.Family.Safi))
	}
	var in bool
	var err error
	var info *table.TableInfo
	switch r.TableType {
	case api.TableType_TABLE_TYPE_UNSPECIFIED:
		return nil, status.Error(codes.InvalidArgument, "unspecified table type")
	case api.TableType_TABLE_TYPE_GLOBAL, api.TableType_TABLE_TYPE_LOCAL:
		info, err = s.getRibInfo(r.Name, family)
	case api.TableType_TABLE_TYPE_ADJ_IN:
		in = true
		fallthrough
	case api.TableType_TABLE_TYPE_ADJ_OUT:
		info, err = s.getAdjRibInfo(r.Name, family, in)
	case api.TableType_TABLE_TYPE_VRF:
		info, err = s.getVrfRibInfo(r.Name, family)
	default:
		return nil, status.Errorf(codes.InvalidArgument, "unknown table type %d", r.TableType)
	}

	if err != nil {
		return nil, err
	}

	return &api.GetTableResponse{
		NumDestination: uint64(info.NumDestination),
		NumPath:        uint64(info.NumPath),
		NumAccepted:    uint64(info.NumAccepted),
	}, nil
}

func (s *BgpServer) GetBgp(ctx context.Context, r *api.GetBgpRequest) (rsp *api.GetBgpResponse, err error) {
	if r == nil {
		return nil, fmt.Errorf("nil request")
	}
	err = s.mgmtOperation(func() error {
		g := s.bgpConfig.Global
		l := make([]string, 0, len(g.Config.LocalAddressList))
		for _, addr := range g.Config.LocalAddressList {
			l = append(l, addr.String())
		}
		rsp = &api.GetBgpResponse{
			Global: &api.Global{
				Asn:              g.Config.As,
				RouterId:         g.Config.RouterId.String(),
				ListenPort:       g.Config.Port,
				ListenAddresses:  l,
				UseMultiplePaths: g.UseMultiplePaths.Config.Enabled,
				BindToDevice:     g.Config.BindToDevice,
			},
		}
		return nil
	}, false)
	return rsp, err
}

func (s *BgpServer) ListDynamicNeighbor(ctx context.Context, r *api.ListDynamicNeighborRequest, fn func(neighbor *api.DynamicNeighbor)) error {
	if r == nil {
		return fmt.Errorf("nil request")
	}
	toApi := func(dn *oc.DynamicNeighbor) *api.DynamicNeighbor {
		return &api.DynamicNeighbor{
			Prefix:    dn.Config.Prefix.String(),
			PeerGroup: dn.Config.PeerGroup,
		}
	}
	var l []*api.DynamicNeighbor
	err := s.mgmtOperation(func() error {
		peerGroupName := r.PeerGroup
		for k, group := range s.peerGroupMap {
			if peerGroupName != "" && peerGroupName != k {
				continue
			}
			for _, dn := range group.dynamicNeighbors {
				l = append(l, toApi(dn))
			}
		}
		return nil
	}, false)
	if err != nil {
		return err
	}
	for _, dn := range l {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		fn(dn)
	}
	return nil
}

func (s *BgpServer) ListPeerGroup(ctx context.Context, r *api.ListPeerGroupRequest, fn func(*api.PeerGroup)) error {
	if r == nil {
		return fmt.Errorf("nil request")
	}
	var l []*api.PeerGroup
	err := s.mgmtOperation(func() error {
		peerGroupName := r.PeerGroupName
		l = make([]*api.PeerGroup, 0, len(s.peerGroupMap))
		for k, group := range s.peerGroupMap {
			if peerGroupName != "" && peerGroupName != k {
				continue
			}
			pg := oc.NewPeerGroupFromConfigStruct(group.Conf)
			l = append(l, pg)
		}
		return nil
	}, false)
	if err != nil {
		return err
	}
	for _, pg := range l {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		fn(pg)
	}
	return nil
}

func (s *BgpServer) ListPeer(ctx context.Context, r *api.ListPeerRequest, fn func(*api.Peer)) error {
	if r == nil {
		return fmt.Errorf("nil request")
	}
	var l []*api.Peer
	err := s.mgmtOperation(func() error {
		address := r.Address
		getAdvertised := r.EnableAdvertised
		l = make([]*api.Peer, 0, len(s.neighborMap))
		for k, peer := range s.neighborMap {
			conf := peer.fsm.pConf.ReadOnly()
			neighborIface := conf.Config.NeighborInterface
			if address != "" && address != k.String() && address != neighborIface {
				continue
			}
			// FIXME: should remove toConfig() conversion
			p := oc.NewPeerFromConfigStruct(s.toConfig(peer, getAdvertised))
			if peer.fsm.tcpAoKeyBinding.Load() != nil {
				peer.fsm.lock.Lock()
				if peer.fsm.conn != nil {
					state, err := getTcpAoConnectionState(peer.fsm.conn)
					if err != nil {
						debuglog.Log(peer.fsm.logger, "failed to get TCP-AO socket state", slog.String("Err", err.Error()))
					} else {
						p.State.TcpAoState = state
					}
				}
				peer.fsm.lock.Unlock()
			}
			for _, family := range peer.configuredRFlist() {
				for i, afisafi := range p.AfiSafis {
					if !afisafi.Config.Enabled {
						continue
					}
					c := afisafi.Config
					if c.Family != nil && c.Family.Afi == api.Family_Afi(family.Afi()) && c.Family.Safi == api.Family_Safi(family.Safi()) {
						flist := []bgp.Family{family}
						sesstionState := peer.State()

						received := uint64(0)
						accepted := uint64(0)
						advertised := uint64(0)
						if sesstionState == bgp.BGP_FSM_ESTABLISHED {
							received = uint64(peer.adjRibIn.Count(flist))
							accepted = uint64(peer.adjRibIn.Accepted(flist))
							if getAdvertised {
								advertised = uint64(peer.advertisedRoutes(flist))
							}
						}
						p.AfiSafis[i].State = &api.AfiSafiState{
							Family:     c.Family,
							Enabled:    true,
							Received:   received,
							Accepted:   accepted,
							Advertised: advertised,
						}
					}
				}
			}
			l = append(l, p)
		}
		return nil
	}, false)
	if err != nil {
		return err
	}
	for _, p := range l {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		fn(p)
	}
	return nil
}

func (s *BgpServer) addPeerGroup(c *oc.PeerGroup) error {
	name := c.Config.PeerGroupName
	if _, y := s.peerGroupMap[name]; y {
		return fmt.Errorf("can't overwrite the existing peer-group: %s", name)
	}

	s.logger.Info("Add a peer group configuration",
		slog.String("Topic", "Peer"),
		slog.String("Name", name))

	s.peerGroupMap[c.Config.PeerGroupName] = newPeerGroup(c)

	return nil
}

// setPeerPolicy stores the neighbor's effective assignment after peer-group
// inheritance. A regular peer with no assignment uses the global policy.
func (s *BgpServer) setPeerPolicy(peer *peer, a oc.ApplyPolicy) error {
	// Route-server clients use their own assignment even when none is configured.
	if peer.isRouteServerClient() {
		if a.Config.DefaultImportPolicy == "" {
			a.Config.DefaultImportPolicy = oc.DEFAULT_POLICY_TYPE_ACCEPT_ROUTE
		}
		if a.Config.DefaultExportPolicy == "" {
			a.Config.DefaultExportPolicy = oc.DEFAULT_POLICY_TYPE_ACCEPT_ROUTE
		}
	}
	if err := s.policy.SetPeerPolicy(peer.ID(), a); err != nil {
		return err
	}
	peer.updatePolicyIDs()
	return nil
}

func (s *BgpServer) addNeighbor(c *oc.Neighbor) error {
	// Resolve config defaults BEFORE extracting/validating the neighbor address.
	// For an unnumbered (interface-only) neighbor added via the gRPC AddPeer API
	// - NeighborInterface set, NeighborAddress empty - SetDefaultNeighborConfigValues
	// resolves the peer's IPv6 link-local from the interface into
	// State.NeighborAddress and derives the local link-local as the transport
	// source address. ExtractNeighborAddress would otherwise reject the addressless
	// neighbor up front with "NeighborAddress is not configured". The config-file
	// path already defaults before addNeighbor; this makes the gRPC path match.
	var pgConf *oc.PeerGroup
	if c.Config.PeerGroup != "" {
		pg, ok := s.peerGroupMap[c.Config.PeerGroup]
		if !ok {
			return fmt.Errorf("no such peer-group: %s", c.Config.PeerGroup)
		}
		pgConf = pg.Conf
	}

	// Keep what the caller passed. The merge below fills in the peer group
	// values, the global configuration and the derived State fields, and
	// after that there is no way to tell them apart. updatePeerGroup needs
	// the unmerged copy to merge it again when the group changes.
	configuredConf := cloneNeighborConfig(c)

	if err := oc.SetDefaultNeighborConfigValues(c, pgConf, &s.bgpConfig.Global); err != nil {
		return err
	}

	addr, err := c.ExtractNeighborAddress()
	if err != nil {
		return err
	}
	ipAddr, err := netip.ParseAddr(addr)
	if err != nil {
		return fmt.Errorf("failed to parse IP address: %v", err)
	}
	if _, y := s.neighborMap[ipAddr]; y {
		return fmt.Errorf("can't overwrite the existing peer: %s", addr)
	}

	if vrf := c.Config.Vrf; vrf != "" {
		if c.RouteServer.Config.RouteServerClient {
			return fmt.Errorf("route server client can't be enslaved to VRF")
		}
		families, _ := oc.AfiSafis(c.AfiSafis).ToRfList()
		for _, f := range families {
			if f != bgp.RF_IPv4_UC && f != bgp.RF_IPv6_UC && f != bgp.RF_FS_IPv4_UC && f != bgp.RF_FS_IPv6_UC {
				return fmt.Errorf("%s is not supported for VRF enslaved neighbor", f)
			}
		}
		_, y := s.globalRib.GetVrf(vrf)
		if !y {
			return fmt.Errorf("VRF not found: %s", vrf)
		}
	}

	if c.RouteServer.Config.RouteServerClient && c.RouteReflector.Config.RouteReflectorClient {
		return fmt.Errorf("can't be both route-server-client and route-reflector-client")
	}
	if c.Config.AuthPassword != "" && c.TcpAo.Config.Keychain != "" {
		return fmt.Errorf("TCP-AO and TCP-MD5 authentication are mutually exclusive")
	}

	tcpAoKeyBinding, err := s.getTcpAoKeyBinding(&c.TcpAo.Config)
	if err != nil {
		return err
	}
	rib := s.globalRib
	if c.RouteServer.Config.RouteServerClient {
		rib = s.rsRib
	}
	peer := newPeer(&s.bgpConfig.Global, c, bgp.BGP_FSM_IDLE, rib, s.policy, tcpAoKeyBinding, s.logger)
	peer.configuredConf = configuredConf
	if err := s.setPeerPolicy(peer, c.ApplyPolicy); err != nil {
		return fmt.Errorf("failed to set peer policy for %s: %v", addr, err)
	}
	if s.bgpConfig.Global.Config.Port > 0 {
		if err := s.addAuthKeysToListeners(s.listListeners(addr), ipAddr, c, tcpAoKeyBinding); err != nil {
			s.policy.DeletePeerPolicy(peer.ID())
			return err
		}
	}
	s.logger.Info("Add a peer configuration",
		slog.String("Topic", "Peer"),
		slog.String("Key", addr))
	s.neighborMap[ipAddr] = peer
	s.rebuildLocalClusterIDs()
	if c.GracefulRestart.State.LocalRestarting {
		s.restartPeerAdded(peer, c)
	}
	if s.bfdServer != nil {
		if err := s.addBFDPeer(c); err != nil {
			s.logger.Warn("failed to add BFD peer",
				slog.String("Topic", "Peer"),
				slog.String("Key", addr),
				slog.String("Err", err.Error()))
		}
	}
	s.startFsmHandler(peer)
	return nil
}

func (s *BgpServer) getTcpAoKeyBinding(config *oc.TcpAoConfig) (*tcpAoKeyBinding, error) {
	if config == nil || config.Keychain == "" {
		return nil, nil
	}
	name := string(config.Keychain)
	keychain, ok := s.keychainStore.getKeychain(name)
	if !ok {
		return nil, fmt.Errorf("TCP-AO keychain %q does not exist", name)
	}
	preferred := config.SendId
	if !keychain.hasSendID(preferred) {
		return nil, fmt.Errorf("TCP-AO keychain %q has no key with send ID %d", name, preferred)
	}
	return &tcpAoKeyBinding{keychain: keychain, preferredSendID: preferred}, nil
}

func (s *BgpServer) addAuthKeysToListeners(listeners []*net.TCPListener, peerAddr netip.Addr, config *oc.Neighbor, tcpAoKeyBinding *tcpAoKeyBinding) error {
	if tcpAoKeyBinding != nil {
		tcpAoKeys, err := tcpAoKeyBinding.socketKeys()
		if err != nil {
			return err
		}
		if err := addTcpAoKeysToListeners(listeners, peerAddr, s.tcpAoBindInterface(config.Transport.Config), tcpAoKeys); err != nil {
			return fmt.Errorf("failed to configure TCP-AO listener for peer %s: %w", peerAddr, err)
		}
	}
	if config.Config.AuthPassword != "" {
		for _, listener := range listeners {
			if err := netutils.SetTCPMD5SigSockopt(listener, config.Transport.Config.BindInterface, peerAddr.String(), config.Config.AuthPassword); err != nil {
				s.logger.Warn("failed to set md5",
					slog.String("Topic", "Peer"),
					slog.String("Key", peerAddr.String()),
					slog.String("Err", err.Error()))
			}
		}
	}
	return nil
}

// rebuildLocalClusterIDs rebuilds the set of effective cluster IDs used by this BGP speaker.
func (s *BgpServer) rebuildLocalClusterIDs() {
	ids := make(map[netip.Addr]struct{})
	for _, peer := range s.neighborMap {
		conf := peer.fsm.pConf.ReadOnly()
		if !conf.RouteReflector.Config.RouteReflectorClient {
			continue
		}
		clusterID := conf.RouteReflector.State.RouteReflectorClusterId
		if clusterID.IsValid() {
			ids[clusterID] = struct{}{}
		}
	}
	s.rrClusterIDs = ids
}

func apiBfdSessionStateToOC(state api.BfdSessionState) oc.BfdSessionState {
	switch state {
	case api.BfdSessionState_BFD_SESSION_STATE_UP:
		return oc.BFD_SESSION_STATE_UP
	case api.BfdSessionState_BFD_SESSION_STATE_DOWN:
		return oc.BFD_SESSION_STATE_DOWN
	case api.BfdSessionState_BFD_SESSION_STATE_ADMIN_DOWN:
		return oc.BFD_SESSION_STATE_ADMIN_DOWN
	case api.BfdSessionState_BFD_SESSION_STATE_INIT:
		return oc.BFD_SESSION_STATE_INIT
	default:
		return oc.BFD_SESSION_STATE_DOWN
	}
}

// bfdSourceAddress preserves a configured source. Otherwise use only the
// established TCP socket's address, never a guessed route or a wildcard bind.
func bfdSourceAddress(conf *oc.Neighbor) netip.Addr {
	if addr := conf.Transport.Config.LocalAddress; addr.IsValid() && !addr.IsUnspecified() {
		return addr
	}
	if conf.State.SessionState == oc.SESSION_STATE_ESTABLISHED {
		return conf.Transport.State.LocalAddress
	}
	return netip.Addr{}
}

// bfdBindInterface keeps the two binding paths apart. A static neighbor binds
// BFD to its own bind-interface only. A dynamic neighbor is reached through
// the listener, so it binds to the global bind-to-device as before.
func (s *BgpServer) bfdBindInterface(conf *oc.Neighbor) string {
	if isDynamicNeighborConf(conf) {
		return s.bgpConfig.Global.Config.BindToDevice
	}
	return conf.Transport.Config.BindInterface
}

func (s *BgpServer) addBFDPeer(conf *oc.Neighbor) error {
	source := bfdSourceAddress(conf)
	if !source.IsValid() || source.IsUnspecified() {
		return nil
	}
	return s.bfdServer.addPeer(context.Background(), conf.State.NeighborAddress, conf.Bfd.Config, source, s.bfdBindInterface(conf), bfdMinTTL(conf))
}

// bfdMinTTL returns the lowest TTL or Hop Limit that a received packet of
// a multihop BFD session may have. RFC 5883 gives no value. Section 3 only
// says that the single-hop rule, "requiring a Time to Live (TTL)/Hop Limit
// of 255 on both transmit and receive", "obviously does not work across
// multiple hops". Like FRR, take the TTL that BGP uses for the peer as the
// number of hops to it. The peer sends with TTL 255, so a packet that
// crossed at most that many hops arrives with at least 256 minus that
// number. The TTL is chosen as in setPeerConnTTL. Without one, as for
// iBGP, any TTL is accepted.
func bfdMinTTL(conf *oc.Neighbor) int {
	ttl := 0
	if conf.TtlSecurity.Config.Enabled {
		ttl = 255
	} else if conf.Config.PeerAs != 0 && conf.Config.PeerType == oc.PEER_TYPE_EXTERNAL {
		ttl = 1
		if conf.EbgpMultihop.Config.Enabled {
			ttl = int(conf.EbgpMultihop.Config.MultihopTtl)
		}
	}
	if ttl == 0 {
		return 1
	}
	return 256 - ttl
}

func (s *BgpServer) updateBfdPeer(
	addr string,
	oldConfig, newConfig oc.BfdConfig,
	localAddress netip.Addr,
	oldBindInterface, newBindInterface string,
	minTTL int,
) error {
	if s.bfdServer == nil || oldConfig.Equal(&newConfig) && oldBindInterface == newBindInterface {
		return nil
	}

	ipAddr, err := netip.ParseAddr(addr)
	if err != nil {
		return fmt.Errorf("failed to parse IP address: %v", err)
	}

	// addPeer keeps a running session when only its timers change and replaces
	// it otherwise, so the session is deleted here only when none follows.
	if newConfig.Enabled && localAddress.IsValid() && !localAddress.IsUnspecified() {
		return s.bfdServer.addPeer(context.Background(), ipAddr, newConfig, localAddress, newBindInterface, minTTL)
	}

	if oldConfig.Enabled {
		if err := s.bfdServer.DeletePeer(context.Background(), ipAddr); err != nil {
			return err
		}
	}

	return nil
}

func (s *BgpServer) AddPeerGroup(ctx context.Context, r *api.AddPeerGroupRequest) error {
	if r == nil || r.PeerGroup == nil {
		return fmt.Errorf("nil request")
	}
	return s.mgmtOperation(func() error {
		c, err := newPeerGroupFromAPIStruct(r.PeerGroup)
		if err != nil {
			return err
		}
		return s.addPeerGroup(c)
	}, true)
}

func (s *BgpServer) AddPeer(ctx context.Context, r *api.AddPeerRequest) error {
	if r == nil || r.Peer == nil {
		return fmt.Errorf("nil request")
	}
	return s.mgmtOperation(func() error {
		c, err := newNeighborFromAPIStruct(r.Peer)
		if err != nil {
			return err
		}
		return s.addNeighbor(c)
	}, true)
}

func (s *BgpServer) AddDynamicNeighbor(ctx context.Context, r *api.AddDynamicNeighborRequest) error {
	if r == nil || r.DynamicNeighbor == nil {
		return fmt.Errorf("nil request")
	}
	if r.DynamicNeighbor.PeerGroup == "" {
		return fmt.Errorf("dynamic neighbor requires the peer group config")
	}
	p, err := netip.ParsePrefix(r.DynamicNeighbor.Prefix)
	if err != nil {
		return fmt.Errorf("invalid prefix: %v", err)
	}

	return s.mgmtOperation(func() error {
		c := &oc.DynamicNeighbor{
			Config: oc.DynamicNeighborConfig{
				Prefix:    p,
				PeerGroup: r.DynamicNeighbor.PeerGroup,
			},
		}
		pg, ok := s.peerGroupMap[c.Config.PeerGroup]
		if !ok {
			return fmt.Errorf("no such peer-group: %s", c.Config.PeerGroup)
		}
		if pg.Conf.TcpAo.Config.Keychain != "" {
			return status.Error(codes.Unimplemented, "TCP-AO dynamic neighbors are not supported")
		}
		pg.AddDynamicNeighbor(c)

		pConf := pg.Conf
		if pConf.Config.AuthPassword != "" {
			prefix := r.DynamicNeighbor.Prefix
			addr, _, _ := net.ParseCIDR(prefix)
			for _, l := range s.listListeners(addr.String()) {
				if err := netutils.SetTCPMD5SigSockopt(l, pConf.Transport.Config.BindInterface, prefix, pConf.Config.AuthPassword); err != nil {
					s.logger.Warn("failed to set md5",
						slog.String("Topic", "Peer"),
						slog.String("Key", prefix),
						slog.String("Err", err.Error()))
				} else {
					s.logger.Info("successfully set md5 for dynamic peer",
						slog.String("Topic", "Peer"),
						slog.String("Key", prefix),
					)
				}
			}
		}
		return nil
	}, true)
}

func (s *BgpServer) deletePeerGroup(name string) error {
	if _, y := s.peerGroupMap[name]; !y {
		return fmt.Errorf("can't delete a peer-group %s which does not exist", name)
	}

	s.logger.Info("Delete a peer group configuration",
		slog.String("Topic", "Server"),
		slog.String("Name", name))

	delete(s.peerGroupMap, name)
	return nil
}

func (s *BgpServer) deleteNeighbor(c *oc.Neighbor, code, subcode uint8, sendNotification bool) error {
	addr, err := c.ExtractNeighborAddress()
	if err != nil {
		return err
	}

	if intf := c.Config.NeighborInterface; intf != "" {
		var err error
		addr, err = oc.GetIPv6LinkLocalNeighborAddress(intf)
		if err != nil {
			return err
		}
	}
	ipAddr, err := netip.ParseAddr(addr)
	if err != nil {
		return fmt.Errorf("failed to parse IP address: %v", err)
	}
	n, y := s.neighborMap[ipAddr]
	if !y {
		return fmt.Errorf("can't delete a peer configuration for %s", addr)
	}

	configured := n.fsm.pConf.ReadOnly()
	listeners := s.listListeners(addr)
	if keyBinding := n.fsm.tcpAoKeyBinding.Load(); keyBinding != nil {
		tcpAoKeys, err := keyBinding.socketKeys()
		if err != nil {
			return err
		}
		for _, err := range deleteTcpAoKeysFromListeners(listeners, ipAddr, s.tcpAoBindInterface(configured.Transport.Config), tcpAoKeys) {
			n.fsm.logger.Warn("failed to unset TCP-AO", slog.String("Err", err.Error()))
		}
	}
	for _, l := range listeners {
		if configured.Config.AuthPassword != "" {
			if err := netutils.SetTCPMD5SigSockopt(l, configured.Transport.Config.BindInterface, addr, ""); err != nil {
				n.fsm.logger.Warn("failed to unset md5", slog.String("Err", err.Error()))
			}
		}
	}
	n.fsm.logger.Info("Delete a peer configuration")

	if sendNotification {
		n.fsm.deconfiguredNotification <- bgp.NewBGPNotificationMessage(code, subcode, nil)
	}
	s.dropAdjRIBIn(n, n.configuredRFlist())
	// Stopping the FSM bypasses its state-change callback. Supply the
	// deconfiguration reason and previous state for the final peer event.
	s.stopNeighbor(n, n.State(), &fsmMsg{
		StateReason: newfsmStateReason(fsmDeConfigured, nil, nil),
	})
	return nil
}

func (s *BgpServer) DeletePeerGroup(ctx context.Context, r *api.DeletePeerGroupRequest) error {
	if r == nil {
		return fmt.Errorf("nil request")
	}
	return s.mgmtOperation(func() error {
		name := r.Name
		for _, n := range s.neighborMap {
			conf := n.fsm.pConf.ReadOnly()
			peerGroup := conf.Config.PeerGroup
			if peerGroup == name {
				return fmt.Errorf("failed to delete peer-group %s: neighbor %s is in use", name, n.ID())
			}
		}
		return s.deletePeerGroup(name)
	}, true)
}

func (s *BgpServer) DeletePeer(ctx context.Context, r *api.DeletePeerRequest) error {
	if r == nil {
		return fmt.Errorf("nil request")
	}
	return s.mgmtOperation(func() error {
		c := &oc.Neighbor{Config: oc.NeighborConfig{
			NeighborAddress:   netip.MustParseAddr(r.Address),
			NeighborInterface: r.Interface,
		}}
		return s.deleteNeighbor(c, bgp.BGP_ERROR_CEASE, bgp.BGP_ERROR_SUB_PEER_DECONFIGURED, true)
	}, true)
}

func (s *BgpServer) DeleteDynamicNeighbor(ctx context.Context, r *api.DeleteDynamicNeighborRequest) error {
	if r == nil {
		return fmt.Errorf("nil request")
	}
	if r.PeerGroup == "" {
		return fmt.Errorf("dynamic neighbor requires the peer group config")
	}
	return s.mgmtOperation(func() error {
		pg, ok := s.peerGroupMap[r.PeerGroup]
		if !ok {
			return fmt.Errorf("no such peer-group: %s", r.PeerGroup)
		}
		pg.DeleteDynamicNeighbor(r.Prefix)

		pConf := pg.Conf
		if pConf.Config.AuthPassword != "" {
			prefix := r.Prefix
			addr, _, perr := net.ParseCIDR(prefix)
			if perr == nil {
				for _, l := range s.listListeners(addr.String()) {
					if err := netutils.SetTCPMD5SigSockopt(l, pConf.Transport.Config.BindInterface, prefix, ""); err != nil {
						s.logger.Warn("failed to clear md5",
							slog.String("Topic", "Peer"),
							slog.String("Key", prefix),
							slog.String("Err", err.Error()))
					}
				}
			} else {
				s.logger.Warn("Cannot clear up dynamic MD5, invalid prefix",
					slog.String("Topic", "Peer"),
					slog.String("Key", prefix),
					slog.String("Err", perr.Error()),
				)
			}
		}
		return nil
	}, true)
}

func (s *BgpServer) updatePeerGroup(pg *oc.PeerGroup) (needsSoftResetIn bool, err error) {
	name := pg.Config.PeerGroupName

	group, ok := s.peerGroupMap[name]
	if !ok {
		return false, fmt.Errorf("peer-group %s doesn't exist", name)
	}
	if pg.TcpAo.Config.Keychain != "" && len(group.dynamicNeighbors) != 0 {
		return false, status.Error(codes.Unimplemented, "TCP-AO dynamic neighbors are not supported")
	}

	members := s.peerGroupMembers(name)

	// Merge every member against the new group configuration before anything
	// is changed. A member that cannot be merged must not leave the group and
	// the other members updated.
	for i := range members {
		c := cloneNeighborConfig(&members[i])
		if err := oc.SetDefaultNeighborConfigValues(&c, pg, &s.bgpConfig.Global); err != nil {
			return false, fmt.Errorf("peer-group %s: %w", name, err)
		}
	}

	group.Conf = pg

	for i := range members {
		u, err := s.updateNeighbor(&members[i])
		if err != nil {
			return needsSoftResetIn, err
		}
		needsSoftResetIn = needsSoftResetIn || u
	}
	return needsSoftResetIn, nil
}

// peerGroupMembers returns the configuration of every peer that belongs to the
// peer group, as the operator gave it, sorted by neighbor address. The peer
// group values are not in it, so merging it against the group configuration
// again gives the peer its share of a group update.
//
// A dynamic neighbor is left out. It is built from the peer group every time
// it connects, and newDynamicPeer forces settings of its own on top.
func (s *BgpServer) peerGroupMembers(name string) []oc.Neighbor {
	addrs := make([]netip.Addr, 0, len(s.neighborMap))
	for addr, peer := range s.neighborMap {
		if peer.isDynamicNeighbor() {
			continue
		}
		if peer.fsm.pConf.ReadOnly().Config.PeerGroup != name {
			continue
		}
		addrs = append(addrs, addr)
	}
	slices.SortFunc(addrs, func(a, b netip.Addr) int { return a.Compare(b) })

	members := make([]oc.Neighbor, 0, len(addrs))
	for _, addr := range addrs {
		members = append(members, cloneNeighborConfig(&s.neighborMap[addr].configuredConf))
	}
	return members
}

func (s *BgpServer) UpdatePeerGroup(ctx context.Context, r *api.UpdatePeerGroupRequest) (rsp *api.UpdatePeerGroupResponse, err error) {
	if r == nil || r.PeerGroup == nil {
		return nil, fmt.Errorf("nil request")
	}
	doSoftreset := false
	err = s.mgmtOperation(func() error {
		pg, err := newPeerGroupFromAPIStruct(r.PeerGroup)
		if err != nil {
			return err
		}
		doSoftreset, err = s.updatePeerGroup(pg)
		return err
	}, true)
	return &api.UpdatePeerGroupResponse{NeedsSoftResetIn: doSoftreset}, err
}

func (s *BgpServer) updateNeighbor(c *oc.Neighbor) (needsSoftResetIn bool, err error) {
	// UpdatePeer replaces the whole neighbor configuration, so this is the
	// new record of what the operator asked for. See addNeighbor.
	configuredConf := cloneNeighborConfig(c)

	var pgConf *oc.PeerGroup
	if c.Config.PeerGroup != "" {
		if pg, ok := s.peerGroupMap[c.Config.PeerGroup]; ok {
			pgConf = pg.Conf
		} else {
			return needsSoftResetIn, fmt.Errorf("no such peer-group: %s", c.Config.PeerGroup)
		}
	}
	if err := oc.SetDefaultNeighborConfigValues(c, pgConf, &s.bgpConfig.Global); err != nil {
		return needsSoftResetIn, err
	}

	addr, err := c.ExtractNeighborAddress()
	if err != nil {
		return needsSoftResetIn, err
	}

	peer, ok := s.neighborMap[netip.MustParseAddr(addr)]
	if !ok {
		return needsSoftResetIn, fmt.Errorf("neighbor that has %v doesn't exist", addr)
	}

	peer.fsm.lock.Lock()
	original := peer.fsm.pConf.ReadOnly()
	conf := peer.fsm.pConf.ReadCopy()
	if !conf.ApplyPolicy.Equal(&c.ApplyPolicy) {
		peer.fsm.logger.Info("Update ApplyPolicy")

		err := s.setPeerPolicy(peer, c.ApplyPolicy)
		if err != nil {
			peer.fsm.lock.Unlock()
			return false, fmt.Errorf("failed to set peer policy: %w", err)
		}
		conf.ApplyPolicy = c.ApplyPolicy
		needsSoftResetIn = true
	}

	if !original.AsPathOptions.Config.Equal(&c.AsPathOptions.Config) {
		peer.fsm.logger.Info("Update aspath options")

		needsSoftResetIn = true
		conf.AsPathOptions = c.AsPathOptions
	}

	bfdConfigChanged := !original.Bfd.Config.Equal(&c.Bfd.Config)
	if bfdConfigChanged {
		peer.fsm.logger.Info("Update BFD configuration")
		conf.Bfd.Config = c.Bfd.Config
	}

	if original.Transport.Config.BindInterface != c.Transport.Config.BindInterface {
		peer.fsm.logger.Info("Update BFD interface binding")
		bfdConfigChanged = true
	}

	if original.NeedsResendOpenMessage(c) {
		sub := uint8(bgp.BGP_ERROR_SUB_OTHER_CONFIGURATION_CHANGE)
		if original.Config.AdminDown != c.Config.AdminDown {
			sub = bgp.BGP_ERROR_SUB_ADMINISTRATIVE_SHUTDOWN
			state := "Admin Down"

			if !c.Config.AdminDown {
				state = "Admin Up"
			}
			peer.fsm.logger.Info("Update admin-state configuration", slog.String("State", state))
		} else if original.Config.PeerAs != c.Config.PeerAs {
			sub = bgp.BGP_ERROR_SUB_PEER_DECONFIGURED
		}
		// we don't hold fsm lock during del/add peer, deleteNeighbor do read only config
		peer.fsm.pConf.Update(&conf)
		peer.fsm.lock.Unlock()

		if err = s.deleteNeighbor(&conf, bgp.BGP_ERROR_CEASE, sub, true); err != nil {
			// rollback to original ApplyPolicy
			peer.fsm.pConf.Update(original)

			peer.fsm.logger.Error("failed to delete neighbor", slog.String("Err", err.Error()))
			return needsSoftResetIn, err
		}
		err = s.addNeighbor(c)
		if err != nil {
			// rollback to original ApplyPolicy
			peer.fsm.pConf.Update(original)

			peer.fsm.logger.Error("failed to add neighbor", slog.String("Err", err.Error()))
			return needsSoftResetIn, err
		}
		// addNeighbor recorded c, which is already merged here. Put back what
		// the caller passed.
		if added, ok := s.neighborMap[netip.MustParseAddr(addr)]; ok {
			added.configuredConf = configuredConf
		}
		return needsSoftResetIn, nil
	}

	if !original.Timers.Config.Equal(&c.Timers.Config) {
		peer.fsm.logger.Info("Update timer configuration")
		conf.Timers.Config = c.Timers.Config
	}

	if !original.TcpAo.Config.Equal(&c.TcpAo.Config) {
		keyBinding, err := s.getTcpAoKeyBinding(&c.TcpAo.Config)
		if err != nil {
			peer.fsm.lock.Unlock()
			return needsSoftResetIn, err
		}
		if peer.fsm.conn != nil && keyBinding != nil {
			tcpAoKeys, err := keyBinding.socketKeys()
			if err == nil {
				err = setTcpAoConnectionRNext(peer.fsm.conn, tcpAoKeys)
			}
			if errors.Is(err, net.ErrClosed) {
				// fsm.conn may be a connection that the FSM has already closed.
				debuglog.Log(peer.fsm.logger, "TCP-AO key update on a closed connection; new key will be used on reconnect")
			} else if err != nil {
				peer.fsm.lock.Unlock()
				return needsSoftResetIn, fmt.Errorf("failed changing the TCP-AO key for peer %s: %w", addr, err)
			}
		}
		peer.fsm.tcpAoKeyBinding.Store(keyBinding)
		conf.TcpAo = c.TcpAo
	}

	isLimit, err := peer.updatePrefixLimitConfig(&conf, c.AfiSafis)
	if err == nil {
		peer.fsm.pConf.Update(&conf)
		peer.fsm.lock.Unlock()
		peer.configuredConf = configuredConf
		s.rebuildLocalClusterIDs()
		if bfdConfigChanged {
			err = s.updateBfdPeer(
				addr,
				original.Bfd.Config, c.Bfd.Config,
				bfdSourceAddress(&conf),
				s.bfdBindInterface(original), s.bfdBindInterface(c),
				bfdMinTTL(c),
			)
		}
		if isLimit {
			if err == nil {
				err = s.setAdminState(addr, "", adminStatePfxCt)
			}
		}
	} else {
		// rollback to original ApplyPolicy
		peer.fsm.pConf.Update(original)
		peer.fsm.lock.Unlock()

		peer.fsm.logger.Error("failed to update prefixLimit", slog.String("Err", err.Error()))
	}

	return needsSoftResetIn, err
}

func (s *BgpServer) UpdatePeer(ctx context.Context, r *api.UpdatePeerRequest) (rsp *api.UpdatePeerResponse, err error) {
	if r == nil || r.Peer == nil {
		return nil, fmt.Errorf("nil request")
	}
	doSoftReset := false
	err = s.mgmtOperation(func() error {
		c, err := newNeighborFromAPIStruct(r.Peer)
		if err != nil {
			return err
		}
		doSoftReset, err = s.updateNeighbor(c)
		return err
	}, true)
	return &api.UpdatePeerResponse{NeedsSoftResetIn: doSoftReset}, err
}

func (s *BgpServer) addrToPeers(addr string) (l []*peer, err error) {
	if len(addr) == 0 {
		for _, p := range s.neighborMap {
			l = append(l, p)
		}
		return l, nil
	}
	remoteAddr, err := netip.ParseAddr(addr)
	if err != nil {
		return l, fmt.Errorf("failed to parse address: %v", err)
	}
	p, found := s.neighborMap[remoteAddr]
	if !found {
		return l, fmt.Errorf("neighbor that has %v doesn't exist", addr)
	}
	return []*peer{p}, nil
}

func (s *BgpServer) sendNotification(op, addr string, subcode uint8, data []byte) error {
	s.logger.Info("Send operation notification",
		slog.String("Topic", "Operation"),
		slog.String("Key", addr),
		slog.String("Op", op))

	peers, err := s.addrToPeers(addr)
	if err == nil {
		m := bgp.NewBGPNotificationMessage(bgp.BGP_ERROR_CEASE, subcode, data)
		for _, peer := range peers {
			peer.sendNotification(m)
		}
	}
	return err
}

func (s *BgpServer) ShutdownPeer(ctx context.Context, r *api.ShutdownPeerRequest) error {
	if r == nil {
		return fmt.Errorf("nil request")
	}
	return s.mgmtOperation(func() error {
		return s.sendNotification("Neighbor shutdown", r.Address, bgp.BGP_ERROR_SUB_ADMINISTRATIVE_SHUTDOWN, newAdministrativeCommunication(r.Communication))
	}, true)
}

func (s *BgpServer) ResetPeer(ctx context.Context, r *api.ResetPeerRequest) error {
	if r == nil {
		return fmt.Errorf("nil request")
	}
	return s.mgmtOperation(func() error {
		addr := r.Address
		comm := r.Communication
		if r.Soft {
			var err error
			if addr == "all" {
				addr = ""
			}
			family := bgp.Family(0)
			switch r.Direction {
			case api.ResetPeerRequest_DIRECTION_IN:
				err = s.sResetIn(addr, family)
			case api.ResetPeerRequest_DIRECTION_OUT:
				err = s.sResetOut(addr, family)
			case api.ResetPeerRequest_DIRECTION_BOTH:
				err = s.sReset(addr, family)
			default:
				err = status.Errorf(codes.InvalidArgument, "unknown direction")
			}
			return err
		}

		return s.resetPeer(addr, newAdministrativeCommunication(comm))
	}, true)
}

// resetPeer passes ResetPeer to the FSM of each peer. Unlike a NOTIFICATION
// on fsm.notification, the FSM handles it in every state, like FRR
// peer_clear(): it sends Cease/Administrative Reset if the session has a
// connection, and the peer waits idle-hold-time-after-reset in Idle before
// it connects again.
func (s *BgpServer) resetPeer(addr string, communication []byte) error {
	s.logger.Info("Reset peer",
		slog.String("Topic", "Operation"),
		slog.String("Key", addr))

	peers, err := s.addrToPeers(addr)
	if err == nil {
		for _, peer := range peers {
			peer.reset(communication)
		}
	}
	return err
}

// bfdDown implements peerState. RFC 9384 Section 3 says: "When a BGP
// connection is terminated due to a BFD session going into the Down state,
// the BGP speaker SHOULD send a NOTIFICATION message with the error code
// "Cease" and the error subcode "BFD Down"."
func (s *BgpServer) bfdDown(ctx context.Context, addr netip.Addr) error {
	return s.mgmtOperationWithContext(ctx, func() error {
		return s.sendNotification("BFD down", addr.String(), bgp.BGP_ERROR_SUB_BFD_DOWN, nil)
	}, true)
}

func (s *BgpServer) setAdminState(addr, communication string, state adminState) error {
	peers, err := s.addrToPeers(addr)
	if err != nil {
		return err
	}
	for _, peer := range peers {
		f := func(stateOp *adminStateOperation, message string) {
			select {
			case peer.fsm.adminStateCh <- *stateOp:
				debuglog.Log(peer.fsm.logger, "set admin state", slog.String("Message", message))
			default:
				peer.fsm.logger.Warn("too many admin state requests are queued")
				err = fmt.Errorf("too many admin state requests are queued for peer %s", peer.ID())
			}
		}
		switch state {
		case adminStateUp:
			f(&adminStateOperation{adminStateUp, nil}, "adminStateUp requested")
		case adminStateDown:
			f(&adminStateOperation{adminStateDown, newAdministrativeCommunication(communication)}, "adminStateDown requested")
			s.grAbort(peer)
		case adminStatePfxCt:
			f(&adminStateOperation{adminStatePfxCt, nil}, "adminStatePfxCt requested")
		}
	}
	return err
}

func (s *BgpServer) EnablePeer(ctx context.Context, r *api.EnablePeerRequest) error {
	if r == nil {
		return fmt.Errorf("nil request")
	}
	return s.mgmtOperation(func() error {
		return s.setAdminState(r.Address, "", adminStateUp)
	}, true)
}

func (s *BgpServer) DisablePeer(ctx context.Context, r *api.DisablePeerRequest) error {
	if r == nil {
		return fmt.Errorf("nil request")
	}
	return s.mgmtOperation(func() error {
		return s.setAdminState(r.Address, r.Communication, adminStateDown)
	}, true)
}

func (s *BgpServer) ListDefinedSet(ctx context.Context, r *api.ListDefinedSetRequest, fn func(*api.DefinedSet)) error {
	if r == nil {
		return fmt.Errorf("nil request")
	}
	var dt table.DefinedType
	switch r.DefinedType {
	case api.DefinedType_DEFINED_TYPE_UNSPECIFIED:
		return status.Error(codes.InvalidArgument, "unspecified defined type")
	case api.DefinedType_DEFINED_TYPE_PREFIX:
		dt = table.DEFINED_TYPE_PREFIX
	case api.DefinedType_DEFINED_TYPE_NEIGHBOR:
		dt = table.DEFINED_TYPE_NEIGHBOR
	case api.DefinedType_DEFINED_TYPE_AS_PATH:
		dt = table.DEFINED_TYPE_AS_PATH
	case api.DefinedType_DEFINED_TYPE_COMMUNITY:
		dt = table.DEFINED_TYPE_COMMUNITY
	case api.DefinedType_DEFINED_TYPE_EXT_COMMUNITY:
		dt = table.DEFINED_TYPE_EXT_COMMUNITY
	case api.DefinedType_DEFINED_TYPE_LARGE_COMMUNITY:
		dt = table.DEFINED_TYPE_LARGE_COMMUNITY
	default:
		return status.Errorf(codes.InvalidArgument, "unknown defined type %d", r.DefinedType)
	}
	var cd *oc.DefinedSets
	var err error
	err = s.mgmtOperation(func() error {
		cd, err = s.policy.GetDefinedSet(dt, r.Name)
		return err
	}, false)
	if err != nil {
		return err
	}
	exec := func(d *api.DefinedSet) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		fn(d)
		return nil
	}

	for _, cs := range cd.PrefixSets {
		ad := &api.DefinedSet{
			DefinedType: api.DefinedType_DEFINED_TYPE_PREFIX,
			Name:        cs.PrefixSetName,
			Prefixes: func() []*api.Prefix {
				l := make([]*api.Prefix, 0, len(cs.PrefixList))
				for _, p := range cs.PrefixList {
					elems := _regexpPrefixMaskLengthRange.FindStringSubmatch(p.MasklengthRange)
					min, _ := strconv.ParseUint(elems[1], 10, 32)
					max, _ := strconv.ParseUint(elems[2], 10, 32)

					ipPrefix := ""
					if p.IpPrefix.IsValid() {
						ipPrefix = p.IpPrefix.String()
					}
					l = append(l, &api.Prefix{
						IpPrefix:      ipPrefix,
						RtcPrefix:     p.RtcPrefix,
						MaskLengthMin: uint32(min),
						MaskLengthMax: uint32(max),
					})
				}
				return l
			}(),
		}
		if err := exec(ad); err != nil {
			return err
		}
	}
	for _, cs := range cd.NeighborSets {
		ad := &api.DefinedSet{
			DefinedType: api.DefinedType_DEFINED_TYPE_NEIGHBOR,
			Name:        cs.NeighborSetName,
			List:        cs.NeighborInfoList,
		}
		if err := exec(ad); err != nil {
			return err
		}
	}
	for _, cs := range cd.BgpDefinedSets.CommunitySets {
		ad := &api.DefinedSet{
			DefinedType: api.DefinedType_DEFINED_TYPE_COMMUNITY,
			Name:        cs.CommunitySetName,
			List:        cs.CommunityList,
		}
		if err := exec(ad); err != nil {
			return err
		}
	}
	for _, cs := range cd.BgpDefinedSets.ExtCommunitySets {
		ad := &api.DefinedSet{
			DefinedType: api.DefinedType_DEFINED_TYPE_EXT_COMMUNITY,
			Name:        cs.ExtCommunitySetName,
			List:        cs.ExtCommunityList,
		}
		if err := exec(ad); err != nil {
			return err
		}
	}
	for _, cs := range cd.BgpDefinedSets.LargeCommunitySets {
		ad := &api.DefinedSet{
			DefinedType: api.DefinedType_DEFINED_TYPE_LARGE_COMMUNITY,
			Name:        cs.LargeCommunitySetName,
			List:        cs.LargeCommunityList,
		}
		if err := exec(ad); err != nil {
			return err
		}
	}
	for _, cs := range cd.BgpDefinedSets.AsPathSets {
		ad := &api.DefinedSet{
			DefinedType: api.DefinedType_DEFINED_TYPE_AS_PATH,
			Name:        cs.AsPathSetName,
			List:        cs.AsPathList,
		}
		if err := exec(ad); err != nil {
			return err
		}
	}
	return nil
}

func (s *BgpServer) AddDefinedSet(ctx context.Context, r *api.AddDefinedSetRequest) error {
	if r == nil || r.DefinedSet == nil {
		return fmt.Errorf("nil request")
	}
	return s.mgmtOperation(func() error {
		set, err := newDefinedSetFromApiStruct(r.DefinedSet)
		if err != nil {
			return err
		}
		return s.policy.AddDefinedSet(set, r.GetReplace())
	}, false)
}

func (s *BgpServer) DeleteDefinedSet(ctx context.Context, r *api.DeleteDefinedSetRequest) error {
	if r == nil || r.DefinedSet == nil {
		return fmt.Errorf("nil request")
	}
	return s.mgmtOperation(func() error {
		set, err := newDefinedSetFromApiStruct(r.DefinedSet)
		if err != nil {
			return err
		}
		return s.policy.DeleteDefinedSet(set, r.All)
	}, false)
}

func (s *BgpServer) ListStatement(ctx context.Context, r *api.ListStatementRequest, fn func(*api.Statement)) error {
	if r == nil {
		return fmt.Errorf("nil request")
	}
	var l []*api.Statement
	err := s.mgmtOperation(func() error {
		s := s.policy.GetStatement(r.Name)
		l = make([]*api.Statement, 0, len(s))
		for _, st := range s {
			l = append(l, table.ToStatementApi(st))
		}
		return nil
	}, false)
	if err != nil {
		return err
	}
	for _, s := range l {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		fn(s)
	}
	return nil
}

func (s *BgpServer) AddStatement(ctx context.Context, r *api.AddStatementRequest) error {
	if r == nil || r.Statement == nil {
		return fmt.Errorf("nil request")
	}
	return s.mgmtOperation(func() error {
		st, err := newStatementFromApiStruct(r.Statement)
		if err != nil {
			return err
		}
		return s.policy.AddStatement(st)
	}, false)
}

func (s *BgpServer) DeleteStatement(ctx context.Context, r *api.DeleteStatementRequest) error {
	if r == nil || r.Statement == nil {
		return fmt.Errorf("nil request")
	}
	return s.mgmtOperation(func() error {
		st, err := newStatementFromApiStruct(r.Statement)
		if err == nil {
			err = s.policy.DeleteStatement(st, r.All)
		}
		return err
	}, false)
}

func (s *BgpServer) ListPolicy(ctx context.Context, r *api.ListPolicyRequest, fn func(*api.Policy)) error {
	if r == nil {
		return fmt.Errorf("nil request")
	}
	var l []*api.Policy
	err := s.mgmtOperation(func() error {
		pl := s.policy.GetPolicy(r.Name)
		l = make([]*api.Policy, 0, len(pl))
		for _, p := range pl {
			l = append(l, table.ToPolicyApi(p))
		}
		return nil
	}, false)
	if err != nil {
		return err
	}
	for _, p := range l {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		fn(p)
	}
	return nil
}

func (s *BgpServer) AddPolicy(ctx context.Context, r *api.AddPolicyRequest) error {
	if r == nil || r.Policy == nil {
		return fmt.Errorf("nil request")
	}
	return s.mgmtOperation(func() error {
		p, err := newPolicyFromApiStruct(r.Policy)
		if err == nil {
			err = s.policy.AddPolicy(p, r.ReferExistingStatements)
		}
		return err
	}, false)
}

func (s *BgpServer) DeletePolicy(ctx context.Context, r *api.DeletePolicyRequest) error {
	if r == nil || r.Policy == nil {
		return fmt.Errorf("nil request")
	}
	return s.mgmtOperation(func() error {
		p, err := newPolicyFromApiStruct(r.Policy)
		if err != nil {
			return err
		}

		return s.policy.DeletePolicy(p, r.All, r.PreserveStatements)
	}, false)
}

func (s *BgpServer) toPolicyInfo(name string, dir api.PolicyDirection) (string, table.PolicyDirection, *peer, error) {
	if name == "" {
		name = table.GLOBAL_RIB_NAME
	}

	var target *peer
	if name != table.GLOBAL_RIB_NAME {
		remoteAddr, err := netip.ParseAddr(name)
		if err != nil {
			return "", table.POLICY_DIRECTION_NONE, nil, fmt.Errorf("failed to parse address: %v", err)
		}
		peer, ok := s.neighborMap[remoteAddr]
		if !ok {
			return "", table.POLICY_DIRECTION_NONE, nil, fmt.Errorf("not found peer %s", name)
		}
		target = peer
		name = peer.ID()
	}
	switch dir {
	case api.PolicyDirection_POLICY_DIRECTION_IMPORT:
		return name, table.POLICY_DIRECTION_IMPORT, target, nil
	case api.PolicyDirection_POLICY_DIRECTION_EXPORT:
		return name, table.POLICY_DIRECTION_EXPORT, target, nil
	}
	return "", table.POLICY_DIRECTION_NONE, nil, fmt.Errorf("invalid policy type")
}

func (s *BgpServer) ListPolicyAssignment(ctx context.Context, r *api.ListPolicyAssignmentRequest, fn func(*api.PolicyAssignment)) error {
	if r == nil {
		return fmt.Errorf("nil request")
	}
	var a []*api.PolicyAssignment
	err := s.mgmtOperation(func() error {
		names := make([]string, 0, len(s.neighborMap)+1)
		if r.Name == "" {
			names = append(names, table.GLOBAL_RIB_NAME)
			for name := range s.neighborMap {
				names = append(names, name.String())
			}
		} else {
			names = append(names, r.Name)
		}
		dirs := make([]api.PolicyDirection, 0, 2)
		if r.Direction == api.PolicyDirection_POLICY_DIRECTION_UNSPECIFIED {
			dirs = []api.PolicyDirection{api.PolicyDirection_POLICY_DIRECTION_EXPORT, api.PolicyDirection_POLICY_DIRECTION_IMPORT}
		} else {
			dirs = append(dirs, r.Direction)
		}

		a = make([]*api.PolicyAssignment, 0, len(names))
		for _, name := range names {
			for _, dir := range dirs {
				id, dir, _, err := s.toPolicyInfo(name, dir)
				if err != nil {
					return err
				}
				rt, policies, err := s.policy.GetPolicyAssignment(id, dir)
				if err != nil {
					return err
				}
				t := &table.PolicyAssignment{
					Name:     name,
					Type:     dir,
					Default:  rt,
					Policies: policies,
				}
				a = append(a, table.NewAPIPolicyAssignmentFromTableStruct(t))
			}
		}
		return nil
	}, false)
	if err != nil {
		return err
	}
	for _, p := range a {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		fn(p)
	}
	return nil
}

func (s *BgpServer) AddPolicyAssignment(ctx context.Context, r *api.AddPolicyAssignmentRequest) error {
	if r == nil || r.Assignment == nil {
		return fmt.Errorf("nil request")
	}
	return s.mgmtOperation(func() error {
		id, dir, target, err := s.toPolicyInfo(r.Assignment.Name, r.Assignment.Direction)
		if err != nil {
			return err
		}
		if err := s.policy.AddPolicyAssignment(id, dir, toPolicyDefinition(r.Assignment.Policies), defaultRouteType(r.Assignment.DefaultAction)); err != nil {
			return err
		}
		if target != nil {
			target.updatePolicyIDs()
		}
		return nil
	}, false)
}

func (s *BgpServer) DeletePolicyAssignment(ctx context.Context, r *api.DeletePolicyAssignmentRequest) error {
	if r == nil || r.Assignment == nil {
		return fmt.Errorf("nil request")
	}
	return s.mgmtOperation(func() error {
		id, dir, target, err := s.toPolicyInfo(r.Assignment.Name, r.Assignment.Direction)
		if err != nil {
			return err
		}
		if err := s.policy.DeletePolicyAssignment(id, dir, toPolicyDefinition(r.Assignment.Policies), r.All); err != nil {
			return err
		}
		if target != nil {
			target.updatePolicyIDs()
		}
		return nil
	}, false)
}

func (s *BgpServer) SetPolicyAssignment(ctx context.Context, r *api.SetPolicyAssignmentRequest) error {
	if r == nil || r.Assignment == nil {
		return fmt.Errorf("nil request")
	}
	return s.mgmtOperation(func() error {
		id, dir, target, err := s.toPolicyInfo(r.Assignment.Name, r.Assignment.Direction)
		if err != nil {
			return err
		}
		if err := s.policy.SetPolicyAssignment(id, dir, toPolicyDefinition(r.Assignment.Policies), defaultRouteType(r.Assignment.DefaultAction)); err != nil {
			return err
		}
		if target != nil {
			target.updatePolicyIDs()
		}
		return nil
	}, false)
}

func (s *BgpServer) EnableMrt(ctx context.Context, r *api.EnableMrtRequest) error {
	if r == nil {
		return status.Errorf(codes.InvalidArgument, "null request")
	}

	var dump_type oc.MrtType
	switch r.DumpType {
	case api.EnableMrtRequest_DUMP_TYPE_UNSPECIFIED:
		return status.Errorf(codes.InvalidArgument, "unspecified type")
	case api.EnableMrtRequest_DUMP_TYPE_UPDATES:
		dump_type = oc.MRT_TYPE_UPDATES
	case api.EnableMrtRequest_DUMP_TYPE_TABLE:
		dump_type = oc.MRT_TYPE_TABLE
	}

	return s.mgmtOperation(func() error {
		return s.mrtManager.enable(&oc.MrtConfig{
			DumpInterval:     r.DumpInterval,
			RotationInterval: r.RotationInterval,
			DumpType:         dump_type,
			FileName:         r.Filename,
		})
	}, false)
}

func (s *BgpServer) DisableMrt(ctx context.Context, r *api.DisableMrtRequest) error {
	if r == nil {
		return fmt.Errorf("nil request")
	}
	return s.mgmtOperation(func() error {
		return s.mrtManager.disable(&oc.MrtConfig{FileName: r.Filename})
	}, false)
}

func (s *BgpServer) ListRpki(ctx context.Context, r *api.ListRpkiRequest, fn func(*api.Rpki)) error {
	if r == nil {
		return fmt.Errorf("nil request")
	}
	var l []*api.Rpki
	err := s.mgmtOperation(func() error {
		for _, r := range s.roaManager.GetServers() {
			received := &r.State.RpkiMessages.RpkiReceived
			sent := &r.State.RpkiMessages.RpkiSent
			rpki := &api.Rpki{
				Conf: &api.RPKIConf{
					Address:    r.Config.Address.String(),
					RemotePort: r.Config.Port,
				},
				State: &api.RPKIState{
					Uptime:        oc.ProtoTimestamp(r.State.Uptime),
					Downtime:      oc.ProtoTimestamp(r.State.Downtime),
					Up:            r.State.Up,
					RecordIpv4:    r.State.RecordsV4,
					RecordIpv6:    r.State.RecordsV6,
					PrefixIpv4:    r.State.PrefixesV4,
					PrefixIpv6:    r.State.PrefixesV6,
					Serial:        r.State.SerialNumber,
					ReceivedIpv4:  received.Ipv4Prefix,
					ReceivedIpv6:  received.Ipv6Prefix,
					SerialNotify:  received.SerialNotify,
					CacheReset:    received.CacheReset,
					CacheResponse: received.CacheResponse,
					EndOfData:     received.EndOfData,
					Error:         received.Error,
					SerialQuery:   sent.SerialQuery,
					ResetQuery:    sent.ResetQuery,
				},
			}
			l = append(l, rpki)
		}
		return nil
	}, false)
	if err != nil {
		return err
	}
	for _, r := range l {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		fn(r)
	}
	return nil
}

func (s *BgpServer) ListRpkiTable(ctx context.Context, r *api.ListRpkiTableRequest, fn func(*api.Roa)) error {
	if r == nil {
		return fmt.Errorf("nil request")
	}
	var l []*api.Roa
	err := s.mgmtOperation(func() error {
		family := bgp.Family(0)
		if r.Family != nil {
			family = bgp.NewFamily(uint16(r.Family.Afi), uint8(r.Family.Safi))
		}
		roas, err := s.roaTable.List(family)
		if err != nil {
			return err
		}
		l = append(l, newRoaListFromTableStructList(roas)...)
		return nil
	}, false)
	if err != nil {
		return err
	}
	for _, roa := range l {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		fn(roa)
	}
	return nil
}

func (s *BgpServer) AddRpki(ctx context.Context, r *api.AddRpkiRequest) error {
	if r == nil {
		return fmt.Errorf("nil request")
	}
	return s.mgmtOperation(func() error {
		return s.roaManager.AddServer(net.JoinHostPort(r.Address, strconv.Itoa(int(r.Port))), r.Lifetime)
	}, false)
}

func (s *BgpServer) DeleteRpki(ctx context.Context, r *api.DeleteRpkiRequest) error {
	if r == nil {
		return fmt.Errorf("nil request")
	}
	return s.mgmtOperation(func() error {
		return s.roaManager.DeleteServer(net.JoinHostPort(r.Address, strconv.Itoa(int(r.Port))))
	}, false)
}

func (s *BgpServer) EnableRpki(ctx context.Context, r *api.EnableRpkiRequest) error {
	if r == nil {
		return fmt.Errorf("nil request")
	}
	return s.mgmtOperation(func() error {
		return s.roaManager.Enable(r.Address, r.Port)
	}, false)
}

func (s *BgpServer) DisableRpki(ctx context.Context, r *api.DisableRpkiRequest) error {
	if r == nil {
		return fmt.Errorf("nil request")
	}
	return s.mgmtOperation(func() error {
		return s.roaManager.Disable(r.Address, r.Port)
	}, false)
}

func (s *BgpServer) ResetRpki(ctx context.Context, r *api.ResetRpkiRequest) error {
	if r == nil {
		return fmt.Errorf("nil request")
	}
	return s.mgmtOperation(func() error {
		if r.Soft {
			return s.roaManager.SoftReset(r.Address, r.Port)
		}
		return s.roaManager.Reset(r.Address, r.Port)
	}, false)
}

// convertFSMStateReasonToAPI converts FSM state reason to API disconnect reason and message
func convertFSMStateReasonToAPI(stateReason *fsmStateReason, graceful bool) (api.PeerState_DisconnectReason, string) {
	if stateReason == nil {
		return api.PeerState_DISCONNECT_REASON_UNSPECIFIED, ""
	}
	// The API reports a graceful restart instead of the real reason
	// (issue #3818).
	if graceful {
		return api.PeerState_DISCONNECT_REASON_GRACEFUL_RESTART, "graceful-restart"
	}

	var disconnectReason api.PeerState_DisconnectReason
	switch stateReason.Type {
	case fsmAdminDown:
		disconnectReason = api.PeerState_DISCONNECT_REASON_ADMIN_DOWN
	case fsmHoldTimerExpired:
		disconnectReason = api.PeerState_DISCONNECT_REASON_HOLD_TIMER_EXPIRED
	case fsmNotificationSent:
		disconnectReason = api.PeerState_DISCONNECT_REASON_NOTIFICATION_SENT
	case fsmNotificationRecv:
		disconnectReason = api.PeerState_DISCONNECT_REASON_NOTIFICATION_RECEIVED
	case fsmReadFailed:
		disconnectReason = api.PeerState_DISCONNECT_REASON_READ_FAILED
	case fsmWriteFailed:
		disconnectReason = api.PeerState_DISCONNECT_REASON_WRITE_FAILED
	case fsmIdleTimerExpired:
		disconnectReason = api.PeerState_DISCONNECT_REASON_IDLE_TIMER_EXPIRED
	case fsmInvalidMsg:
		disconnectReason = api.PeerState_DISCONNECT_REASON_INVALID_MSG
	case fsmHardReset:
		disconnectReason = api.PeerState_DISCONNECT_REASON_HARD_RESET
	case fsmDeConfigured:
		disconnectReason = api.PeerState_DISCONNECT_REASON_DECONFIGURED
	case fsmBadPeerAS:
		disconnectReason = api.PeerState_DISCONNECT_REASON_BAD_PEER_AS
	case fsmAdminReset:
		if stateReason.BGPNotification != nil {
			disconnectReason = api.PeerState_DISCONNECT_REASON_NOTIFICATION_SENT
		} else {
			disconnectReason = api.PeerState_DISCONNECT_REASON_UNSPECIFIED
		}
	default:
		disconnectReason = api.PeerState_DISCONNECT_REASON_UNSPECIFIED
	}

	return disconnectReason, stateReason.String()
}

func toPathApiUtil(path *table.Path) *apiutil.Path {
	// Best and SendMaxFiltered are set in ListPath API
	p := &apiutil.Path{
		Family:             path.GetFamily(),
		Nlri:               path.GetNlri(),
		Age:                path.GetTimestamp().Unix(),
		Attrs:              path.GetFullPathAttrs(),
		Stale:              path.IsStale(),
		Withdrawal:         path.IsWithdraw,
		IsFromExternal:     path.IsFromExternal(),
		NoImplicitWithdraw: path.NoImplicitWithdraw(),
		IsNexthopInvalid:   path.IsNexthopInvalid,
		RemoteID:           path.RemoteID(),
		LocalID:            path.LocalID(),
	}
	if s := path.GetSource(); s != nil {
		p.PeerASN = s.AS
		p.PeerID = s.ID
		p.PeerAddress = s.Address
	}
	return p
}

type WatchEventMessageCallbacks struct {
	OnPathUpdate func([]*apiutil.Path, time.Time)
	OnBestPath   func([]*apiutil.Path, time.Time)
	OnPathEor    func(*apiutil.Path, time.Time)
	OnPeerUpdate func(*apiutil.WatchEventMessage_PeerEvent, time.Time)
}

func (s *BgpServer) WatchEvent(ctx context.Context, callbacks WatchEventMessageCallbacks, opts ...WatchOption) error {
	return s.watchEventQueued(ctx, callbacks, nil, opts...)
}

// watchEventQueued is WatchEvent for a caller that also wants to know when
// each event was queued for its watcher. Before it calls a callback, it calls
// onQueued with that time. The time the callbacks get is unchanged. A nil
// onQueued is WatchEvent.
func (s *BgpServer) watchEventQueued(ctx context.Context, callbacks WatchEventMessageCallbacks, onQueued func(time.Time), opts ...WatchOption) error {
	if len(opts) == 0 {
		return fmt.Errorf("no events to watch")
	}
	if onQueued != nil {
		opts = append(opts[:len(opts):len(opts)], watchQueueTime())
	}
	w, err := s.watch(opts...)
	if err != nil {
		return err
	}

	go func() {
		defer w.Stop()

		for {
			select {
			case ev := <-w.Event():
				if q, ok := ev.(queuedWatchEvent); ok {
					onQueued(q.queuedAt)
					ev = q.event
				}
				switch msg := ev.(type) {
				case *watchEventUpdate:
					if callbacks.OnPathUpdate != nil {
						paths := make([]*apiutil.Path, len(msg.PathList))
						for i, path := range msg.PathList {
							paths[i] = toPathApiUtil(path)
						}
						callbacks.OnPathUpdate(paths, msg.Timestamp)
					}

				case *watchEventBestPath:
					if callbacks.OnBestPath != nil {
						callback := func(paths []*table.Path) {
							p := make([]*apiutil.Path, len(paths))
							for i, path := range paths {
								p[i] = toPathApiUtil(path)
							}
							callbacks.OnBestPath(p, msg.Timestamp)
						}
						callback(locRIBPathsForBMP(msg))
					}

				case *watchEventEor:
					if callbacks.OnPathEor != nil {
						eor := table.NewEOR(msg.Family)
						eor.SetSource(msg.PeerInfo)
						callbacks.OnPathEor(toPathApiUtil(eor), msg.Timestamp)
					}

				case *watchEventPeer:
					if callbacks.OnPeerUpdate != nil {
						var admin_state api.PeerState_AdminState
						switch msg.AdminState {
						case adminStateUp:
							admin_state = api.PeerState_ADMIN_STATE_UP
						case adminStateDown:
							admin_state = api.PeerState_ADMIN_STATE_DOWN
						case adminStatePfxCt:
							admin_state = api.PeerState_ADMIN_STATE_PFX_CT
						}

						disconnectReason, disconnectMessage := convertFSMStateReasonToAPI(msg.StateReason, msg.Graceful)

						callbacks.OnPeerUpdate(&apiutil.WatchEventMessage_PeerEvent{
							Type: msg.Type,
							Peer: apiutil.Peer{
								Conf: apiutil.PeerConf{
									PeerASN:           msg.PeerAS,
									LocalASN:          msg.LocalAS,
									NeighborAddress:   msg.PeerAddress,
									NeighborInterface: msg.PeerInterface,
									PeerGroup:         msg.PeerGroup,
									Description:       msg.Description,
								},
								State: apiutil.PeerState{
									PeerASN:           msg.PeerAS,
									LocalASN:          msg.LocalAS,
									NeighborAddress:   msg.PeerAddress,
									SessionState:      msg.State,
									AdminState:        admin_state,
									RouterID:          msg.PeerID,
									PeerGroup:         msg.PeerGroup,
									RemoteCap:         msg.RemoteCap,
									LocalCap:          msg.LocalCap,
									DisconnectReason:  disconnectReason,
									DisconnectMessage: disconnectMessage,
								},
								Transport: apiutil.Transport{
									LocalAddress: msg.LocalAddress,
									LocalPort:    uint32(msg.LocalPort),
									RemotePort:   uint32(msg.PeerPort),
								},
							},
						}, msg.Timestamp)
					}
				}
			case <-ctx.Done():
				return
			}
		}
	}()
	return nil
}

func (s *BgpServer) SetLogLevel(ctx context.Context, r *api.SetLogLevelRequest) error {
	var newLevel slog.Level
	switch r.Level {
	case api.SetLogLevelRequest_LEVEL_ERROR:
		newLevel = slog.LevelError
	case api.SetLogLevelRequest_LEVEL_WARN:
		newLevel = slog.LevelWarn
	case api.SetLogLevelRequest_LEVEL_INFO:
		newLevel = slog.LevelInfo
	case api.SetLogLevelRequest_LEVEL_DEBUG:
		newLevel = slog.LevelDebug
	default:
		return status.Errorf(codes.InvalidArgument, "Unknown log level %s", r.Level)
	}

	if s.logLevelVar != nil {
		lvl := s.logLevelVar.Level()
		if lvl == newLevel {
			s.logger.Info("Logging level unchanged",
				slog.String("Topic", "Config"),
				slog.String("OldLevel", lvl.String()),
				slog.String("NewLevel", newLevel.String()))
		} else {
			s.logLevelVar.Set(newLevel)
			s.logger.Warn("Logging level changed",
				slog.String("Topic", "Config"),
				slog.String("OldLevel", lvl.String()),
				slog.String("NewLevel", newLevel.String()))
		}
		return nil
	}
	return nil
}

func (s *BgpServer) Log() *slog.Logger {
	return s.logger
}

type watchEventType string

const (
	watchEventTypeBestPath      watchEventType = "bestpath"
	watchEventTypePreUpdate     watchEventType = "preupdate"
	watchEventTypePostUpdate    watchEventType = "postupdate"
	watchEventTypeAdjInWithdraw watchEventType = "adjinwithdraw"
	watchEventTypePeerState     watchEventType = "peerstate"
	watchEventTypeRecvMsg       watchEventType = "receivedmessage"
	watchEventTypeEor           watchEventType = "eor"
)

type watchEvent any

type watchEventUpdate struct {
	Message      *bgp.BGPMessage
	PeerAS       uint32
	LocalAS      uint32
	PeerAddress  netip.Addr
	LocalAddress netip.Addr
	PeerID       netip.Addr
	FourBytesAs  bool
	Timestamp    time.Time
	Payload      []byte
	PostPolicy   bool
	Init         bool
	PathList     []*table.Path
	Neighbor     *oc.Neighbor
}

type watchEventPeer struct {
	Type          apiutil.PeerEventType
	PeerAS        uint32
	LocalAS       uint32
	PeerAddress   netip.Addr
	LocalAddress  netip.Addr
	PeerPort      uint16
	LocalPort     uint16
	PeerID        netip.Addr
	PeerGroup     string
	Description   string
	SentOpen      *bgp.BGPMessage
	RecvOpen      *bgp.BGPMessage
	State         bgp.FSMState
	OldState      bgp.FSMState
	StateReason   *fsmStateReason
	Graceful      bool // the session ended with a graceful restart of the peer
	AdminState    adminState
	Timestamp     time.Time
	PeerInterface string
	RemoteCap     []bgp.ParameterCapabilityInterface
	LocalCap      []bgp.ParameterCapabilityInterface
}

type watchEventBestPath struct {
	PathList         []*table.Path
	MultiPathList    [][]*table.Path
	UpdatePathList   []*table.Path
	WithdrawPathList []*table.Path
	Vrf              map[uint32]bool
	Timestamp        time.Time
}

func locRIBPathsForBMP(msg *watchEventBestPath) []*table.Path {
	// Prefer update/withdraw delta when present.
	if len(msg.UpdatePathList) > 0 || len(msg.WithdrawPathList) > 0 {
		paths := make([]*table.Path, 0, len(msg.WithdrawPathList)+len(msg.UpdatePathList))
		paths = append(paths, msg.WithdrawPathList...)
		paths = append(paths, msg.UpdatePathList...)
		return paths
	}
	// Fallback for non-multipath and init snapshot behavior.
	if len(msg.MultiPathList) > 0 {
		plen := 0
		for _, pa := range msg.MultiPathList {
			plen += len(pa)
		}
		paths := make([]*table.Path, 0, plen)
		for _, pa := range msg.MultiPathList {
			paths = append(paths, pa...)
		}
		return paths
	}
	return msg.PathList
}

// watchEventMessage carries a message received from a peer. Its one consumer
// is BMP route mirroring, which forwards the octets as they arrived, so the
// event holds the payload and the peer header fields and nothing else.
type watchEventMessage struct {
	Payload     []byte
	PeerAS      uint32
	PeerAddress netip.Addr
	PeerID      netip.Addr
	Timestamp   time.Time
}

type watchEventEor struct {
	Family    bgp.Family
	PeerInfo  *table.PeerInfo
	Timestamp time.Time
}

type watchOptions struct {
	bestPath         bool
	preUpdate        bool
	preUpdateFilter  func(w watchEvent) bool
	postUpdate       bool
	postUpdateFilter func(w watchEvent) bool
	adjInWithdraw    bool

	peerState      bool
	initBest       bool
	initUpdate     bool
	initPostUpdate bool
	recvMessage    bool
	initEor        bool
	eor            bool
	queueTime      bool
}

type WatchOption func(*watchOptions)

func WatchBestPath(current bool) WatchOption {
	return func(o *watchOptions) {
		o.bestPath = true
		if current {
			o.initBest = true
		}
	}
}

func WatchUpdate(current bool, peerAddress string, peerGroup string) WatchOption {
	return func(o *watchOptions) {
		o.preUpdate = true
		if current {
			o.initUpdate = true
		}
		if peerAddress != "" || peerGroup != "" {
			o.preUpdateFilter = func(w watchEvent) bool {
				ev, ok := w.(*watchEventUpdate)
				if !ok || ev == nil {
					return false
				}
				if len(peerAddress) > 0 && ev.Neighbor.State.NeighborAddress == netip.MustParseAddr(peerAddress) {
					return true
				}
				if len(peerGroup) > 0 && ev.Neighbor.State.PeerGroup == peerGroup {
					return true
				}
				return false
			}
		}
	}
}

// WatchAdjInWithdraw subscribes to locally-generated Adj-RIB-In withdrawals
// (e.g. peer down, graceful-restart timer expiry). These paths are not received
// on the wire, so they carry no BGP message payload. This stream is separate
// from WatchUpdate so that consumers such as MRT, which dump only real wire
// messages, are not affected.
func WatchAdjInWithdraw() WatchOption {
	return func(o *watchOptions) {
		o.adjInWithdraw = true
	}
}

func WatchPostUpdate(current bool, peerAddress string, peerGroup string) WatchOption {
	return func(o *watchOptions) {
		o.postUpdate = true
		if current {
			o.initPostUpdate = true
		}
		if peerAddress != "" || peerGroup != "" {
			o.postUpdateFilter = func(w watchEvent) bool {
				ev, ok := w.(*watchEventUpdate)
				if !ok || ev == nil {
					return false
				}
				if len(peerAddress) > 0 && ev.Neighbor != nil && ev.Neighbor.State.NeighborAddress == netip.MustParseAddr(peerAddress) {
					return true
				}
				if len(peerGroup) > 0 && ev.Neighbor != nil && ev.Neighbor.State.PeerGroup == peerGroup {
					return true
				}
				return false
			}
		}
	}
}

func WatchEor(current bool) WatchOption {
	return func(o *watchOptions) {
		o.eor = true
		if current {
			o.initEor = true
		}
	}
}

func WatchPeer() WatchOption {
	return func(o *watchOptions) {
		o.peerState = true
	}
}

// watchRecvMessage subscribes to the messages received from the peers. There
// is no counterpart for the messages gobgp sends: nothing has ever produced
// such an event.
func watchRecvMessage() WatchOption {
	return func(o *watchOptions) {
		o.recvMessage = true
	}
}

// watchQueueTime makes the watcher hand out each event wrapped in a
// queuedWatchEvent, which says when the event was queued for this watcher.
// Only watchEventQueued unwraps it, so no other consumer sets this.
func watchQueueTime() WatchOption {
	return func(o *watchOptions) {
		o.queueTime = true
	}
}

// queuedWatchEvent is an event with the time it was queued for one watcher.
// The event is shared by all the watchers it goes to, so the time lives in
// this wrapper and not in the event.
type queuedWatchEvent struct {
	event    watchEvent
	queuedAt time.Time
}

type watcher struct {
	opts   watchOptions
	realCh chan watchEvent
	ch     *channels.InfiniteChannel
	s      *BgpServer
	stop   sync.Once
	// filters are used for notifyWatcher by using the filter for the given watchEvent,
	// call notify method for skipping filtering.
	filters map[watchEventType]func(w watchEvent) bool
}

func (w *watcher) Event() <-chan watchEvent {
	return w.realCh
}

func (w *watcher) notify(v watchEvent) {
	if w.opts.queueTime {
		v = queuedWatchEvent{event: v, queuedAt: time.Now()}
	}
	w.ch.In() <- v
}

func (w *watcher) loop() {
	for ev := range w.ch.Out() {
		if ev == nil {
			break
		}
		w.realCh <- ev.(watchEvent)
	}
	close(w.realCh)
}

// Stop unregisters the watcher and frees its queue. It does not take the
// server lock: no notification reaches a watcher once it is unregistered,
// since every notifier holds watcherMu while it notifies, so the queue can
// be drained by the goroutine that stops the watcher. A long queue then
// costs that goroutine, not every peer's receive loop waiting behind a
// management operation.
func (w *watcher) Stop() {
	w.stop.Do(func() {
		w.s.watcherMu.Lock()
		for k, l := range w.s.watcherMap {
			for i, v := range l {
				if w == v {
					// Delete clears the vacated element, which would
					// otherwise keep the watcher reachable.
					w.s.watcherMap[k] = slices.Delete(l, i, i+1)
					break
				}
			}
		}
		w.s.watcherMu.Unlock()

		cleanInfiniteChannel(w.ch)
		// the loop function goroutine might be blocked for
		// writing to realCh. make sure it finishes.
		for range w.realCh {
		}
	})
}

func (s *BgpServer) isWatched(typ watchEventType) bool {
	s.watcherMu.RLock()
	defer s.watcherMu.RUnlock()
	return len(s.watcherMap[typ]) != 0
}

// notifyWatcher notifies all watchers of the watchEventType about the event.
// If the filter is set(and not nil) for the watchEventType, it will be used for filtering.
// Otherwise, all events will be processed without any filtering.
func (s *BgpServer) notifyWatcher(typ watchEventType, ev watchEvent) {
	s.watcherMu.RLock()
	for _, w := range s.watcherMap[typ] {
		if f := w.filters[typ]; f != nil && !f(ev) {
			// Filter is set and the event doesn't pass it.
			continue
		}
		w.notify(ev)
	}
	s.watcherMu.RUnlock()
}

func (s *BgpServer) watch(opts ...WatchOption) (*watcher, error) {
	var w *watcher
	err := s.mgmtOperation(func() error {
		w = &watcher{
			s:       s,
			realCh:  make(chan watchEvent, 8),
			ch:      channels.NewInfiniteChannel(),
			filters: make(map[watchEventType]func(w watchEvent) bool),
		}

		for _, opt := range opts {
			opt(&w.opts)
		}

		s.watcherMu.Lock()
		defer s.watcherMu.Unlock()

		register := func(t watchEventType, w *watcher) {
			s.watcherMap[t] = append(s.watcherMap[t], w)
		}

		if w.opts.preUpdate {
			if w.opts.preUpdateFilter != nil {
				w.filters[watchEventTypePreUpdate] = w.opts.preUpdateFilter
			}
		}
		if w.opts.postUpdate {
			if w.opts.postUpdateFilter != nil {
				w.filters[watchEventTypePostUpdate] = w.opts.postUpdateFilter
			}
		}
		if w.opts.peerState {
			for _, p := range s.neighborMap {
				state := p.State()
				w.notify(newWatchEventPeer(p, nil, state, state, apiutil.PEER_EVENT_INIT))
			}
			w.notify(&watchEventPeer{Type: apiutil.PEER_EVENT_END_OF_INIT})
		}

		if w.opts.initBest && s.active() == nil {
			w.notify(&watchEventBestPath{
				PathList:      s.globalRib.GetBestPathList(table.GLOBAL_RIB_NAME, 0, nil),
				MultiPathList: s.globalRib.GetBestMultiPathList(table.GLOBAL_RIB_NAME, nil),
				Timestamp:     time.Now(),
			})
		}
		if w.opts.initEor && s.active() == nil {
			now := time.Now()
			for _, p := range s.neighborMap {
				func() {
					conf := p.fsm.pConf.ReadOnly()
					for _, a := range conf.AfiSafis {
						if s := a.MpGracefulRestart.State; s.EndOfRibReceived {
							family := a.State.Family
							peerInfo := *p.peerInfo.Load()
							w.notify(&watchEventEor{
								Family:    family,
								PeerInfo:  &peerInfo,
								Timestamp: now,
							})
						}
					}
				}()
			}
		}
		if w.opts.initUpdate {
			for _, peer := range s.neighborMap {
				state := peer.State()
				if state != bgp.BGP_FSM_ESTABLISHED {
					continue
				}
				configNeighbor := w.s.toConfig(peer, false)
				if w.opts.preUpdateFilter != nil {
					ev := &watchEventUpdate{ // use fake event to check filter.
						Neighbor: configNeighbor,
					}
					if !w.opts.preUpdateFilter(ev) {
						continue
					}
				}
				peer.fsm.lock.Lock()
				_, y := peer.fsm.capMap[bgp.BGP_CAP_FOUR_OCTET_AS_NUMBER]
				peer.fsm.lock.Unlock()
				for _, rf := range peer.configuredRFlist() {
					conf := peer.fsm.pConf.ReadOnly()
					update := &watchEventUpdate{
						PeerAS:       conf.State.PeerAs,
						LocalAS:      conf.Config.LocalAs,
						PeerAddress:  conf.State.NeighborAddress,
						LocalAddress: conf.Transport.State.LocalAddress,
						PeerID:       conf.State.RemoteRouterId,
						FourBytesAs:  y,
						Init:         true,
						PostPolicy:   false,
						Neighbor:     configNeighbor,
						PathList:     peer.adjRibIn.PathList([]bgp.Family{rf}, false),
					}
					w.notify(update)

					eor := bgp.NewEndOfRib(rf)
					eorBuf, _ := eor.Serialize()
					update = &watchEventUpdate{
						Message:      eor,
						PeerAS:       conf.State.PeerAs,
						LocalAS:      conf.Config.LocalAs,
						PeerAddress:  conf.State.NeighborAddress,
						LocalAddress: conf.Transport.State.LocalAddress,
						PeerID:       conf.State.RemoteRouterId,
						FourBytesAs:  y,
						Timestamp:    time.Now(),
						Init:         true,
						Payload:      eorBuf,
						PostPolicy:   false,
						Neighbor:     configNeighbor,
					}
					w.notify(update)
				}
			}
		}
		if w.opts.initPostUpdate && s.active() == nil {
			for _, rf := range s.globalRib.GetRFlist() {
				tbl, ok := s.globalRib.GetTable(rf)
				if !ok || len(tbl.GetDestinations()) == 0 {
					continue
				}
				pathsByPeer := make(map[*table.PeerInfo][]*table.Path)
				for _, path := range s.globalRib.GetPathList(table.GLOBAL_RIB_NAME, 0, []bgp.Family{rf}) {
					pathsByPeer[path.GetSource()] = append(pathsByPeer[path.GetSource()], path)
				}
				for peerInfo, paths := range pathsByPeer {
					// create copy which can be access to without mutex
					var configNeighbor *oc.Neighbor
					peerAddress := peerInfo.Address
					if peer, ok := s.neighborMap[peerAddress]; ok {
						configNeighbor = w.s.toConfig(peer, false)
					}
					ev := &watchEventUpdate{
						PeerAS:      peerInfo.AS,
						PeerAddress: peerInfo.Address,
						PeerID:      peerInfo.ID,
						PostPolicy:  true,
						Neighbor:    configNeighbor,
						PathList:    paths,
						Init:        true,
					}
					if w.opts.postUpdateFilter != nil && !w.opts.postUpdateFilter(ev) {
						continue
					}

					w.notify(ev)

					eor := bgp.NewEndOfRib(rf)
					eorBuf, _ := eor.Serialize()
					w.notify(&watchEventUpdate{
						Message:     eor,
						PeerAS:      peerInfo.AS,
						PeerAddress: peerInfo.Address,
						PeerID:      peerInfo.ID,
						Timestamp:   time.Now(),
						Payload:     eorBuf,
						PostPolicy:  true,
						Neighbor:    configNeighbor,
						Init:        true,
					})
				}
			}
		}
		if w.opts.bestPath {
			register(watchEventTypeBestPath, w)
		}
		if w.opts.preUpdate {
			register(watchEventTypePreUpdate, w)
		}
		if w.opts.postUpdate {
			register(watchEventTypePostUpdate, w)
		}
		if w.opts.adjInWithdraw {
			register(watchEventTypeAdjInWithdraw, w)
		}
		if w.opts.eor {
			register(watchEventTypeEor, w)
		}
		if w.opts.peerState {
			register(watchEventTypePeerState, w)
		}
		if w.opts.recvMessage {
			register(watchEventTypeRecvMsg, w)
		}

		go w.loop()
		return nil
	}, false)
	if err != nil {
		return nil, err
	}
	return w, nil
}

func (s *BgpServer) GetBfdServerStats() *api.BfdState {
	if s.bfdServer == nil {
		return nil
	}
	return s.bfdServer.GetServerStats()
}

func (s *BgpServer) ListBfdPeer(ctx context.Context, fn func(string, *api.BfdPeerState)) {
	if s.bfdServer == nil {
		return
	}
	list := s.bfdServer.GetPeerStateList()
	for _, state := range list {
		fn(state.peerAddress.String(), &state.state)
	}
}

func (s *BgpServer) AddTcpAoKeychain(_ context.Context, r *api.AddTcpAoKeychainRequest) error {
	if r == nil {
		return status.Error(codes.InvalidArgument, "nil request")
	}
	if r.Keychain == nil {
		return status.Error(codes.InvalidArgument, "TCP-AO keychain is required")
	}
	if r.Keychain.Name == "" {
		return status.Error(codes.InvalidArgument, "TCP-AO keychain name is required")
	}

	// Convert outside the management operation. It does not need server state
	// and it must not hold up the FSM loop.
	chain, err := newTcpAoKeychain(r.Keychain)
	if err != nil {
		return err
	}

	err = s.mgmtOperation(func() error {
		if _, exists := s.keychainStore.getKeychain(chain.name); exists {
			return status.Errorf(codes.AlreadyExists, "TCP-AO keychain %q already exists", chain.name)
		}
		s.keychainStore.addKeychain(chain)
		return nil
	}, false)
	if err != nil {
		chain.clearKeys()
		return err
	}
	return nil
}

func (s *BgpServer) UpdateTcpAoKeychain(_ context.Context, r *api.UpdateTcpAoKeychainRequest) (*api.UpdateTcpAoKeychainResponse, error) {
	if r == nil {
		return nil, status.Error(codes.InvalidArgument, "nil request")
	}
	if r.Name == "" {
		return nil, status.Error(codes.InvalidArgument, "TCP-AO keychain name is required")
	}

	var response *api.UpdateTcpAoKeychainResponse
	err := s.mgmtOperation(func() error {
		keychain, ok := s.keychainStore.getKeychain(r.Name)
		if !ok {
			return status.Errorf(codes.NotFound, "TCP-AO keychain %q does not exist", r.Name)
		}
		for i, delKey := range r.DeleteKeys {
			sendID, receiveID, err := tcpAoKeyIDs(r.Name, i, delKey)
			if err != nil {
				return err
			}
			if key, exists := keychain.getKey(sendID, receiveID); exists && s.tcpAoKeyConfigured(r.Name, sendID) {
				return status.Errorf(codes.FailedPrecondition, "TCP-AO keychain %q key with send ID %d is configured as a preferred send key", r.Name, key.SendID)
			}
		}
		added, deleted, err := validateTcpAoKeychainUpdate(keychain, r)
		if err != nil {
			return err
		}
		keychain.updateKeys(added, deleted)
		s.updateTcpAoKeychainSockets(r.Name, added, deleted)
		response = &api.UpdateTcpAoKeychainResponse{Keychain: keychain.toAPIKeychain()}
		return nil
	}, false)
	if err != nil {
		return nil, err
	}
	return response, nil
}

func (s *BgpServer) DeleteTcpAoKeychain(_ context.Context, r *api.DeleteTcpAoKeychainRequest) error {
	if r == nil {
		return status.Error(codes.InvalidArgument, "nil request")
	}
	if r.Name == "" {
		return status.Error(codes.InvalidArgument, "TCP-AO keychain name is required")
	}

	return s.mgmtOperation(func() error {
		if s.tcpAoKeychainUsed(r.Name) {
			return status.Errorf(codes.FailedPrecondition, "TCP-AO keychain %q is in use", r.Name)
		}
		if !s.keychainStore.deleteKeychain(r.Name) {
			return status.Errorf(codes.NotFound, "TCP-AO keychain %q does not exist", r.Name)
		}
		return nil
	}, false)
}

func (s *BgpServer) ListTcpAoKeychain(ctx context.Context, r *api.ListTcpAoKeychainRequest, fn func(*api.TcpAoKeychain)) error {
	if r == nil {
		return status.Error(codes.InvalidArgument, "nil request")
	}
	if fn == nil {
		return status.Error(codes.InvalidArgument, "nil callback")
	}

	var chains []*api.TcpAoKeychain
	err := s.mgmtOperation(func() error {
		// Name is a filter, so a name that matches nothing is an empty result
		// rather than an error.
		if r.Name != "" {
			if keychain, exists := s.keychainStore.getKeychain(r.Name); exists {
				chains = []*api.TcpAoKeychain{keychain.toAPIKeychain()}
			}
			return nil
		}
		for _, chain := range s.keychainStore.getAllKeychains() {
			chains = append(chains, chain.toAPIKeychain())
		}
		return nil
	}, false)
	if err != nil {
		return err
	}
	for _, chain := range chains {
		if err := ctx.Err(); err != nil {
			return err
		}
		fn(chain)
	}
	return nil
}

func (s *BgpServer) tcpAoKeychainUsed(name string) bool {
	for _, group := range s.peerGroupMap {
		config := &group.Conf.TcpAo.Config
		if config.Keychain != "" && string(config.Keychain) == name {
			return true
		}
	}
	for _, peer := range s.neighborMap {
		config := &peer.fsm.pConf.ReadOnly().TcpAo.Config
		if config.Keychain != "" && string(config.Keychain) == name {
			return true
		}
		keyBinding := peer.fsm.tcpAoKeyBinding.Load()
		if keyBinding != nil && keyBinding.keychain.name == name {
			return true
		}
	}
	return false
}

func (s *BgpServer) tcpAoKeyConfigured(keychainName string, sendID uint8) bool {
	for _, group := range s.peerGroupMap {
		config := &group.Conf.TcpAo.Config
		if config.Keychain != "" && string(config.Keychain) == keychainName && config.SendId == sendID {
			return true
		}
	}
	for _, peer := range s.neighborMap {
		keyBinding := peer.fsm.tcpAoKeyBinding.Load()
		if keyBinding != nil && keyBinding.keychain.name == keychainName && keyBinding.preferredSendID == sendID {
			return true
		}
	}
	return false
}

func (s *BgpServer) updateTcpAoKeychainSockets(name string, added, deleted []netutils.TCPAOKey) {
	if len(added) == 0 && len(deleted) == 0 {
		return
	}
	addedKeys := newTcpAoSocketKeys(added, nil)
	deletedKeys := newTcpAoSocketKeys(deleted, nil)

	logError := func(peer *peer, target string, err error) {
		peer.fsm.logger.Warn("failed to update TCP-AO keys",
			slog.String("Target", target),
			slog.String("Error", err.Error()))
	}
	for _, peer := range s.neighborMap {
		keyBinding := peer.fsm.tcpAoKeyBinding.Load()
		if keyBinding == nil || keyBinding.keychain.name != name {
			continue
		}
		conf := peer.fsm.pConf.ReadOnly()
		addr, err := conf.ExtractNeighborAddress()
		if err != nil {
			logError(peer, "peer", err)
			continue
		}
		peerAddr, err := netip.ParseAddr(addr)
		if err != nil {
			logError(peer, "peer", err)
			continue
		}
		interfaceName := s.tcpAoBindInterface(conf.Transport.Config)
		for _, listener := range s.listListeners(addr) {
			raw, err := listener.SyscallConn()
			if err != nil {
				if len(deleted) != 0 {
					logError(peer, "listener", fmt.Errorf("delete TCP-AO keys: %w", err))
				}
				if len(added) != 0 {
					logError(peer, "listener", fmt.Errorf("add TCP-AO keys: %w", err))
				}
				continue
			}
			if len(deleted) != 0 {
				if err := deleteTcpAoKeys(raw, peerAddr, interfaceName, deletedKeys, true); err != nil {
					logError(peer, "listener", fmt.Errorf("delete TCP-AO keys: %w", err))
				}
			}
			if len(added) != 0 {
				if err := addTcpAoKeys(raw, peerAddr, interfaceName, addedKeys, false); err != nil {
					logError(peer, "listener", fmt.Errorf("add TCP-AO keys: %w", err))
				}
			}
		}
		peer.fsm.lock.Lock()
		if peer.fsm.conn != nil {
			raw, err := tcpAoRawConn(peer.fsm.conn)
			if err != nil {
				if len(deleted) != 0 {
					logError(peer, "connection", fmt.Errorf("delete TCP-AO keys: %w", err))
				}
				if len(added) != 0 {
					logError(peer, "connection", fmt.Errorf("add TCP-AO keys: %w", err))
				}
				peer.fsm.lock.Unlock()
				continue
			}
			if len(deleted) != 0 {
				if err := deleteTcpAoKeys(raw, peerAddr, interfaceName, deletedKeys, false); err != nil {
					logError(peer, "connection", fmt.Errorf("delete TCP-AO keys: %w", err))
				}
			}
			if len(added) != 0 {
				if err := addTcpAoKeys(raw, peerAddr, interfaceName, addedKeys, false); err != nil {
					logError(peer, "connection", fmt.Errorf("add TCP-AO keys: %w", err))
				}
			}
		}
		peer.fsm.lock.Unlock()
	}
}

func (s *BgpServer) tcpAoBindInterface(peerConfig oc.TransportConfig) string {
	if peerConfig.BindInterface != "" {
		return peerConfig.BindInterface
	}
	return s.bgpConfig.Global.Config.BindToDevice
}
