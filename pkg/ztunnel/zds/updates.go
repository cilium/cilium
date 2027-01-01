// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package zds

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"

	"github.com/cilium/cilium/pkg/endpoint"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/time"
	"github.com/cilium/cilium/pkg/ztunnel/pb"
)

var (
	errUnconfirmed  = errors.New("ztunnel response did not contain an ACK")
	errRejected     = errors.New("ztunnel rejected update")
	errDisconnected = errors.New("ztunnel is disconnected")
	errSuperseded   = errors.New("ztunnel update superseded")
)

// Keep one local intent per workload, not serialized requests. After a timeout
// the connection handler must revalidate the endpoint before building an Add.
// A waiter never owns the eventual cache commit.
type zdsUpdate struct {
	ep        *endpoint.Endpoint
	uid       string
	inFlight  bool  // protected by endpointCacheMutex
	resync    bool  // replay before SnapshotSent, even if the previous Add was NACKed
	blocked   bool  // NACKed on this connection; wait for a new Enroll or session
	problem   error // unresolved timeout or rejection, protected by endpointCacheMutex
	add       bool
	netnsPath string
	done      chan struct{}
	err       error // published by closing done under endpointCacheMutex
}

func (u *zdsUpdate) finish(err error) {
	u.err = err
	close(u.done)
}

func (s *Server) prepareUpdate(ep *endpoint.Endpoint, add bool) (*zdsUpdate, error) {
	id := ep.GetID16()
	pod := ep.GetPod()
	if pod == nil || pod.GetUID() == "" {
		if add {
			s.metrics.EnrollmentFailures.WithLabelValues("conversion_failed").Inc()
		}
		return nil, fmt.Errorf("endpoint %d has no pod UID", id)
	}
	uid := string(pod.GetUID())
	unlock := s.rules.Lock(uid)
	defer unlock()
	if !add && s.replaced(uid, ep) {
		return nil, nil
	}
	if add {
		if !ep.IsAlive() {
			return nil, errSuperseded
		}
		path := ep.GetContainerNetnsPath()
		s.endpointCacheMutex.Lock()
		if s.endpointCache[id] == ep {
			s.endpointCacheMutex.Unlock()
			return nil, nil
		}
		if u := s.pending[uid]; u != nil && u.ep == ep && u.add && u.netnsPath == path {
			s.resumeLocked(u)
			s.endpointCacheMutex.Unlock()
			return u, nil
		}
		s.endpointCacheMutex.Unlock()
		if err := s.installInPodRules(ep); err != nil {
			return nil, err
		}
	} else if err := s.removeInPodRules(ep); err != nil {
		return nil, err
	}
	return s.queueUpdate(uid, ep, add), nil
}

// A replacement sandbox may have the same pod UID and a different
// endpoint ID. A late delete must not remove its proxy.
func (s *Server) replaced(uid string, ep *endpoint.Endpoint) bool {
	s.endpointCacheMutex.Lock()
	defer s.endpointCacheMutex.Unlock()
	if u := s.pending[uid]; u != nil && u.add && u.ep != ep {
		return true
	}
	cur := s.byUID[uid]
	return cur != nil && cur != ep
}

// Called after the local rules have been applied. The one-slot channel is
// only a notification. A full channel already guarantees another drain.
func (s *Server) queueUpdate(uid string, ep *endpoint.Endpoint, add bool) *zdsUpdate {
	u := &zdsUpdate{ep: ep, uid: uid, add: add, done: make(chan struct{})}
	if add {
		u.netnsPath = ep.GetContainerNetnsPath()
	}
	s.endpointCacheMutex.Lock()
	defer s.endpointCacheMutex.Unlock()
	if prev := s.pending[uid]; prev != nil {
		if prev.ep == ep && prev.add == add && prev.netnsPath == u.netnsPath {
			s.resumeLocked(prev)
			return prev
		}
		// A replacement or delete must complete before reporting recovery.
		u.problem = prev.problem
		prev.finish(errSuperseded)
	}
	// Omit deletes from every subsequent snapshot, even if the old
	// connection never acknowledges them. IDs may already have been reused.
	if !add {
		s.forgetLocked(ep)
	} else if prev := s.byUID[uid]; prev != nil && prev != ep {
		s.forgetLocked(prev)
	}
	s.pending[uid] = u
	if !s.connected && !add {
		// SnapshotSent removes omitted UIDs. Retain a tombstone only until
		// the initial enumeration has finished so it cannot undo this delete.
		select {
		case <-s.initialSnapshotSeeded:
			delete(s.pending, uid)
			u.finish(errDisconnected)
		default:
		}
		return u
	}
	s.notify()
	return u
}

func (s *Server) resumeLocked(u *zdsUpdate) {
	if u.blocked {
		u.blocked = false
		s.notify()
	}
}

// ztunnel may retry a rejected Add locally. Include it in the next
// snapshot, but never loop on the same NACK. The original waiter owns
// the completed generation, so its result cannot change on a later ACK.
func rejectedAdd(ep *endpoint.Endpoint, uid, path string) *zdsUpdate {
	return &zdsUpdate{
		ep: ep, uid: uid, netnsPath: path, add: true, done: make(chan struct{}),
		resync: true, blocked: true, problem: errRejected,
	}
}

func (s *Server) notify() {
	select {
	case s.updates <- struct{}{}:
	default:
	}
}

func (s *Server) waitForUpdate(u *zdsUpdate) error {
	if u == nil {
		return nil
	}
	s.endpointCacheMutex.Lock()
	connected := s.connected
	s.endpointCacheMutex.Unlock()
	select {
	case <-u.done:
		return u.err
	default:
	}
	if !connected {
		s.reportUpdates(false)
		return errDisconnected
	}
	timer := time.NewTimer(updateTimeout)
	defer timer.Stop()
	select {
	case <-u.done:
		return u.err
	case <-timer.C:
		s.endpointCacheMutex.Lock()
		if s.pending[u.uid] != u {
			// The ACK or a superseding operation won the race with the timer.
			s.endpointCacheMutex.Unlock()
			return u.err
		}
		if u.problem == nil {
			u.problem = context.DeadlineExceeded
		}
		if !u.inFlight && !u.resync {
			// Invalidate this generation. Only the current desired state may
			// be dispatched, after rechecking the pod UID and netns.
			s.pending[u.uid] = u.retry()
			u.finish(context.DeadlineExceeded)
			s.notify()
		}
		s.endpointCacheMutex.Unlock()
		s.reportUpdates(false)
		return context.DeadlineExceeded
	}
}

// Only the active connection handles updates. A replacement waits for it to
// exit before taking a snapshot. Never hold a cache lock across socket I/O.
func (s *Server) flushUpdates(ctx context.Context, zc *ztunnelConn, snapshot bool) error {
	s.endpointCacheMutex.Lock()
	batch := maps.Clone(s.pending)
	s.endpointCacheMutex.Unlock()
	for uid, u := range batch {
		if err := ctx.Err(); err != nil {
			return err
		}
		s.endpointCacheMutex.Lock()
		current := s.pending[uid] == u && !u.blocked && (!snapshot || u.resync)
		if current {
			u.inFlight = true
		}
		s.endpointCacheMutex.Unlock()
		if !current {
			continue
		}

		err := u.send(zc, uid)
		stale := errors.Is(err, errSuperseded) || errors.Is(err, os.ErrNotExist)
		rejected := errors.Is(err, errRejected)
		s.endpointCacheMutex.Lock()
		current = s.pending[uid] == u
		if current {
			switch {
			case rejected && u.add:
				s.pending[uid] = rejectedAdd(u.ep, uid, u.netnsPath)
				u.finish(err)
			case err == nil || stale || rejected:
				if err == nil && u.add {
					s.rememberLocked(uid, u.ep)
				}
				delete(s.pending, uid)
				u.finish(err)
			default:
				// disconnect will wake the caller and retain only live intent.
				u.resync = u.add && (u.resync || errors.Is(err, errUnconfirmed))
			}
		}
		s.endpointCacheMutex.Unlock()
		if rejected && (!current || u.add) {
			if current {
				s.logger.Error("ztunnel rejected enrollment",
					logfields.EndpointID, u.ep.GetID16(),
					logfields.Error, err,
				)
				s.reportUpdates(false)
			}
			continue
		}
		// A rejected delete ends this session. The next snapshot will
		// omit the deleted workload and reconcile the peer's state.
		if err != nil && !stale {
			return err
		}
	}
	if !snapshot {
		s.reportUpdates(false)
	}
	return nil
}

func (s *Server) reportSnapshot() {
	s.reportUpdates(true)
}

// Report the highest priority unresolved problem. An unrelated ACK must
// not hide a rejection, and the last retry or delete can restore health
// without waiting for another connection.
func (s *Server) reportUpdates(snapshot bool) {
	if s.health == nil {
		return
	}
	s.healthMutex.Lock()
	defer s.healthMutex.Unlock()

	s.endpointCacheMutex.Lock()
	if snapshot {
		s.snapshotAcked = true
	}
	ready := s.snapshotAcked
	var problem error
	if !s.connected {
		problem = errDisconnected
	} else {
		for _, u := range s.pending {
			if u.problem != nil {
				problem = u.problem
				if errors.Is(problem, errRejected) {
					break
				}
			}
		}
	}
	s.endpointCacheMutex.Unlock()
	if errors.Is(problem, s.updateProblem) && !(snapshot && problem == nil) {
		return
	}
	switch {
	case errors.Is(problem, errRejected):
		s.health.Degraded("ztunnel rejected enrollment", problem)
	case errors.Is(problem, errDisconnected):
		s.health.Degraded("ztunnel update pending", problem)
	case errors.Is(problem, context.DeadlineExceeded):
		s.health.Degraded("ztunnel update timed out", problem)
	case problem == nil:
		if !ready {
			return
		}
		if snapshot {
			s.health.OK("ztunnel snapshot acknowledged")
		} else {
			s.health.OK("ztunnel updates processed")
		}
	}
	s.updateProblem = problem
}

func (u *zdsUpdate) send(zc *ztunnelConn, uid string) error {
	req := &pb.WorkloadRequest{}
	if u.add {
		w, err := endpointToWorkload(u.ep)
		if err != nil || w.GetUid() != uid || !u.ep.IsAlive() || u.ep.GetContainerNetnsPath() != u.netnsPath {
			return errSuperseded
		}
		req.Payload = &pb.WorkloadRequest_Add{Add: w}
	} else {
		req.Payload = &pb.WorkloadRequest_Del{Del: &pb.DelWorkload{Uid: uid}}
	}
	return zc.sendAndWaitForAck(req, u.netnsPath)
}

func (u *zdsUpdate) retry() *zdsUpdate {
	return &zdsUpdate{
		ep: u.ep, uid: u.uid, add: u.add, netnsPath: u.netnsPath,
		resync: u.resync, problem: u.problem, done: make(chan struct{}),
	}
}

func (s *Server) disconnect(err error) {
	// A rejected delete has already completed its own waiter. Neither its
	// NACK nor a rejected snapshot marker belongs to other pending updates.
	if err == nil || errors.Is(err, errRejected) {
		err = errDisconnected
	}
	s.endpointCacheMutex.Lock()
	defer s.endpointCacheMutex.Unlock()
	s.connected = false
	s.snapshotAcked = false
	for uid, u := range s.pending {
		if u.add {
			s.pending[uid] = u.retry()
		} else {
			delete(s.pending, uid)
		}
		u.finish(err)
	}
}
