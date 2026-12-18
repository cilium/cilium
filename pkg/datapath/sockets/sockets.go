// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package sockets

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"syscall"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"

	"github.com/cilium/cilium/pkg/bpf"
	bpfgen "github.com/cilium/cilium/pkg/datapath/bpf"
	"github.com/cilium/cilium/pkg/datapath/loader"
	"github.com/cilium/cilium/pkg/lock"
	"github.com/cilium/cilium/pkg/logging/logfields"
)

const (
	sizeofSocketID      = 0x30
	sizeofSocketRequest = sizeofSocketID + 0x8
	sizeofSocket        = sizeofSocketID + 0x18
	SOCK_DESTROY        = 21
)

var (
	native       = binary.NativeEndian
	networkOrder = binary.BigEndian
)

type SocketDestroyStats struct {
	Destroyed int
	// note: skipped counts sockets that were attempted to be
	// destroyed but already appeared to be in TCP_CLOSE state.
	Skipped int
	Failed  int
}

func stateMask(ms ...int) uint32 {
	var out uint32
	for _, m := range ms {
		out |= 1 << m
	}
	return out
}

// StateFilterTCP is a mask of all states we consider for socket termination.
// Instead of destroying all states, we make some notable omissions which are
// documented below:
//
//   - TCP_CLOSE: Calls to close a socket in TCP_CLOSE state will result in
//     ENOENT, this is also confusing as it is the same err code returned
//     when a socket that doesn't exist is destroyed.
//
//   - TCP_TIME_WAIT: Socket may enter this state post close/FIN-wait states
//     to catch any leftover traffic that may not have arrived yet. This is
//     for security reasons, as well as avoiding late traffic from entering
//     a new socket bound to the same addr/port. Technically, for the socket
//     LB its not necessary as we remove the key from the rev NAT map in the
//     cil_sock_release() hook, so these sockets won't be found. On the other
//     hand we also do not need to waste time to iterate them.
var StateFilterTCP = stateMask(
	// The following states emit RST (net/ipv4/tcp.c#L3228-L3235)
	netlink.TCP_ESTABLISHED,
	netlink.TCP_CLOSE_WAIT,
	netlink.TCP_FIN_WAIT1,
	netlink.TCP_FIN_WAIT2,
	netlink.TCP_SYN_RECV,
	// Sockets in SYN-RECV state are simply removed from request queue
	// and freed in memory (net/ipv4/tcp.c#L4878-L4885)
	netlink.TCP_NEW_SYN_REC,
	// Sockets in TCP_LISTEN are moved to closing state
	// (net/ipv4/tcp.c#L4908)
	netlink.TCP_CLOSE,
	// Following are handled without any special consideration/just closed
	netlink.TCP_SYN_SENT,
	netlink.TCP_CLOSING,
	netlink.TCP_LAST_ACK,
	netlink.TCP_LISTEN,
)

// StateFilterUDP is a mask of all states we consider for socket termination.
// There are no state omissions.
const StateFilterUDP = 0xffff

// Iterate iterates netlink sockets via a callback.
func Iterate(proto uint8, family uint8, stateFilter uint32, fn func(*netlink.Socket, error) error) error {
	return iterate(proto, family, stateFilter, func(s *Socket, err error) error {
		return fn((*netlink.Socket)(s), err)
	})
}

// DestroySocket sends a socket destroy message via netlink and waits for a ack response.
// This is implemented using primitives in vishvananda library, however the default SocketDestroy()
// function is insufficient for our purposes as it identifies socket only on src/dst address
// whereas this allows destroying socket precisely via the netlink.Socket object.
func DestroySocket(logger *slog.Logger, sock netlink.Socket, proto netlink.Proto, stateFilter uint32) error {
	return destroySocket(logger, sock.ID, sock.Family, uint8(proto), stateFilter, true)
}

func iterate(proto uint8, family uint8, stateFilter uint32, fn func(*Socket, error) error) error {
	switch proto {
	case unix.IPPROTO_UDP, unix.IPPROTO_TCP:
	default:
		return fmt.Errorf("unsupported protocol for iterating sockets: %d", proto)
	}
	return iterateNetlinkSockets(proto, family, stateFilter, fn)
}

type SocketDestroyer interface {
	Destroy(logger *slog.Logger, filter SocketFilter) (error, SocketDestroyStats)
}

type SocketFilter struct {
	DestIp   netip.Addr
	DestPort uint16
	Family   uint8
	Protocol uint8
	States   uint32
	// Optional callback function to determine whether a filtered socket matches all criteria to be destroyed
	MatchCB MatchFilterCB
	// When DisableAuto4in6 is set to false, v4-in-v6 handling is part of the AF_INET pass
	DisableAuto4in6 bool
}

type MatchFilterCB func(filter *SocketFilter, id netlink.SocketID) bool

type netlinkSocketDestroyer struct {
}

// Destroy destroys sockets matching the passed filter parameters using the
// sock_diag netlink framework.
//
// Supported families in the filter: syscall.AF_INET, syscall.AF_INET6
// Supported protocols in the filter: unix.IPPROTO_UDP, unix.IPPROTO_TCP
func (d *netlinkSocketDestroyer) Destroy(logger *slog.Logger, filter SocketFilter) (error, SocketDestroyStats) {
	var stats SocketDestroyStats

	family := filter.Family
	if family != syscall.AF_INET && family != syscall.AF_INET6 {
		return fmt.Errorf("unsupported family for socket destroy: %d", family), stats
	}
	var errs error

	// Query sockets matching the passed filter, and then destroy the filtered
	// sockets.
	switch filter.Protocol {
	case unix.IPPROTO_UDP, unix.IPPROTO_TCP:
	redo:
		err := iterateNetlinkSockets(filter.Protocol, family, filter.States, func(sockInfo *Socket, err error) error {
			if err != nil {
				// Couldn't select a socket:
				if sockInfo == nil {
					return nil
				}

				errs = errors.Join(errs, fmt.Errorf("socket with filter [%v]: %w", filter, err))
				stats.Failed++
				return nil
			}

			matchCB := filter.MatchCB
			if matchCB == nil {
				matchCB = MatchSocket
			}

			sock := sockInfo.ID
			if matchCB(&filter, sock) {
				logger.Info("", logfields.Socket, sock)
				if err := destroySocket(logger, sock, family, filter.Protocol, filter.States, true); err != nil {
					// Sockets that are already in the TCP_CLOSE state are expected to return ENOENT.
					// Treat this as benign error.
					if errors.Is(err, unix.ENOENT) {
						logger.Debug("socket targeted for destruction was already gone", logfields.Socket, sock)
						stats.Skipped++
						return nil
					}

					errs = errors.Join(errs, fmt.Errorf("destroying socket with filter [%v]: %w", filter, err))
					stats.Failed++
					return nil
				}
				logger.Debug("Destroyed socket", logfields.Socket, sock)
				stats.Destroyed++
			}

			return nil
		})
		if err != nil {
			return fmt.Errorf("failed to get sockets with filter %v: %w", filter, err), stats
		}
		// After we iterated all IPv4 sockets, we now need to do the same
		// also for IPv6 client sockets given they can have IPv4-in-IPv6
		// mapped addresses and got connected to the terminating IPv4
		// backend this way.
		//
		// Note that socketlb placed the revnat entry into the IPv4-related
		// map (not the IPv6 one!). The DestroyCB looks up the right revnat
		// BPF map based on the filter.DestIp which in our case is an IPv4
		// address. So the filter must remain an IPv4 address even while
		// matching IPv6 sockets. MatchSocket unmaps both sides so the
		// v4-in-v6 form compares equal.
		if !filter.DisableAuto4in6 && family == syscall.AF_INET {
			family = syscall.AF_INET6
			goto redo
		}
	default:
		return fmt.Errorf("unsupported protocol for socket destroy: %d", filter.Protocol), stats
	}
	if stats.Destroyed > 0 || stats.Failed > 0 || stats.Skipped > 0 || errs != nil {
		logger.Info(
			"Forcefully terminated sockets",
			logfields.Filter, filter,
			logfields.Success, stats.Destroyed,
			logfields.Skipped, stats.Skipped,
			logfields.Failed, stats.Failed,
			logfields.Errors, errs,
		)
	}

	return nil, stats
}

func MatchSocket(f *SocketFilter, socket netlink.SocketID) bool {
	socketAddr, ok := netip.AddrFromSlice(socket.Destination)
	if !ok {
		return false
	}
	return socketAddr.Unmap() == f.DestIp.Unmap() && socket.DestinationPort == f.DestPort
}

func filterAndDestroySockets(family, protocol uint8, states uint32, socketCB func(socket netlink.SocketID, err error)) error {
	return iterateNetlinkSockets(protocol, family, states, func(sockInfo *Socket, err error) error {
		if err != nil {
			socketCB(netlink.SocketID{}, err)
			return nil
		}
		socketCB(sockInfo.ID, nil)
		return nil
	})
}

type bpfSocketDestroyer struct {
	destroyMu    lock.Mutex
	progs        *bpfgen.SockTermPrograms
	filterSetter loader.FilterSetter
}

func newBPFSocketDestroyer(logger *slog.Logger, sockRevNat4, sockRevNat6 *bpf.Map) (*bpfSocketDestroyer, error) {
	progs, filterSetter, err := loader.LoadSockTerm(logger, sockRevNat4, sockRevNat6)
	if err != nil {
		return nil, err
	}

	return &bpfSocketDestroyer{
		progs:        progs,
		filterSetter: filterSetter,
	}, nil
}

// Destroy destroys sockets matching the passed filter parameters using a BPF
// socket iterator and the cil_sock_udp_destroy program.
//
// Supported families in the filter: syscall.AF_INET, syscall.AF_INET6
// Supported protocols in the filter: unix.IPPROTO_UDP, unix.IPPROTO_TCP
func (sd *bpfSocketDestroyer) Destroy(logger *slog.Logger, f SocketFilter) (error, SocketDestroyStats) {
	var stats SocketDestroyStats

	if f.Family != syscall.AF_INET && f.Family != syscall.AF_INET6 {
		return fmt.Errorf("unsupported family for socket destroy: %d", f.Family), stats
	}
	if f.Protocol != unix.IPPROTO_UDP && f.Protocol != unix.IPPROTO_TCP {
		return fmt.Errorf("unsupported protocol for socket destroy: %d", f.Protocol), stats
	}

	sd.destroyMu.Lock()
	defer sd.destroyMu.Unlock()

	if err := sd.filterSetter(f.Family, f.DestIp, f.DestPort); err != nil {
		return fmt.Errorf("configuring filter: %w", err), stats
	}

	var prog *ebpf.Program
	if f.Family == syscall.AF_INET {
		if f.Protocol == unix.IPPROTO_UDP {
			prog = sd.progs.CilSockUdpDestroyV4
		} else {
			prog = sd.progs.CilSockTcpDestroyV4
		}
	} else {
		if f.Protocol == unix.IPPROTO_UDP {
			prog = sd.progs.CilSockUdpDestroyV6
		} else {
			prog = sd.progs.CilSockTcpDestroyV6
		}
	}

	if prog == nil {
		return fmt.Errorf("no socket deletion program available for address family %d", f.Family), stats
	}

	iter, err := link.AttachIter(link.IterOptions{
		Program: prog,
	})
	if err != nil {
		return fmt.Errorf("creating iterator: %w", err), stats
	}

	defer iter.Close()

	rc, err := iter.Open()
	if err != nil {
		return fmt.Errorf("creating reader: %w", err), stats
	}

	defer rc.Close()

	var cookie [8]byte
	var n int

	for err == nil {
		n, err = rc.Read(cookie[:])
		if err != nil || n == 0 {
			continue
		}

		if n != len(cookie) {
			logger.Warn("Unexpected number of bytes", logfields.Value, n)
			continue
		}

		logger.Debug("Destroyed socket",
			logfields.Filter, f,
			logfields.SocketCookie, native.Uint64(cookie[:]),
		)
		stats.Destroyed++
	}

	if !errors.Is(err, io.EOF) {
		return fmt.Errorf("reading: %w", err), stats
	}

	if stats.Destroyed > 0 {
		logger.Info("Forcefully terminated sockets",
			logfields.Filter, f,
			logfields.Success, stats.Destroyed,
		)
	}

	return nil, stats
}

// NewSocketDestroyer creates an instance of a SocketDestroyer based on the
// capabilities of the current system. By default, NewSocketDestroyer chooses
// a socket destruction strategy based on BPF socket iterators. If that is not
// supported, it falls back to a Netlink-based strategy based on sock_diag.
//
// sockRevNat4 and sockRevNat6 must be provided to use the BPF-based strategy;
// otherwise, initialization falls back to Netlink.
func NewSocketDestroyer(l *slog.Logger, sockRevNat4, sockRevNat6 *bpf.Map) (SocketDestroyer, error) {
	if sockRevNat4 != nil || sockRevNat6 != nil {
		l.Info("Creating BPF socket destroyer")
		bpfSD, err := newBPFSocketDestroyer(l, sockRevNat4, sockRevNat6)
		if errors.Is(err, ebpf.ErrNotSupported) {
			l.Info("bpf_sock_destroy is not supported on the current kernel. Falling back to netlink-based socket destroyer")
		} else if err != nil {
			return nil, fmt.Errorf("creating BPF socket destroyer: %w", err)
		} else {
			return bpfSD, nil
		}
	}

	l.Info("Creating netlink socket destroyer")
	return &netlinkSocketDestroyer{}, nil
}

// SocketRequest implements netlink.NetlinkRequestData to be used
// to send socket requests to netlink.
type SocketRequest struct {
	Family   uint8
	Protocol uint8
	Ext      uint8
	pad      uint8
	States   uint32
	ID       netlink.SocketID
}

func (r SocketRequest) Serialize() []byte {
	var bb bytes.Buffer

	bb.Grow(sizeofSocketRequest)

	bb.WriteByte(r.Family)
	bb.WriteByte(r.Protocol)
	bb.WriteByte(r.Ext)
	bb.WriteByte(r.pad)
	b := bb.AvailableBuffer()
	b = native.AppendUint32(b, r.States)
	b = networkOrder.AppendUint16(b, r.ID.SourcePort)
	b = networkOrder.AppendUint16(b, r.ID.DestinationPort)
	bb.Write(b)
	serializeAddr(&bb, r.Family, r.ID.Source)
	serializeAddr(&bb, r.Family, r.ID.Destination)
	b = bb.AvailableBuffer()
	b = native.AppendUint32(b, r.ID.Interface)
	b = native.AppendUint32(b, r.ID.Cookie[0])
	b = native.AppendUint32(b, r.ID.Cookie[1])
	bb.Write(b)

	return bb.Bytes()
}

func (r *SocketRequest) Len() int { return sizeofSocketRequest }

func serializeAddr(bb *bytes.Buffer, family uint8, addr net.IP) {
	if addr == nil {
		for range net.IPv6len {
			bb.WriteByte(0)
		}
		return
	}
	if family == unix.AF_INET6 {
		bb.Write(addr)
	} else {
		bb.Write(addr.To4())
		for range net.IPv6len - net.IPv4len {
			bb.WriteByte(0)
		}
	}
}

// Socket is an alias of the netlink library Socket
// type but it implements deserialization functions.
type Socket netlink.Socket

// Deserialize accepts raw byte data of a netlink socket diag response
// and deserializes it into the target socket.
func (s *Socket) Deserialize(b []byte) error {
	// early size check to guarantee safety of reads below
	if len(b) < sizeofSocket {
		return fmt.Errorf("socket data short read (%d); want %d", len(b), sizeofSocket)
	}

	bb := bytes.NewBuffer(b)
	s.Family, _ = bb.ReadByte()
	s.State, _ = bb.ReadByte()
	s.Timer, _ = bb.ReadByte()
	s.Retrans, _ = bb.ReadByte()
	s.ID.SourcePort = networkOrder.Uint16(bb.Next(2))
	s.ID.DestinationPort = networkOrder.Uint16(bb.Next(2))
	if s.Family == unix.AF_INET6 {
		s.ID.Source = net.IP(bb.Next(net.IPv6len))
		s.ID.Destination = net.IP(bb.Next(net.IPv6len))
	} else {
		src := bb.Next(net.IPv6len)
		s.ID.Source = net.IPv4(src[0], src[1], src[2], src[3])
		dst := bb.Next(net.IPv6len)
		s.ID.Destination = net.IPv4(dst[0], dst[1], dst[2], dst[3])
	}
	s.ID.Interface = native.Uint32(bb.Next(4))
	s.ID.Cookie[0] = native.Uint32(bb.Next(4))
	s.ID.Cookie[1] = native.Uint32(bb.Next(4))
	s.Expires = native.Uint32(bb.Next(4))
	s.RQueue = native.Uint32(bb.Next(4))
	s.WQueue = native.Uint32(bb.Next(4))
	s.UID = native.Uint32(bb.Next(4))
	s.INode = native.Uint32(bb.Next(4))
	return nil
}

func destroySocket(logger *slog.Logger, sockId netlink.SocketID, family uint8, protocol uint8, stateFilter uint32, waitForAck bool) error {
	s, err := openSubscribeHandle()
	if err != nil {
		return err
	}
	defer s.Close()

	params := unix.NLM_F_REQUEST
	if waitForAck {
		params |= unix.NLM_F_ACK
	}
	req := nl.NewNetlinkRequest(SOCK_DESTROY, params)
	req.AddData(&SocketRequest{
		Family:   family,
		Protocol: protocol,
		States:   stateFilter,
		ID:       sockId,
	})
	err = s.Send(req)
	if err != nil {
		return fmt.Errorf("error in destroying socket: %w", err)
	}

	if !waitForAck {
		return nil
	}
	msg, _, err := s.Receive()
	if err != nil {
		return fmt.Errorf("failed to recv destroy resp: %w", err)
	}
	for _, m := range msg {
		switch m.Header.Type {
		case unix.NLMSG_ERROR:
			error := int32(native.Uint32(m.Data[0:4]))
			errno := syscall.Errno(-error)
			if errno != 0 {
				return fmt.Errorf("got error response to socket destroy: %w", errno)
			}
			return nil
		default:
			logger.Info("netlink socket delete received was followed by an unexpected response header type.",
				logfields.Type, m.Header.Type,
			)
		}
	}

	return err
}

// openSubscribeHandle opens a netlink socket sub.
func openSubscribeHandle() (*nl.NetlinkSocket, error) {
	return nl.Subscribe(unix.NETLINK_INET_DIAG)
}

func iterateNetlinkSockets(proto uint8, family uint8, stateFilter uint32, fn func(*Socket, error) error) error {
	s, err := openSubscribeHandle()
	if err != nil {
		return err
	}
	defer s.Close()

	req := nl.NewNetlinkRequest(nl.SOCK_DIAG_BY_FAMILY, unix.NLM_F_DUMP)
	req.AddData(&SocketRequest{
		Family:   family,
		Protocol: uint8(proto),
		States:   stateFilter,
	})
	if err := s.Send(req); err != nil {
		return fmt.Errorf("failed to send netlink list request: %w", err)
	}

	// Preserve receive-side error notifications for existing callback users,
	// but terminate the current dump because it cannot be guaranteed to resume correctly.
	reportError := func(err error) error {
		if callbackErr := fn(nil, err); callbackErr != nil {
			return callbackErr
		}
		return err
	}

	for {
		msgs, from, err := s.Receive()
		if err != nil {
			return reportError(err)
		}
		if from.Pid != nl.PidKernel {
			return reportError(fmt.Errorf("Wrong sender portid %d, expected %d", from.Pid, nl.PidKernel))
		}
		if len(msgs) == 0 {
			return reportError(errors.New("no message nor error from netlink"))
		}

		for _, m := range msgs {
			switch m.Header.Type {
			case unix.NLMSG_DONE:
				return nil
			case unix.NLMSG_ERROR:
				if len(m.Data) < 4 {
					return reportError(fmt.Errorf("short NLMSG_ERROR response: got %d bytes", len(m.Data)))
				}
				errno := int32(native.Uint32(m.Data[0:4]))
				if errno == 0 {
					return nil
				}
				return reportError(syscall.Errno(-errno))
			}
			sockInfo := &Socket{}
			err := sockInfo.Deserialize(m.Data)
			if err := fn(sockInfo, err); err != nil {
				return err
			}
		}
	}
}
