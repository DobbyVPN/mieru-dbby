package mierudbby

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mc "github.com/DobbyVPN/mieru-dbby/cipher"
	"github.com/DobbyVPN/mieru-dbby/internal/socks"
	"github.com/DobbyVPN/mieru-dbby/internal/wire"
)

func TestPolishUDPReplaySourceOwnership(t *testing.T) {
	var dials atomic.Int32
	var peersMu sync.Mutex
	var peers []net.Conn
	s := polishServer(t, ServerConfig{Ports: []PortSpec{{Port: 8964, Network: "udp"}}, Limits: Limits{ReplayCapacity: ptr(2)}, Transport: Transport{
		PacketListen: func(ctx context.Context, n, a string) (net.PacketConn, error) {
			return (&net.ListenConfig{}).ListenPacket(ctx, n, "127.0.0.1:0")
		},
		EgressDialer: func(context.Context, string, string) (net.Conn, error) {
			dials.Add(1)
			a, b := net.Pipe()
			peersMu.Lock()
			peers = append(peers, b)
			peersMu.Unlock()
			return a, nil
		},
	}})
	defer func() {
		s.Close()
		peersMu.Lock()
		defer peersMu.Unlock()
		for _, p := range peers {
			p.Close()
		}
	}()
	dst, e := net.ResolveUDPAddr("udp", s.Listeners()[0].Address)
	if e != nil {
		t.Fatal(e)
	}
	first, e := net.ListenPacket("udp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer first.Close()
	second, e := net.ListenPacket("udp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer second.Close()
	h, _ := mc.Credential("alice", "test-only", "")
	key := mc.Derive(h, mc.Slot(time.Now()))
	aead, _ := mc.New(key[:])
	makePacket := func(typ byte, id uint32, body []byte) []byte {
		t.Helper()
		n, e := mc.Fresh("alice", nil)
		if e != nil {
			t.Fatal(e)
		}
		v, e := wire.Datagram(aead, n, wire.Metadata{Type: typ, ID: id, Length: uint16(len(body)), Timestamp: uint32(time.Now().Unix() / 60)}, body, nil, nil, false, 0)
		if e != nil {
			t.Fatal(e)
		}
		return v
	}
	write := func(pc net.PacketConn, v []byte) {
		t.Helper()
		if _, e := pc.WriteTo(v, dst); e != nil {
			t.Fatal(e)
		}
	}
	waitReply := func(pc net.PacketConn, typ byte, id uint32) {
		t.Helper()
		pc.SetReadDeadline(time.Now().Add(time.Second))
		buf := make([]byte, 1501)
		for {
			n, _, e := pc.ReadFrom(buf)
			if e != nil {
				t.Fatal(e)
			}
			seg, e := wire.OpenDatagram(aead, buf[:n], false)
			if e != nil {
				t.Fatal(e)
			}
			if seg.Meta.Type == typ && seg.Meta.ID == id {
				return
			}
		}
	}
	req, _ := socks.Request(1, Addr{Host: "127.0.0.1", Port: 80})
	captured := makePacket(2, 101, req)
	write(first, captured)
	polishWait(t, func() bool { return dials.Load() == 1 })
	write(first, captured) // Retransmission from its original source is permitted.
	marker := makePacket(4, 202, nil)
	write(first, marker)
	waitReply(first, 5, 202) // Fills the current generation.
	if s.Metrics().ReplayHits != 0 {
		t.Fatal("same-source retransmission rejected")
	}
	write(second, captured) // Rotates and promotes the original owner's entry.
	write(second, captured) // Must still reject, rather than adopting the replayer.
	write(second, makePacket(4, 303, nil))
	waitReply(second, 5, 303)
	if got := s.Metrics(); got.ReplayHits != 2 || dials.Load() != 1 || got.Sessions != 1 {
		t.Fatalf("cross-source replay reached admission/egress: metrics=%+v dials=%d", got, dials.Load())
	}
}

func TestPolishUDPClosedSessionOpenReplay(t *testing.T) {
	var dials atomic.Int32
	var peersMu sync.Mutex
	var peers []net.Conn
	s := polishServer(t, ServerConfig{Ports: []PortSpec{{Port: 8964, Network: "udp"}}, Limits: Limits{ReplayCapacity: ptr(0)}, Transport: Transport{
		PacketListen: func(ctx context.Context, n, a string) (net.PacketConn, error) {
			return (&net.ListenConfig{}).ListenPacket(ctx, n, "127.0.0.1:0")
		},
		EgressDialer: func(context.Context, string, string) (net.Conn, error) {
			dials.Add(1)
			a, b := net.Pipe()
			peersMu.Lock()
			peers = append(peers, b)
			peersMu.Unlock()
			return a, nil
		},
	}})
	defer func() {
		s.Close()
		peersMu.Lock()
		defer peersMu.Unlock()
		for _, p := range peers {
			p.Close()
		}
	}()
	dst, e := net.ResolveUDPAddr("udp", s.Listeners()[0].Address)
	if e != nil {
		t.Fatal(e)
	}
	pc, e := net.ListenPacket("udp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer pc.Close()
	h, _ := mc.Credential("alice", "test-only", "")
	key := mc.Derive(h, mc.Slot(time.Now()))
	aead, _ := mc.New(key[:])
	makePacket := func(m wire.Metadata, body []byte) []byte {
		t.Helper()
		n, e := mc.Fresh("alice", nil)
		if e != nil {
			t.Fatal(e)
		}
		m.Length = uint16(len(body))
		m.Timestamp = uint32(time.Now().Unix() / 60)
		v, e := wire.Datagram(aead, n, m, body, nil, nil, false, 0)
		if e != nil {
			t.Fatal(e)
		}
		return v
	}
	write := func(v []byte) {
		t.Helper()
		if _, e := pc.WriteTo(v, dst); e != nil {
			t.Fatal(e)
		}
	}
	waitReply := func(typ byte, id uint32) wire.Segment {
		t.Helper()
		pc.SetReadDeadline(time.Now().Add(time.Second))
		buf := make([]byte, 1501)
		for {
			n, _, e := pc.ReadFrom(buf)
			if e != nil {
				t.Fatal(e)
			}
			seg, e := wire.OpenDatagram(aead, buf[:n], false)
			if e != nil {
				t.Fatal(e)
			}
			if seg.Meta.Type == typ && seg.Meta.ID == id {
				return seg
			}
		}
	}
	req, _ := socks.Request(1, Addr{Host: "127.0.0.1", Port: 80})
	captured := makePacket(wire.Metadata{Type: 2, ID: 101}, req)
	write(captured)
	waitReply(3, 101)
	polishWait(t, func() bool { return dials.Load() == 1 })
	write(makePacket(wire.Metadata{Type: 4, ID: 101, Seq: 1, Ack: 2}, nil))
	waitReply(5, 101)
	polishWait(t, func() bool { return s.Metrics().Sessions == 0 })

	// Protection must survive both an exact replay and a retry with a fresh nonce,
	// even when the nonce replay cache is disabled.
	for i, replay := range [][]byte{captured, makePacket(wire.Metadata{Type: 2, ID: 101}, req)} {
		write(replay)
		markerID := uint32(202 + i)
		write(makePacket(wire.Metadata{Type: 4, ID: markerID}, nil))
		waitReply(5, markerID) // The listener has processed the preceding replay.
		if got := s.Metrics(); got.Sessions != 0 || dials.Load() != 1 {
			t.Fatalf("closed session re-admitted on replay %d: metrics=%+v dials=%d", i, got, dials.Load())
		}
		write(makePacket(wire.Metadata{Type: 4, ID: 101, Seq: 1}, nil))
		reply := waitReply(5, 101)
		if reply.Meta.Seq != 0 || reply.Meta.Status != 0 || len(reply.Body) != 0 {
			t.Fatal("tombstone changed orphan close response", reply)
		}
	}
	// A new session from the same source must still reach the destination.
	write(makePacket(wire.Metadata{Type: 2, ID: 102}, req))
	waitReply(3, 102)
	polishWait(t, func() bool { return dials.Load() == 2 })
}

func TestPolishUDPClosedSessionTombstoneBounds(t *testing.T) {
	s, now, p := unitUDP(t)
	u := s.u
	delete(u.sessions, u.sid(s.id, s.peer))
	// An open that reaches quota admission gets a close request without starting
	// workers. This distinguishes deferred opens from expired/unrelated pairs.
	u.server = &Server{cfg: ServerConfig{Limits: Limits{AcceptBacklog: 1}}}
	hash, _ := mc.Credential(s.user.Name, s.user.Password, s.user.HashedPassword)
	u.server.registry = &registry{users: []accountUser{{s.user, hash}}}
	u.sessions[u.sid(s.id, s.peer)] = s
	s.finalize(nil)
	closedAt := *now
	open := func(id uint32, peer net.Addr) {
		t.Helper()
		if e := u.dispatch(wire.Segment{Meta: wire.Metadata{Type: 2, ID: id}}, peer, s.key, s.user); e != nil {
			t.Fatal(e)
		}
	}
	open(s.id, s.peer)
	if len(p.packets) != 0 {
		t.Fatal("closed pair reached admission")
	}
	otherPeer := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1235}
	open(s.id, otherPeer)
	open(s.id+1, s.peer)
	if len(p.packets) != 2 || countType(p, 4) != 2 {
		t.Fatal("tombstone blocked an unrelated peer or session ID")
	}
	p.packets = nil

	for id := uint32(2); id < udpClosedSessionCapacity; id++ {
		closed := &session{id: id, peer: s.peer}
		u.sessions[u.sid(id, s.peer)] = closed
		u.remove(closed)
	}
	live := &session{id: udpClosedSessionCapacity, peer: s.peer}
	u.sessions[u.sid(live.id, live.peer)] = live
	open(live.id+1, s.peer)
	if len(p.packets) != 0 || len(u.closedSessions) != udpClosedSessionCapacity-1 || len(u.sessions) != 1 {
		t.Fatal("admission failed to reserve space for a live session's tombstone")
	}
	u.remove(live)
	open(live.id+1, s.peer)
	if len(p.packets) != 0 || len(u.closedSessions) != udpClosedSessionCapacity || len(u.closedSessionOrder) != udpClosedSessionCapacity || len(u.sessions) != 0 {
		t.Fatal("closed-session cache exceeded its bound or admitted an open at capacity")
	}
	*now = closedAt.Add(4*time.Minute - time.Nanosecond)
	open(s.id, s.peer)
	if len(p.packets) != 0 || len(u.closedSessions) != udpClosedSessionCapacity {
		t.Fatal("tombstones expired or were evicted before four minutes")
	}
	*now = closedAt.Add(4 * time.Minute)
	open(s.id, s.peer)
	if len(p.packets) != 1 || p.packets[0].segment.Meta.Type != 4 || p.packets[0].segment.Meta.Status != 1 || len(u.closedSessions) != 0 || len(u.closedSessionOrder) != 0 {
		t.Fatal("expired tombstones did not release admission capacity")
	}
}

func TestPolishUDPGapRecoveryAndExpiry(t *testing.T) {
	for _, recoverGap := range []bool{true, false} {
		name := "expires"
		if recoverGap {
			name = "recovers"
		}
		t.Run(name, func(t *testing.T) {
			s, now, p := unitUDP(t)
			// Queue a one-MiB stream with a missing middle packet and close ahead of it.
			body := bytes.Repeat([]byte("0123456789abcdef"), 65536)
			const size = 1024
			const missing = 31
			for seq := 0; seq < len(body)/size; seq++ {
				if seq != missing {
					receiveOK(t, s, 7, uint32(seq), 0, 16, string(body[seq*size:(seq+1)*size]))
				}
			}
			receiveOK(t, s, 4, uint32(len(body)/size), 0, 0, "")
			if s.closed || s.graceDeadline != now.Add(500*time.Millisecond) {
				t.Fatal("close bypassed gap grace")
			}
			deadline := s.graceDeadline
			*now = deadline.Add(-time.Millisecond)
			outputOK(t, s)
			if s.closed || countType(p, 5) != 0 {
				t.Fatal("gap finalized before grace expired")
			}
			if recoverGap {
				receiveOK(t, s, 7, missing, 0, 16, string(body[missing*size:(missing+1)*size]))
			} else {
				*now = deadline
				outputOK(t, s)
			}
			got, e := io.ReadAll(s)
			if recoverGap {
				if e != nil || !bytes.Equal(got, body) {
					t.Fatalf("recovery truncated stream: %d bytes %v", len(got), e)
				}
			} else {
				if !errors.Is(e, io.ErrUnexpectedEOF) || !bytes.Equal(got, body[:missing*size]) {
					t.Fatalf("persistent gap reported success: %d bytes %v", len(got), e)
				}
			}
			if countType(p, 5) != 1 {
				t.Fatal("close response count", countType(p, 5))
			}
		})
	}
	t.Run("close retry cap cannot erase a backpressured receive gap", func(t *testing.T) {
		s, now, p := unitUDP(t)
		// A server protocol close preserves egress ownership of readable bytes.
		// Explicit client application Close instead releases that ownership.
		s.u.server = &Server{usage: map[string]*usage{"": {}}}
		for seq := 0; seq < 4096; seq++ {
			receiveOK(t, s, 6, uint32(seq), 0, 16, "x")
		}
		receiveOK(t, s, 4, 4097, 0, 0, "")
		s.Close()
		outputOK(t, s)
		for attempt := 1; attempt <= 3; attempt++ {
			*now = s.closeRequest.last.Add(s.rto(attempt))
			outputOK(t, s)
		}
		if s.closed || countType(p, 4) != 3 {
			t.Fatal("close retry cap erased receive gap")
		}
		if _, e := s.Read(make([]byte, 1)); e != nil {
			t.Fatal(e)
		}
		outputOK(t, s)
		got, e := io.ReadAll(s)
		if len(got) != 4095 || !errors.Is(e, io.ErrUnexpectedEOF) {
			t.Fatal(len(got), e)
		}
	})
	t.Run("close response cannot bypass simultaneous receive gap", func(t *testing.T) {
		s, now, _ := unitUDP(t)
		s.u.server = &Server{usage: map[string]*usage{"": {}}}
		s.Close()
		outputOK(t, s)
		receiveOK(t, s, 6, 0, 0, 16, "prefix")
		receiveOK(t, s, 4, 2, 0, 0, "")
		receiveOK(t, s, 5, 0, 0, 0, "")
		if s.closed {
			t.Fatal("local close response erased remote gap")
		}
		*now = s.graceDeadline
		outputOK(t, s)
		got, e := io.ReadAll(s)
		if string(got) != "prefix" || !errors.Is(e, io.ErrUnexpectedEOF) {
			t.Fatal(string(got), e)
		}
	})
}
func TestPolishUDPRetryExhaustionReachesReadersAndWriters(t *testing.T) {
	s, now, p := unitUDP(t)
	receiveOK(t, s, 7, 0, 0, 16, "readable-prefix")
	if _, e := s.Write([]byte("lost")); e != nil {
		t.Fatal(e)
	}
	outputOK(t, s)
	for countType(p, 6) < 20 {
		*now = s.out[0].last.Add(s.rto(s.out[0].attempts))
		s.lastRecv = *now
		outputOK(t, s)
	}
	*now = s.out[0].last.Add(s.rto(20))
	s.lastRecv = *now
	_, e := s.output()
	if !errors.Is(e, context.DeadlineExceeded) || !strings.Contains(e.Error(), "retries exhausted") {
		t.Fatal("missing explicit exhaustion error", e)
	}
	// This is the scheduler's error path, including its single best-effort close.
	s.abort(e)
	got, readErr := io.ReadAll(s)
	if string(got) != "readable-prefix" || !errors.Is(readErr, e) {
		t.Fatalf("reader lost terminal error/prefix: %q %v", got, readErr)
	}
	if _, writeErr := s.Write([]byte("later")); !errors.Is(writeErr, e) {
		t.Fatal("writer lost exhaustion cause", writeErr)
	}
	if countType(p, 6) != 20 || countType(p, 4) != 1 {
		t.Fatal("retry/abort attempt count")
	}
	if s.u.r.bytes.Load() != 0 || s.u.r.sessions.Load() != 0 {
		t.Fatal("exhaustion retained resources")
	}
}

type immediateClosePacket struct {
	*packetRecorder
	onClose func()
}

func (p *immediateClosePacket) WriteTo(b []byte, a net.Addr) (int, error) {
	n, e := p.packetRecorder.WriteTo(b, a)
	if e == nil && p.packets[len(p.packets)-1].segment.Meta.Type == 4 {
		p.onClose()
	}
	return n, e
}
func TestPolishUDPDroppedCloseResponseRetriesWithLiveSibling(t *testing.T) {
	a, now, pa := unitUDP(t)
	b, _, pb := unitUDP(t)
	b.u.server = &Server{usage: map[string]*usage{"": {}}}
	b.clock = a.clock
	b.u.clock = a.clock
	sibling := newSession(a.u, 77, a.peer, a.key, a.user)
	sibling.opened = true
	sibling.openSent = true
	sibling.established = true
	a.u.r.admit()
	a.u.r.track(sibling)
	a.u.sessions[a.u.sid(sibling.id, sibling.peer)] = sibling
	defer func() { sibling.finalize(nil); sibling.discard() }()
	a.Close()
	outputOK(t, a)
	first := pa.packets[0].segment
	if first.Meta.Type != 4 {
		t.Fatal("close request unexercised")
	}
	if e := b.receive(first); e != nil {
		t.Fatal(e)
	}
	if countType(pb, 5) != 1 || !b.closed || a.closed {
		t.Fatal("first close response drop unexercised")
	}
	// Drop the first response, retain a's request until the exact RTO.
	deadline := a.closeRequest.last.Add(a.rto(1))
	*now = deadline.Add(-time.Nanosecond)
	outputOK(t, a)
	if countType(pa, 4) != 1 {
		t.Fatal("close retried before RTO")
	}
	*now = deadline
	outputOK(t, a)
	if countType(pa, 4) != 2 || a.closed {
		t.Fatal("close request not retried")
	}
	retry := pa.packets[len(pa.packets)-1]
	if retry.segment.Meta.Seq != first.Meta.Seq || retry.nonce == pa.packets[0].nonce {
		t.Fatal("retry changed sequence/reused nonce")
	}
	if e := b.u.dispatch(retry.segment, b.peer, b.key, b.user); e != nil {
		t.Fatal(e)
	}
	if countType(pb, 5) != 2 {
		t.Fatal("removed session failed to respond to retry")
	}
	if e := a.receive(pb.packets[len(pb.packets)-1].segment); e != nil {
		t.Fatal(e)
	}
	if !a.closed || a.err != nil || countType(pa, 4) != 2 {
		t.Fatal("retry exchange did not complete")
	}
	if _, e := sibling.Write([]byte("live")); e != nil {
		t.Fatal(e)
	}
	outputOK(t, sibling)
	if sibling.closed || pa.packets[len(pa.packets)-1].segment.Meta.ID != 77 {
		t.Fatal("close disturbed sibling")
	}
}
func TestPolishUDPImmediateCloseResponse(t *testing.T) {
	s, _, p := unitUDP(t)
	s.u.pc = &immediateClosePacket{p, func() { receiveOK(t, s, 5, 0, 0, 0, "") }}
	s.Close()
	outputOK(t, s)
	if !s.closed || countType(p, 4) != 1 {
		t.Fatal("response arriving inside WriteTo was ignored")
	}
}
