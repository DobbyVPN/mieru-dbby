package mierudbby

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math"
	"net"
	"testing"
	"time"

	mc "github.com/DobbyVPN/mieru-dbby/cipher"
	"github.com/DobbyVPN/mieru-dbby/internal/wire"
	"github.com/DobbyVPN/mieru-dbby/trafficpattern"
)

type recordedPacket struct {
	segment wire.Segment
	nonce   mc.Nonce
	raw     []byte
}
type packetRecorder struct {
	packets []recordedPacket
	key     mc.Key
}

func (p *packetRecorder) ReadFrom([]byte) (int, net.Addr, error) { return 0, nil, net.ErrClosed }
func (p *packetRecorder) WriteTo(b []byte, _ net.Addr) (int, error) {
	a, _ := mc.New(p.key[:])
	s, e := wire.OpenDatagram(a, b, false)
	if e != nil {
		return 0, e
	}
	var n mc.Nonce
	copy(n[:], b[:24])
	p.packets = append(p.packets, recordedPacket{s, n, append([]byte(nil), b...)})
	return len(b), nil
}
func (*packetRecorder) Close() error { return nil }
func (*packetRecorder) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1234}
}
func (*packetRecorder) SetDeadline(time.Time) error      { return nil }
func (*packetRecorder) SetReadDeadline(time.Time) error  { return nil }
func (*packetRecorder) SetWriteDeadline(time.Time) error { return nil }
func unitUDP(t *testing.T) (*session, *time.Time, *packetRecorder) {
	t.Helper()
	now := time.Unix(1700000040, 0)
	r := newResources(Limits{MaxSessions: 8, ReplayCapacity: ptr(0)}, false)
	u := makeUnderlay(context.Background(), r, trafficpattern.Pattern{}, 1400, 4<<20, false)
	u.udp = true
	pc := &packetRecorder{}
	u.pc = pc
	u.peer = pc.LocalAddr()
	u.clock = func() time.Time { return now }
	s := newSession(u, 1, u.peer, mc.Key{}, User{})
	s.clock = u.clock
	s.lastRecv = now
	s.heartbeat = now.Add(5 * time.Second)
	s.opened = true
	s.established = true
	s.openSent = true
	r.admit()
	r.track(s)
	u.sessions[u.sid(s.id, s.peer)] = s
	t.Cleanup(func() {
		u.cancel()
		s.abort(ErrClosed)
		s.discard()
		if r.bytes.Load() != 0 || r.sessions.Load() != 0 {
			t.Errorf("retained unit resources: %d / %d", r.bytes.Load(), r.sessions.Load())
		}
	})
	return s, &now, pc
}
func outputOK(t *testing.T, s *session) time.Time {
	t.Helper()
	next, e := s.output()
	if e != nil {
		t.Fatal(e)
	}
	return next
}
func receiveOK(t *testing.T, s *session, typ byte, seq, ack uint32, window uint16, body string) {
	t.Helper()
	if e := s.receive(wire.Segment{Meta: wire.Metadata{Type: typ, ID: s.id, Seq: seq, Ack: ack, Window: window}, Body: []byte(body)}); e != nil {
		t.Fatal(e)
	}
}
func countType(p *packetRecorder, typ byte) int {
	n := 0
	for _, v := range p.packets {
		if v.segment.Meta.Type == typ {
			n++
		}
	}
	return n
}

func TestDeltaRTOSchedulingAndFastRetry(t *testing.T) {
	t.Run("RTO", func(t *testing.T) {
		s, _, _ := unitUDP(t)
		for k, want := range []time.Duration{2 * time.Second, 3 * time.Second, 4500 * time.Millisecond, 5 * time.Second, 5 * time.Second} {
			if got := s.rto(k + 1); got != want {
				t.Fatalf("attempt %d = %s", k+1, got)
			}
		}
		s.sample(100 * time.Millisecond)
		if s.srtt != 100000 || s.rttvar != 50000 || s.rto(1) != 301*time.Millisecond || s.rto(2) != 451500*time.Microsecond || s.rto(3) != 677250*time.Microsecond {
			t.Fatal("first measurement", s.srtt, s.rttvar, s.rto(1))
		}
		s.sample(140 * time.Millisecond)
		if s.srtt != 105000 || s.rttvar != 47500 || s.rto(1) != 296*time.Millisecond {
			t.Fatal("EWMA", s.srtt, s.rttvar, s.rto(1))
		}
	})
	t.Run("first deadline and stale timer replacement", func(t *testing.T) {
		s, now, _ := unitUDP(t)
		s.Write([]byte("a"))
		if next := outputOK(t, s); next != now.Add(2*time.Second) {
			t.Fatal("first deadline", next.Sub(*now))
		}
		*now = now.Add(100 * time.Millisecond)
		receiveOK(t, s, 9, 0, 1, 16, "")
		s.Write([]byte("b"))
		if next := outputOK(t, s); next != now.Add(301*time.Millisecond) {
			t.Fatal("empty buffer retained stale deadline", next.Sub(*now))
		}
	})
	t.Run("immediate fast retransmission once", func(t *testing.T) {
		s, now, p := unitUDP(t)
		s.Write([]byte("a"))
		outputOK(t, s)
		select {
		case <-s.wake:
		default:
		}
		for i := 0; i < 3; i++ {
			receiveOK(t, s, 9, 0, 0, 16, "")
		}
		select {
		case <-s.wake:
		default:
			t.Fatal("fast retry did not wake output")
		}
		if next := outputOK(t, s); countType(p, 6) != 2 || s.out[0].attempts != 2 || next != now.Add(3*time.Second) {
			t.Fatal("retry still gated on timer")
		}
		for i := 0; i < 6; i++ {
			receiveOK(t, s, 9, 0, 0, 16, "")
		}
		outputOK(t, s)
		if countType(p, 6) != 2 {
			t.Fatal("repeated fast retransmission")
		}
		*now = now.Add(140 * time.Millisecond)
		s.sample(100 * time.Millisecond)
		receiveOK(t, s, 7, 0, 1, 16, "reverse")
		if s.rto(1) != 301*time.Millisecond {
			t.Fatal("retransmitted reverse-data ACK sampled")
		}
	})
	t.Run("earliest updated deadline", func(t *testing.T) {
		s, now, _ := unitUDP(t)
		s.Write([]byte("a"))
		outputOK(t, s)
		*now = now.Add(50 * time.Millisecond)
		s.Write([]byte("b"))
		outputOK(t, s)
		*now = now.Add(50 * time.Millisecond)
		receiveOK(t, s, 9, 0, 1, 16, "")
		if next := outputOK(t, s); next != s.out[1].last.Add(301*time.Millisecond) {
			t.Fatal("updated RTO deadline", next)
		}
	})
	t.Run("retry limit observed", func(t *testing.T) {
		s, now, p := unitUDP(t)
		s.Write([]byte("never acknowledged"))
		outputOK(t, s)
		for countType(p, 6) < 20 {
			*now = s.out[0].last.Add(s.rto(s.out[0].attempts))
			s.lastRecv = *now
			outputOK(t, s)
		}
		*now = s.out[0].last.Add(s.rto(20))
		s.lastRecv = *now
		if _, e := s.output(); !errors.Is(e, context.DeadlineExceeded) {
			t.Fatal("retry limit", e)
		}
		if countType(p, 6) != 20 {
			t.Fatal("ordinary send count", countType(p, 6))
		}
		t.Logf("observed %d ordinary transmissions before exhaustion", countType(p, 6))
	})
}

func TestDeltaCloseDrainAndRetries(t *testing.T) {
	s, now, p := unitUDP(t)
	s.Write([]byte("tail"))
	s.Close()
	reserved := s.closeRequest.m.Seq
	if _, e := s.Write([]byte("late")); !errors.Is(e, ErrClosed) {
		t.Fatal("write accepted after close")
	}
	outputOK(t, s)
	if countType(p, 4) != 0 {
		t.Fatal("close overtook unacknowledged data")
	}
	// A data retry is independent of the window and refreshes the ACK bound.
	s.peerWindow = 0
	s.recv = 7
	*now = now.Add(2 * time.Second)
	outputOK(t, s)
	if countType(p, 6) != 2 || p.packets[len(p.packets)-1].segment.Meta.Ack != 7 {
		t.Fatal("retry constrained by zero window or stale ACK")
	}
	receiveOK(t, s, 9, 0, 1, 0, "")
	outputOK(t, s)
	if countType(p, 4) != 1 || s.out[reserved] == nil {
		t.Fatal("zero window blocked close")
	}
	receiveOK(t, s, 9, 0, s.send, 0, "")
	if s.out[reserved] == nil || s.closed {
		t.Fatal("cumulative ACK retired close")
	}
	for attempt := 2; attempt <= 3; attempt++ {
		*now = s.closeRequest.last.Add(s.rto(s.closeRequest.attempts))
		outputOK(t, s)
		if s.closed || countType(p, 4) != attempt {
			t.Fatal("close finalized before last timeout")
		}
	}
	seen := map[mc.Nonce]bool{}
	var timestamp uint32
	for _, v := range p.packets {
		if v.segment.Meta.Type == 4 {
			if v.segment.Meta.Seq != reserved || seen[v.nonce] {
				t.Fatal("retry sequence or nonce")
			}
			seen[v.nonce] = true
			timestamp = v.segment.Meta.Timestamp
		}
	}
	if timestamp != uint32(now.Unix()/60) {
		t.Fatal("timestamp not refreshed")
	}
	*now = s.closeRequest.last.Add(s.rto(3))
	outputOK(t, s)
	if !s.closed || countType(p, 4) != 3 {
		t.Fatal("close retry cap")
	}
}

func TestDeltaCloseStallsAndOpening(t *testing.T) {
	t.Run("zero window recovery", func(t *testing.T) {
		s, now, p := unitUDP(t)
		s.peerWindow = 0
		s.Write([]byte("tail"))
		s.Close()
		outputOK(t, s)
		*now = now.Add(2900 * time.Millisecond)
		receiveOK(t, s, 9, 0, 0, 16, "")
		outputOK(t, s)
		if s.drainProgress != *now || countType(p, 6) != 1 {
			t.Fatal("window recovery did not reset progress")
		}
		receiveOK(t, s, 9, 0, 1, 0, "")
		outputOK(t, s)
		receiveOK(t, s, 5, 0, 0, 0, "")
		if !s.closed {
			t.Fatal("close response ignored")
		}
	})
	t.Run("zero window stall", func(t *testing.T) {
		s, now, p := unitUDP(t)
		s.peerWindow = 0
		s.Write([]byte("tail"))
		s.Close()
		outputOK(t, s)
		*now = now.Add(2 * time.Second)
		receiveOK(t, s, 9, 0, 0, 0, "")
		*now = now.Add(time.Second)
		if _, e := s.output(); !errors.Is(e, context.DeadlineExceeded) {
			t.Fatal(e)
		}
		s.abort(context.DeadlineExceeded)
		if countType(p, 4) != 1 || p.packets[0].segment.Meta.Seq != s.closeRequest.m.Seq {
			t.Fatal("abort close reservation")
		}
	})
	t.Run("ordinary drain stall", func(t *testing.T) {
		s, now, p := unitUDP(t)
		s.Write([]byte("tail"))
		s.Close()
		outputOK(t, s)
		for _, elapsed := range []time.Duration{2 * time.Second, 3 * time.Second} {
			*now = now.Add(elapsed)
			outputOK(t, s)
		}
		*now = now.Add(4500 * time.Millisecond)
		if _, e := s.output(); !errors.Is(e, context.DeadlineExceeded) {
			t.Fatal(e)
		}
		s.abort(context.DeadlineExceeded)
		if countType(p, 6) != 3 || countType(p, 4) != 1 {
			t.Fatal("stall thresholds")
		}
	})
	t.Run("before first write", func(t *testing.T) {
		s, _, p := unitUDP(t)
		s.opened = false
		s.openSent = false
		s.established = false
		s.Close()
		if !s.closed || len(p.packets) != 0 {
			t.Fatal("unopened client emitted close")
		}
	})
	t.Run("lost opening and no opening heartbeat", func(t *testing.T) {
		s, now, p := unitUDP(t)
		s.opened = false
		s.openSent = false
		s.established = false
		s.Write(bytes.Repeat([]byte{1}, 2000))
		s.Close()
		for i := 0; i < 3; i++ {
			outputOK(t, s)
			*now = now.Add(s.rto(i + 1))
		}
		if countType(p, 2) != 3 || countType(p, 6) != 0 || countType(p, 8) != 0 || countType(p, 4) != 0 {
			t.Fatal("opening gate")
		}
		if _, e := s.output(); e == nil {
			t.Fatal("opening drain did not abort")
		}
		s.abort(context.DeadlineExceeded)
		if countType(p, 4) != 1 {
			t.Fatal("missing abortive close after open")
		}
	})
}

func TestDeltaRemoteCloseGrace(t *testing.T) {
	for _, recoverGap := range []bool{false, true} {
		name := "truncated"
		if recoverGap {
			name = "recovered"
		}
		t.Run(name, func(t *testing.T) {
			s, now, p := unitUDP(t)
			receiveOK(t, s, 7, 0, 0, 16, "prefix")
			receiveOK(t, s, 7, 2, 0, 16, "tail")
			receiveOK(t, s, 4, 2, 0, 0, "")
			deadline := s.graceDeadline
			if s.closeTarget != 3 || deadline != now.Add(500*time.Millisecond) {
				t.Fatal("close target or grace", s.closeTarget)
			}
			*now = now.Add(400 * time.Millisecond)
			receiveOK(t, s, 4, 2, 0, 0, "")
			receiveOK(t, s, 7, 2, 0, 16, "duplicate")
			if s.graceDeadline != deadline {
				t.Fatal("duplicates renewed grace")
			}
			want := "prefix"
			if recoverGap {
				receiveOK(t, s, 7, 1, 0, 16, "middle")
				want += "middletail"
			} else {
				*now = deadline
				outputOK(t, s)
			}
			got, e := io.ReadAll(s)
			if string(got) != want || recoverGap && e != nil || !recoverGap && !errors.Is(e, io.ErrUnexpectedEOF) {
				t.Fatalf("%q %v", got, e)
			}
			if countType(p, 5) != 1 {
				t.Fatal("missing close response")
			}
			receiveOK(t, s, 7, 1, 0, 16, "late")
			if !s.closed {
				t.Fatal("late packet reopened stream")
			}
		})
	}
	t.Run("contiguous progress renews and target grows", func(t *testing.T) {
		s, now, _ := unitUDP(t)
		receiveOK(t, s, 4, 4, 0, 0, "")
		*now = now.Add(400 * time.Millisecond)
		receiveOK(t, s, 7, 0, 0, 16, "a")
		if s.graceDeadline != now.Add(500*time.Millisecond) {
			t.Fatal("contiguous progress did not renew")
		}
		receiveOK(t, s, 7, 8, 0, 16, "future")
		if s.closeTarget != 9 {
			t.Fatal("new data did not grow target")
		}
		receiveOK(t, s, 4, math.MaxUint32, 0, 0, "")
		if s.closeTarget != math.MaxUint32 {
			t.Fatal("target overflow")
		}
	})
	t.Run("backpressure beyond grace", func(t *testing.T) {
		s, now, _ := unitUDP(t)
		for i := 0; i < 4096; i++ {
			receiveOK(t, s, 7, uint32(i), 0, 16, "x")
		}
		receiveOK(t, s, 4, 4097, 0, 0, "")
		*now = now.Add(2 * time.Second)
		next := outputOK(t, s)
		if s.closed || !next.After(*now) {
			t.Fatal("full delivery queue expired or spun")
		}
		b := make([]byte, 1)
		s.Read(b)
		receiveOK(t, s, 7, 4096, 0, 16, "y")
		got, e := io.ReadAll(s)
		if e != nil || len(got) != 4096 || got[len(got)-1] != 'y' {
			t.Fatal("backpressure lost readable data", len(got), e)
		}
	})
	t.Run("RTT grace clamps", func(t *testing.T) {
		s, _, _ := unitUDP(t)
		s.sample(time.Millisecond)
		if s.gapGrace() != 100*time.Millisecond {
			t.Fatal(s.gapGrace())
		}
		s.srtt = 1000000
		if s.gapGrace() != time.Second {
			t.Fatal(s.gapGrace())
		}
	})
	t.Run("quota immediate and premature response ignored", func(t *testing.T) {
		s, _, _ := unitUDP(t)
		receiveOK(t, s, 5, 0, 0, 0, "")
		if s.closed {
			t.Fatal("premature response closed UDP")
		}
		receiveOK(t, s, 7, 0, 0, 16, "prefix")
		s.receive(wire.Segment{Meta: wire.Metadata{Type: 4, ID: s.id, Seq: 10, Status: 1}})
		b, e := io.ReadAll(s)
		if string(b) != "prefix" || !errors.Is(e, ErrCapacity) {
			t.Fatal(string(b), e)
		}
	})
}

func TestDeltaOrphanCloseAndBacklog(t *testing.T) {
	s, _, p := unitUDP(t)
	u := s.u
	s.finalize(nil)
	if e := u.dispatch(wire.Segment{Meta: wire.Metadata{Type: 4, ID: s.id, Seq: 12}}, s.peer, s.key, s.user); e != nil {
		t.Fatal(e)
	}
	m := p.packets[0].segment.Meta
	if m.Type != 5 || m.ID != s.id || m.Seq != 0 || m.Status != 0 || len(p.packets[0].segment.Body) != 0 {
		t.Fatal("orphan close reply", m)
	}
	u.dispatch(wire.Segment{Meta: wire.Metadata{Type: 5, ID: 77}}, s.peer, s.key, s.user)
	if len(p.packets) != 1 {
		t.Fatal("unknown close response not ignored")
	}
	u.dispatch(wire.Segment{Meta: wire.Metadata{Type: 9, ID: 77, Ack: 42}}, s.peer, s.key, s.user)
	if p.packets[1].segment.Meta.Type != 4 || p.packets[1].segment.Meta.Seq != 42 {
		t.Fatal("unknown ACK behavior")
	}
	// Exercise full admission without starting a proxy or creating an orphan.
	u.server = &Server{cfg: ServerConfig{Limits: Limits{AcceptBacklog: 1}}, usage: map[string]*usage{}}
	hash, _ := mc.Credential(s.user.Name, s.user.Password, s.user.HashedPassword)
	u.server.registry = &registry{users: []accountUser{{s.user, hash}}}
	u.admission = make(chan struct{}, 1)
	u.admission <- struct{}{}
	u.dispatch(wire.Segment{Meta: wire.Metadata{Type: 2, ID: 88}}, s.peer, s.key, s.user)
	if len(u.sessions) != 0 || len(p.packets) != 2 || u.r.sessions.Load() != 0 {
		t.Fatal("full backlog registered or acknowledged an orphan")
	}
}

func TestDeltaHeartbeatAndACKDeadlines(t *testing.T) {
	for i := 0; i < 1000; i++ {
		d := heartbeatDelay()
		if d < 4*time.Second || d > 6*time.Second || d%time.Millisecond != 0 {
			t.Fatal(d)
		}
	}
	s, now, p := unitUDP(t)
	receiveOK(t, s, 7, 0, 0, 0, "a")
	deadline := s.ackDue
	*now = now.Add(500 * time.Microsecond)
	receiveOK(t, s, 7, 0, 0, 0, "a")
	if s.ackDue != deadline {
		t.Fatal("ACK coalescing postponed")
	}
	*now = deadline
	outputOK(t, s)
	if countType(p, 8) != 1 || s.heartbeat.Sub(*now) < 4*time.Second || s.heartbeat.Sub(*now) > 6*time.Second {
		t.Fatal("ACK ignored window or jitter")
	}
	*now = s.heartbeat
	next := outputOK(t, s)
	if countType(p, 8) != 2 || !next.After(*now) {
		t.Fatal("heartbeat missing or timer spinning")
	}
	s.established = false
	s.heartbeat = now.Add(-time.Second)
	if next := outputOK(t, s); !next.After(*now) {
		t.Fatal("opening timer spinning on heartbeat")
	}
}

func TestDeltaCloseUnblocksWriterWithoutSequenceHole(t *testing.T) {
	s, _, _ := unitUDP(t)
	s.peerWindow = 0
	done := make(chan error, 1)
	go func() { _, e := s.Write(make([]byte, 2<<20)); done <- e }()
	deadline := time.NewTimer(time.Second)
	defer deadline.Stop()
	for {
		s.mu.Lock()
		full := len(s.pending) == 1024
		ch := s.changed
		s.mu.Unlock()
		if full {
			break
		}
		select {
		case <-ch:
		case <-deadline.C:
			t.Fatal("pending backpressure UNEXERCISED")
		}
	}
	s.Close()
	select {
	case e := <-done:
		if !errors.Is(e, ErrClosed) {
			t.Fatal(e)
		}
	case <-deadline.C:
		t.Fatal("Close did not unblock writer")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.pending) > 1024 || s.closeRequest.m.Seq != s.pending[len(s.pending)-1].m.Seq+1 {
		t.Fatal("closing a blocked writer created a sequence hole or exceeded queue cap")
	}
}

func TestDeltaApplicationCloseDiscardsReadableBytes(t *testing.T) {
	s, _, _ := unitUDP(t)
	receiveOK(t, s, 7, 0, 0, 16, "readable")
	s.Close()
	b := make([]byte, 8)
	if s.inBytes != 0 || s.u.r.bytes.Load() != 0 {
		t.Fatal("explicit application close retained inbound bytes")
	}
	if _, e := s.Read(b); !errors.Is(e, ErrClosed) {
		t.Fatal("local I/O not released", e)
	}
	s.finalize(nil)
	if _, e := s.Read(b); !errors.Is(e, io.EOF) {
		t.Fatal(e)
	}
}
