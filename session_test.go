package mierudbby

import (
	"bytes"
	"context"
	"errors"
	mc "github.com/DobbyVPN/mieru-dbby/cipher"
	"github.com/DobbyVPN/mieru-dbby/internal/socks"
	"github.com/DobbyVPN/mieru-dbby/internal/wire"
	"github.com/DobbyVPN/mieru-dbby/trafficpattern"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestUDPFullSendBuffersAllowBidirectionalDelivery(t *testing.T) {
	a, nowA, pa := unitUDP(t)
	b, nowB, pb := unitUDP(t)
	b.u.server = &Server{r: b.u.r}
	a.u.recvLimit, b.u.recvLimit = 32768, 32768
	const size = 8 * 1312 // Each direction retains 31,488 charged outgoing bytes.
	upload, download := bytes.Repeat([]byte("u"), size), bytes.Repeat([]byte("d"), size)
	for i, s := range []*session{a, b} {
		data := upload
		if i == 1 {
			data = download
		}
		if n, err := s.Write(data); err != nil || n != size {
			t.Fatal(n, err)
		}
		outputOK(t, s)
	}
	// Both sends are outstanding before either peer receives its first fragment.
	for _, exchange := range []struct {
		dst     *session
		packets []recordedPacket
	}{{b, pa.packets}, {a, pb.packets}} {
		for _, p := range exchange.packets {
			if err := exchange.dst.receive(p.segment); err != nil {
				t.Fatal(err)
			}
		}
	}
	// The resulting real wire ACKs must release both outstanding send buffers.
	oldA, oldB := len(pa.packets), len(pb.packets)
	*nowA = nowA.Add(2 * time.Millisecond)
	*nowB = nowB.Add(2 * time.Millisecond)
	outputOK(t, a)
	outputOK(t, b)
	for i, s := range []*session{a, b} {
		want := download
		if i == 1 {
			want = upload
		}
		s.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		got := make([]byte, size)
		if _, err := io.ReadFull(s, got); err != nil || !bytes.Equal(got, want) {
			t.Fatal("bidirectional delivery stalled/corrupted", i, err)
		}
	}
	for _, p := range pa.packets[oldA:] {
		if err := b.receive(p.segment); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range pb.packets[oldB:] {
		if err := a.receive(p.segment); err != nil {
			t.Fatal(err)
		}
	}
	for _, packets := range [][]recordedPacket{pa.packets[oldA:], pb.packets[oldB:]} {
		for _, p := range packets {
			if p.segment.Meta.Window == 0 {
				t.Fatal("send-buffer pressure suppressed the receive window")
			}
		}
	}
	if a.u.r.bytes.Load() != 0 || b.u.r.bytes.Load() != 0 {
		t.Fatal("ACK did not release outgoing reservations")
	}
}

func TestUDPLargerPeerMTUCanFillReceiveGap(t *testing.T) {
	s, _, _ := unitUDP(t)
	s.u.mtu, s.u.recvLimit = 1280, 32768
	fragment := func(seq uint32, size int) wire.Segment {
		return wire.Segment{Meta: wire.Metadata{Type: 7, ID: s.id, Seq: seq}, Body: bytes.Repeat([]byte{byte(seq)}, size)}
	}
	// 31,504 bytes used to fit speculative storage based on the receiver MTU,
	// leaving too little room for the sender's 1,412-byte missing fragment.
	for seq := uint32(1); seq <= 22; seq++ {
		if err := s.receive(fragment(seq, 1412)); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.receive(fragment(23, 440)); err != nil {
		t.Fatal(err)
	}
	for retry := 0; retry < 20; retry++ {
		if err := s.receive(fragment(0, 1412)); err != nil {
			t.Fatal(err)
		}
	}
	s.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	got := make([]byte, 1412)
	if _, err := io.ReadFull(s, got); err != nil || !bytes.Equal(got, fragment(0, 1412).Body) {
		t.Fatal("larger peer fragment starved", err)
	}
}

func TestUDPAggregateReorderSaturationPreservesEveryGap(t *testing.T) {
	for _, sendPressure := range []bool{false, true} {
		t.Run(itoa(boolInt(sendPressure)), func(t *testing.T) {
			first, _, _ := unitUDP(t)
			r, u := first.u.r, first.u
			r.maxSessions = 33
			sessions := []*session{first}
			for id := uint32(2); id <= 33; id++ {
				s := newSession(u, id, first.peer, first.key, first.user)
				if !r.admit() {
					t.Fatal("session admission")
				}
				r.track(s)
				u.sessions[u.sid(id, s.peer)] = s
				sessions = append(sessions, s)
			}
			t.Cleanup(func() {
				for _, s := range sessions[1:] {
					s.finalize(nil)
					s.discard()
				}
			})
			body := bytes.Repeat([]byte{0x71}, 1024)
			for _, s := range sessions {
				if sendPressure {
					// Fill the independent outgoing pool as well as future input.
					// A bounded wait is expected once outgoing capacity fills.
					s.SetWriteDeadline(time.Now().Add(20 * time.Millisecond))
					for n := 0; n < 532; n++ {
						if err := s.queue(6, 0, bytes.Repeat([]byte{0x73}, 1312)); err != nil {
							if !errors.Is(err, os.ErrDeadlineExceeded) {
								t.Fatal(err)
							}
							break
						}
					}
				}
				for seq := uint32(1); seq < 4096; seq++ {
					if err := s.receive(wire.Segment{Meta: wire.Metadata{Type: 7, ID: s.id, Seq: seq}, Body: body}); err != nil {
						t.Fatal(err)
					}
				}
			}
			// Exercise the default 128 MiB aggregate budget, not a scaled-down stand-in.
			if r.bytes.Load() < (32<<20)-1412 {
				t.Fatal("probe did not saturate speculative capacity", r.bytes.Load())
			}
			for _, s := range sessions {
				gap := bytes.Repeat([]byte{byte(s.id)}, 1412)
				if err := s.receive(wire.Segment{Meta: wire.Metadata{Type: 7, ID: s.id}, Body: gap}); err != nil {
					t.Fatal(err)
				}
				s.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
				got := make([]byte, len(gap))
				if _, err := io.ReadFull(s, got); err != nil || !bytes.Equal(got, gap) {
					t.Fatalf("session %d gap starved: %v", s.id, err)
				}
			}
		})
	}
}

func TestTCPBacklogAllowsPayloadlessOpensBeforeRequests(t *testing.T) {
	dialed := make(chan string, 2)
	server := hardeningServer(t, ServerConfig{ListenAddress: "127.0.0.1", Ports: []PortSpec{{Port: 8964, Network: "tcp"}}, Limits: Limits{AcceptBacklog: 1}, Transport: Transport{
		StreamListen: func(ctx context.Context, n, a string) (net.Listener, error) {
			return (&net.ListenConfig{}).Listen(ctx, n, "127.0.0.1:0")
		},
		EgressDialer: func(ctx context.Context, n, a string) (net.Conn, error) {
			dialed <- a
			return nil, errors.New("test dial")
		},
	}})
	conn, err := net.Dial("tcp", server.Listeners()[0].Address)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	go io.Copy(io.Discard, conn)
	hash, _ := mc.Credential("alice", "test-only", "")
	key := mc.Derive(hash, mc.Slot(time.Now()))
	aead, _ := mc.New(key[:])
	stream := wire.Stream{AEAD: aead}
	request, _ := socks.Request(1, Addr{Host: "192.0.2.1", Port: 80})
	conn.SetWriteDeadline(time.Now().Add(time.Second))
	for _, m := range []wire.Metadata{{Type: 2, ID: 1}, {Type: 2, ID: 2}, {Type: 6, ID: 1, Seq: 1}, {Type: 6, ID: 2, Seq: 1}} {
		var body []byte
		if m.Type == 6 {
			body = request
		}
		m.Length = uint16(len(body))
		m.Timestamp = uint32(time.Now().Unix() / 60)
		frame, err := stream.Encode(m, body, nil, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		if err = wire.WriteFull(conn, frame); err != nil {
			t.Fatal("TCP reader stalled before SOCKS requests", err)
		}
	}
	for i := 0; i < 2; i++ {
		select {
		case got := <-dialed:
			if got != "192.0.2.1:80" {
				t.Fatal(got)
			}
		case <-time.After(time.Second):
			t.Fatal("payloadless OPEN starved request/egress", i)
		}
	}
}

func TestInterruptDiscardsFinalizedAndClosingReceiveTail(t *testing.T) {
	for _, state := range []string{"finalized", "closing"} {
		t.Run(state, func(t *testing.T) {
			s, _, _ := unitUDP(t)
			receiveOK(t, s, 7, 0, 0, 16, "unread")
			if state == "finalized" {
				s.finalize(nil)
			} else {
				s.mu.Lock()
				s.closing = true
				s.mu.Unlock()
			}
			s.interrupt(context.Canceled)
			if s.u.r.bytes.Load() != 0 {
				t.Fatal("canceled operation retained unread payload")
			}
			wantErr := context.Canceled
			if state == "closing" {
				wantErr = ErrClosed
				if s.closed || s.u.r.sessions.Load() != 1 {
					t.Fatal("interruption took over graceful close")
				}
			}
			if n, err := s.Read(make([]byte, 6)); n != 0 || !errors.Is(err, wantErr) {
				t.Fatal("interrupted tail remained readable", n, err)
			}
			s.finalize(nil)
			if s.u.r.sessions.Load() != 0 {
				t.Fatal("finalization retained session capacity")
			}
		})
	}
}

func TestPacketErrFrameDiscardsFollowingPacketAfterRemoteClose(t *testing.T) {
	badUDP, _ := socks.Frame([]byte{0})
	for name, bad := range map[string][]byte{"marker": {1, 0, 0}, "UDP-body": badUDP} {
		t.Run(name, func(t *testing.T) {
			s, _, _ := unitUDP(t)
			payload, _ := socks.UDP(Addr{Host: "192.0.2.1", Port: 53}, []byte("following packet"))
			valid, _ := socks.Frame(payload)
			receiveOK(t, s, 7, 0, 0, 16, string(append(append([]byte(nil), bad...), valid...)))
			s.finalize(nil) // Remote completion preserves unread bytes until interruption.
			p := &packetStream{Conn: &proxyConn{session: s, ctx: context.Background(), finished: true}}
			if _, _, err := p.ReadFrom(make([]byte, 64)); !errors.Is(err, socks.ErrFrame) {
				t.Fatal(err)
			}
			if n, _, err := p.ReadFrom(make([]byte, 64)); n != 0 || !errors.Is(err, socks.ErrFrame) {
				t.Fatal("packet readable after terminal ErrFrame", n, err)
			}
			if s.u.r.bytes.Load() != 0 || s.u.r.sessions.Load() != 0 {
				t.Fatal("framing failure retained ownership")
			}
		})
	}
}

func TestCanceledDialDoesNotWaitForSiblingTCPWrite(t *testing.T) {
	s, sibling, peer, writing := contendedTCP(t)
	c, err := NewClient(ClientConfig{Username: "alice", Password: "test-only", Servers: []Endpoint{{Host: "192.0.2.1", Ports: []PortSpec{{Port: 8964, Network: "tcp"}}}}, Limits: Limits{MaxUnderlays: 1, HandshakeTimeout: time.Second}})
	if err != nil {
		t.Fatal(err)
	}
	c.r = s.u.r
	c.underlays = []*underlay{s.u}
	defer c.Close()
	siblingDone := make(chan error, 1)
	go func() { _, err := sibling.Write([]byte("sibling")); siblingDone <- err }()
	<-writing
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := c.Dial(ctx, "tcp", "192.0.2.2:80"); done <- err }()
	hardeningWait(t, func() bool { return c.r.sessions.Load() == 3 })
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(200 * time.Millisecond):
		t.Fatal("canceled Dial waited for sibling frame")
	}
	if s.u.ctx.Err() != nil {
		t.Fatal("cancellation killed sibling")
	}
	aead, _ := mc.New(s.key[:])
	stream := wire.Stream{AEAD: aead}
	peer.SetReadDeadline(time.Now().Add(time.Second))
	seg, err := stream.Read(peer, nil)
	if err != nil || seg.Meta.ID != sibling.id || string(seg.Body) != "sibling" {
		t.Fatal(seg, err)
	}
	if err := <-siblingDone; err != nil {
		t.Fatal(err)
	}
	if c.r.sessions.Load() != 2 {
		t.Fatal("canceled Dial leaked capacity", c.r.sessions.Load())
	}
}

func TestInterruptedInflightTCPOpenEndsWithClose(t *testing.T) {
	s, _, peer, writing := contendedTCP(t)
	s.opened, s.openSent, s.established = false, false, false
	request, _ := socks.Request(1, Addr{Host: "192.0.2.1", Port: 80})
	p := &proxyConn{session: s, ctx: context.Background(), pending: request, timeout: time.Second}
	written := make(chan error, 1)
	go func() { _, err := p.Write(nil); written <- err }()
	<-writing
	s.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	if _, err := p.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal(err)
	}
	aead, _ := mc.New(s.key[:])
	stream := wire.Stream{AEAD: aead}
	peer.SetReadDeadline(time.Now().Add(time.Second))
	for _, typ := range []byte{2, 4} {
		seg, err := stream.Read(peer, nil)
		if err != nil || seg.Meta.ID != s.id || seg.Meta.Type != typ {
			t.Fatal("missing terminal control after in-flight OPEN", seg, err)
		}
	}
	<-written
	if s.u.ctx.Err() != nil {
		t.Fatal("interrupted OPEN killed shared transport")
	}
}

func TestFinalizedSessionCannotEmitLateOpen(t *testing.T) {
	s, _, p := unitUDP(t)
	s.finalize(nil)
	if err := s.u.send(s, wire.Metadata{Type: 2, ID: s.id}, nil); !errors.Is(err, ErrClosed) {
		t.Fatal("late OPEN accepted", err)
	}
	if len(p.packets) != 0 {
		t.Fatal("finalized session emitted OPEN")
	}
}

type blockedRetirementConn struct {
	net.Conn
	entered, release chan struct{}
	once             sync.Once
}

func (c *blockedRetirementConn) Close() error {
	c.once.Do(func() { close(c.entered); <-c.release })
	return c.Conn.Close()
}
func TestRetiringUnderlayCountsUntilSocketCloseCompletes(t *testing.T) {
	for _, udp := range []bool{false, true} {
		t.Run(itoa(boolInt(udp)), func(t *testing.T) {
			dialed := make(chan struct{}, 2)
			c, err := NewClient(ClientConfig{Username: "alice", Password: "test-only", Servers: []Endpoint{{Host: "192.0.2.1", Ports: []PortSpec{{Port: 8964, Network: "tcp"}}}}, Limits: Limits{MaxUnderlays: 1}, Transport: Transport{Dialer: func(context.Context, string, string) (net.Conn, error) {
				dialed <- struct{}{}
				return nil, errors.New("test dial")
			}}})
			if err != nil {
				t.Fatal(err)
			}
			a, b := net.Pipe()
			defer b.Close()
			socket := &blockedRetirementConn{Conn: a, entered: make(chan struct{}), release: make(chan struct{})}
			var once sync.Once
			unblock := func() { once.Do(func() { close(socket.release) }) }
			defer unblock()
			defer func() { unblock(); c.Close() }()
			u := makeUnderlay(context.Background(), c.r, trafficpattern.Pattern{}, 1400, 4<<20, false)
			if udp {
				u.udp = true
				u.pc = &connectedPacket{socket}
			} else {
				u.conn = socket
			}
			u.sentBytes.Store(4 << 30)
			c.underlays = []*underlay{u}
			first := make(chan error, 1)
			go func() { _, err := c.newSession(context.Background()); first <- err }()
			<-socket.entered
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			second := make(chan error, 1)
			go func() { _, err := c.newSession(ctx); second <- err }()
			select {
			case <-dialed:
				t.Fatal("replacement dial exceeded MaxUnderlays while Close blocked")
			case <-time.After(50 * time.Millisecond):
			}
			cancel()
			if err := <-second; !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
			unblock()
			if err := <-first; err == nil {
				t.Fatal("unexpected dial success")
			}
			select {
			case <-dialed:
			case <-time.After(time.Second):
				t.Fatal("replacement never dialed after retirement")
			}
		})
	}
}

type pausedShutdownListener struct {
	net.Listener
	entered, release chan struct{}
	once             sync.Once
}

func (l *pausedShutdownListener) Close() error {
	l.once.Do(func() { close(l.entered); <-l.release })
	return l.Listener.Close()
}

func TestShutdownRejectsOpenWaitingForPayloadAdmission(t *testing.T) {
	dialed := make(chan struct{}, 1)
	server, err := NewServer(ServerConfig{Ports: []PortSpec{{Port: 8964, Network: "tcp"}}, Users: []User{{Name: "alice", Password: "test-only"}}, Transport: Transport{EgressDialer: func(context.Context, string, string) (net.Conn, error) {
		dialed <- struct{}{}
		return nil, errors.New("test dial")
	}}})
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	paused := &pausedShutdownListener{Listener: listener, entered: make(chan struct{}), release: make(chan struct{})}
	var once sync.Once
	unblock := func() { once.Do(func() { close(paused.release) }) }
	defer func() { unblock(); server.Close() }()
	a, b := net.Pipe()
	defer b.Close()
	go io.Copy(io.Discard, b)
	u := makeUnderlay(context.Background(), server.r, trafficpattern.Pattern{}, 1400, 32768, false)
	u.server, u.conn, u.peer = server, a, a.RemoteAddr()
	server.underlays[u] = true
	server.listeners = []net.Listener{paused}
	body, _ := socks.Request(1, Addr{Host: "192.0.2.1", Port: 80})
	server.r.reserve(int(server.r.maxBytes))
	dispatched := make(chan error, 1)
	server.workers.Add(1)
	go func() {
		defer server.workers.Done()
		dispatched <- u.dispatch(wire.Segment{Meta: wire.Metadata{Type: 2, ID: 1}, Body: body}, u.peer, mc.Key{}, server.registry.users[0].user)
	}()
	hardeningWait(t, func() bool { return server.r.sessions.Load() == 1 })
	shutdown := make(chan error, 1)
	go func() { shutdown <- server.Shutdown(context.Background()) }()
	<-paused.entered // Draining and the session snapshot precede listener closure.
	server.r.release(int(server.r.maxBytes))
	select {
	case err := <-dispatched:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("opening admission did not wake")
	}
	select {
	case <-dialed:
		t.Fatal("draining admitted a new proxy dial")
	case <-time.After(30 * time.Millisecond):
	}
	if server.r.sessions.Load() != 0 || server.r.bytes.Load() != 0 {
		t.Fatal("refused pending OPEN retained ownership")
	}
	unblock()
	if err := <-shutdown; err != nil {
		t.Fatal(err)
	}
}

func TestInterruptedOpenPreparationCannotEmitLateOpen(t *testing.T) {
	s, _, recorder := unitUDP(t)
	s.opened, s.openSent, s.established = false, false, false
	preparing, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock()
	s.u.nonceRewrite = func([]byte) error { close(preparing); <-release; return nil }
	sent := make(chan error, 1)
	go func() { sent <- s.u.sendNew(s, wire.Metadata{Type: 2, ID: s.id}, nil) }()
	<-preparing
	s.interrupt(context.Canceled)
	unblock()
	select {
	case err := <-sent:
		if !errors.Is(err, ErrClosed) {
			t.Fatal("interrupted preparation emitted OPEN", err)
		}
	case <-time.After(100 * time.Millisecond):
		t.Fatal("late OPEN reached socket write")
	}
	if len(recorder.packets) != 0 {
		t.Fatal("late OPEN datagram escaped")
	}
}

// Cancel at the handshake's final context check, after the peer has completed
// its reply and closed the transport. This deterministically leaves unread
// application bytes in the finalized session before Dial relinquishes it.
type cancelAfterReplyContext struct {
	context.Context
	opened, transportDone <-chan struct{}
	cancel                context.CancelFunc
}

func (c *cancelAfterReplyContext) Err() error {
	select {
	case <-c.opened:
		<-c.transportDone
		c.cancel()
	default:
	}
	return c.Context.Err()
}
func TestCanceledDialReleasesFinalizedUnreadResponse(t *testing.T) {
	c, err := NewClient(ClientConfig{Username: "alice", Password: "test-only", Servers: []Endpoint{{Host: "192.0.2.1", Ports: []PortSpec{{Port: 8964, Network: "tcp"}}}}, Limits: Limits{MaxSessions: 1, MaxUnderlays: 1}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	a, b := net.Pipe()
	defer b.Close()
	b.SetDeadline(time.Now().Add(time.Second))
	u := makeUnderlay(context.Background(), c.r, trafficpattern.Pattern{}, 1400, 4<<20, false)
	u.conn, u.peer, u.user = a, a.RemoteAddr(), User{Name: "alice", Password: "test-only"}
	c.underlays = []*underlay{u}
	c.workers.Add(1)
	go func() { defer c.workers.Done(); u.run() }()
	opened := make(chan struct{})
	peerDone := make(chan error, 1)
	go func() {
		defer b.Close()
		auth, _ := mc.New(u.key[:])
		recv := wire.Stream{AEAD: auth}
		send := wire.Stream{AEAD: auth}
		open, err := recv.Read(b, nil)
		if err != nil {
			peerDone <- err
			return
		}
		close(opened)
		reply, _ := socks.Request(0, Addr{Host: "0.0.0.0"})
		reply = append(reply, []byte("unread")...)
		for _, m := range []wire.Metadata{{Type: 3, ID: open.Meta.ID, Length: uint16(len(reply))}, {Type: 4, ID: open.Meta.ID, Seq: 1}} {
			m.Timestamp = uint32(time.Now().Unix() / 60)
			var body []byte
			if m.Type == 3 {
				body = reply
			}
			frame, err := send.Encode(m, body, nil, nil, 0)
			if err == nil {
				err = wire.WriteFull(b, frame)
			}
			if err != nil {
				peerDone <- err
				return
			}
		}
		_, err = recv.Read(b, nil) // Finish the remote-close response before socket EOF.
		peerDone <- err
	}()
	base, cancel := context.WithCancel(context.Background())
	defer cancel()
	ctx := &cancelAfterReplyContext{Context: base, opened: opened, transportDone: u.done, cancel: cancel}
	if _, err := c.Dial(ctx, "tcp", "192.0.2.2:80"); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if err := <-peerDone; err != nil {
		t.Fatal(err)
	}
	if c.r.bytes.Load() != 0 || c.r.sessions.Load() != 0 {
		t.Fatal("canceled Dial retained unread response/session", c.r.bytes.Load(), c.r.sessions.Load())
	}
	if !c.r.admit() {
		t.Fatal("canceled Dial exhausted MaxSessions=1")
	}
	c.r.sessions.Add(-1)
}

func waitHandshakeRead(t *testing.T, p *proxyConn) <-chan error {
	t.Helper()
	done := make(chan error, 1)
	go func() { _, err := p.Read(make([]byte, 1)); done <- err }()
	hardeningWait(t, func() bool {
		if p.readLock.TryLock() {
			p.readLock.Unlock()
			return false
		}
		return true
	})
	return done
}

func TestGracefulUDPCloseDrainsOpenDuringHandshakeInterrupt(t *testing.T) {
	s, _, recorder := unitUDP(t)
	s.opened, s.openSent, s.established = false, false, false
	request, _ := socks.Request(1, Addr{Host: "192.0.2.1", Port: 80})
	p := &proxyConn{session: s, ctx: context.Background(), pending: request, timeout: time.Second}
	if n, err := p.Write([]byte("x")); err != nil || n != 1 {
		t.Fatal("deferred CONNECT write", n, err)
	}
	read := waitHandshakeRead(t, p)
	s.u.writeMu.Lock()
	var once sync.Once
	unblock := func() { once.Do(s.u.writeMu.Unlock) }
	defer unblock()
	output := make(chan error, 1)
	go func() { _, err := s.output(); output <- err }()
	hardeningWait(t, func() bool { s.mu.Lock(); defer s.mu.Unlock(); return len(s.out) == 1 })
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-read:
		if !errors.Is(err, ErrClosed) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("close did not wake handshake read")
	}
	s.mu.Lock()
	closed, retained := s.closed, s.outBytes
	s.mu.Unlock()
	if closed || retained != 3*(len(request)+1) {
		t.Fatal("handshake interrupt discarded accepted OPEN", closed, retained)
	}
	unblock()
	if err := <-output; err != nil {
		t.Fatal("draining OPEN", err)
	}
	if len(recorder.packets) != 1 || recorder.packets[0].segment.Meta.Type != 2 || !bytes.Equal(recorder.packets[0].segment.Body, append(request, 'x')) {
		t.Fatal("accepted CONNECT data did not reach the wire", recorder.packets)
	}
	// An OPEN reply establishes the session; its cumulative ACK retires OPEN.
	receiveOK(t, s, 3, 0, 0, 16, "")
	receiveOK(t, s, 9, 0, 1, 16, "")
	outputOK(t, s)
	if countType(recorder, 4) != 1 || recorder.packets[1].segment.Meta.Seq != 1 {
		t.Fatal("graceful drain did not emit one ordered CLOSE", recorder.packets)
	}
	receiveOK(t, s, 5, 0, 0, 16, "")
	if s.u.r.bytes.Load() != 0 || s.u.r.sessions.Load() != 0 {
		t.Fatal("completed graceful drain retained resources")
	}
}

func TestGracefulTCPCloseOwnsTerminalDuringHandshakeInterrupt(t *testing.T) {
	s, _, peer, _ := contendedTCP(t)
	s.opened, s.openSent, s.established = false, false, false
	request, _ := socks.Request(1, Addr{Host: "192.0.2.1", Port: 80})
	p := &proxyConn{session: s, ctx: context.Background(), pending: request, timeout: time.Second}
	written := make(chan error, 1)
	go func() { _, err := p.Write(nil); written <- err }()
	aead, _ := mc.New(s.key[:])
	stream := wire.Stream{AEAD: aead}
	peer.SetReadDeadline(time.Now().Add(time.Second))
	if open, err := stream.Read(peer, nil); err != nil || open.Meta.Type != 2 || !bytes.Equal(open.Body, request) {
		t.Fatal("initial OPEN", open, err)
	}
	if err := <-written; err != nil {
		t.Fatal(err)
	}
	// Hold the write mutex so Close reserves its sequence before it can send.
	// Once its sequence is reserved, a concurrent handshake read invokes interrupt.
	s.u.writeMu.Lock()
	var once sync.Once
	unblock := func() { once.Do(s.u.writeMu.Unlock) }
	defer unblock()
	closed := make(chan error, 1)
	go func() { closed <- p.Close() }()
	hardeningWait(t, func() bool { s.mu.Lock(); defer s.mu.Unlock(); return s.closeRequest != nil })
	read := make(chan error, 1)
	go func() { _, err := p.Read(make([]byte, 1)); read <- err }()
	if err := <-read; !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
	unblock()
	terminal, err := stream.Read(peer, nil)
	if err != nil || terminal.Meta.Type != 4 || terminal.Meta.Seq != 1 {
		t.Fatal("terminal frame", terminal, err)
	}
	if err := <-closed; err != nil {
		t.Fatal(err)
	}
	peer.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if extra, err := stream.Read(peer, nil); err == nil {
		t.Fatal("additional terminal frame", extra)
	} else if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal("unexpected framing failure", err)
	}
}

func TestUDPAggregateFuturePoolCannotStarveHealthyWriter(t *testing.T) {
	first, _, _ := unitUDP(t)
	u, r := first.u, first.u.r
	r.maxSessions = 33
	sessions := []*session{first}
	for id := uint32(2); id <= 33; id++ {
		s := newSession(u, id, first.peer, first.key, first.user)
		if !r.admit() {
			t.Fatal("session admission")
		}
		r.track(s)
		u.sessions[u.sid(id, s.peer)] = s
		sessions = append(sessions, s)
	}
	t.Cleanup(func() {
		for _, s := range sessions[1:] {
			s.finalize(nil)
			s.discard()
		}
	})
	// Fill receive gaps round-robin across 32 sessions. Attempt each session's
	// full future capacity so this also saturates the former shared pool.
	body := bytes.Repeat([]byte{0x71}, 1024)
	for seq := uint32(1); seq <= uint32(u.recvLimit/2/len(body)); seq++ {
		for _, s := range sessions[:32] {
			if err := s.receive(wire.Segment{Meta: wire.Metadata{Type: 7, ID: s.id, Seq: seq}, Body: body}); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, s := range sessions[:32] {
		if s.futureBytes == 0 {
			t.Fatal("future-input fixture not retained", s.id)
		}
	}
	if r.bytes.Load() < 32<<20 {
		t.Fatal("aggregate future-input fixture", r.bytes.Load())
	}
	healthy := sessions[32]
	// An extra future fragment cannot be admitted, even on an empty session.
	receiveOK(t, healthy, 7, 1, 0, 16, "f")
	if healthy.futureBytes != 0 {
		t.Fatal("future-input pool was not saturated")
	}
	healthy.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
	if n, err := healthy.Write([]byte("x")); n != 1 || err != nil {
		t.Fatal("unrelated receive gaps starved outgoing write", n, err)
	}
	outputOK(t, healthy)
}

func TestUDPFullReceiveBufferAllowsOutgoingWrite(t *testing.T) {
	s, _, recorder := unitUDP(t)
	s.u.recvLimit = 32768
	for seq := uint32(0); seq < 32; seq++ {
		receiveOK(t, s, 7, seq, 0, 16, strings.Repeat("r", 1024))
	}
	s.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
	if n, err := s.Write([]byte("x")); n != 1 || err != nil {
		t.Fatal("full receive buffer blocked outgoing write", n, err)
	}
	outputOK(t, s)
	if countType(recorder, 6) != 1 || string(recorder.packets[0].segment.Body) != "x" {
		t.Fatal("outgoing data missing")
	}
}

func TestUDPAggregateOutgoingPoolCannotStarveFutureReceive(t *testing.T) {
	s, _, _ := unitUDP(t)
	r, u := s.u.r, s.u
	r.maxSessions = 33
	var senders []*session
	for id := uint32(2); id <= 33; id++ {
		sender := newSession(u, id, s.peer, s.key, s.user)
		if !r.admit() {
			t.Fatal("session admission")
		}
		r.track(sender)
		u.sessions[u.sid(id, sender.peer)] = sender
		senders = append(senders, sender)
	}
	t.Cleanup(func() {
		for _, sender := range senders {
			sender.finalize(nil)
		}
	})
	// Each sender queues valid payload up to its per-session budget. Across 32
	// senders this saturates either the split pool or the former shared pool.
	body := bytes.Repeat([]byte("s"), 1312)
	for _, sender := range senders {
		sender.SetWriteDeadline(time.Now().Add(50 * time.Millisecond))
		for n := 0; n < 1024; n++ {
			if err := sender.queue(6, 0, body); err != nil {
				if !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatal(err)
				}
				break
			}
		}
	}
	if r.bytes.Load() < (32<<20)-int64(3*len(body)) {
		t.Fatal("outgoing fixture did not saturate aggregate pool", r.bytes.Load())
	}
	// Consume the final sub-fragment remainder, leaving less than one charged
	// byte free in the send pool. Reordering "future" then needs its own pool.
	tail := senders[len(senders)-1]
	tail.SetWriteDeadline(time.Now().Add(50 * time.Millisecond))
	for n := 0; n < len(body); n++ {
		if err := tail.queue(6, 0, []byte("x")); err != nil {
			if !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatal(err)
			}
			break
		}
	}
	receiveOK(t, s, 7, 1, 0, 16, "future")
	if s.futureBytes != len("future") {
		t.Fatal("unrelated sends starved receive reordering")
	}
	receiveOK(t, s, 7, 0, 0, 16, "gap")
	s.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	got := make([]byte, len("gapfuture"))
	if _, err := io.ReadFull(s, got); err != nil || string(got) != "gapfuture" {
		t.Fatal("reordered input could not complete under send pressure", string(got), err)
	}
}

type rejectFirstPacket struct {
	*packetRecorder
	attempts int
}

func (p *rejectFirstPacket) WriteTo(b []byte, addr net.Addr) (int, error) {
	p.attempts++
	if p.attempts == 1 {
		return 0, errors.New("test: initial OPEN rejected")
	}
	return p.packetRecorder.WriteTo(b, addr)
}

func TestFailedInitialUDPOpenCannotEmitClose(t *testing.T) {
	s, _, recorder := unitUDP(t)
	s.opened, s.openSent, s.established = false, false, false
	pc := &rejectFirstPacket{packetRecorder: recorder}
	s.u.pc = pc
	if n, err := s.Write([]byte("request")); n != 7 || err != nil {
		t.Fatal(n, err)
	}
	s.u.r.wg.Add(1)
	go s.run() // Exercise scheduler error handling and abort, not just sendFrame.
	select {
	case <-s.done:
	case <-time.After(time.Second):
		t.Fatal("failed OPEN did not terminate session")
	}
	s.u.r.wg.Wait()
	if pc.attempts != 1 || countType(recorder, 2) != 0 || countType(recorder, 4) != 0 {
		t.Fatal("failed OPEN emitted terminal traffic", pc.attempts, recorder.packets)
	}
}

// Only the first socket Close blocks. A second call would return immediately,
// so the underlay itself must serialize callers until the first has completed.
type overlappingCloseConn struct {
	net.Conn
	entered, release chan struct{}
	calls            atomic.Int32
}

func (c *overlappingCloseConn) Close() error {
	if c.calls.Add(1) == 1 {
		close(c.entered)
		<-c.release
	}
	return c.Conn.Close()
}

func TestMaxUnderlaysWaitsForMaintenanceAndConcurrentClose(t *testing.T) {
	for _, mode := range []string{"idle-maintenance", "closed-maintenance", "concurrent-close"} {
		for _, udp := range []bool{false, true} {
			t.Run(mode+"/"+itoa(boolInt(udp)), func(t *testing.T) {
				dialed := make(chan struct{}, 1)
				c, err := NewClient(ClientConfig{Username: "alice", Password: "test-only", Servers: []Endpoint{{Host: "192.0.2.1", Ports: []PortSpec{{Port: 8964, Network: "tcp"}}}}, Limits: Limits{MaxUnderlays: 1}, Transport: Transport{Dialer: func(context.Context, string, string) (net.Conn, error) {
					dialed <- struct{}{}
					return nil, errors.New("test dial")
				}}})
				if err != nil {
					t.Fatal(err)
				}
				a, b := net.Pipe()
				defer b.Close()
				socket := &overlappingCloseConn{Conn: a, entered: make(chan struct{}), release: make(chan struct{})}
				var once sync.Once
				unblock := func() { once.Do(func() { close(socket.release) }) }
				defer func() { unblock(); c.Close() }()
				u := makeUnderlay(context.Background(), c.r, trafficpattern.Pattern{}, 1400, 4<<20, false)
				if udp {
					u.udp, u.pc = true, &connectedPacket{socket}
				} else {
					u.conn = socket
				}
				c.underlays = []*underlay{u}
				stopped := make(chan struct{})
				maintenance := make(chan struct{})
				if mode == "idle-maintenance" {
					u.last, u.disabledAt = time.Now().Add(-time.Hour), time.Now().Add(-time.Hour)
					go func() { c.retireIdle(time.Minute); close(maintenance); close(stopped) }()
				} else {
					go func() { u.stop(); close(stopped) }()
				}
				<-socket.entered
				if mode == "closed-maintenance" {
					go func() { c.retireIdle(time.Minute); close(maintenance) }()
				}
				if mode != "concurrent-close" {
					hardeningWait(t, func() bool { c.mu.Lock(); defer c.mu.Unlock(); return len(c.underlays) == 0 })
				}
				done := make(chan error, 1)
				go func() { _, err := c.newSession(context.Background()); done <- err }()
				select {
				case <-dialed:
					t.Fatal("replacement exceeded MaxUnderlays while socket Close was active")
				case <-time.After(50 * time.Millisecond):
				}
				unblock()
				<-stopped
				if mode != "concurrent-close" {
					<-maintenance
				}
				select {
				case err := <-done:
					if err == nil {
						t.Fatal("unexpected dial success")
					}
				case <-time.After(time.Second):
					t.Fatal("admission did not resume after socket closure")
				}
				select {
				case <-dialed:
				default:
					t.Fatal("replacement never dialed after socket closure")
				}
				if socket.calls.Load() != 1 {
					t.Fatal("underlying Close called concurrently", socket.calls.Load())
				}
			})
		}
	}
}

// Delay the return of a real loopback CLOSE write, drop every copy of one
// response fragment, and observe dispatch of the peer's CLOSE response.
type abortRacePacketConn struct {
	net.PacketConn
	entered, release, replied chan struct{}
	dropped                   chan int
	closeOnce, dropOnce       sync.Once
	replyOnce                 sync.Once
	sawReply                  bool // Owned by the underlay's receive goroutine.
}

func audit5Datagram(b []byte) (wire.Segment, error) {
	h, _ := mc.Credential("alice", "test-only", "")
	var seg wire.Segment
	var err error
	for _, offset := range []int64{0, -120, 120} {
		key := mc.Derive(h, mc.Slot(time.Now())+offset)
		aead, _ := mc.New(key[:])
		seg, err = wire.OpenDatagram(aead, b, false)
		if err == nil {
			break
		}
	}
	return seg, err
}

func (p *abortRacePacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	seg, err := audit5Datagram(b)
	if err != nil {
		return 0, err
	}
	n, err := p.PacketConn.WriteTo(b, addr)
	if err == nil && n == len(b) && seg.Meta.Type == 4 {
		p.closeOnce.Do(func() { close(p.entered); <-p.release })
	}
	return n, err
}

func (p *abortRacePacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	// The preceding ReadFrom has been dispatched before readUDP calls us again.
	if p.sawReply {
		p.replyOnce.Do(func() { close(p.replied) })
		p.sawReply = false
	}
	for {
		n, addr, err := p.PacketConn.ReadFrom(b)
		if err != nil {
			return n, addr, err
		}
		seg, err := audit5Datagram(b[:n])
		if err != nil {
			return 0, addr, err
		}
		// OPEN reply and SOCKS reply occupy sequences 0 and 1. Leave the
		// first echo fragment readable and erase the second one.
		if seg.Meta.Type == 7 && seg.Meta.Seq == 3 {
			p.dropOnce.Do(func() { p.dropped <- len(seg.Body) })
			continue
		}
		p.sawReply = seg.Meta.Type == 5
		return n, addr, nil
	}
}

func expireUDPReceive(t *testing.T, s *session) {
	t.Helper()
	// Peer retransmissions can refresh lastRecv before output observes the
	// injected timeout. Keep expiring it until the scheduler owns the abort.
	hardeningWait(t, func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.aborting {
			return true
		}
		s.lastRecv = s.clock().Add(-time.Minute)
		s.signal()
		return false
	})
}

func TestUDPAbortResponsePreservesReceiveGapError(t *testing.T) {
	_, address := startServer(t, "udp", 0, false)
	destination := tcpDestination(t)
	c := testClient(t, "udp", address, 0, false, false, "alice", "test-only")
	pc := &abortRacePacketConn{entered: make(chan struct{}), release: make(chan struct{}), replied: make(chan struct{}), dropped: make(chan int, 1)}
	var once sync.Once
	unblock := func() { once.Do(func() { close(pc.release) }) }
	t.Cleanup(unblock)
	c.cfg.Transport.PacketDialer = func(ctx context.Context, network, _ string) (net.PacketConn, error) {
		var err error
		pc.PacketConn, err = (&net.ListenConfig{}).ListenPacket(ctx, network, "127.0.0.1:0")
		return pc, err
	}
	conn, err := c.Dial(testContext(t), "tcp", destination)
	if err != nil {
		t.Fatal(err)
	}
	body := bytes.Repeat([]byte("x"), 8192)
	if n, err := conn.Write(body); err != nil || n != len(body) {
		t.Fatal(n, err)
	}
	var missing int
	select {
	case missing = <-pc.dropped:
	case <-time.After(time.Second):
		t.Fatal("response loss was not exercised")
	}
	s := conn.(*proxyConn).session
	hardeningWait(t, func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.recv == 3 && s.futureBytes > 0 && s.inBytes+missing == len(body) && len(s.pending) == 0 && len(s.out) == 0
	})
	expireUDPReceive(t, s)
	select {
	case <-pc.entered:
	case <-time.After(time.Second):
		t.Fatal("scheduler did not transmit abortive CLOSE")
	}
	select {
	case <-pc.replied:
	case <-time.After(time.Second):
		t.Fatal("peer CLOSE response was not dispatched inside WriteTo")
	}
	type result struct {
		body []byte
		err  error
	}
	read := make(chan result, 1)
	go func() { b, err := io.ReadAll(conn); read <- result{b, err} }()
	unblock()
	select {
	case got := <-read:
		if !errors.Is(got.err, context.DeadlineExceeded) {
			t.Fatalf("truncated response ended with %v after %d/%d bytes", got.err, len(got.body), len(body))
		}
		want := bytes.Repeat([]byte{'x' ^ 0xa5}, wire.MaxFragment(true, c.cfg.MTU, 0))
		if !bytes.Equal(got.body, want) {
			t.Fatalf("readable prefix was not preserved: %d bytes, want %d", len(got.body), len(want))
		}
	case <-time.After(time.Second):
		t.Fatal("abort did not finish ReadAll")
	}
}

func TestUDPAbortReadWaitsForReceiveBoundary(t *testing.T) {
	s, now, _ := unitUDP(t)
	type result struct {
		body string
		err  error
	}
	read := make(chan result, 1)
	started := make(chan struct{})
	go func() {
		close(started)
		b := make([]byte, 16)
		n, err := s.Read(b) // No read deadline: only terminal state can wake it.
		read <- result{string(b[:n]), err}
	}()
	<-started
	select {
	case got := <-read:
		t.Fatal("initial read did not wait", got)
	case <-time.After(20 * time.Millisecond):
	}
	s.u.writeMu.Lock()
	var once sync.Once
	unblock := func() { once.Do(s.u.writeMu.Unlock) }
	defer unblock()
	s.mu.Lock()
	s.lastRecv = now.Add(-time.Minute)
	s.mu.Unlock()
	s.u.r.wg.Add(1)
	defer func() { unblock(); s.u.r.wg.Wait() }()
	go s.run()
	hardeningWait(t, func() bool { s.mu.Lock(); defer s.mu.Unlock(); return s.closeRequest != nil })
	select {
	case got := <-read:
		t.Fatalf("pending Read returned %q, %v before receive admission stopped", got.body, got.err)
	case <-time.After(20 * time.Millisecond):
	}
	// This contiguous datagram arrives while abort is blocked at the frame writer.
	receiveOK(t, s, 7, 0, 0, 16, "more")
	select {
	case got := <-read:
		t.Fatal("read exposed a terminal result before abort finished", got)
	case <-time.After(20 * time.Millisecond):
	}
	unblock()
	s.u.r.wg.Wait()
	select {
	case got := <-read:
		if got.body != "" || !errors.Is(got.err, context.DeadlineExceeded) {
			t.Fatal("read lost the abort result", got)
		}
	case <-time.After(time.Second):
		t.Fatal("read did not wake after abort finalized")
	}
	if n, err := s.Read(make([]byte, 16)); n != 0 || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("payload became readable after terminal error", n, err)
	}
}

// Observe lockFrame's subscription to session cancellation. This establishes
// that Write passed its initial context check and is waiting on the sibling.
type frameWaitContext struct {
	context.Context
	once    sync.Once
	waiting chan struct{}
}

func (c *frameWaitContext) Done() <-chan struct{} {
	c.once.Do(func() { close(c.waiting) })
	return c.Context.Done()
}

func TestDeferredCONNECTWriteCancellation(t *testing.T) {
	for _, inflight := range []bool{false, true} {
		name := "waiting-for-sibling"
		if inflight {
			name = "OPEN-in-flight"
		}
		t.Run(name, func(t *testing.T) {
			s, sibling, peer, writing := contendedTCP(t)
			c, err := NewClient(ClientConfig{Username: "alice", Password: "test-only", HandshakeNoWait: true,
				Servers: []Endpoint{{Host: "192.0.2.1", Ports: []PortSpec{{Port: 8964, Network: "tcp"}}}}, Limits: Limits{MaxUnderlays: 1}})
			if err != nil {
				t.Fatal(err)
			}
			c.r, c.underlays = s.u.r, []*underlay{s.u}
			defer c.Close()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			conn, err := c.Dial(ctx, "tcp", "192.0.2.2:80")
			if err != nil {
				t.Fatal(err)
			}
			p := conn.(*proxyConn)
			waiting := &frameWaitContext{Context: p.session.ctx, waiting: make(chan struct{})}
			p.session.ctx = waiting
			siblingDone := make(chan error, 1)
			if !inflight {
				go func() { _, err := sibling.Write([]byte("sibling")); siblingDone <- err }()
				select {
				case <-writing:
				case <-time.After(time.Second):
					t.Fatal("sibling did not enter the TCP writer")
				}
			}
			type result struct {
				n   int
				err error
			}
			written := make(chan result, 1)
			go func() { n, err := conn.Write([]byte("hello")); written <- result{n, err} }()
			if inflight {
				select {
				case <-writing:
				case <-time.After(time.Second):
					t.Fatal("OPEN did not enter the TCP writer")
				}
			} else {
				select {
				case <-waiting.waiting:
				case <-time.After(time.Second):
					t.Fatal("deferred write did not wait for sibling")
				}
			}
			cancel()
			select {
			case <-p.session.done:
			case <-time.After(time.Second):
				t.Fatal("cancellation did not release local session ownership")
			}
			if inflight {
				select {
				case got := <-written:
					t.Fatal("write returned before its TCP frame finished", got)
				case <-time.After(20 * time.Millisecond):
				}
			} else {
				select {
				case got := <-written:
					if got.n != 0 || !errors.Is(got.err, context.Canceled) {
						t.Fatal("waiting deferred write lost cancellation", got)
					}
				case <-time.After(time.Second):
					t.Fatal("canceled deferred write waited for sibling")
				}
			}
			aead, _ := mc.New(s.key[:])
			stream := wire.Stream{AEAD: aead}
			peer.SetReadDeadline(time.Now().Add(time.Second))
			seg, err := stream.Read(peer, nil)
			if err != nil {
				t.Fatal("shared TCP frame was truncated", err)
			}
			if inflight {
				request, _ := socks.Request(1, Addr{Host: "192.0.2.2", Port: 80})
				if seg.Meta.Type != 2 || seg.Meta.ID != p.id || seg.Meta.Seq != 0 || !bytes.Equal(seg.Body, append(request, []byte("hello")...)) {
					t.Fatal("initial OPEN did not commit intact", seg)
				}
				select {
				case got := <-written:
					if got.n != 5 || !errors.Is(got.err, context.Canceled) {
						t.Fatal("committed deferred write lost cancellation/count", got)
					}
				case <-time.After(time.Second):
					t.Fatal("committed write did not finish")
				}
				seg, err = stream.Read(peer, nil)
				if err != nil || seg.Meta.Type != 4 || seg.Meta.ID != p.id || seg.Meta.Seq != 1 {
					t.Fatal("missing ordered CLOSE after canceled OPEN", seg, err)
				}
				go func() { _, err := sibling.Write([]byte("sibling")); siblingDone <- err }()
				seg, err = stream.Read(peer, nil)
			}
			if err != nil || seg.Meta.Type != 6 || seg.Meta.ID != sibling.id || string(seg.Body) != "sibling" {
				t.Fatal("sibling TCP frame was damaged", seg, err)
			}
			if err := <-siblingDone; err != nil {
				t.Fatal(err)
			}
			if s.u.ctx.Err() != nil {
				t.Fatal("deferred cancellation stopped the shared TCP underlay")
			}
			if n, err := conn.Write([]byte("later")); n != 0 || !errors.Is(err, context.Canceled) {
				t.Fatal("subsequent pending write lost cancellation", n, err)
			}
			if n, err := conn.Read(make([]byte, 1)); n != 0 || !errors.Is(err, context.Canceled) {
				t.Fatal("pending read lost cancellation", n, err)
			}
		})
	}
}

func TestDeferredCONNECTCompletedHandshakeDetachesContext(t *testing.T) {
	_, address := startServer(t, "tcp", 0, false)
	c := testClient(t, "tcp", address, 0, false, true, "alice", "test-only")
	ctx, cancel := context.WithCancel(testContext(t))
	defer cancel()
	conn, err := c.Dial(ctx, "tcp", tcpDestination(t))
	if err != nil {
		t.Fatal(err)
	}
	conn.SetDeadline(time.Now().Add(time.Second))
	for _, text := range []string{"first", "after cancellation"} {
		if n, err := conn.Write([]byte(text)); n != len(text) || err != nil {
			t.Fatal("write on completed CONNECT", n, err)
		}
		got := make([]byte, len(text))
		if _, err := io.ReadFull(conn, got); err != nil {
			t.Fatal("read on completed CONNECT", err)
		}
		for i := range got {
			got[i] ^= 0xa5
		}
		if string(got) != text {
			t.Fatal("incorrect response", string(got))
		}
		cancel() // Only the first successful Read completes the deferred handshake.
	}
}

// Block CLOSE before sending it so neither its write nor a peer response can
// finalize the abort. Optionally lose CONNECT replies to keep a handshake pending.
type blockedAbortPacketConn struct {
	net.PacketConn
	entered, release, withheld chan struct{}
	dropReply                  bool
	closes                     atomic.Int32
	releaseOnce, replyOnce     sync.Once
}

func (p *blockedAbortPacketConn) unblock() {
	p.releaseOnce.Do(func() { close(p.release) })
}

func (p *blockedAbortPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	seg, err := audit5Datagram(b)
	if err != nil {
		return 0, err
	}
	if seg.Meta.Type == 4 {
		if p.closes.Add(1) == 1 {
			close(p.entered)
		}
		<-p.release
	}
	return p.PacketConn.WriteTo(b, addr)
}

func (p *blockedAbortPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, addr, err := p.PacketConn.ReadFrom(b)
		if err != nil || !p.dropReply {
			return n, addr, err
		}
		seg, err := audit5Datagram(b[:n])
		if err != nil {
			return 0, addr, err
		}
		if seg.Meta.Type == 3 || seg.Meta.Type == 7 || seg.Meta.Type == 11 {
			p.replyOnce.Do(func() { close(p.withheld) })
			continue
		}
		return n, addr, nil
	}
}

func TestUDPReadRelinquishesReceiveOwnershipDuringAbort(t *testing.T) {
	for _, deferred := range []bool{false, true} {
		name := "explicit-Close"
		wantErr := ErrClosed
		if deferred {
			name = "canceled-deferred-CONNECT"
			wantErr = context.Canceled
		}
		t.Run(name, func(t *testing.T) {
			_, address := startServer(t, "udp", 0, false)
			c := testClient(t, "udp", address, 0, false, deferred, "alice", "test-only")
			pc := &blockedAbortPacketConn{entered: make(chan struct{}), release: make(chan struct{}), withheld: make(chan struct{}), dropReply: deferred}
			t.Cleanup(pc.unblock)
			c.cfg.Transport.PacketDialer = func(ctx context.Context, network, _ string) (net.PacketConn, error) {
				var err error
				pc.PacketConn, err = (&net.ListenConfig{}).ListenPacket(ctx, network, "127.0.0.1:0")
				return pc, err
			}
			ctx, cancel := context.WithCancel(testContext(t))
			defer cancel()
			conn, err := c.Dial(ctx, "tcp", tcpDestination(t))
			if err != nil {
				t.Fatal(err)
			}
			body := []byte("ready")
			if n, err := conn.Write(body); n != len(body) || err != nil {
				t.Fatal(n, err)
			}
			if deferred {
				select {
				case <-pc.withheld:
				case <-time.After(time.Second):
					t.Fatal("CONNECT reply was not withheld")
				}
			} else {
				got := make([]byte, len(body))
				if _, err := io.ReadFull(conn, got); err != nil {
					t.Fatal(err)
				}
				for i := range got {
					got[i] ^= 0xa5
				}
				if !bytes.Equal(got, body) {
					t.Fatal("incorrect application response", got)
				}
			}
			type result struct {
				n   int
				err error
			}
			read := make(chan result, 1)
			started := make(chan struct{})
			go func() {
				close(started)
				n, err := conn.Read(make([]byte, 1)) // No application read deadline.
				read <- result{n, err}
			}()
			<-started
			select {
			case got := <-read:
				t.Fatal("initial read did not wait", got)
			case <-time.After(20 * time.Millisecond):
			}
			s := conn.(*proxyConn).session
			expireUDPReceive(t, s) // Exercise the production scheduler's abort.
			select {
			case <-pc.entered:
			case <-time.After(time.Second):
				t.Fatal("abort did not enter the terminal frame writer")
			}
			select {
			case got := <-read:
				t.Fatal("read returned before local receive ownership was discarded", got)
			default:
			}
			before := time.Now()
			timer := time.NewTimer(150 * time.Millisecond)
			defer timer.Stop()
			action := make(chan error, 1)
			go func() {
				if deferred {
					cancel()
					action <- nil
				} else {
					action <- conn.Close()
				}
			}()
			select {
			case got := <-read:
				if got.n != 0 || !errors.Is(got.err, wantErr) {
					t.Fatal("discarded read lost its local result", got)
				}
				if elapsed := time.Since(before); elapsed >= 150*time.Millisecond {
					t.Fatal("read did not return promptly", elapsed)
				}
			case <-timer.C:
				t.Fatal("read remained blocked behind abort's terminal frame")
			}
			select {
			case err := <-action:
				if err != nil {
					t.Fatal(err)
				}
			case <-timer.C:
				t.Fatal("local close or cancellation did not return promptly")
			}
			s.mu.Lock()
			closed, aborting, discarding, abortErr := s.closed, s.aborting, s.discarding, s.err
			s.mu.Unlock()
			if closed || !aborting || !discarding || !errors.Is(abortErr, context.DeadlineExceeded) {
				t.Fatalf("local discard disturbed abort ownership: closed=%v aborting=%v discarding=%v err=%v", closed, aborting, discarding, abortErr)
			}
			pc.unblock()
			select {
			case <-s.done:
			case <-time.After(time.Second):
				t.Fatal("abort did not finalize after writer release")
			}
			s.mu.Lock()
			abortErr = s.err
			s.mu.Unlock()
			if !errors.Is(abortErr, context.DeadlineExceeded) || pc.closes.Load() != 1 {
				t.Fatalf("abort lost its cause or sole terminal frame: err=%v closes=%d", abortErr, pc.closes.Load())
			}
		})
	}
}

// Let the cancellation callback discard receive ownership, then pause the
// handshake's context-error reconciliation before Read calls interrupt again.
// Only timing changes here: Err always returns the underlying context's error.
type abortCleanupContext struct {
	context.Context
	session              atomic.Pointer[session]
	reconciling, release chan struct{}
	once                 sync.Once
}

func (c *abortCleanupContext) Err() error {
	err := c.Context.Err()
	if s := c.session.Load(); err != nil && s != nil {
		s.mu.Lock()
		discarding := s.discarding
		s.mu.Unlock()
		if discarding {
			c.once.Do(func() { close(c.reconciling) })
			<-c.release
		}
	}
	return err
}

func TestUDPAbortCauseSurvivesDeferredCONNECTCleanupAfterFinalization(t *testing.T) {
	_, address := startServer(t, "udp", 0, false)
	c := testClient(t, "udp", address, 0, false, true, "alice", "test-only")
	pc := &blockedAbortPacketConn{entered: make(chan struct{}), release: make(chan struct{}), withheld: make(chan struct{}), dropReply: true}
	t.Cleanup(pc.unblock)
	c.cfg.Transport.PacketDialer = func(ctx context.Context, network, _ string) (net.PacketConn, error) {
		var err error
		pc.PacketConn, err = (&net.ListenConfig{}).ListenPacket(ctx, network, "127.0.0.1:0")
		return pc, err
	}
	base, cancel := context.WithCancel(testContext(t))
	defer cancel()
	ctx := &abortCleanupContext{Context: base, reconciling: make(chan struct{}), release: make(chan struct{})}
	var releaseOnce sync.Once
	resume := func() { releaseOnce.Do(func() { close(ctx.release) }) }
	t.Cleanup(resume)
	conn, err := c.Dial(ctx, "tcp", tcpDestination(t))
	if err != nil {
		t.Fatal(err)
	}
	p := conn.(*proxyConn)
	s := p.session
	ctx.session.Store(s)
	if _, err := conn.Write([]byte("ready")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-pc.withheld:
	case <-time.After(time.Second):
		t.Fatal("CONNECT reply was not withheld")
	}
	type result struct {
		n   int
		err error
	}
	read := make(chan result, 1)
	go func() { n, err := conn.Read(make([]byte, 1)); read <- result{n, err} }()
	hardeningWait(t, func() bool {
		if p.readLock.TryLock() {
			p.readLock.Unlock()
			return false
		}
		return true
	})
	expireUDPReceive(t, s)
	select {
	case <-pc.entered:
	case <-time.After(time.Second):
		t.Fatal("abort did not enter the terminal frame writer")
	}
	cancel()
	select {
	case <-ctx.reconciling:
	case <-time.After(time.Second):
		t.Fatal("pending handshake did not reconcile cancellation after discarding receive ownership")
	}
	s.mu.Lock()
	closed, aborting, discarding, abortErr := s.closed, s.aborting, s.discarding, s.err
	s.mu.Unlock()
	if closed || !aborting || !discarding || !errors.Is(abortErr, context.DeadlineExceeded) {
		t.Fatalf("cancellation disturbed pending abort: closed=%v aborting=%v discarding=%v err=%v", closed, aborting, discarding, abortErr)
	}
	pc.unblock()
	select {
	case <-s.done:
	case <-time.After(time.Second):
		t.Fatal("abort did not finalize while handshake cleanup was pending")
	}
	s.mu.Lock()
	abortErr = s.err
	s.mu.Unlock()
	if !errors.Is(abortErr, context.DeadlineExceeded) {
		t.Fatal("finalization lost the abort cause", abortErr)
	}
	select {
	case got := <-read:
		t.Fatal("Read completed before handshake cleanup was released", got)
	default:
	}
	resume()
	select {
	case got := <-read:
		if got.n != 0 || !errors.Is(got.err, context.Canceled) {
			t.Fatal("deferred Read lost its application-visible cancellation", got)
		}
	case <-time.After(time.Second):
		t.Fatal("deferred Read did not finish cancellation cleanup")
	}
	s.mu.Lock()
	abortErr = s.err
	s.mu.Unlock()
	if !errors.Is(abortErr, context.DeadlineExceeded) || pc.closes.Load() != 1 {
		t.Fatalf("handshake cleanup changed the finalized abort cause or terminal frame count: err=%v closes=%d", abortErr, pc.closes.Load())
	}
}
