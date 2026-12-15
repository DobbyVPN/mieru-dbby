package mierudbby

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	mc "github.com/DobbyVPN/mieru-dbby/cipher"
	"github.com/DobbyVPN/mieru-dbby/internal/socks"
	"github.com/DobbyVPN/mieru-dbby/internal/wire"
	"github.com/DobbyVPN/mieru-dbby/trafficpattern"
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
	// The resulting real wire ACKs must release both outstanding send buffers.
	oldA, oldB := len(pa.packets), len(pb.packets)
	*nowA = nowA.Add(2 * time.Millisecond)
	*nowB = nowB.Add(2 * time.Millisecond)
	outputOK(t, a)
	outputOK(t, b)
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
					// Accepted, valid outgoing UDP fragments compete with speculative input.
					// A bounded queue wait is expected once aggregate send capacity fills.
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
			if r.bytes.Load() < (64<<20)-1412 {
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
			if s.u.r.sessions.Load() != 0 {
				t.Fatal("canceled Dial retained session capacity")
			}
			if n, err := s.Read(make([]byte, 6)); n != 0 || !errors.Is(err, context.Canceled) {
				t.Fatal("interrupted tail remained readable", n, err)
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
