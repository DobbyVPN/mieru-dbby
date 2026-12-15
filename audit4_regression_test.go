package mierudbby

import (
	"context"
	"errors"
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

// Drop standalone ACKs in both directions so an orphan-session response cannot
// hide a missing graceful CLOSE. Only the client's initial OPEN delays return;
// the actual datagram and its peer's CONNECT reply travel over loopback normally.
type delayedOpenPacketConn struct {
	net.PacketConn
	entered, release chan struct{}
	once             sync.Once
	mu               sync.Mutex
	frames           []wire.Metadata
}

func (p *delayedOpenPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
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
	if err != nil {
		return 0, err
	}
	if seg.Meta.Type == 8 || seg.Meta.Type == 9 {
		return len(b), nil
	}
	n, err := p.PacketConn.WriteTo(b, addr)
	if err == nil && n == len(b) {
		p.mu.Lock()
		p.frames = append(p.frames, seg.Meta)
		p.mu.Unlock()
		if seg.Meta.Type == 2 && p.release != nil {
			p.once.Do(func() { close(p.entered); <-p.release })
		}
	}
	return n, err
}

func TestGracefulUDPCloseAfterAcknowledgedInflightOpen(t *testing.T) {
	server := hardeningServer(t, ServerConfig{Ports: []PortSpec{{Port: 8964, Network: "udp"}}, Transport: Transport{
		PacketListen: func(ctx context.Context, network, _ string) (net.PacketConn, error) {
			pc, err := (&net.ListenConfig{}).ListenPacket(ctx, network, "127.0.0.1:0")
			if err != nil {
				return nil, err
			}
			return &delayedOpenPacketConn{PacketConn: pc}, nil
		},
	}})
	c := testClient(t, "udp", server.Listeners()[0].Address, 0, false, false, "alice", "test-only")
	pc := &delayedOpenPacketConn{entered: make(chan struct{}), release: make(chan struct{})}
	var once sync.Once
	unblock := func() { once.Do(func() { close(pc.release) }) }
	defer unblock()
	c.cfg.Transport.PacketDialer = func(ctx context.Context, network, _ string) (net.PacketConn, error) {
		var err error
		pc.PacketConn, err = (&net.ListenConfig{}).ListenPacket(ctx, network, "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		return pc, nil
	}
	conn, err := c.Dial(testContext(t), "tcp", tcpDestination(t))
	if err != nil {
		t.Fatal("CONNECT did not complete while OPEN WriteTo was blocked", err)
	}
	select {
	case <-pc.entered:
	default:
		t.Fatal("OPEN did not enter the delayed WriteTo return")
	}
	s := conn.(*proxyConn).session
	s.mu.Lock()
	acknowledged := !s.openSent && s.established && len(s.out) == 0 && len(s.pending) == 0
	s.mu.Unlock()
	if !acknowledged || server.Metrics().Sessions != 1 {
		t.Fatal("CONNECT did not acknowledge the in-flight OPEN with a live server session")
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	unblock()
	hardeningWait(t, func() bool { return server.Metrics().Sessions == 0 })
	select {
	case <-s.done:
	case <-time.After(time.Second):
		t.Fatal("graceful CLOSE did not complete locally")
	}
	// Join the scheduling round before inspecting all successful socket writes.
	s.outputMu.Lock()
	s.outputMu.Unlock()
	pc.mu.Lock()
	defer pc.mu.Unlock()
	opens, closes := 0, 0
	for _, m := range pc.frames {
		if m.Type == 2 {
			opens++
		}
		if m.Type == 4 {
			closes++
			if m.Seq != 1 {
				t.Fatal("CLOSE did not follow OPEN", m)
			}
		}
	}
	if opens != 1 || closes != 1 {
		t.Fatal("expected one transmitted OPEN and CLOSE", pc.frames)
	}
}

func TestUDPTimeoutAbortOwnsCloseDuringDeferredConnectInterrupt(t *testing.T) {
	s, now, recorder := unitUDP(t)
	s.opened, s.openSent, s.established = false, false, false
	request, _ := socks.Request(1, Addr{Host: "192.0.2.1", Port: 80})
	p := &proxyConn{session: s, ctx: context.Background(), pending: request, timeout: 5 * time.Second}
	if _, err := p.Write(nil); err != nil {
		t.Fatal(err)
	}
	outputOK(t, s) // Transmit OPEN, leaving the deferred CONNECT without a reply.
	read := waitHandshakeRead(t, p)
	s.u.writeMu.Lock()
	var once sync.Once
	unblock := func() { once.Do(s.u.writeMu.Unlock) }
	defer unblock()
	s.mu.Lock()
	s.lastRecv = now.Add(-time.Minute) // Exercise run's actual timeout -> abort path.
	s.mu.Unlock()
	s.u.r.wg.Add(1)
	go s.run()
	hardeningWait(t, func() bool { s.mu.Lock(); defer s.mu.Unlock(); return s.closeRequest != nil })
	p.SetReadDeadline(time.Now().Add(-time.Second))
	select {
	case err := <-read:
		if !errors.Is(err, os.ErrDeadlineExceeded) && !errors.Is(err, ErrClosed) {
			t.Fatal("deferred handshake result", err)
		}
	case <-time.After(time.Second):
		t.Fatal("deferred handshake did not interrupt")
	}
	unblock()
	finished := make(chan struct{})
	go func() { s.u.r.wg.Wait(); close(finished) }()
	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("scheduler/terminal notification workers did not finish")
	}
	if countType(recorder, 2) != 1 || countType(recorder, 4) != 1 || len(recorder.packets) != 2 || recorder.packets[1].segment.Meta.Seq != 1 {
		var frames []wire.Metadata
		for _, packet := range recorder.packets {
			frames = append(frames, packet.segment.Meta)
		}
		t.Fatal("abort and interrupt emitted multiple terminal controls", frames)
	}
}

func TestDialCancellationWhileRetiringClosingUnderlay(t *testing.T) {
	for _, udp := range []bool{false, true} {
		t.Run(itoa(boolInt(udp)), func(t *testing.T) {
			dialed := make(chan struct{}, 1)
			c, err := NewClient(ClientConfig{Username: "alice", Password: "test-only", Servers: []Endpoint{{Host: "192.0.2.1", Ports: []PortSpec{{Port: 8964, Network: "tcp"}}}}, Limits: Limits{MaxUnderlays: 1}, Transport: Transport{
				Dialer: func(context.Context, string, string) (net.Conn, error) {
					dialed <- struct{}{}
					return nil, errors.New("test: replacement dial")
				},
			}})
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
			go func() { u.stop(); close(stopped) }()
			<-socket.entered
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() { _, err := c.Dial(ctx, "tcp", "192.0.2.2:80"); done <- err }()
			hardeningWait(t, func() bool {
				c.mu.Lock()
				defer c.mu.Unlock()
				return len(c.underlays) == 0 && c.pending == 1
			})
			cancel()
			select {
			case err := <-done:
				if !errors.Is(err, context.Canceled) {
					t.Fatal(err)
				}
			case <-time.After(250 * time.Millisecond):
				t.Fatal("initiating Dial ignored cancellation during socket retirement")
			}
			c.mu.Lock()
			pending := c.pending
			c.mu.Unlock()
			if pending != 1 {
				t.Fatal("cancellation released capacity before socket Close finished", pending)
			}
			// A subsequent admission must also wait for this same charged slot.
			retryCtx, retryCancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer retryCancel()
			go func() { _, err := c.Dial(retryCtx, "tcp", "192.0.2.2:80"); done <- err }()
			select {
			case <-dialed:
				t.Fatal("replacement exceeded MaxUnderlays during socket Close")
			case err := <-done:
				t.Fatal("replacement did not wait for retirement", err)
			case <-time.After(30 * time.Millisecond):
			}
			unblock()
			<-stopped
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("unexpected replacement success")
				}
			case <-time.After(time.Second):
				t.Fatal("replacement did not resume after retirement")
			}
			select {
			case <-dialed:
			default:
				t.Fatal("replacement did not dial after socket Close finished")
			}
			if socket.calls.Load() != 1 || c.r.sessions.Load() != 0 {
				t.Fatal("retirement leaked socket/session ownership", socket.calls.Load(), c.r.sessions.Load())
			}
		})
	}
}

// Pause after the transport has checked the dial context, but before connect
// returns its successful underlay for publication. Shutdown now rejects it.
type unpublishedConn struct {
	net.Conn
	entered, release chan struct{}
}

func (c *unpublishedConn) RemoteAddr() net.Addr {
	close(c.entered)
	<-c.release
	return c.Conn.RemoteAddr()
}

func TestClientCloseWaitsForRejectedUnderlaySocketClose(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	socket := &overlappingCloseConn{Conn: a, entered: make(chan struct{}), release: make(chan struct{})}
	conn := &unpublishedConn{Conn: socket, entered: make(chan struct{}), release: make(chan struct{})}
	c, err := NewClient(ClientConfig{Username: "alice", Password: "test-only", Servers: []Endpoint{{Host: "192.0.2.1", Ports: []PortSpec{{Port: 8964, Network: "tcp"}}}}, Transport: Transport{
		Dialer: func(context.Context, string, string) (net.Conn, error) { return conn, nil },
	}})
	if err != nil {
		t.Fatal(err)
	}
	var dialOnce, closeOnce sync.Once
	completeDial := func() { dialOnce.Do(func() { close(conn.release) }) }
	completeClose := func() { closeOnce.Do(func() { close(socket.release) }) }
	defer func() { completeDial(); completeClose(); c.Close() }()
	dialDone := make(chan error, 1)
	go func() { _, err := c.Dial(context.Background(), "tcp", "192.0.2.2:80"); dialDone <- err }()
	select {
	case <-conn.entered:
	case <-time.After(time.Second):
		t.Fatal("dial did not reach publication barrier")
	}
	closed := make(chan struct{})
	go func() { c.Close(); close(closed) }()
	hardeningWait(t, func() bool { c.mu.Lock(); defer c.mu.Unlock(); return c.closed })
	completeDial()
	select {
	case <-socket.entered:
	case <-time.After(time.Second):
		t.Fatal("unpublished underlay did not start socket Close")
	}
	select {
	case <-closed:
		t.Fatal("Client.Close returned while unpublished socket Close was executing")
	case <-time.After(50 * time.Millisecond):
	}
	c.mu.Lock()
	pending, published := c.pending, len(c.underlays)
	c.mu.Unlock()
	if pending != 1 || published != 0 {
		t.Fatal("unpublished socket lost its capacity ownership", pending, published)
	}
	completeClose()
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("Client.Close did not finish after socket Close")
	}
	if err := <-dialDone; !errors.Is(err, ErrClosed) {
		t.Fatal("rejected Dial result", err)
	}
	c.mu.Lock()
	pending = c.pending
	c.mu.Unlock()
	if socket.calls.Load() != 1 || pending != 0 || c.r.sessions.Load() != 0 {
		t.Fatal("rejected underlay retained ownership", socket.calls.Load(), pending, c.r.sessions.Load())
	}
}
