package mierudbby

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	mc "github.com/DobbyVPN/mieru-dbby/cipher"
	"github.com/DobbyVPN/mieru-dbby/internal/socks"
	"github.com/DobbyVPN/mieru-dbby/internal/wire"
)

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
