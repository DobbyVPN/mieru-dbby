package mierudbby

import (
	"context"
	"errors"
	"io"
	"net"
	"runtime"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

type switchCarrier struct {
	net.PacketConn
	closed atomic.Int32
	down   atomic.Bool
	faults atomic.Int32
}

func (s *switchCarrier) WriteTo(p []byte, to net.Addr) (int, error) {
	if s.down.Load() {
		s.faults.Add(1)
		return 0, &net.OpError{Op: "write", Net: "udp", Err: syscall.ENETUNREACH}
	}
	return s.PacketConn.WriteTo(p, to)
}

func verifyExisting(t *testing.T, c net.Conn) {
	t.Helper()
	if err := c.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte{0x42}); err != nil {
		t.Fatal(err)
	}
	var p [1]byte
	if _, err := io.ReadFull(c, p[:]); err != nil || p[0] != 0xe7 {
		t.Fatalf("established session: %x %v", p, err)
	}
	if err := c.SetDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
}

func TestCarrierPathLost(t *testing.T) {
	t.Run("write-error", func(t *testing.T) { exerciseCarrierChange(t, false) })
	t.Run("explicit-signal", func(t *testing.T) { exerciseCarrierChange(t, true) })
}
func exerciseCarrierChange(t *testing.T, signal bool) {
	server := hardeningServer(t, ServerConfig{Ports: []PortSpec{{Port: 8964, Network: "udp"}}, Transport: Transport{PacketListen: func(ctx context.Context, n, _ string) (net.PacketConn, error) {
		return (&net.ListenConfig{}).ListenPacket(ctx, n, "127.0.0.1:0")
	}}})
	c := testClient(t, "udp", server.Listeners()[0].Address, 0, false, false, "alice", "test-only")
	c.cfg.Limits.MaxUnderlays = 3
	var sockets []*switchCarrier
	c.cfg.Transport.PacketDialer = func(ctx context.Context, n, _ string) (net.PacketConn, error) {
		pc, e := (&net.ListenConfig{}).ListenPacket(ctx, n, "127.0.0.1:0")
		if e != nil {
			return nil, e
		}
		s := &switchCarrier{PacketConn: pc}
		sockets = append(sockets, s)
		return s, nil
	}
	dst := tcpDestination(t)
	ctx := testContext(t)
	var live []net.Conn
	for i := 0; i < 3; i++ {
		x, e := c.Dial(ctx, "tcp", dst)
		if e != nil {
			t.Fatal(e)
		}
		defer x.Close()
		live = append(live, x)
		if len(sockets) != i+1 {
			t.Fatal("reused a failed path")
		}
		for _, l := range live {
			verifyExisting(t, l)
		}
		if i == 2 {
			break
		}
		if signal {
			if c.InvalidateUDPPath() != 1 || c.InvalidateUDPPath() != 0 {
				t.Fatal("unexpected exclusion count")
			}
			verifyExisting(t, x)
			continue
		}
		// Force the next admission onto the current carrier, avoiding random selection.
		c.mu.Lock()
		c.cfg.Limits.MaxUnderlays = i + 1
		c.mu.Unlock()
		// Isolate a failed OPEN from an unrelated pending ACK on the
		// live session. A failed ACK aborts its own session independently.
		previous := live[i].(*proxyConn).session
		previous.outputMu.Lock()
		sockets[i].down.Store(true)
		x, e = c.Dial(ctx, "tcp", dst)
		sockets[i].down.Store(false)
		previous.outputMu.Unlock()
		c.mu.Lock()
		c.cfg.Limits.MaxUnderlays = 3
		c.mu.Unlock()
		if x != nil || !errors.Is(e, syscall.ENETUNREACH) {
			t.Fatalf("first failed open must be visible: %v", e)
		}
		if sockets[i].faults.Load() == 0 {
			t.Fatal("no failure injected")
		}
	}
	for range 20 {
		x, e := c.Dial(ctx, "tcp", dst)
		if e != nil {
			t.Fatal(e)
		}
		if x.(*proxyConn).session.u != live[2].(*proxyConn).session.u {
			t.Fatal("readmitted quarantined socket")
		}
		x.Close()
	}
	for _, l := range live {
		verifyExisting(t, l)
	}

	for _, conn := range live[:2] {
		if err := conn.Close(); err != nil {
			t.Fatal(err)
		}
	}
	hardeningWait(t, func() bool {
		for _, conn := range live[:2] {
			u := conn.(*proxyConn).session.u
			u.mu.Lock()
			n := len(u.sessions)
			u.mu.Unlock()
			if n != 0 {
				return false
			}
		}
		return true
	})
	next, err := c.Dial(ctx, "tcp", dst)
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	hardeningWait(t, func() bool { return sockets[0].closed.Load() == 1 && sockets[1].closed.Load() == 1 })
	verifyExisting(t, live[2])
	verifyExisting(t, next)
}
func (s *switchCarrier) Close() error {
	s.closed.Add(1)
	return s.PacketConn.Close()
}
func TestCarrierErrors(t *testing.T) {
	if lostUDPPath(&net.OpError{Op: "write", Net: "udp", Err: syscall.Errno(10051)}) != (runtime.GOOS == "windows") {
		t.Fatal("incorrect Windows network unreachable classification")
	}
	for _, e := range []error{nil, net.ErrClosed, syscall.EHOSTUNREACH, syscall.ECONNREFUSED, syscall.ENOBUFS, context.DeadlineExceeded} {
		if lostUDPPath(e) {
			t.Fatalf("unrelated error classified as path loss: %v", e)
		}
	}
	if !lostUDPPath(&net.OpError{Op: "write", Net: "udp", Err: syscall.ENETUNREACH}) {
		t.Fatal("missed network failure")
	}
}

func TestUDPPathDuringDial(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	var first *switchCarrier
	var n atomic.Int32
	c, e := NewClient(ClientConfig{Username: "alice", Password: "test-only", Servers: []Endpoint{{Host: "192.0.2.1", Ports: []PortSpec{{Port: 8964, Network: "udp"}}}}, Limits: Limits{MaxUnderlays: 1}, Transport: Transport{PacketDialer: func(ctx context.Context, network, _ string) (net.PacketConn, error) {
		pc, err := (&net.ListenConfig{}).ListenPacket(ctx, "udp4", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		if n.Add(1) == 1 {
			first = &switchCarrier{PacketConn: pc}
			close(started)
			<-release
			return first, nil
		}
		return pc, nil
	}}})
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	ctx := testContext(t)
	result := make(chan error, 1)
	go func() { _, err := c.newSession(ctx); result <- err }()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	c.InvalidateUDPPath()
	close(release)
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	if n.Load() != 2 || first.closed.Load() != 1 {
		t.Fatal("did not retire stale in-flight socket")
	}
	if c.InvalidateUDPPath() != 1 || c.InvalidateUDPPath() != 0 {
		t.Fatal("repeated path invalidation")
	}
	if _, err := c.newSession(ctx); !errors.Is(err, ErrCapacity) {
		t.Fatalf("bypassed active capacity: %v", err)
	}
}
