package mierudbby

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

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
