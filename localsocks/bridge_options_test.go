package localsocks

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	mieru "github.com/DobbyVPN/mieru-dbby"
	"github.com/DobbyVPN/mieru-dbby/internal/socks"
)

func openTestBridge(t *testing.T, c *mieru.Client, opts Options) *Bridge {
	t.Helper()
	b, err := New(context.Background(), c, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := b.CloseContext(ctx); err != nil {
			t.Error("bridge cleanup stalled", err)
		}
	})
	if err := b.Open(); err != nil {
		t.Fatal(err)
	}
	return b
}

func greetLocal(t *testing.T, b *Bridge) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp", b.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	var greeting [2]byte
	if _, err := io.ReadFull(c, greeting[:]); err != nil || greeting != [2]byte{5, 0} {
		t.Fatal("local greeting", greeting, err)
	}
	return c
}

func clientWithDialer(t *testing.T, dialer func(context.Context, string, string) (net.Conn, error)) *mieru.Client {
	t.Helper()
	c, err := mieru.NewClient(mieru.ClientConfig{
		Username: "alice", Password: "test-only",
		Servers:   []mieru.Endpoint{{Host: "192.0.2.2", Ports: []mieru.PortSpec{{Port: 8964, Network: "tcp"}}}},
		Transport: mieru.Transport{Dialer: dialer},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func waitForErrorCallbacks(t *testing.T, b *Bridge) {
	t.Helper()
	// Call only after bridge workers stop, so no new callbacks can be started.
	deadline := time.Now().Add(3 * time.Second)
	for len(b.errSem) != 0 {
		if time.Now().After(deadline) {
			t.Fatal("error callbacks did not finish")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestMaxConnectionsValidation(t *testing.T) {
	c := client(t)
	for _, tc := range []struct {
		limit int
		want  int // zero means invalid
	}{
		{-1, 0},
		{4097, 0},
		{0, 256},
		{1, 1},
		{300, 300},
		{4096, 4096},
	} {
		t.Run(fmt.Sprint(tc.limit), func(t *testing.T) {
			b, err := New(context.Background(), c, Options{Authentication: "none", MaxConnections: tc.limit})
			if b != nil {
				defer b.Close()
			}
			if tc.want == 0 {
				if err == nil || !strings.Contains(err.Error(), "maxConnections") {
					t.Fatal("invalid limit accepted or unclear error", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if b.opts.MaxConnections != tc.want {
				t.Fatalf("MaxConnections = %d, want %d", b.opts.MaxConnections, tc.want)
			}
		})
	}
}

func TestMaxConnectionsAccepts300(t *testing.T) {
	const limit = 300
	b := openTestBridge(t, client(t), Options{Authentication: "none", MaxConnections: limit})
	locals := make([]net.Conn, 0, limit)
	for range limit {
		locals = append(locals, greetLocal(t, b))
	}
	b.mu.Lock()
	active := len(b.conns)
	b.mu.Unlock()
	if active != limit {
		t.Fatalf("active connections = %d, want %d", active, limit)
	}
	// All 300 sockets stay open together. Complete a request on each to prove
	// they are being served, rather than merely sitting in the listen backlog.
	request, err := socks.Request(2, mieru.Addr{Host: "198.18.0.1", Port: 80})
	if err != nil {
		t.Fatal(err)
	}
	for i, c := range locals {
		c.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := c.Write(request); err != nil {
			t.Fatalf("connection %d: %v", i, err)
		}
		if _, err := socks.ReadReply(c); !errors.Is(err, socks.ReplyError(7)) {
			t.Fatalf("connection %d was dropped: %v", i, err)
		}
	}
}

func TestBridgeErrorHookPreservesErrorsAndCanClose(t *testing.T) {
	for _, op := range []string{"accept", "dial", "udp_associate", "udp_relay"} {
		t.Run(op, func(t *testing.T) {
			sentinel := errors.New("test transport failure")
			underlying := &net.OpError{Op: "test", Net: "tcp", Err: fmt.Errorf("transport: %w", sentinel)}
			type report struct {
				op       string
				err      error
				address  string
				closeErr error
			}
			var mu sync.Mutex
			var reports []report
			var b *Bridge
			bridgeReady := make(chan struct{})
			canClose := make(chan struct{})
			releaseClose := func() {
				select {
				case <-canClose:
				default:
					close(canClose)
				}
			}
			defer releaseClose()
			opts := Options{Authentication: "none", OnError: func(op string, err error) {
				<-bridgeReady
				// Check mutex re-entrancy as well as Close's worker join. The
				// channel publishes b safely even when setup starts its workers.
				b.mu.Lock()
				b.mu.Unlock()
				address := b.ProxyAddress()
				<-canClose
				closeErr := b.Close()
				mu.Lock()
				reports = append(reports, report{op, err, address, closeErr})
				mu.Unlock()
			}}
			if op == "udp_relay" {
				opts.Transport.PacketListen = func(context.Context, string, string) (net.PacketConn, error) {
					return nil, underlying
				}
				b, _ = udpBridge(t, "tcp", mieru.User{Name: "alice", Password: "test-only", AllowLoopbackIP: true}, opts)
			} else {
				var c *mieru.Client
				if op == "accept" {
					c = client(t)
					opts.MaxConnections = 1
				} else {
					c = clientWithDialer(t, func(context.Context, string, string) (net.Conn, error) {
						return nil, underlying
					})
				}
				b = openTestBridge(t, c, opts)
			}
			close(bridgeReady)
			local := greetLocal(t, b)
			if op == "accept" {
				var err error
				local, err = net.DialTimeout("tcp", b.Addr().String(), 3*time.Second)
				if err != nil {
					t.Fatal(err)
				}
				defer local.Close()
				// Rejection must close this socket before the callback closes b.
				local.SetReadDeadline(time.Now().Add(3 * time.Second))
				if n, err := local.Read(make([]byte, 1)); n != 0 || err == nil {
					t.Fatal("rejected connection left open", n, err)
				} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
					t.Fatal("rejected connection timed out", err)
				}
			} else {
				cmd := byte(3)
				if op == "dial" {
					cmd = 1
				}
				request, err := socks.Request(cmd, mieru.Addr{Host: "198.18.0.1", Port: 80})
				if err != nil {
					t.Fatal(err)
				}
				if _, err := local.Write(request); err != nil {
					t.Fatal(err)
				}
			}
			releaseClose()
			select {
			case <-b.watchDone:
			case <-time.After(3 * time.Second):
				t.Fatal("error callback missing or deadlocked in Bridge method")
			}
			waitForErrorCallbacks(t, b)
			mu.Lock()
			defer mu.Unlock()
			if len(reports) != 1 {
				t.Fatalf("error callbacks = %d, want 1: %+v", len(reports), reports)
			}
			got := reports[0]
			if got.op != op || got.address != b.ProxyAddress() || got.closeErr != nil {
				t.Fatal("unexpected callback result", got)
			}
			if op == "accept" {
				if !errors.Is(got.err, mieru.ErrCapacity) || !strings.Contains(got.err.Error(), "limit of 1") {
					t.Fatal("unclear capacity error", got.err)
				}
				if strings.Contains(got.err.Error(), "alice") || strings.Contains(got.err.Error(), "test-only") {
					t.Fatal("capacity error contains credentials")
				}
			} else {
				var typed *net.OpError
				if got.err != underlying || !errors.Is(got.err, sentinel) || !errors.As(got.err, &typed) || typed != underlying {
					t.Fatal("underlying error lost", got.err)
				}
			}
		})
	}
}

func TestBridgeCloseDuringSetupDoesNotReportErrors(t *testing.T) {
	for _, op := range []string{"dial", "udp_associate", "udp_relay"} {
		t.Run(op, func(t *testing.T) {
			entered := make(chan struct{})
			var mu sync.Mutex
			var reports []string
			opts := Options{Authentication: "none", OnError: func(op string, err error) {
				mu.Lock()
				reports = append(reports, op)
				mu.Unlock()
			}}
			var b *Bridge
			if op == "udp_relay" {
				opts.Transport.PacketListen = func(ctx context.Context, _, _ string) (net.PacketConn, error) {
					close(entered)
					<-ctx.Done()
					return nil, ctx.Err()
				}
				b, _ = udpBridge(t, "tcp", mieru.User{Name: "alice", Password: "test-only", AllowLoopbackIP: true}, opts)
			} else {
				c := clientWithDialer(t, func(ctx context.Context, _, _ string) (net.Conn, error) {
					close(entered)
					<-ctx.Done()
					return nil, ctx.Err()
				})
				b = openTestBridge(t, c, opts)
			}
			local := greetLocal(t, b)
			cmd := byte(3)
			if op == "dial" {
				cmd = 1
			}
			request, err := socks.Request(cmd, mieru.Addr{Host: "198.18.0.1", Port: 80})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := local.Write(request); err != nil {
				t.Fatal(err)
			}
			select {
			case <-entered:
			case <-time.After(3 * time.Second):
				t.Fatal("setup did not reach blocked transport")
			}
			closed := make(chan error, 1)
			go func() { closed <- b.Close() }()
			select {
			case err := <-closed:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("Close did not cancel blocked setup")
			}
			waitForErrorCallbacks(t, b)
			mu.Lock()
			defer mu.Unlock()
			if len(reports) != 0 {
				t.Fatal("shutdown reported errors", reports)
			}
		})
	}
}

func TestBridgeErrorHookBoundedConcurrency(t *testing.T) {
	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	defer unblock()
	var mu sync.Mutex
	var active, peak, calls int
	b := openTestBridge(t, client(t), Options{Authentication: "none", MaxConnections: 1, OnError: func(string, error) {
		mu.Lock()
		active++
		calls++
		peak = max(peak, active)
		mu.Unlock()
		<-release
		mu.Lock()
		active--
		mu.Unlock()
	}})
	greetLocal(t, b) // Keep the bridge at capacity throughout the flood.
	for range 128 {
		c, err := net.DialTimeout("tcp", b.Addr().String(), 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		c.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, err := c.Read(make([]byte, 1))
		c.Close()
		if n != 0 || err == nil {
			t.Fatal("refused connection left open", n, err)
		} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
			t.Fatal("refused connection timed out while error callbacks blocked", err)
		}
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		mu.Lock()
		started := calls
		mu.Unlock()
		if started >= 8 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("error callbacks = %d, want 8 blocked callbacks", started)
		}
		time.Sleep(time.Millisecond)
	}
	// Close must finish even while callbacks are blocked.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := b.CloseContext(ctx); err != nil {
		t.Fatal("blocked callbacks stalled bridge shutdown", err)
	}
	unblock()
	waitForErrorCallbacks(t, b)
	mu.Lock()
	defer mu.Unlock()
	if peak > 8 || calls != 8 || active != 0 {
		t.Fatalf("error callbacks: peak=%d calls=%d active=%d; want peak <= 8, calls=8, active=0", peak, calls, active)
	}
}
