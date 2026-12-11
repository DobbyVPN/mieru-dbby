package mierudbby

import (
	"bytes"
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mc "github.com/DobbyVPN/mieru-dbby/cipher"
	"github.com/DobbyVPN/mieru-dbby/internal/socks"
	"github.com/DobbyVPN/mieru-dbby/internal/wire"
	"github.com/DobbyVPN/mieru-dbby/trafficpattern"
)

func polishWait(t *testing.T, ready func() bool) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for !ready() {
		if time.Now().After(deadline) {
			t.Fatal("condition did not complete")
		}
		time.Sleep(time.Millisecond)
	}
}
func polishServer(t *testing.T, cfg ServerConfig) *Server {
	t.Helper()
	if len(cfg.Users) == 0 {
		cfg.Users = []User{{Name: "alice", Password: "test-only", AllowLoopbackIP: true}}
	}
	if cfg.TrafficPattern == nil {
		cfg.TrafficPattern = &TrafficPattern{Seed: ptr(int32(0)), Padding: &Padding{MaxMiddlePaddingLen: ptr(0), MaxEndPaddingLen: ptr(0)}}
	}
	s, e := NewServer(cfg)
	if e != nil {
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() { done <- s.Serve(context.Background()) }()
	t.Cleanup(func() { s.Close(); <-done })
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if e = s.WaitReady(ctx); e != nil {
		t.Fatal(e)
	}
	return s
}

type authDeadlineConn struct {
	net.Conn
	mu        sync.Mutex
	deadlines []time.Time
}

func (c *authDeadlineConn) SetReadDeadline(d time.Time) error {
	c.mu.Lock()
	c.deadlines = append(c.deadlines, d)
	c.mu.Unlock()
	// Compress only the test socket's wall-clock wait, preserving the deadline calls.
	return c.Conn.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
}

type authDeadlineListener struct {
	net.Listener
	accepted chan *authDeadlineConn
}

func (l *authDeadlineListener) Accept() (net.Conn, error) {
	c, e := l.Listener.Accept()
	if e != nil {
		return nil, e
	}
	wrapped := &authDeadlineConn{Conn: c}
	l.accepted <- wrapped
	return wrapped, nil
}
func TestPolishAbsoluteTCPAuthenticationDeadline(t *testing.T) {
	accepted := make(chan *authDeadlineConn, 1)
	s := polishServer(t, ServerConfig{Ports: []PortSpec{{Port: 8964, Network: "tcp"}}, Limits: Limits{MaxUnderlays: 1}, Transport: Transport{StreamListen: func(ctx context.Context, n, a string) (net.Listener, error) {
		l, e := (&net.ListenConfig{}).Listen(ctx, n, "127.0.0.1:0")
		if e != nil {
			return nil, e
		}
		return &authDeadlineListener{l, accepted}, nil
	}}})
	if s.cfg.TCPIdleTimeout != 0 {
		t.Fatal("idle-disabled case not exercised")
	}
	for _, kind := range []string{"silent", "partial-header", "trickling-header"} {
		t.Run(kind, func(t *testing.T) {
			start := time.Now()
			c, e := net.Dial("tcp", s.Listeners()[0].Address)
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			wrapped := <-accepted
			polishWait(t, func() bool { s.mu.Lock(); defer s.mu.Unlock(); return s.pendingHandshakes == 1 })
			if kind == "partial-header" {
				if _, e = c.Write(make([]byte, 31)); e != nil {
					t.Fatal(e)
				}
			}
			stopped := make(chan struct{})
			if kind == "trickling-header" {
				go func() {
					defer close(stopped)
					for i := 0; i < 20; i++ {
						if _, e := c.Write([]byte{0}); e != nil {
							return
						}
						time.Sleep(10 * time.Millisecond)
					}
				}()
			} else {
				close(stopped)
			}
			c.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
			if _, e = c.Read(make([]byte, 1)); !errors.Is(e, io.EOF) {
				t.Fatalf("authentication deadline did not close socket: %v", e)
			}
			<-stopped
			polishWait(t, func() bool {
				s.mu.Lock()
				defer s.mu.Unlock()
				return s.pendingHandshakes == 0 && len(s.underlays) == 0
			})
			wrapped.mu.Lock()
			defer wrapped.mu.Unlock()
			if len(wrapped.deadlines) != 1 || wrapped.deadlines[0].Before(start.Add(tcpAuthTimeout-time.Second)) || wrapped.deadlines[0].After(time.Now().Add(tcpAuthTimeout)) {
				t.Fatalf("absolute deadline was rearmed or absent: %v", wrapped.deadlines)
			}
		})
	}
}

type polishEgressPacket struct {
	readStarted, writeStarted, closeStarted, closed, release chan struct{}
	readOnce, writeOnce, closeOnce                           sync.Once
}

func newPolishEgressPacket() *polishEgressPacket {
	return &polishEgressPacket{readStarted: make(chan struct{}), writeStarted: make(chan struct{}), closeStarted: make(chan struct{}), closed: make(chan struct{}), release: make(chan struct{})}
}
func (p *polishEgressPacket) ReadFrom([]byte) (int, net.Addr, error) {
	p.readOnce.Do(func() { close(p.readStarted) })
	<-p.closed
	return 0, nil, net.ErrClosed
}
func (p *polishEgressPacket) WriteTo([]byte, net.Addr) (int, error) {
	p.writeOnce.Do(func() { close(p.writeStarted) })
	<-p.closed
	return 0, net.ErrClosed
}
func (p *polishEgressPacket) Close() error {
	p.closeOnce.Do(func() { close(p.closeStarted); <-p.release; close(p.closed) })
	return nil
}
func (p *polishEgressPacket) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1234}
}
func (*polishEgressPacket) SetDeadline(time.Time) error      { return nil }
func (*polishEgressPacket) SetReadDeadline(time.Time) error  { return nil }
func (*polishEgressPacket) SetWriteDeadline(time.Time) error { return nil }
func TestPolishSessionEgressCancellationRetainsPermit(t *testing.T) {
	for _, blocked := range []string{"DNS", "ReadFrom", "WriteTo", "TCP-dial"} {
		t.Run(blocked, func(t *testing.T) {
			c, _, _ := unitUDP(t)
			pc := newPolishEgressPacket()
			var releaseOnce sync.Once
			release := func() { releaseOnce.Do(func() { close(pc.release) }) }
			defer release()
			dnsStarted := make(chan struct{})
			dnsCancelled := make(chan struct{})
			dialStarted := make(chan struct{})
			dialCancelled := make(chan struct{})
			srv := &Server{usage: map[string]*usage{"": {}}, cfg: ServerConfig{Transport: Transport{
				EgressPacketListen: func(context.Context, string, string) (net.PacketConn, error) { return pc, nil },
				Resolver: func(ctx context.Context, _ string) ([]net.IP, error) {
					close(dnsStarted)
					<-ctx.Done()
					close(dnsCancelled)
					return nil, ctx.Err()
				},
				EgressDialer: func(ctx context.Context, _, _ string) (net.Conn, error) {
					close(dialStarted)
					<-ctx.Done()
					close(dialCancelled)
					<-pc.release
					return nil, ctx.Err()
				},
			}}}
			c.u.server = srv
			c.proxyActive = true
			cmd := byte(3)
			if blocked == "TCP-dial" {
				cmd = 1
			}
			request, e := socks.Request(cmd, Addr{Host: "0.0.0.0", Port: 80})
			if e != nil {
				t.Fatal(e)
			}
			receiveOK(t, c, 2, 0, 0, 16, string(request))
			done := make(chan struct{})
			go func() { defer close(done); srv.proxy(c) }()
			if blocked != "TCP-dial" {
				select {
				case <-pc.readStarted:
				case <-time.After(time.Second):
					t.Fatal("egress read unexercised")
				}
			}
			if blocked == "DNS" || blocked == "WriteTo" {
				host := "198.18.0.1"
				if blocked == "DNS" {
					host = "blocked.test"
				}
				v, e := socks.UDP(Addr{Host: host, Port: 1234}, []byte("packet"))
				if e != nil {
					t.Fatal(e)
				}
				v, e = socks.Frame(v)
				if e != nil {
					t.Fatal(e)
				}
				receiveOK(t, c, 6, 1, 0, 16, string(v))
			}
			started := pc.readStarted
			switch blocked {
			case "DNS":
				started = dnsStarted
			case "WriteTo":
				started = pc.writeStarted
			case "TCP-dial":
				started = dialStarted
			}
			select {
			case <-started:
			case <-time.After(time.Second):
				t.Fatal("blocked egress unexercised")
			}
			// Finalize while the underlay remains live, then hold egress teardown open.
			c.finalize(nil)
			if blocked == "TCP-dial" {
				select {
				case <-dialCancelled:
				case <-time.After(time.Second):
					t.Fatal("dial did not cancel")
				}
			} else {
				select {
				case <-pc.closeStarted:
				case <-time.After(time.Second):
					t.Fatal("packet socket did not cancel")
				}
			}
			if blocked == "DNS" {
				select {
				case <-dnsCancelled:
				case <-time.After(time.Second):
					t.Fatal("DNS did not cancel")
				}
			}
			if c.u.r.sessions.Load() != 1 || c.u.ctx.Err() != nil {
				t.Fatal("permit released before egress cleanup or underlay cancelled")
			}
			release()
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("egress worker survived session close")
			}
			if c.u.r.sessions.Load() != 0 || c.u.r.bytes.Load() != 0 {
				t.Fatal("egress retained admission/payload")
			}
		})
	}
}
func TestPolishNoQuotaOverflowAdmission(t *testing.T) {
	user := User{Name: "alice", Password: "test-only"}
	s, e := NewServer(ServerConfig{Ports: []PortSpec{{Port: 8964, Network: "tcp"}}, Users: []User{user}})
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	now := time.Now().Add(-5000 * time.Second)
	for i := 0; i < 4098; i++ {
		s.accountAt(user.Name, 1, 2, now.Add(time.Duration(i)*time.Second))
		if !s.quotaOK(user) {
			t.Fatalf("no-quota lockout at active second %d", i)
		}
	}
	v := s.usage[user.Name]
	if len(v.points) != 0 || v.overflowUntil != 0 || v.up != 4098 || v.down != 8196 {
		t.Fatalf("no-quota sample retention or broken totals: %+v", v)
	}
	// Historical fail-closed state must also be ignored for a no-quota snapshot.
	v.overflowUntil = time.Now().Add(time.Hour).Unix()
	if !s.quotaOK(user) {
		t.Fatal("historical quota overflow locked out no-quota user")
	}
	user.Quotas = []Quota{{Days: 1, Megabytes: 1}}
	if e = s.SetUsers([]User{user}); e != nil {
		t.Fatal(e)
	}
	v.overflowUntil = 0
	for i := 0; i < 4098; i++ {
		s.accountAt(user.Name, 1, 0, now.Add(time.Duration(i)*time.Second))
	}
	if s.quotaOK(user) {
		t.Fatal("quota overflow no longer fails closed")
	}
	user.Quotas = nil
	if e = s.SetUsers([]User{user}); e != nil {
		t.Fatal(e)
	}
	if !s.quotaOK(user) || len(v.points) != 0 || v.overflowUntil != 0 {
		t.Fatal("removing quota did not clear retention/lockout")
	}
}
func TestPolishSharedPayloadBudgetWakesTCPIntake(t *testing.T) {
	a, _, _ := unitUDP(t)
	r := a.u.r
	r.maxBytes = 4
	receiveOK(t, a, 7, 0, 0, 16, "full")
	reader, writer := net.Pipe()
	defer writer.Close()
	u := makeUnderlay(context.Background(), r, trafficpattern.Pattern{}, 1400, 4<<20, false)
	u.conn = reader
	u.peer = reader.RemoteAddr()
	b := newSession(u, 2, u.peer, mc.Key{}, User{})
	r.admit()
	r.track(b)
	u.sessions[u.sid(b.id, b.peer)] = b
	go u.run()
	t.Cleanup(func() { u.stop(); writer.Close(); <-u.done; b.discard() })
	aead, _ := mc.New(b.key[:])
	stream := wire.Stream{AEAD: aead}
	frame, e := stream.Encode(wire.Metadata{Type: 3, ID: b.id, Length: 4, Timestamp: uint32(time.Now().Unix() / 60)}, []byte("wake"), nil, nil, 0)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = writer.Write(frame); e != nil {
		t.Fatal(e)
	}
	polishWait(t, func() bool { b.mu.Lock(); defer b.mu.Unlock(); return b.recv == 1 })
	b.mu.Lock()
	blocked := b.inBytes == 0
	b.mu.Unlock()
	if !blocked || r.bytes.Load() != 4 {
		t.Fatal("shared-budget backpressure unexercised")
	}
	if _, e = io.ReadFull(a, make([]byte, 4)); e != nil {
		t.Fatal(e)
	}
	b.SetReadDeadline(time.Now().Add(time.Second))
	got := make([]byte, 4)
	if _, e = io.ReadFull(b, got); e != nil || string(got) != "wake" {
		t.Fatalf("other session did not wake TCP intake: %q %v", got, e)
	}
}
func TestPolishUpstreamIPCacheBoundAndActivePins(t *testing.T) {
	var answer atomic.Uint32
	var peersMu sync.Mutex
	var peers []net.Conn
	c, e := NewClient(ClientConfig{Username: "alice", Password: "test-only", Multiplexing: "off", Servers: []Endpoint{{Host: "upstream.test", Ports: []PortSpec{{Port: 8964, Network: "tcp"}}}}, Transport: Transport{
		Resolver: func(context.Context, string) ([]net.IP, error) {
			n := answer.Add(1)
			return []net.IP{net.IPv4(198, 18, byte(n>>8), byte(n))}, nil
		},
		Dialer: func(context.Context, string, string) (net.Conn, error) {
			a, b := net.Pipe()
			peersMu.Lock()
			peers = append(peers, b)
			peersMu.Unlock()
			return a, nil
		},
	}})
	if e != nil {
		t.Fatal(e)
	}
	defer func() {
		c.Close()
		peersMu.Lock()
		defer peersMu.Unlock()
		for _, p := range peers {
			p.Close()
		}
	}()
	active, e := c.newSession(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	pin := active.u.upstreamIP.String()
	for i := 0; i < maxUpstreamIPs+32; i++ {
		u, e := c.connect(context.Background())
		if e != nil {
			t.Fatal(e)
		}
		u.stop()
	}
	ips := c.UpstreamIPs()
	contains := func(v []net.IP, ip string) bool {
		for _, p := range v {
			if p.String() == ip {
				return true
			}
		}
		return false
	}
	if len(ips) > maxUpstreamIPs || !contains(ips, pin) {
		t.Fatalf("cache grew/lost active address: count=%d pin=%s", len(ips), pin)
	}
	ips, e = c.UpstreamIPsContext(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	if len(ips) != 2 || !contains(ips, pin) {
		t.Fatal("DNS refresh removed a live underlay's address", ips)
	}
	for _, ip := range ips {
		for i := range ip {
			ip[i] = 0
		}
	}
	if !contains(c.UpstreamIPs(), pin) {
		t.Fatal("caller mutated cached address")
	}
	active.u.stop()
	ips, e = c.UpstreamIPsContext(context.Background())
	if e != nil || len(ips) != 1 || contains(ips, pin) {
		t.Fatal("retired address remained pinned", ips, e)
	}
}
func TestPolishREADMECommandsPolicyAndMeasurements(t *testing.T) {
	content, e := os.ReadFile("README.md")
	if e != nil {
		t.Fatal(e)
	}
	readme := string(content)
	for _, claim := range []string{"go vet ./...", "go build ./...", "go test -race ./...", "0.0.0.0:0", "per-datagram `Policy`", "-mod=vendor"} {
		if !strings.Contains(readme, claim) {
			t.Errorf("README missing %q", claim)
		}
	}
	lines, tests := 0, 0
	e = filepath.WalkDir(".", func(path string, d fs.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if d.IsDir() {
			if d.Name() == "vendor" || strings.HasPrefix(d.Name(), ".") && path != "." {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		b, e := os.ReadFile(path)
		if e != nil {
			return e
		}
		if !strings.HasSuffix(path, "_test.go") {
			lines += bytes.Count(b, []byte{'\n'})
			return nil
		}
		f, e := parser.ParseFile(token.NewFileSet(), path, b, 0)
		if e != nil {
			return e
		}
		for _, decl := range f.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil && strings.HasPrefix(fn.Name.Name, "Test") && fn.Name.Name != "TestMain" {
				tests++
			}
		}
		return nil
	})
	if e != nil {
		t.Fatal(e)
	}
	for _, metric := range []string{"| Go source lines (excluding tests and vendor) | " + strconv.Itoa(lines) + " |", "| Top-level tests | " + strconv.Itoa(tests) + " |"} {
		if !strings.Contains(readme, metric) {
			t.Error("README measurement needs update:", metric)
		}
	}
}

type polishEgressStream struct {
	net.Conn
	writing chan struct{}
	once    sync.Once
}

func (c *polishEgressStream) Write(b []byte) (int, error) {
	c.once.Do(func() { close(c.writing) })
	return c.Conn.Write(b)
}
func TestPolishTCPEgressTailDrainAndHardCancellation(t *testing.T) {
	for _, drain := range []bool{true, false} {
		name := "clean-tail-drain"
		if !drain {
			name = "hard-stop-blocked-write"
		}
		t.Run(name, func(t *testing.T) {
			c, _, _ := unitUDP(t)
			out, peer := net.Pipe()
			defer out.Close()
			defer peer.Close()
			wrapped := &polishEgressStream{Conn: out, writing: make(chan struct{})}
			srv := &Server{usage: map[string]*usage{"": {}}, cfg: ServerConfig{Transport: Transport{EgressDialer: func(context.Context, string, string) (net.Conn, error) { return wrapped, nil }}}}
			c.u.server = srv
			c.proxyActive = true
			req, _ := socks.Request(1, Addr{Host: "198.18.0.1", Port: 80})
			body := bytes.Repeat([]byte("tail"), 32768)
			receiveOK(t, c, 2, 0, 0, 16, string(req))
			receiveOK(t, c, 6, 1, 0, 16, string(body))
			done := make(chan struct{})
			go func() { defer close(done); srv.proxy(c) }()
			select {
			case <-wrapped.writing:
			case <-time.After(time.Second):
				t.Fatal("blocked TCP egress unexercised")
			}
			c.finalize(nil)
			if c.u.r.sessions.Load() != 1 {
				t.Fatal("permit released before buffered egress drained")
			}
			if drain {
				peer.SetReadDeadline(time.Now().Add(time.Second))
				got, e := io.ReadAll(peer)
				if e != nil || !bytes.Equal(got, body) {
					t.Fatalf("session cancellation lost readable tail: %d bytes %v", len(got), e)
				}
			} else {
				// A parent stop must interrupt even a clean-close drain already in progress.
				c.u.stop()
			}
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("TCP egress survived cleanup")
			}
			if c.u.r.sessions.Load() != 0 || c.u.r.bytes.Load() != 0 {
				t.Fatal("TCP cleanup retained resources")
			}
		})
	}
}
