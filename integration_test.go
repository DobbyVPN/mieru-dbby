package mierudbby

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	mc "github.com/DobbyVPN/mieru-dbby/cipher"
	"github.com/DobbyVPN/mieru-dbby/compat"
	"github.com/DobbyVPN/mieru-dbby/internal/socks"
	"github.com/DobbyVPN/mieru-dbby/internal/wire"
	"io"
	"net"
	"runtime"
	"strconv"
	"sync"
	"testing"
	"time"
)

func ptr[T any](v T) *T { return &v }

type testKey struct{}

func startServer(t *testing.T, network string, mode int, legacy bool, mtus ...int) (*Server, string) {
	t.Helper()
	cfg := ServerConfig{ListenAddress: "127.0.0.1", Ports: []PortSpec{{Port: 8964, Network: network}}, Users: []User{{Name: "alice", Password: "test-only", AllowLoopbackIP: true}, {Name: "bob", Password: "other-test", AllowLoopbackIP: true}}, UnsafeLegacyUDP: legacy, TrafficPattern: &TrafficPattern{Seed: ptr(int32(0)), LowEntropy: &LowEntropy{Mode: ptr(mode)}, Padding: &Padding{MaxMiddlePaddingLen: ptr(0), MaxEndPaddingLen: ptr(0)}}, Limits: Limits{ReplayCapacity: ptr(128)}, Transport: Transport{StreamListen: func(ctx context.Context, n, a string) (net.Listener, error) {
		if ctx.Value(testKey{}) != "server" {
			return nil, errors.New("lost listener context")
		}
		return (&net.ListenConfig{}).Listen(ctx, n, "127.0.0.1:0")
	}, PacketListen: func(ctx context.Context, n, a string) (net.PacketConn, error) {
		if ctx.Value(testKey{}) != "server" {
			return nil, errors.New("lost packet context")
		}
		return (&net.ListenConfig{}).ListenPacket(ctx, n, "127.0.0.1:0")
	}, EgressDialer: func(ctx context.Context, n, a string) (net.Conn, error) {
		if ctx.Value(testKey{}) != "server" {
			return nil, errors.New("lost egress context")
		}
		return (&net.Dialer{}).DialContext(ctx, n, a)
	}, Resolver: func(ctx context.Context, h string) ([]net.IP, error) {
		if ctx.Value(testKey{}) != "server" {
			return nil, errors.New("lost resolver context")
		}
		if h == "a.test" {
			return []net.IP{net.IPv4(127, 0, 0, 1)}, nil
		}
		return nil, errors.New("unknown synthetic host")
	}}}
	if len(mtus) > 0 {
		cfg.MTU = mtus[0]
	}
	s, e := NewServer(cfg)
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(context.WithValue(context.Background(), testKey{}, "server"))
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		s.Close()
		if s.r.bytes.Load() != 0 || s.r.sessions.Load() != 0 {
			t.Errorf("server retained resources after Close: bytes=%d sessions=%d", s.r.bytes.Load(), s.r.sessions.Load())
		}
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("Serve did not finish")
		}
	})
	readyCtx, stop := context.WithTimeout(context.Background(), 3*time.Second)
	defer stop()
	if e = s.WaitReady(readyCtx); e != nil {
		t.Fatal(e)
	}
	return s, s.Listeners()[0].Address
}
func testClient(t *testing.T, network, address string, mode int, legacy, noWait bool, user, password string, mtus ...int) *Client {
	t.Helper()
	host, p, _ := net.SplitHostPort(address)
	port, _ := strconv.Atoi(p)
	mtu := 0
	if len(mtus) > 0 {
		mtu = mtus[0]
	}
	c, e := NewClient(ClientConfig{MTU: mtu, Username: user, Password: password, Servers: []Endpoint{{Host: host, Ports: []PortSpec{{Port: port, Network: network}}}}, UnsafeLegacyUDP: legacy, HandshakeNoWait: noWait, TrafficPattern: &TrafficPattern{Seed: ptr(int32(0)), LowEntropy: &LowEntropy{Mode: ptr(mode)}, Padding: &Padding{MaxMiddlePaddingLen: ptr(0), MaxEndPaddingLen: ptr(0)}}, Limits: Limits{MaxUnderlays: 1, ReplayCapacity: ptr(128)}, Transport: Transport{Dialer: func(ctx context.Context, n, a string) (net.Conn, error) {
		if ctx.Value(testKey{}) != "client" {
			return nil, errors.New("lost dial context")
		}
		return (&net.Dialer{}).DialContext(ctx, n, a)
	}}})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		c.Close()
		if c.r.bytes.Load() != 0 || c.r.sessions.Load() != 0 {
			t.Errorf("client retained resources after Close: bytes=%d sessions=%d", c.r.bytes.Load(), c.r.sessions.Load())
		}
	})
	return c
}
func testContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.WithValue(context.Background(), testKey{}, "client"), 15*time.Second)
	t.Cleanup(cancel)
	return ctx
}
func tcpDestination(t *testing.T) string {
	t.Helper()
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	cs := map[net.Conn]bool{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, e := l.Accept()
			if e != nil {
				return
			}
			mu.Lock()
			cs[c] = true
			wg.Add(1)
			mu.Unlock()
			go func() {
				defer wg.Done()
				defer c.Close()
				defer func() { mu.Lock(); delete(cs, c); mu.Unlock() }()
				buf := make([]byte, 4096)
				for {
					n, e := c.Read(buf)
					if e != nil {
						return
					}
					for i := 0; i < n; i++ {
						buf[i] ^= 0xa5
					}
					if _, e = c.Write(buf[:n]); e != nil {
						return
					}
				}
			}()
		}
	}()
	t.Cleanup(func() {
		l.Close()
		<-done
		mu.Lock()
		for c := range cs {
			c.Close()
		}
		mu.Unlock()
		wg.Wait()
	})
	return l.Addr().String()
}
func udpDestination(t *testing.T) net.Addr {
	t.Helper()
	pc, e := net.ListenPacket("udp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 65535)
		for {
			n, a, e := pc.ReadFrom(buf)
			if e != nil {
				return
			}
			for i := 0; i < n; i++ {
				buf[i] ^= 0xa5
			}
			_, _ = pc.WriteTo(buf[:n], a)
		}
	}()
	t.Cleanup(func() { pc.Close(); <-done })
	return pc.LocalAddr()
}
func transfer(t *testing.T, c *Client, ctx context.Context, dst string, n int) {
	t.Helper()
	conn, e := c.Dial(ctx, "tcp", dst)
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	challenge := make([]byte, n)
	want := make([]byte, n)
	for i := range challenge {
		challenge[i] = byte(i*31 + 17)
		want[i] = challenge[i] ^ 0xa5
	}
	if _, e = conn.Write(challenge); e != nil {
		t.Fatal(e)
	}
	got := make([]byte, n)
	if _, e = io.ReadFull(conn, got); e != nil {
		t.Fatal(e)
	}
	if sha256.Sum256(got) != sha256.Sum256(want) {
		t.Fatal("destination-confirmed response digest mismatch")
	}
}
func TestEndToEnd(t *testing.T) {
	for _, network := range []string{"tcp", "udp"} {
		for mode := 0; mode <= 4; mode++ {
			for _, noWait := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/mode%d/noWait%v", network, mode, noWait), func(t *testing.T) {
					_, address := startServer(t, network, mode, false)
					c := testClient(t, network, address, mode, false, noWait, "alice", "test-only")
					ctx := testContext(t)
					dst := tcpDestination(t)
					for _, n := range []int{1023, 1024, 1025, 32764, 32765, 32768, 32769} {
						transfer(t, c, ctx, dst, n)
					}
					udp := udpDestination(t)
					pc, e := c.ListenPacketWithOptions(ctx, PacketOptions{AllowDomainAddresses: true})
					if e != nil {
						t.Fatal(e)
					}
					defer pc.Close()
					pc.SetDeadline(time.Now().Add(10 * time.Second))
					for _, n := range []int{0, 1, 2, 255, 1200, 4096} {
						body := bytes.Repeat([]byte{0x42}, n)
						want := bytes.Repeat([]byte{0xe7}, n)
						if nwrite, e := pc.WriteTo(body, udp); e != nil || nwrite != n {
							t.Fatal(nwrite, e)
						}
						buf := make([]byte, n+1)
						nread, _, e := pc.ReadFrom(buf)
						if e != nil || !bytes.Equal(buf[:nread], want) {
							t.Fatalf("UDP payload %d: %d %v", n, nread, e)
						}
					}
					_, port, _ := net.SplitHostPort(udp.String())
					p, _ := strconv.Atoi(port)
					domain := Addr{Host: "a.test", Port: p}
					if _, e = pc.WriteTo([]byte("domain"), domain); e != nil {
						t.Fatal(e)
					}
					buf := make([]byte, 100)
					_, source, e := pc.ReadFrom(buf)
					if e != nil || source.String() != domain.String() {
						t.Fatal(source, e)
					}
				})
			}
		}
	}
}
func TestMultiUserAndConcurrentMux(t *testing.T) {
	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			s, address := startServer(t, network, 0, false)
			dst := tcpDestination(t)
			ctx := testContext(t)
			c := testClient(t, network, address, 0, false, false, "alice", "test-only")
			bob := testClient(t, network, address, 0, false, false, "bob", "other-test")
			transfer(t, bob, ctx, dst, 200)
			var wg sync.WaitGroup
			errs := make(chan error, 33)
			hold := make(chan struct{})
			ready := make(chan struct{}, 33)
			for i := 0; i < 33; i++ {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					conn, e := c.Dial(ctx, "tcp", dst)
					if e != nil {
						errs <- e
						ready <- struct{}{}
						return
					}
					defer conn.Close()
					conn.SetDeadline(time.Now().Add(10 * time.Second))
					ready <- struct{}{}
					<-hold
					b := bytes.Repeat([]byte{17}, 32+i*100)
					_, e = conn.Write(b)
					if e == nil {
						_, e = io.ReadFull(conn, b)
					}
					if e == nil {
						for _, v := range b {
							if v != 17^0xa5 {
								e = errors.New("response mismatch")
								break
							}
						}
					}
					if e != nil {
						errs <- e
					}
				}(i)
			}
			for i := 0; i < 33; i++ {
				select {
				case <-ready:
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
			}
			c.mu.Lock()
			count := len(c.underlays)
			observed := 0
			for _, u := range c.underlays {
				u.mu.Lock()
				observed += len(u.sessions)
				u.mu.Unlock()
			}
			c.mu.Unlock()
			if observed != 33 {
				t.Errorf("expected 33 simultaneous distinct session IDs, got %d", observed)
			}
			if count != 1 {
				t.Errorf("expected one observed multiplexed underlay, got %d", count)
			}
			close(hold)
			wg.Wait()
			close(errs)
			for e := range errs {
				t.Error(e)
			}
			if e := s.SetUsers([]User{{Name: "", Password: "invalid"}}); e == nil {
				t.Fatal("bad reload accepted")
			}
			transfer(t, c, ctx, dst, 77)
			if s.Metrics().Upload["alice"] == 0 || s.Metrics().Download["bob"] == 0 {
				t.Fatal("missing user accounting")
			}
		})
	}
}
func TestNegativeAuthenticationAndModes(t *testing.T) {
	for _, network := range []string{"tcp", "udp"} {
		t.Run("auth/"+network, func(t *testing.T) {
			_, a := startServer(t, network, 0, false)
			dst := tcpDestination(t)
			healthy := testClient(t, network, a, 0, false, false, "alice", "test-only")
			transfer(t, healthy, testContext(t), dst, 32)
			c := testClient(t, network, a, 0, false, false, "alice", "wrong-test")
			ctx, cancel := context.WithTimeout(context.WithValue(context.Background(), testKey{}, "client"), 150*time.Millisecond)
			defer cancel()
			if conn, e := c.Dial(ctx, "tcp", dst); e == nil {
				conn.Close()
				t.Fatal("wrong credential admitted")
			}
		})
	}
	for _, legacyServer := range []bool{false, true} {
		t.Run(fmt.Sprintf("mismatch/serverLegacy%v", legacyServer), func(t *testing.T) {
			s, a := startServer(t, "udp", 0, legacyServer)
			dst := tcpDestination(t)
			healthy := testClient(t, "udp", a, 0, legacyServer, false, "alice", "test-only")
			transfer(t, healthy, testContext(t), dst, 32)
			c := testClient(t, "udp", a, 0, !legacyServer, false, "alice", "test-only")
			ctx, cancel := context.WithTimeout(context.WithValue(context.Background(), testKey{}, "client"), 150*time.Millisecond)
			defer cancel()
			if conn, e := c.Dial(ctx, "tcp", dst); e == nil {
				conn.Close()
				t.Fatal("cross-mode transfer admitted")
			}
			if !legacyServer && s.Metrics().SafePayloadFailures == 0 {
				t.Fatal("safe payload failure not counted")
			}
		})
	}
}
func TestLegacyOptInAndDifferentModes(t *testing.T) {
	_, a := startServer(t, "udp", 0, true)
	c := testClient(t, "udp", a, 0, true, false, "alice", "test-only")
	transfer(t, c, testContext(t), tcpDestination(t), 500)
	_, a = startServer(t, "tcp", 4, false)
	c = testClient(t, "tcp", a, 1, false, false, "alice", "test-only")
	transfer(t, c, testContext(t), tcpDestination(t), 32769)
}
func TestConstructionAndCancellation(t *testing.T) {
	before := runtime.NumGoroutine()
	cfg := ClientConfig{Username: "alice", Password: "test-only", Servers: []Endpoint{{Host: "192.0.2.2", Ports: []PortSpec{{Port: 8964, Network: "tcp"}}}}}
	c, e := NewClient(cfg)
	if e != nil {
		t.Fatal(e)
	}
	if runtime.NumGoroutine() > before {
		t.Fatal("construction started goroutines")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e = c.Dial(ctx, "tcp", "a.test:80"); !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
	if len(c.UpstreamIPs()) != 1 {
		t.Fatal("missing literal IP")
	}
	c.Close()
	if _, e = c.Dial(context.Background(), "tcp", "a.test:80"); !errors.Is(e, ErrClosed) {
		t.Fatal(e)
	}
	if _, e := compat.FromMieruURI("mieru://bad"); e == nil {
		t.Fatal("invalid import")
	}
}

func TestMTUAndFirstWriteOverhead(t *testing.T) {
	for _, mtu := range []int{1280, 1400, 1500} {
		for mode := 0; mode <= 4; mode++ {
			t.Run(fmt.Sprintf("mtu%d/mode%d", mtu, mode), func(t *testing.T) {
				_, address := startServer(t, "udp", mode, false, mtu)
				c := testClient(t, "udp", address, mode, false, true, "alice", "test-only", mtu)
				opens := make(chan wire.Segment, 16)
				hash, _ := mc.Credential("alice", "test-only", "")
				key := mc.Derive(hash, mc.Slot(time.Now()))
				c.cfg.Transport.PacketDialer = func(ctx context.Context, n, a string) (net.PacketConn, error) {
					pc, err := packetDial(ctx, Transport{Dialer: c.cfg.Transport.Dialer}, n, a)
					if err != nil {
						return nil, err
					}
					return &openDatagramProbe{PacketConn: pc, key: key, opens: opens, seen: map[uint32]bool{}}, nil
				}
				dst := tcpDestination(t)
				addr, _ := socks.ParseAddr(dst)
				request, _ := socks.Request(1, addr)
				for _, total := range []int{1023, 1024, 1025} {
					transfer(t, c, testContext(t), dst, total-len(request))
					want := 0
					if mode == 0 && total <= 1024 {
						want = total
					}
					select {
					case seg := <-opens:
						if int(seg.Meta.Length) != want || len(seg.Body) != want {
							t.Fatalf("first write %d mode %d: OPEN payload=%d/%d want=%d", total, mode, seg.Meta.Length, len(seg.Body), want)
						}
						if want > 0 && !bytes.HasPrefix(seg.Body, request) {
							t.Fatal("OPEN omitted SOCKS request")
						}
					case <-time.After(time.Second):
						t.Fatal("no OPEN wire frame observed")
					}
				}
				cap := wire.MaxFragment(true, mtu, mode)
				for _, size := range []int{cap - 1, cap, cap + 1, 32769} {
					transfer(t, c, testContext(t), dst, size)
				}
			})
		}
	}
}

// Observe the encrypted wire frame actually handed to the packet socket.
// First-write delivery alone cannot distinguish OPEN piggyback from DATA.
type openDatagramProbe struct {
	net.PacketConn
	key   mc.Key
	opens chan<- wire.Segment
	seen  map[uint32]bool
}

func (p *openDatagramProbe) WriteTo(b []byte, a net.Addr) (int, error) {
	auth, _ := mc.New(p.key[:])
	seg, err := wire.OpenDatagram(auth, b, false)
	if err != nil {
		return 0, err
	}
	if seg.Meta.Type == 2 && !p.seen[seg.Meta.ID] {
		p.seen[seg.Meta.ID] = true
		p.opens <- seg
	}
	return p.PacketConn.WriteTo(b, a)
}
