package mierudbby

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mc "github.com/DobbyVPN/mieru-dbby/cipher"
	"github.com/DobbyVPN/mieru-dbby/internal/socks"
	"github.com/DobbyVPN/mieru-dbby/internal/wire"
	"github.com/DobbyVPN/mieru-dbby/trafficpattern"
)

func TestImpossiblePayloadReservations(t *testing.T) {
	for _, udp := range []bool{false, true} {
		s, _, _ := unitUDP(t)
		s.u.udp = udp
		s.u.recvLimit = 3
		if udp {
			if err := s.queue(6, 0, []byte("xx")); !errors.Is(err, ErrCapacity) {
				t.Fatal(err)
			}
		} else {
			if err := s.receive(wire.Segment{Meta: wire.Metadata{Type: 7}, Body: []byte("four")}); !errors.Is(err, ErrCapacity) {
				t.Fatal(err)
			}
		}
		if s.send != 0 || s.recv != 0 || s.u.r.bytes.Load() != 0 {
			t.Fatal("impossible reservation changed state")
		}
	}
}

func TestTCPAuthenticationDeadlineDuringAdmission(t *testing.T) {
	server, err := NewServer(ServerConfig{Ports: []PortSpec{{Port: 8964, Network: "tcp"}}, Users: []User{{Name: "alice", Password: "test-only"}}})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	a, b := net.Pipe()
	defer b.Close()
	u := makeUnderlay(context.Background(), server.r, trafficpattern.Pattern{}, 1400, 4<<20, false)
	u.conn, u.peer, u.server = a, a.RemoteAddr(), server
	u.authDeadline = time.Now().Add(150 * time.Millisecond)
	server.r.reserve(int(server.r.maxBytes))
	defer server.r.release(int(server.r.maxBytes))
	go u.run()
	defer func() { u.stop(); <-u.done }()
	hash, _ := mc.Credential("alice", "test-only", "")
	key := mc.Derive(hash, mc.Slot(time.Now()))
	aead, _ := mc.New(key[:])
	stream := wire.Stream{AEAD: aead}
	frame, err := stream.Encode(wire.Metadata{Type: 2, ID: 1, Length: 1, Timestamp: uint32(time.Now().Unix() / 60)}, []byte{5}, nil, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	b.SetWriteDeadline(time.Now().Add(time.Second))
	if _, err = b.Write(frame); err != nil {
		t.Fatal(err)
	}
	select {
	case <-u.done:
	case <-time.After(time.Second):
		t.Fatal("admission outlived authentication deadline")
	}
	server.r.discardAll()
	if server.r.sessions.Load() != 0 || server.usage["alice"].active != 0 {
		t.Fatal("admission leaked permit")
	}
}

func TestTCPRefusalDoesNotWaitForProxyBacklog(t *testing.T) {
	server, err := NewServer(ServerConfig{Ports: []PortSpec{{Port: 8964, Network: "tcp"}}, Users: []User{{Name: "alice", Password: "test-only"}}})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	a, b := net.Pipe()
	defer b.Close()
	u := makeUnderlay(context.Background(), server.r, trafficpattern.Pattern{}, 1400, 4<<20, false)
	u.conn, u.peer, u.server = a, a.RemoteAddr(), server
	defer u.stop()
	u.admission = make(chan struct{}, 1)
	u.admission <- struct{}{}
	server.r.maxSessions = 0 // refuse capacity while a proxy owns the backlog
	done := make(chan error, 1)
	go func() {
		done <- u.dispatch(wire.Segment{Meta: wire.Metadata{Type: 2, ID: 1}}, u.peer, mc.Key{}, server.registry.users[0].user)
	}()

	aead, _ := mc.New(make([]byte, 32))
	stream := wire.Stream{AEAD: aead}
	b.SetReadDeadline(time.Now().Add(time.Second))
	seg, err := stream.Read(b, nil)
	if err != nil || seg.Meta.Type != 4 || seg.Meta.Status != 1 {
		t.Fatal("missing capacity refusal", seg, err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if len(u.sessions) != 0 || server.r.sessions.Load() != 0 || len(u.admission) != 1 {
		t.Fatal("refusal consumed proxy backlog ownership")
	}
}

// Neither generation permits an admission with old credentials: the old quota
// is exhausted; the replacement password is different and has no quotas. A
// split credential/quota check can erase the old counters and accept anyway.
func TestReloadAdmissionIsAtomic(t *testing.T) {
	for trial := 0; trial < 100; trial++ {
		original := User{Name: "alice", Password: "old-test", Quotas: []Quota{{Days: 1, Megabytes: 1}}}
		server, err := NewServer(ServerConfig{Ports: []PortSpec{{Port: 8964, Network: "tcp"}}, Users: []User{original}})
		if err != nil {
			t.Fatal(err)
		}
		_, pin, err := server.admitUser(original)
		if err != nil {
			t.Fatal("healthy original admission failed", err)
		}
		server.releaseUsage(original.Name, pin)
		server.account("alice", 3<<20, 0)
		start := make(chan struct{})
		var wg sync.WaitGroup
		failures := make(chan struct{}, 64)
		for i := 0; i < 64; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				for j := 0; j < 20; j++ {
					_, v, err := server.admitUser(original)
					if err == nil {
						server.releaseUsage(original.Name, v)
						failures <- struct{}{}
						return
					}
				}
			}()
		}
		// Queue admission contenders before the reload. Contention forces
		// separate credential/quota locks to compete with publication, rather
		// than letting every tiny operation finish before the reloader runs.
		server.mu.Lock()
		close(start)
		time.Sleep(time.Millisecond)
		wg.Add(1)
		reloaded := make(chan error, 1)
		replacement := User{Name: "alice", Password: "new-test"}
		go func() { defer wg.Done(); reloaded <- server.SetUsers([]User{replacement}) }()
		time.Sleep(time.Millisecond)
		server.mu.Unlock()
		wg.Wait()
		if err := <-reloaded; err != nil {
			t.Fatal(err)
		}
		_, pin, err = server.admitUser(replacement)
		if err != nil {
			t.Fatal("healthy replacement admission failed", err)
		}
		server.releaseUsage(replacement.Name, pin)
		server.mu.Lock()
		active := server.usage[replacement.Name].active
		server.mu.Unlock()
		server.Close()
		if active != 0 {
			t.Fatal("admission leaked usage references", active)
		}
		if len(failures) > 0 {
			t.Fatal("admitted credentials that were never eligible in either registry generation")
		}
	}
}

type reloadDuringDiscovery struct {
	context.Context
	calls  atomic.Int32
	reload func()
}

func (c *reloadDuringDiscovery) Err() error {
	if c.calls.Add(1) == 2 {
		c.reload()
	}
	return c.Context.Err()
}
func TestDiscoveryRetriesUnsuccessfulStaleGeneration(t *testing.T) {
	server, err := NewServer(ServerConfig{Ports: []PortSpec{{Port: 8964, Network: "tcp"}}, Users: []User{{Name: "alice", Password: "old-test"}}})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	fresh := User{Name: "alice", Password: "new-test"}
	hash, _ := mc.Credential(fresh.Name, fresh.Password, "")
	key := mc.Derive(hash, mc.Slot(time.Now()))
	aead, _ := mc.New(key[:])
	nonce, _ := mc.Fresh(fresh.Name, nil)
	ctx := &reloadDuringDiscovery{Context: context.Background(), reload: func() {
		if err := server.SetUsers([]User{fresh}); err != nil {
			t.Fatal(err)
		}
	}}
	_, got, user, err := server.discoverContext(ctx, nonce[:], aead.Seal(nil, nonce[:], make([]byte, 32), nil))
	if err != nil || got != key || user.Password != fresh.Password {
		t.Fatal("stale failed trial was final", user, err)
	}
}

func TestPartialWriteAccounting(t *testing.T) {
	s, _, _ := unitUDP(t)
	server := &Server{r: s.u.r, usage: map[string]*usage{"alice": {}}}
	s.u.server = server
	s.user.Name = "alice"
	cap := wire.MaxFragment(true, s.u.mtu, 0)
	s.u.recvLimit = 3 * cap // only the first fragment fits without ACK
	s.SetWriteDeadline(time.Now().Add(20 * time.Millisecond))
	n, err := s.Write(bytes.Repeat([]byte{1}, cap+1))
	if n != cap || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal(n, err)
	}
	if got := server.Metrics().Download["alice"]; got != uint64(n) {
		t.Fatal("partial write not counted once", got, n)
	}
}

func TestServerOwnsBindingsAndNormalizedDNS(t *testing.T) {
	ports := []PortSpec{{Port: 8964, Network: "tcp"}}
	hosts := map[string]string{"EXAMPLE.TEST.": "192.0.2.1"}
	var bound string
	server, err := NewServer(ServerConfig{ListenAddress: "127.0.0.1", Ports: ports, Users: []User{{Name: "alice", Password: "test-only"}}, DNS: DNS{Hosts: hosts}, Transport: Transport{StreamListen: func(ctx context.Context, n, a string) (net.Listener, error) {
		bound = a
		return (&net.ListenConfig{}).Listen(ctx, n, "127.0.0.1:0")
	}}})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	ports[0] = PortSpec{Port: -1, Network: "invalid"}
	hosts["EXAMPLE.TEST."] = "192.0.2.2"
	done := make(chan error, 1)
	go func() { done <- server.Serve(context.Background()) }()
	if err = server.WaitReady(testContext(t)); err != nil {
		t.Fatal(err)
	}
	if bound != "127.0.0.1:8964" {
		t.Fatal("startup used caller storage", bound)
	}
	addrs, err := server.destinations(context.Background(), Addr{Host: "Example.Test.", Port: 80})
	if err != nil || len(addrs) != 1 || addrs[0].Host != "192.0.2.1" {
		t.Fatal(addrs, err)
	}
	server.Close()
	<-done
	_, err = NewServer(ServerConfig{Ports: []PortSpec{{Port: 8964, Network: "tcp"}}, Users: []User{{Name: "alice", Password: "test-only"}}, DNS: DNS{Hosts: map[string]string{"EXAMPLE.test.": "192.0.2.1", "example.test": "192.0.2.2"}}})
	if err == nil {
		t.Fatal("ambiguous normalized hosts accepted")
	}
}

func TestInactiveUnderlaysReclaimedAtCapacity(t *testing.T) {
	for _, kind := range []string{"off", "aged-udp", "volume", "disabled"} {
		t.Run(kind, func(t *testing.T) {
			var peers []net.Conn
			network := "tcp"
			if kind == "aged-udp" {
				network = "udp"
			}
			c, err := NewClient(ClientConfig{Username: "alice", Password: "test-only", Limits: Limits{MaxUnderlays: 1}, Servers: []Endpoint{{Host: "192.0.2.1", Ports: []PortSpec{{Port: 8964, Network: network}}}}, Transport: Transport{PacketDialer: func(context.Context, string, string) (net.PacketConn, error) {
				return net.ListenPacket("udp", "127.0.0.1:0")
			}, Dialer: func(context.Context, string, string) (net.Conn, error) {
				a, b := net.Pipe()
				peers = append(peers, b)
				return a, nil
			}}})
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				c.Close()
				for _, p := range peers {
					p.Close()
				}
			}()
			if kind == "off" {
				c.cfg.Multiplexing = "off"
			}
			first, err := c.newSession(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			old := first.u
			if kind != "off" {
				old.mu.Lock()
				if kind == "aged-udp" {
					old.created = time.Now().Add(-time.Minute)
				} else if kind == "volume" {
					old.sentBytes.Store(2 << 30)
				} else {
					old.disabledAt = time.Now()
				}
				old.mu.Unlock()
			}
			// An active, unusable underlay must retain capacity.
			if _, err = c.newSession(context.Background()); !errors.Is(err, ErrCapacity) {
				t.Fatal("reclaimed active underlay", err)
			}
			first.finalize(nil)
			next, err := c.newSession(context.Background())
			if kind == "disabled" {
				if !errors.Is(err, ErrCapacity) {
					t.Fatal("bypassed disabled retirement interval", err)
				}
				return
			}
			if err != nil {
				t.Fatal("idle unusable underlay retained capacity", err)
			}
			if next.u == old || len(c.underlays) != 1 || old.ctx.Err() == nil {
				t.Fatal("old underlay not retired")
			}
			next.finalize(nil)
		})
	}
}

func TestTCPWireAccountingAndRemainingIdle(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	r := newResources(Limits{MaxSessions: 8}, false)
	u := makeUnderlay(context.Background(), r, trafficpattern.Pattern{}, 1400, 4<<20, false)
	u.conn, u.peer = a, a.RemoteAddr()
	sess := newSession(u, 1, u.peer, mc.Key{}, User{})
	u.sessions[u.sid(1, u.peer)] = sess
	r.admit()
	r.track(sess)
	go u.run()
	defer func() { u.stop(); <-u.done; sess.discard() }()
	aead, _ := mc.New(make([]byte, 32))
	stream := wire.Stream{AEAD: aead}
	var total int
	for i := 0; i < 2; i++ {
		body := []byte("body")
		frame, err := stream.Encode(wire.Metadata{Type: 7, ID: 1, Seq: uint32(i), Length: 4, Prefix: 3, Suffix: 5, Timestamp: uint32(time.Now().Unix() / 60)}, body, make([]byte, 3), make([]byte, 5), 0)
		if err != nil {
			t.Fatal(err)
		}
		total += len(frame)
		if _, err = b.Write(frame); err != nil {
			t.Fatal(err)
		}
	}
	hardeningWait(t, func() bool { return u.receivedBytes.Load() == uint64(total) })
	idle := makeUnderlay(context.Background(), r, trafficpattern.Pattern{}, 1400, 4<<20, false)
	defer idle.cancel()
	idle.server = &Server{cfg: ServerConfig{TCPIdleTimeout: time.Minute}}
	idle.last = time.Now().Add(-45 * time.Second)
	if got := idle.nextReadDeadline(); !got.Equal(idle.last.Add(time.Minute)) {
		t.Fatal("idle timer restarted full interval", got)
	}
}

// A retry after a completely uncommitted packet error remains safe. Partial
// frames close only this association; short read buffers consume whole frames.
type interruptedPacketConn struct {
	net.Conn
	read                  *bytes.Reader
	readLimit, writeLimit int
	closed                bool
	writeErr              error
}

func (c *interruptedPacketConn) Read(b []byte) (int, error) {
	if c.readLimit == 0 {
		return 0, os.ErrDeadlineExceeded
	}
	n := min(len(b), c.readLimit)
	c.readLimit -= n
	return c.read.Read(b[:n])
}
func (c *interruptedPacketConn) Write(b []byte) (int, error) {
	n := min(len(b), c.writeLimit)
	return n, c.writeErr
}
func (c *interruptedPacketConn) Close() error { c.closed = true; return nil }
func TestPacketStreamInterruptedFraming(t *testing.T) {
	dst := Addr{Host: "192.0.2.1", Port: 53}
	datagram, _ := socks.UDP(dst, []byte("payload"))
	frame, _ := socks.Frame(datagram)
	for _, cut := range []int{0, 1, 2, 3, 7, len(frame) - 1} {
		c := &interruptedPacketConn{read: bytes.NewReader(frame), readLimit: cut}
		p := &packetStream{Conn: c}
		if _, _, err := p.ReadFrom(make([]byte, 32)); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal(cut, err)
		}
		if c.closed != (cut > 0) {
			t.Fatal("partial read association lifetime", cut, c.closed)
		}
		if cut == 0 {
			c.readLimit = len(frame)
			n, _, err := p.ReadFrom(make([]byte, 32))
			if err != nil || n != 7 {
				t.Fatal("zero-byte read retry", n, err)
			}
		}
		c = &interruptedPacketConn{writeLimit: cut, writeErr: os.ErrDeadlineExceeded}
		p = &packetStream{Conn: c}
		if _, err := p.WriteTo([]byte("payload"), dst); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal(err)
		}
		if c.closed != (cut > 0) {
			t.Fatal("partial write association lifetime", cut, c.closed)
		}
		if cut == 0 {
			c.writeLimit = len(frame)
			c.writeErr = nil
			if n, err := p.WriteTo([]byte("payload"), dst); err != nil || n != 7 {
				t.Fatal(n, err)
			}
		}
	}
	c := &interruptedPacketConn{read: bytes.NewReader(append(frame, frame...)), readLimit: len(frame) * 2}
	p := &packetStream{Conn: c}
	if n, _, err := p.ReadFrom(make([]byte, 1)); n != 1 || !errors.Is(err, io.ErrShortBuffer) {
		t.Fatal(n, err)
	}
	if n, _, err := p.ReadFrom(make([]byte, 7)); n != 7 || err != nil || c.closed {
		t.Fatal("short buffer corrupted next frame", n, err)
	}
	c = &interruptedPacketConn{writeLimit: 1}
	p = &packetStream{Conn: c}
	if _, err := p.WriteTo(nil, dst); !errors.Is(err, io.ErrShortWrite) || !c.closed {
		t.Fatal("short write accepted", err)
	}
}

func itoa(n int) string { return strconv.Itoa(n) }

func TestDeferredPartialCommitAborts(t *testing.T) {
	s, _, _ := unitUDP(t)
	s.opened, s.openSent, s.established = false, false, false
	s.u.pattern.Mode = 1 // payloadless open is accepted before request data
	s.u.r.maxBytes = 1
	request, _ := socks.Request(1, Addr{Host: "192.0.2.1", Port: 80})
	p := &proxyConn{session: s, ctx: context.Background(), pending: request, timeout: time.Second}
	if n, err := p.Write(nil); n != 0 || !errors.Is(err, ErrCapacity) {
		t.Fatal(n, err)
	}
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if !closed || p.pending != nil {
		t.Fatal("uncertain deferred commitment was retained")
	}
	if _, err := p.Write([]byte("retry")); err == nil {
		t.Fatal("partial CONNECT resumed as raw data")
	}
}

type idleReadConn struct {
	net.Conn
	calls   int
	rearmed time.Time
}

func (c *idleReadConn) Read(b []byte) (int, error) {
	c.calls++
	if c.calls == 1 {
		return 0, os.ErrDeadlineExceeded
	}
	b[0] = 'x'
	return 1, nil
}
func (c *idleReadConn) SetReadDeadline(at time.Time) error { c.rearmed = at; return nil }
func TestTCPIdleTimeoutRearmsRemainingDuration(t *testing.T) {
	r := newResources(Limits{}, false)
	u := makeUnderlay(context.Background(), r, trafficpattern.Pattern{}, 1400, 4<<20, false)
	defer u.cancel()
	conn := &idleReadConn{}
	u.conn = conn
	u.server = &Server{cfg: ServerConfig{TCPIdleTimeout: time.Minute}}
	u.last = time.Now().Add(-45 * time.Second)
	if n, err := (timeoutReader{u}).Read(make([]byte, 1)); n != 1 || err != nil {
		t.Fatal(n, err)
	}
	if !conn.rearmed.Equal(u.last.Add(time.Minute)) || time.Until(conn.rearmed) > 16*time.Second {
		t.Fatal("rearmed a full idle interval", conn.rearmed)
	}
	conn.calls = 0
	conn.rearmed = time.Time{}
	u.last = time.Now().Add(-61 * time.Second)
	if _, err := (timeoutReader{u}).Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) || !conn.rearmed.IsZero() {
		t.Fatal("expired idle underlay rearmed", err)
	}
}

func TestDiscoveryRetriesSuccessfulStaleGeneration(t *testing.T) {
	for _, changedPassword := range []bool{false, true} {
		t.Run(itoa(boolInt(changedPassword)), func(t *testing.T) {
			old := User{Name: "alice", Password: "old-test"}
			server, err := NewServer(ServerConfig{Ports: []PortSpec{{Port: 8964, Network: "tcp"}}, Users: []User{old}})
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			hash, _ := mc.Credential(old.Name, old.Password, "")
			key := mc.Derive(hash, mc.Slot(time.Now()))
			aead, _ := mc.New(key[:])
			nonce, _ := mc.Fresh(old.Name, nil)
			fresh := old
			fresh.AllowLoopbackIP = true
			if changedPassword {
				fresh.Password = "new-test"
			}
			ctx := &reloadDuringDiscovery{Context: context.Background(), reload: func() {
				if err := server.SetUsers([]User{fresh}); err != nil {
					t.Fatal(err)
				}
			}}
			_, got, user, err := server.discoverContext(ctx, nonce[:], aead.Seal(nil, nonce[:], make([]byte, 32), nil))
			if changedPassword {
				if err == nil {
					t.Fatal("removed stale credential authenticated", user)
				}
			} else if err != nil || got != key || !user.AllowLoopbackIP {
				t.Fatal("successful stale trial bypassed fresh generation", user, err)
			}
		})
	}
}
