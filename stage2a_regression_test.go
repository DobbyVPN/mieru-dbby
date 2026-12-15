package mierudbby

import (
	"bytes"
	"context"
	"encoding/json"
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

func TestUDPReorderProtectsGapAtMinimumCapacity(t *testing.T) {
	s, _, _ := unitUDP(t)
	s.u.recvLimit = 32768
	const size = 1312 // MTU 1400 minus the 88-byte safe datagram overhead.
	fragment := func(seq uint32) wire.Segment {
		return wire.Segment{Meta: wire.Metadata{Type: 7, ID: s.id, Seq: seq}, Body: bytes.Repeat([]byte{byte(seq)}, size)}
	}
	for seq := uint32(1); seq <= 24; seq++ {
		if err := s.receive(fragment(seq)); err != nil {
			t.Fatal(err)
		}
	}
	// Reproduce all twenty successful deliveries of the formerly starved gap.
	for i := 0; i < 20; i++ {
		if err := s.receive(fragment(0)); err != nil {
			t.Fatal(err)
		}
	}
	s.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	prefix := int(s.recv)
	got := make([]byte, prefix*size)
	if _, err := io.ReadFull(s, got); err != nil {
		t.Fatal("gap never became readable", err)
	}
	for seq := 0; seq < prefix; seq++ {
		if !bytes.Equal(got[seq*size:(seq+1)*size], fragment(uint32(seq)).Body) {
			t.Fatalf("fragment %d corrupted", seq)
		}
	}
	// Every deferred future fragment must be admitted on retransmission.
	for seq := prefix; seq <= 24; seq++ {
		if err := s.receive(fragment(uint32(seq))); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(s, got[:size]); err != nil || !bytes.Equal(got[:size], fragment(uint32(seq)).Body) {
			t.Fatal("future retry lost", seq, err)
		}
	}
	if s.u.r.bytes.Load() != 0 {
		t.Fatal("buffer ownership leaked")
	}
}

// A real TCP sibling holds the frame lock inside net.Pipe.Write. The reader
// pauses after the first frame so it cannot accidentally unblock cleanup.
type observedWriteConn struct {
	net.Conn
	once    sync.Once
	writing chan struct{}
}

func (c *observedWriteConn) Write(b []byte) (int, error) {
	c.once.Do(func() { close(c.writing) })
	return c.Conn.Write(b)
}
func contendedTCP(t *testing.T) (*session, *session, net.Conn, <-chan struct{}) {
	t.Helper()
	a, b := net.Pipe()
	c := &observedWriteConn{Conn: a, writing: make(chan struct{})}
	r := newResources(Limits{MaxSessions: 8}, false)
	u := makeUnderlay(context.Background(), r, trafficpattern.Pattern{}, 1400, 4<<20, false)
	u.conn, u.peer = c, c.RemoteAddr()
	var ss []*session
	for id := uint32(1); id <= 2; id++ {
		s := newSession(u, id, u.peer, mc.Key{}, User{})
		s.opened, s.openSent, s.established = true, true, true
		r.admit()
		r.track(s)
		u.sessions[u.sid(id, u.peer)] = s
		ss = append(ss, s)
	}
	t.Cleanup(func() { u.stop(); b.Close(); r.discardAll(); r.wg.Wait() })
	return ss[0], ss[1], b, c.writing
}
func TestInterruptedPacketReadDoesNotWaitForSiblingFrame(t *testing.T) {
	s, sibling, peer, writing := contendedTCP(t)
	if err := s.receive(wire.Segment{Meta: wire.Metadata{Type: 7, ID: s.id}, Body: []byte{0}}); err != nil {
		t.Fatal(err)
	}
	siblingDone := make(chan error, 1)
	go func() { _, err := sibling.Write([]byte("sibling")); siblingDone <- err }()
	<-writing
	s.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	p := &packetStream{Conn: &proxyConn{session: s, ctx: context.Background(), finished: true}}
	done := make(chan error, 1)
	go func() { _, _, err := p.ReadFrom(make([]byte, 32)); done <- err }()
	select {
	case err := <-done:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal(err)
		}
	case <-time.After(200 * time.Millisecond):
		t.Fatal("packet timeout waited for sibling TCP frame")
	}
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if !closed {
		t.Fatal("interrupted association remained open")
	}
	aead, _ := mc.New(s.key[:])
	stream := wire.Stream{AEAD: aead}
	peer.SetReadDeadline(time.Now().Add(time.Second))
	for _, typ := range []byte{6, 4} {
		seg, err := stream.Read(peer, nil)
		if err != nil || seg.Meta.Type != typ {
			t.Fatal("shared cipher damaged", seg, err)
		}
	}
	if err := <-siblingDone; err != nil {
		t.Fatal(err)
	}
	if s.u.ctx.Err() != nil {
		t.Fatal("interrupted packet killed sibling underlay")
	}
}

// After the open frame completes, queue the sibling before the CONNECT's data
// frame. Channel send order makes the sibling acquire the frame lock first.
type openingWriteConn struct {
	net.Conn
	once      sync.Once
	afterOpen func()
}

func (c *openingWriteConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.once.Do(c.afterOpen)
	return n, err
}
func TestPartialCONNECTAndPacketWriteDoNotWaitForSiblingFrame(t *testing.T) {
	for _, packet := range []bool{false, true} {
		t.Run(itoa(boolInt(packet)), func(t *testing.T) {
			s, sibling, peer, _ := contendedTCP(t)
			proxy := &proxyConn{session: s, ctx: context.Background(), finished: true, timeout: time.Second}
			firstType := byte(6)
			if !packet {
				s.opened, s.openSent, s.established = false, false, false
				s.u.pattern.Mode = 1
				request, _ := socks.Request(1, Addr{Host: "192.0.2.1", Port: 80})
				proxy.pending = request
				firstType = 2
			}
			raw := s.u.conn.(*observedWriteConn)
			siblingQueued := make(chan struct{})
			siblingDone := make(chan error, 1)
			// Queue a sibling on the frame gate while the first accepted frame owns
			// it. The sibling then holds an actual TCP write past the caller deadline.
			s.u.conn = &openingWriteConn{Conn: raw.Conn, afterOpen: func() {
				go func() { _, err := sibling.Write([]byte("sibling")); siblingDone <- err }()
				time.Sleep(time.Millisecond)
				s.SetWriteDeadline(time.Now().Add(20 * time.Millisecond))
			}}
			// The next socket Write belongs to the queued sibling. Signal actual
			// shared-lock ownership before checking whether the caller can time out.
			base := s.u.conn
			s.u.conn = &observedWriteNumberConn{Conn: base, second: siblingQueued}
			aead, _ := mc.New(s.key[:])
			stream := wire.Stream{AEAD: aead}
			openRead := make(chan error, 1)
			go func() {
				seg, err := stream.Read(peer, nil)
				if err == nil && seg.Meta.Type != firstType {
					err = errors.New("wrong first frame")
				}
				openRead <- err
			}()
			done := make(chan error, 1)
			go func() {
				if packet {
					p := &packetStream{Conn: proxy}
					_, err := p.WriteTo(bytes.Repeat([]byte{1}, 40000), Addr{Host: "192.0.2.1", Port: 53})
					done <- err
				} else {
					_, err := proxy.Write(nil)
					done <- err
				}
			}()
			if err := <-openRead; err != nil {
				t.Fatal(err)
			}
			select {
			case <-siblingQueued:
			case <-time.After(time.Second):
				t.Fatal("sibling did not acquire TCP writer")
			}
			select {
			case err := <-done:
				if !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatal(err)
				}
			case <-time.After(200 * time.Millisecond):
				t.Fatal("partial operation timeout waited for sibling frame")
			}
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if !closed {
				t.Fatal("partial commitment remained usable")
			}
			peer.SetReadDeadline(time.Now().Add(time.Second))
			// Read the sibling's payload and the failed session's terminal control in
			// either lock order. Both must decrypt on the unchanged shared cipher.
			for i := 0; i < 2; i++ {
				seg, err := stream.Read(peer, nil)
				if err != nil {
					t.Fatal("shared cipher corrupted", err)
				}
				if seg.Meta.ID == sibling.id && string(seg.Body) != "sibling" {
					t.Fatal("wrong sibling payload", seg)
				}
			}
			if err := <-siblingDone; err != nil {
				t.Fatal(err)
			}
			if s.u.ctx.Err() != nil {
				t.Fatal("deadline killed sibling transport")
			}
		})
	}
}

type observedWriteNumberConn struct {
	net.Conn
	calls  int
	second chan struct{}
}

func (c *observedWriteNumberConn) Write(b []byte) (int, error) {
	c.calls++
	if c.calls == 2 {
		close(c.second)
	}
	return c.Conn.Write(b)
}
func boolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

func TestUDPAdmissionRetriesAfterPayloadPressure(t *testing.T) {
	server, err := NewServer(ServerConfig{Ports: []PortSpec{{Port: 8964, Network: "udp"}}, Users: []User{{Name: "alice", Password: "test-only"}}})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	u := makeUnderlay(context.Background(), server.r, trafficpattern.Pattern{}, 1400, 32768, false)
	u.udp, u.pc, u.peer, u.server = true, pc, pc.LocalAddr(), server
	defer u.stop()
	body, _ := socks.Request(1, Addr{Host: "192.0.2.1", Port: 80})
	// A real proxy worker must consume this exact request on retry.
	dialed := make(chan string, 1)
	server.cfg.Transport.EgressDialer = func(ctx context.Context, n, a string) (net.Conn, error) {
		dialed <- a
		return nil, errors.New("test dial")
	}
	seg := wire.Segment{Meta: wire.Metadata{Type: 2, ID: 9}, Body: body}
	server.r.reserve(int(server.r.maxBytes))
	if err = u.dispatch(seg, u.peer, mc.Key{}, server.registry.users[0].user); err != nil {
		t.Fatal(err)
	}
	if len(u.sessions) != 0 || len(u.closedSessions) != 0 || len(u.admission) != 0 || server.r.sessions.Load() != 0 {
		t.Fatal("failed opening payload published session or retained ownership")
	}
	server.r.release(int(server.r.maxBytes))
	if err = u.dispatch(seg, u.peer, mc.Key{}, server.registry.users[0].user); err != nil {
		t.Fatal(err)
	}
	select {
	case a := <-dialed:
		if a != "192.0.2.1:80" {
			t.Fatal(a)
		}
	case <-time.After(time.Second):
		t.Fatal("retransmitted opening request lost")
	}
}

func TestDNSDuplicatesRejectedByEveryPublicEntryPoint(t *testing.T) {
	for _, format := range []string{"json", "toml"} {
		cfg := ServerConfig{Ports: []PortSpec{{Port: 8964, Network: "tcp"}}, Users: []User{{Name: "alice", Password: "test-only"}}, DNS: DNS{Hosts: map[string]string{"foo": "192.0.2.1", "FOO.": "192.0.2.2"}}}
		if err := ValidateServerConfig(cfg); err == nil {
			t.Fatal("public validation accepted duplicate DNS hosts")
		}
		if _, err := NewServer(cfg); err == nil {
			t.Fatal("construction accepted duplicate DNS hosts")
		}
		data, _ := json.Marshal(cfg)
		if format == "toml" {
			data = []byte("ports=[{port=8964,network='tcp'}]\nusers=[{name='alice',password='test-only'}]\n[dns.hosts]\nfoo='192.0.2.1'\n'FOO.'='192.0.2.2'\n")
		}
		if _, err := LoadServerConfig(bytes.NewReader(data), format); err == nil {
			t.Fatal(format, "loading accepted duplicate DNS hosts")
		}
	}
}

type reentrantCloseConn struct {
	net.Conn
	client   *Client
	callback chan struct{}
}

func (c *reentrantCloseConn) Close() error {
	c.client.UpstreamIPs()
	select {
	case c.callback <- struct{}{}:
	default:
	}
	return c.Conn.Close()
}
func TestIdleReclamationClosesOutsideClientLock(t *testing.T) {
	c, err := NewClient(ClientConfig{Username: "alice", Password: "test-only", Servers: []Endpoint{{Host: "192.0.2.1", Ports: []PortSpec{{Port: 8964, Network: "tcp"}}}}, Limits: Limits{MaxUnderlays: 1}})
	if err != nil {
		t.Fatal(err)
	}
	a, b := net.Pipe()
	defer b.Close()
	callback := make(chan struct{}, 1)
	u := makeUnderlay(context.Background(), c.r, trafficpattern.Pattern{}, 1400, 4<<20, false)
	u.conn = &reentrantCloseConn{Conn: a, client: c, callback: callback}
	u.sentBytes.Store(4 << 30)
	c.underlays = append(c.underlays, u)
	// Reclamation still runs if replacement dialing fails.
	c.cfg.Transport.Dialer = func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("test dial") }
	done := make(chan error, 1)
	go func() { _, err := c.newSession(context.Background()); done <- err }()
	select {
	case <-callback:
	case <-time.After(time.Second):
		t.Fatal("retired socket Close reentered locked client")
	}
	if err := <-done; err == nil {
		t.Fatal("unexpected dial success")
	}
	c.Close()
}

func TestDrainingOpenPreservesEstablishedTCPSibling(t *testing.T) {
	s, sibling, peer, _ := contendedTCP(t)
	server, err := NewServer(ServerConfig{Ports: []PortSpec{{Port: 8964, Network: "tcp"}}, Users: []User{{Name: "alice", Password: "test-only"}}})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	// Use the reader's actual dispatch error contract: any returned error stops
	// the shared TCP underlay. No close response is needed while draining.
	s.u.server = server
	server.mu.Lock()
	server.draining = true
	server.mu.Unlock()
	if err := s.u.dispatch(wire.Segment{Meta: wire.Metadata{Type: 2, ID: 3}}, s.peer, mc.Key{}, server.registry.users[0].user); err != nil {
		t.Fatal("draining open would terminate TCP reader", err)
	}
	done := make(chan error, 1)
	go func() { _, err := sibling.Write([]byte("still alive")); done <- err }()
	aead, _ := mc.New(s.key[:])
	stream := wire.Stream{AEAD: aead}
	peer.SetReadDeadline(time.Now().Add(time.Second))
	seg, err := stream.Read(peer, nil)
	if err != nil || string(seg.Body) != "still alive" {
		t.Fatal("sibling interrupted by new open", seg, err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if s.u.ctx.Err() != nil || len(s.u.sessions) != 2 {
		t.Fatal("draining mutated existing underlay")
	}
}

func TestProductionAdmissionBacklogOwnsPendingProxySetup(t *testing.T) {
	for _, udp := range []bool{false, true} {
		t.Run(itoa(boolInt(udp)), func(t *testing.T) {
			entered := make(chan struct{}, 2)
			release := make(chan struct{})
			var releaseOnce sync.Once
			unblock := func() { releaseOnce.Do(func() { close(release) }) }
			defer unblock()
			server, err := NewServer(ServerConfig{Ports: []PortSpec{{Port: 8964, Network: "tcp"}}, Users: []User{{Name: "alice", Password: "test-only"}}, Limits: Limits{AcceptBacklog: 1}, Transport: Transport{EgressDialer: func(ctx context.Context, n, a string) (net.Conn, error) {
				entered <- struct{}{}
				select {
				case <-release:
				case <-ctx.Done():
				}
				return nil, errors.New("test dial")
			}}})
			if err != nil {
				t.Fatal(err)
			}
			// Cancel the underlay before waiting on server workers if an assertion fails.
			defer server.Close()
			u := makeUnderlay(context.Background(), server.r, trafficpattern.Pattern{}, 1400, 32768, false)
			u.server = server
			u.udp = udp
			if udp {
				pc, err := net.ListenPacket("udp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				u.pc = pc
				u.peer = pc.LocalAddr()
			} else {
				a, b := net.Pipe()
				u.conn = a
				u.peer = a.RemoteAddr()
				defer b.Close()
				go io.Copy(io.Discard, b)
			}
			defer u.stop()
			request, _ := socks.Request(1, Addr{Host: "192.0.2.1", Port: 80})
			open := func(id uint32) error {
				return u.dispatch(wire.Segment{Meta: wire.Metadata{Type: 2, ID: id}, Body: request}, u.peer, mc.Key{}, server.registry.users[0].user)
			}
			if err = open(1); err != nil {
				t.Fatal(err)
			}
			select {
			case <-entered:
			case <-time.After(time.Second):
				t.Fatal("first proxy never started")
			}
			done := make(chan error, 1)
			go func() { done <- open(2) }()
			if udp {
				if err := <-done; err != nil {
					t.Fatal(err)
				}
				u.mu.Lock()
				second := u.sessions[u.sid(2, u.peer)]
				u.mu.Unlock()
				if second != nil {
					t.Fatal("UDP open bypassed pending proxy backlog")
				}
			} else {
				select {
				case err := <-done:
					if err != nil {
						t.Fatal(err)
					}
				case <-time.After(time.Second):
					t.Fatal("TCP reader stalled at OPEN")
				}
				select {
				case <-entered:
					t.Fatal("TCP proxy bypassed setup backlog")
				case <-time.After(30 * time.Millisecond):
				}
			}
			unblock()
			if udp {
				hardeningWait(t, func() bool { return len(u.admission) == 0 })
				if err = open(2); err != nil {
					t.Fatal(err)
				}
			}
			select {
			case <-entered:
			case <-time.After(time.Second):
				t.Fatal("second proxy did not resume/retry")
			}
		})
	}
}

func TestLoadServerRejectsTOMLDefinitionConflicts(t *testing.T) {
	for name, invalid := range map[string]string{
		"array-table-to-table":     "[[users]]\nname='alice'\n[users]\npassword='test-only'\n",
		"explicit-child-to-dotted": "[[users]]\nname='alice'\npassword='test-only'\n[dns.hosts]\nfoo='192.0.2.1'\n[dns]\nhosts.bar='192.0.2.2'\n",
		"leading-zero-port":        "ports=[{port=08964,network='tcp'}]\nusers=[{name='alice',password='test-only'}]\n",
	} {
		t.Run(name, func(t *testing.T) {
			if name != "leading-zero-port" {
				invalid = "ports=[{port=8964,network='tcp'}]\n" + invalid
			}
			if _, err := LoadServerConfig(bytes.NewBufferString(invalid), "toml"); err == nil {
				t.Fatal("invalid TOML reached public configuration", invalid)
			}
		})
	}
}
