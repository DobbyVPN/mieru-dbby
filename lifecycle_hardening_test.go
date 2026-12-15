package mierudbby

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	mc "github.com/DobbyVPN/mieru-dbby/cipher"
	"github.com/DobbyVPN/mieru-dbby/internal/wire"
	"github.com/DobbyVPN/mieru-dbby/trafficpattern"
)

func maskedResponse(s string) []byte {
	b := []byte(s)
	for i := range b {
		b[i] ^= 0xa5
	}
	return b
}

func TestApplicationCloseReleasesUnreadOwnership(t *testing.T) {
	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			_, address := startServer(t, network, 0, false)
			c := testClient(t, network, address, 0, false, false, "alice", "test-only")
			dst := tcpDestination(t)
			if c.cfg.Limits.MaxSessions >= 300 {
				t.Fatal("test must exceed the admission limit")
			}
			for i := 0; i < 300; i++ {
				conn, err := c.Dial(testContext(t), "tcp", dst)
				if err != nil {
					t.Fatalf("connection %d: %v", i, err)
				}
				if _, err = conn.Write([]byte("unread")); err != nil {
					t.Fatal(err)
				}
				ss := conn.(*proxyConn).session
				hardeningWait(t, func() bool { ss.mu.Lock(); defer ss.mu.Unlock(); return ss.inBytes >= 6 })
				if err = conn.Close(); err != nil {
					t.Fatal(err)
				}
				conn = nil // the application no longer owns or drains this stream
				ss = nil
				hardeningWait(t, func() bool { return c.r.sessions.Load() == 0 && c.r.bytes.Load() == 0 })
			}
			if c.closed {
				t.Fatal("test must use a single long-lived client")
			}
		})
	}
}

func TestCloseWhileTCPIntakeIsBackpressured(t *testing.T) {
	s, _, _ := unitUDP(t)
	s.u.udp = false
	s.u.r.maxBytes = 6
	s.u.r.reserve(6) // occupied capacity; another owner can eventually release it
	done := make(chan error, 1)
	go func() {
		done <- s.receive(wire.Segment{Meta: wire.Metadata{Type: 7, ID: s.id, Seq: 0}, Body: []byte("unread")})
	}()
	hardeningWait(t, func() bool { s.mu.Lock(); defer s.mu.Unlock(); return s.recv == 1 })
	s.finalize(nil)
	s.Close()
	s.u.r.release(6)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal("closed session propagated an underlay-fatal receive error", err)
		}
	case <-time.After(time.Second):
		t.Fatal("application close left TCP intake blocked")
	}
	if s.u.r.bytes.Load() != 0 || s.u.r.sessions.Load() != 0 {
		t.Fatal("intake retained application ownership")
	}
}

func TestRollingQuotaBoundariesAndReload(t *testing.T) {
	user := User{Name: "alice", Password: "test-only", Quotas: []Quota{{Days: 1, Megabytes: 1}, {Days: 2, Megabytes: 2}}}
	s, err := NewServer(ServerConfig{Ports: []PortSpec{{Port: 8964, Network: "tcp"}}, Users: []User{user}})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	base := time.Unix(1700000047, 0) // nonzero second within the boundary minute
	for i := 0; i < 5000; i++ {
		at := base.Add(time.Duration(i) * time.Second)
		s.accountAt(user.Name, 1, 2, at)
		if !s.quotaOKAt(user, at) {
			t.Fatalf("below-quota traffic locked out after %d seconds", i)
		}
	}
	v := s.usage[user.Name]
	if v.bucketCount() > 85 || v.up != 5000 || v.down != 10000 {
		t.Fatal("bounded aggregation or metrics", v.bucketCount(), v.up, v.down)
	}
	// Retire the earlier samples, then exercise exact second boundaries in the
	// same minute and both configured rolling intervals independently.
	base = base.Add(3 * 24 * time.Hour)
	s.accountAt(user.Name, 2<<20, 0, base)
	s.accountAt(user.Name, 1<<20, 0, base.Add(5*time.Second))
	if s.quotaOKAt(user, base.Add(24*time.Hour-time.Second)) {
		t.Fatal("one-day quota expired early")
	}
	if s.quotaOKAt(user, base.Add(24*time.Hour)) {
		t.Fatal("two-day quota did not retain both events")
	}
	if !s.quotaOKAt(user, base.Add(48*time.Hour)) {
		t.Fatal("first event failed to expire at its exact two-day boundary")
	}
	if !s.quotaOKAt(user, base.Add(48*time.Hour+5*time.Second)) || v.bucketCount() > 1 {
		t.Fatal("boundary bucket failed to expire")
	}
	user.Quotas = nil
	if err = s.SetUsers([]User{user}); err != nil {
		t.Fatal(err)
	}
	s.accountAt(user.Name, 8<<20, 0, base.Add(49*time.Hour))
	if v.bucketCount() != 0 || !s.quotaOKAt(user, base.Add(49*time.Hour)) {
		t.Fatal("unlimited users retained quota history")
	}
	user.Quotas = []Quota{{Days: 1, Megabytes: 1}}
	if err = s.SetUsers([]User{user}); err != nil {
		t.Fatal(err)
	}
	if !s.quotaOKAt(user, base.Add(49*time.Hour)) {
		t.Fatal("unlimited traffic became retroactive quota usage")
	}
	s.accountAt(user.Name, 2<<20, 0, base.Add(49*time.Hour))
	if s.quotaOKAt(user, base.Add(49*time.Hour)) || !s.quotaOKAt(user, base.Add(73*time.Hour)) {
		t.Fatal("reenabled quota or exact expiry failed")
	}
	if v.bucketCount() != 0 {
		t.Fatal("fully expired history retained")
	}
}

func TestExclusiveRemoteCompletion(t *testing.T) {
	for _, owner := range []string{"receive", "output"} {
		t.Run(owner, func(t *testing.T) {
			s, now, packets := unitUDP(t)
			s.remoteClose, s.closeTarget = true, 1
			s.graceDeadline = *now // scheduler would report truncation
			s.u.writeMu.Lock()     // hold the winner between claim and response
			var unlock sync.Once
			defer unlock.Do(s.u.writeMu.Unlock)
			completed := make(chan error, 1)
			data := wire.Segment{Meta: wire.Metadata{Type: 7, ID: s.id, Seq: 0, Window: 16}, Body: []byte("tail")}
			if owner == "receive" {
				go func() { completed <- s.receive(data) }()
			} else {
				go func() { _, err := s.output(); completed <- err }()
			}
			hardeningWait(t, func() bool { s.mu.Lock(); defer s.mu.Unlock(); return s.remoteCompleting })
			loser := make(chan error, 1)
			go func() {
				if owner == "receive" {
					_, err := s.output()
					loser <- err
				} else {
					loser <- s.receive(data)
				}
			}()
			select {
			case err := <-loser:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(time.Second):
				t.Fatal("competing path tried to send a second initial response")
			}
			s.finalize(nil) // competing termination cannot replace the claimed result
			unlock.Do(s.u.writeMu.Unlock)
			if err := <-completed; err != nil {
				t.Fatal(err)
			}
			if countType(packets, 5) != 1 || s.send != 1 {
				t.Fatal("initial response ownership", countType(packets, 5), s.send)
			}
			body, err := io.ReadAll(s)
			if owner == "receive" && (string(body) != "tail" || err != nil) || owner == "output" && !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("unstable terminal result: %q %v", body, err)
			}
			receiveOK(t, s, 4, 1, 0, 0, "")
			if countType(packets, 5) != 2 || packets.packets[1].segment.Meta.Seq != 1 {
				t.Fatal("finalized duplicate close no longer receives current-sequence reply")
			}
		})
	}
}

func TestAuthenticatedTCPOrdinaryTimeoutRearms(t *testing.T) {
	accepted := make(chan *authDeadlineConn, 1)
	s := hardeningServer(t, ServerConfig{Ports: []PortSpec{{Port: 8964, Network: "tcp"}}, Transport: Transport{StreamListen: func(ctx context.Context, network, _ string) (net.Listener, error) {
		l, err := (&net.ListenConfig{}).Listen(ctx, network, "127.0.0.1:0")
		return &authDeadlineListener{l, accepted}, err
	}}})
	c := testClient(t, "tcp", s.Listeners()[0].Address, 0, false, false, "alice", "test-only")
	conn, err := c.Dial(testContext(t), "tcp", tcpDestination(t))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	wrapped := <-accepted
	hardeningWait(t, func() bool {
		wrapped.mu.Lock()
		defer wrapped.mu.Unlock()
		return len(wrapped.deadlines) >= 5 // multiple compressed 60–120 s timeouts
	})
	conn.SetDeadline(time.Now().Add(time.Second))
	if _, err = conn.Write([]byte("still alive")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 11)
	if _, err = io.ReadFull(conn, got); err != nil || !bytes.Equal(got, maskedResponse("still alive")) {
		t.Fatalf("authenticated idle connection died: %q %v", got, err)
	}
}

type deadlineSpy struct {
	net.Conn
	mu    sync.Mutex
	reads []time.Time
}

func (c *deadlineSpy) SetReadDeadline(at time.Time) error {
	c.mu.Lock()
	c.reads = append(c.reads, at)
	c.mu.Unlock()
	return c.Conn.SetReadDeadline(at)
}

func TestFirstRecordAndFailureDiscardShareAdmissionBudget(t *testing.T) {
	for _, validHeader := range []bool{false, true} {
		t.Run(map[bool]string{false: "failure-discard", true: "partial-authenticated-body"}[validHeader], func(t *testing.T) {
			s, err := NewServer(ServerConfig{Ports: []PortSpec{{Port: 8964, Network: "tcp"}}, Users: []User{{Name: "alice", Password: "test-only"}}})
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			a, b := net.Pipe()
			defer b.Close()
			spy := &deadlineSpy{Conn: a}
			u := makeUnderlay(context.Background(), s.r, trafficpattern.Pattern{}, 1400, 4<<20, false)
			u.conn, u.peer, u.server = spy, a.RemoteAddr(), s
			u.authDeadline = time.Now().Add(80 * time.Millisecond)
			budget := u.authDeadline
			defer u.stop()
			go u.run()
			frame := make([]byte, 72)
			if validHeader {
				hash, _ := mc.Credential("alice", "test-only", "")
				key := mc.Derive(hash, mc.Slot(time.Now()))
				aead, _ := mc.New(key[:])
				stream := wire.Stream{AEAD: aead}
				frame, err = stream.Encode(wire.Metadata{Type: 2, ID: 1, Length: 1, Timestamp: uint32(time.Now().Unix() / 60)}, []byte{1}, nil, nil, 0)
				if err != nil {
					t.Fatal(err)
				}
			}
			if _, err = b.Write(frame[:72]); err != nil {
				t.Fatal(err)
			}
			select {
			case <-u.done:
			case <-time.After(time.Second):
				t.Fatal("initial admission escaped its absolute budget")
			}
			spy.mu.Lock()
			defer spy.mu.Unlock()
			for _, deadline := range spy.reads {
				if deadline.After(budget) {
					t.Fatal("first-record/discard deadline extended admission", deadline, budget)
				}
			}
			if s.r.sessions.Load() != 0 {
				t.Fatal("partial first record was admitted")
			}
		})
	}
}

func TestExpiredWriteDoesNotAdvanceSiblingCipher(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	r := newResources(Limits{MaxSessions: 8}, false)
	u := makeUnderlay(context.Background(), r, trafficpattern.Pattern{}, 1400, 4<<20, false)
	u.conn, u.peer = a, a.RemoteAddr()
	defer u.stop()
	first := newSession(u, 1, u.peer, mc.Key{}, User{})
	sibling := newSession(u, 2, u.peer, mc.Key{}, User{})
	first.opened, first.openSent = true, true
	sibling.opened, sibling.openSent = true, true
	u.sessions[u.sid(1, u.peer)], u.sessions[u.sid(2, u.peer)] = first, sibling
	first.SetWriteDeadline(time.Now().Add(time.Hour))
	u.writeMu.Lock()
	done := make(chan error, 1)
	go func() { done <- u.send(first, wire.Metadata{Type: 6, ID: 1}, []byte("expired")) }()
	first.SetWriteDeadline(time.Now().Add(-time.Second))
	u.writeMu.Unlock()
	if err := <-done; !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal(err)
	}
	if u.sendCipher.Started || u.ctx.Err() != nil {
		t.Fatal("expired operation consumed shared cipher or killed transport")
	}
	aead, _ := mc.New(first.key[:])
	stream := wire.Stream{AEAD: aead}
	received := make(chan error, 1)
	go func() {
		for i, typ := range []byte{6, 4} {
			seg, err := stream.Read(b, nil)
			if err == nil && (seg.Meta.Type != typ || i == 0 && (seg.Meta.ID != 2 || string(seg.Body) != "sibling")) {
				err = errors.New("sibling frame corrupted")
			}
			if err != nil {
				received <- err
				return
			}
		}
		received <- nil
	}()
	if _, err := sibling.Write([]byte("sibling")); err != nil {
		t.Fatal(err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-received; err != nil {
		t.Fatal(err)
	}
	if u.ctx.Err() != nil {
		t.Fatal("control inherited expired application deadline")
	}
}

func TestReloadRevokesNewSessionsOnAuthenticatedUnderlay(t *testing.T) {
	for _, network := range []string{"tcp", "udp"} {
		for _, change := range []string{"remove", "password"} {
			t.Run(network+"/"+change, func(t *testing.T) {
				s, address := startServer(t, network, 0, false)
				c := testClient(t, network, address, 0, false, false, "alice", "test-only")
				dst := tcpDestination(t)
				conn, err := c.Dial(testContext(t), "tcp", dst)
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				users := []User{{Name: "bob", Password: "other-test", AllowLoopbackIP: true}}
				if change == "password" {
					users = append(users, User{Name: "alice", Password: "changed", AllowLoopbackIP: true})
				}
				if err = s.SetUsers(users); err != nil {
					t.Fatal(err)
				}
				newConn, err := c.Dial(testContext(t), "tcp", dst)
				if newConn != nil {
					newConn.Close()
				}
				if err == nil {
					t.Fatal("revoked credential opened another session")
				}
				conn.SetDeadline(time.Now().Add(time.Second))
				if _, err = conn.Write([]byte("existing")); err != nil {
					t.Fatal(err)
				}
				got := make([]byte, 8)
				if _, err = io.ReadFull(conn, got); err != nil || !bytes.Equal(got, maskedResponse("existing")) {
					t.Fatalf("existing session lost snapshot: %q %v", got, err)
				}
				if change == "password" {
					fresh := testClient(t, network, address, 0, false, false, "alice", "changed")
					transfer(t, fresh, testContext(t), dst, 32)
				}
			})
		}
	}
}

func TestUnexpectedServerListenerFailure(t *testing.T) {
	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			s, err := NewServer(ServerConfig{ListenAddress: "127.0.0.1", Ports: []PortSpec{{Port: 8964, Network: network}}, Users: []User{{Name: "alice", Password: "test-only"}}, Transport: Transport{
				StreamListen: func(ctx context.Context, n, _ string) (net.Listener, error) {
					return (&net.ListenConfig{}).Listen(ctx, n, "127.0.0.1:0")
				},
				PacketListen: func(ctx context.Context, n, _ string) (net.PacketConn, error) {
					return (&net.ListenConfig{}).ListenPacket(ctx, n, "127.0.0.1:0")
				},
			}})
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			done := make(chan error, 1)
			go func() { done <- s.Serve(context.Background()) }()
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			if err = s.WaitReady(ctx); err != nil {
				t.Fatal(err)
			}
			if network == "tcp" {
				s.listeners[0].Close()
			} else {
				s.packets[0].Close()
			}
			select {
			case err = <-done:
				if err == nil || errors.Is(err, ErrClosed) {
					t.Fatal("listener failure lost", err)
				}
			case <-time.After(time.Second):
				t.Fatal("Serve hung after listener failure")
			}
		})
	}
}

func TestDeferredCONNECTPreservesCallerDeadlines(t *testing.T) {
	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			_, address := startServer(t, network, 0, false)
			c := testClient(t, network, address, 0, false, true, "alice", "test-only")
			conn, err := c.Dial(testContext(t), "tcp", tcpDestination(t))
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			p := conn.(*proxyConn)
			rd, wd := time.Now().Add(time.Hour), time.Now().Add(2*time.Hour)
			conn.SetReadDeadline(rd)
			conn.SetWriteDeadline(wd)
			if _, err = conn.Write([]byte("handshake")); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, 9)
			if _, err = io.ReadFull(conn, got); err != nil || !bytes.Equal(got, maskedResponse("handshake")) {
				t.Fatal(string(got), err)
			}
			p.mu.Lock()
			read, write, handshake := p.rd, p.wd, p.handshakeDeadline
			p.mu.Unlock()
			if read != rd || write != wd || !handshake.IsZero() {
				t.Fatal("handshake clobbered caller deadlines", read, write, handshake)
			}
			// An already-expired caller deadline must bound the deferred handshake too.
			other, err := c.Dial(testContext(t), "tcp", tcpDestination(t))
			if err != nil {
				t.Fatal(err)
			}
			defer other.Close()
			other.SetWriteDeadline(time.Now().Add(-time.Second))
			if _, err = other.Write([]byte("blocked")); !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatal("handshake ignored caller write deadline", err)
			}
			other.SetWriteDeadline(time.Now().Add(time.Second))
			if _, err = other.Write([]byte("retried")); err != nil {
				t.Fatal(err)
			}
			retry := make([]byte, 7)
			if _, err = io.ReadFull(other, retry); err != nil || !bytes.Equal(retry, maskedResponse("retried")) {
				t.Fatal("deferred retry lost request", retry, err)
			}

		})
	}
}

func TestEmbeddingOwnershipAndNonceDocumentation(t *testing.T) {
	b, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	readme := string(b)
	start := strings.Index(readme, "func newAdapter(")
	if start < 0 {
		t.Fatal("missing owning adapter factory")
	}
	end := strings.Index(readme[start:], "```")
	if end < 0 {
		t.Fatal("missing example fence")
	}
	example := readme[start : start+end]
	if strings.Contains(example, "defer ") || !strings.Contains(example, "return b, closeAdapter, nil") || !strings.Contains(example, "b.Close()") || !strings.Contains(example, "c.Close()") {
		t.Fatal("adapter factory must transfer live resources and explicit cleanup")
	}
	for _, want := range []string{"O(1)", "[12:20]", "CSPRNG", "counter"} {
		if !strings.Contains(readme, want) {
			t.Fatal("nonce documentation missing", want)
		}
	}
	for _, obsolete := range []string{"2^18 operations per key", "2^20 per instance", "Replace the instance after exhaustion", "4,096 second-resolution samples"} {
		if strings.Contains(readme, obsolete) {
			t.Fatal("obsolete limit", obsolete)
		}
	}
}
