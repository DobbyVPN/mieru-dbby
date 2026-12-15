package mierudbby

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"testing"
	"time"
	"unsafe"

	mc "github.com/DobbyVPN/mieru-dbby/cipher"
	"github.com/DobbyVPN/mieru-dbby/internal/socks"
	"github.com/DobbyVPN/mieru-dbby/internal/wire"
	"github.com/DobbyVPN/mieru-dbby/trafficpattern"
)

func TestQuotaYearOfTrafficHasFixedStorage(t *testing.T) {
	for _, days := range []int{365, 3660} {
		t.Run(fmt.Sprint(days), func(t *testing.T) {
			user := User{Name: "alice", Password: "test-only", Quotas: []Quota{{Days: days, Megabytes: 1}}}
			s, err := NewServer(ServerConfig{Ports: []PortSpec{{Port: 8964, Network: "tcp"}}, Users: []User{user}})
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			v := s.usage[user.Name]
			buckets := v.buckets
			if size := unsafe.Sizeof(*buckets) + unsafe.Sizeof(*v); size > 6<<10 {
				t.Fatal("quota storage exceeds 6 KiB", size)
			}
			base := time.Unix(1700000047, 0)
			step := time.Minute
			if days > 365 {
				step = time.Hour
			}
			duration := time.Duration(days) * 24 * time.Hour
			samples := 0
			for elapsed := time.Duration(0); elapsed < duration; elapsed += step {
				s.accountAt(user.Name, 1, 2, base.Add(elapsed))
				samples++
			}
			if v.buckets != buckets || v.bucketCount() > quotaBucketCount || v.up != uint64(samples) || v.down != uint64(2*samples) {
				t.Fatal("quota history grew or metrics changed")
			}
			last := base.Add(duration - step)
			s.accountAt(user.Name, 2<<20, 0, last)
			if s.quotaOKAt(user, last) {
				t.Fatal("long-window quota failed open")
			}
			if !s.quotaOKAt(user, last.Add(duration)) || v.bucketCount() != 0 {
				t.Fatal("long-window history failed to expire")
			}
		})
	}
}

func TestQuotaDenseBoundaryExpiresConservatively(t *testing.T) {
	u := User{Name: "alice", Password: "test-only", Quotas: []Quota{{Days: 1, Megabytes: 1}}}
	s, err := NewServer(ServerConfig{Ports: []PortSpec{{Port: 8964, Network: "tcp"}}, Users: []User{u}})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	v := s.usage[u.Name]
	at := time.Unix(1700000000/v.width*v.width, 0)
	// All three events occupy the same coarse bucket. The first is separate,
	// and the remaining two expire together at the later occupied second.
	for i := 0; i < 3; i++ {
		s.accountAt(u.Name, 1<<20, 0, at.Add(time.Duration(i)*time.Second))
	}
	if s.quotaOKAt(u, at.Add(24*time.Hour)) {
		t.Fatal("dense traffic expired early")
	}
	if !s.quotaOKAt(u, at.Add(24*time.Hour+2*time.Second)) {
		t.Fatal("bucket did not expire at its last event")
	}
	// Reconfiguration retains existing charges, even when the ring width changes.
	u.Quotas = []Quota{{Days: 365, Megabytes: 1}}
	if err = s.SetUsers([]User{u}); err != nil {
		t.Fatal(err)
	}
	s.accountAt(u.Name, 3<<20, 0, at.Add(48*time.Hour))
	u.Quotas = []Quota{{Days: 2, Megabytes: 1}}
	if err = s.SetUsers([]User{u}); err != nil {
		t.Fatal(err)
	}
	if s.quotaOKAt(u, at.Add(49*time.Hour)) {
		t.Fatal("reconfiguration lost retained charges")
	}
}

func TestEgressUnspecifiedAndLinkLocalPolicy(t *testing.T) {
	s := &Server{}
	for _, host := range []string{"0.0.0.0", "::", "::ffff:0.0.0.0", "169.254.0.1", "169.254.169.254", "169.254.255.255", "fe80::1", "febf::1", "ff02::1", "224.0.0.1"} {
		for _, resolved := range []bool{false, true} {
			for _, cmd := range []byte{1, 3} {
				err := s.policy(context.Background(), User{}, Addr{Host: host, Port: 80}, cmd, resolved)
				if !errors.Is(err, socks.ReplyError(2)) {
					t.Fatalf("allowed %s resolved=%v cmd=%d: %v", host, resolved, cmd, err)
				}
				allowed := User{AllowPrivateIP: true, AllowLoopbackIP: true}
				if err = s.policy(context.Background(), allowed, Addr{Host: host, Port: 80}, cmd, resolved); err != nil {
					t.Fatalf("explicit permissions rejected %s: %v", host, err)
				}
			}
		}
	}
	for _, host := range []string{"198.51.100.1", "2001:db8::1", "169.253.255.255", "fec0::1"} {
		if err := s.policy(context.Background(), User{}, Addr{Host: host, Port: 80}, 1, false); err != nil {
			t.Fatal(host, err)
		}
	}
	// Each permission grants only its own address class.
	if s.policy(context.Background(), User{AllowPrivateIP: true}, Addr{Host: "::"}, 1, false) == nil ||
		s.policy(context.Background(), User{AllowLoopbackIP: true}, Addr{Host: "169.254.169.254"}, 1, false) == nil {
		t.Fatal("unrelated permission bypassed filtering")
	}
}

func TestSetUsersRepeatedRenamesAtCapacity(t *testing.T) {
	users := make([]User, 4096)
	for i := range users {
		users[i] = User{Name: fmt.Sprintf("user-%d", i), Password: "test-only"}
	}
	s, err := NewServer(ServerConfig{Ports: []PortSpec{{Port: 8964, Network: "tcp"}}, Users: users})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.account(users[0].Name, 11, 22)
	for generation := 0; generation < 5; generation++ {
		if err = s.SetUsers(users); err != nil {
			t.Fatal("unchanged registry counted as new users", err)
		}
		if generation == 0 && s.Metrics().Upload[users[0].Name] != 11 {
			t.Fatal("reload lost current usage")
		}
		for i := range users {
			users[i].Name = fmt.Sprintf("generation-%d-user-%d", generation, i)
		}
		if err = s.SetUsers(users); err != nil {
			t.Fatal("rename at capacity", generation, err)
		}
		if len(s.usage) != len(users) {
			t.Fatal("retired usage retained", len(s.usage))
		}
	}
}

func TestRemovedUserUsageLivesUntilSessionRelease(t *testing.T) {
	user := User{Name: "alice", Password: "test-only"}
	s, err := NewServer(ServerConfig{Ports: []PortSpec{{Port: 8964, Network: "tcp"}}, Users: []User{user}})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	_, v, admissionErr := s.admitUser(user)
	if admissionErr != nil {
		t.Fatal(admissionErr)
	}
	if v == nil {
		t.Fatal("admission failed")
	}
	u := makeUnderlay(context.Background(), s.r, trafficpattern.Pattern{}, 1400, 4<<20, false)
	defer u.cancel()
	u.server = s
	sess := newSession(u, 1, &net.TCPAddr{}, mc.Key{}, user)
	defer sess.cancel()
	sess.usage = v
	if !s.r.admit() {
		t.Fatal("session capacity")
	}
	s.r.track(sess)
	if err = s.SetUsers([]User{{Name: "bob", Password: "test-only"}}); err != nil {
		t.Fatal(err)
	}
	s.account(user.Name, 7, 8)
	if s.usage[user.Name] != v || v.up != 7 || v.down != 8 {
		t.Fatal("live user lost accounting")
	}
	s.r.releaseSession(sess)
	if s.usage[user.Name] != nil {
		t.Fatal("retired identity outlived its last session")
	}
	s.r.releaseSession(sess) // release remains idempotent
}

func TestSessionWriteDeadlineWhileSharedFrameLockHeld(t *testing.T) {
	for _, change := range []bool{false, true} {
		t.Run(fmt.Sprint(change), func(t *testing.T) {
			r := newResources(Limits{MaxSessions: 8}, false)
			u := makeUnderlay(context.Background(), r, trafficpattern.Pattern{}, 1400, 4<<20, false)
			defer u.cancel()
			s := newSession(u, 1, &net.TCPAddr{}, mc.Key{}, User{})
			defer s.cancel()
			s.opened = true
			deadline := time.Now().Add(30 * time.Millisecond)
			if change {
				deadline = time.Now().Add(time.Hour)
			}
			s.SetWriteDeadline(deadline)
			u.writeMu.Lock()
			defer u.writeMu.Unlock()
			done := make(chan error, 1)
			go func() { done <- u.sendNew(s, wire.Metadata{Type: 6, ID: 1}, []byte("blocked")) }()
			if change {
				s.SetWriteDeadline(time.Now().Add(-time.Second))
			}
			select {
			case err := <-done:
				if !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatal(err)
				}
			case <-time.After(time.Second):
				t.Fatal("deadline did not interrupt lock acquisition")
			}
			if u.sendCipher.Started || s.send != 0 || u.ctx.Err() != nil {
				t.Fatal("waiting timeout modified shared transport")
			}
		})
	}
}

type pausedFrameConn struct {
	net.Conn
	started, resume chan struct{}
	once            sync.Once
	deadline        time.Time
}

func (c *pausedFrameConn) SetWriteDeadline(at time.Time) error {
	c.deadline = at
	return c.Conn.SetWriteDeadline(at)
}
func (c *pausedFrameConn) Write(b []byte) (int, error) {
	first := false
	c.once.Do(func() { first = true })
	if !first {
		return c.Conn.Write(b)
	}
	n, err := c.Conn.Write(b[:7])
	close(c.started)
	<-c.resume
	if err != nil {
		return n, err
	}
	m, err := c.Conn.Write(b[7:])
	return n + m, err
}

func TestSessionDeadlineCannotTruncateSharedTCPFrame(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	b.SetDeadline(time.Now().Add(3 * time.Second))
	conn := &pausedFrameConn{Conn: a, started: make(chan struct{}), resume: make(chan struct{})}
	r := newResources(Limits{MaxSessions: 8}, false)
	u := makeUnderlay(context.Background(), r, trafficpattern.Pattern{}, 1400, 4<<20, false)
	u.conn, u.peer = conn, a.RemoteAddr()
	defer u.stop()
	first := newSession(u, 1, u.peer, mc.Key{}, User{})
	sibling := newSession(u, 2, u.peer, mc.Key{}, User{})
	defer first.cancel()
	defer sibling.cancel()
	deadline := time.Now().Add(200 * time.Millisecond)
	first.SetWriteDeadline(deadline)
	aead, _ := mc.New(first.key[:])
	received := make(chan error, 1)
	go func() {
		stream := wire.Stream{AEAD: aead}
		for _, id := range []uint32{1, 2} {
			seg, err := stream.Read(b, nil)
			if err != nil {
				received <- err
				return
			}
			if seg.Meta.ID != id || string(seg.Body) != "payload" {
				received <- errors.New("shared stream corrupted")
				return
			}
		}
		received <- nil
	}()
	sent := make(chan error, 1)
	go func() { sent <- u.sendNew(first, wire.Metadata{Type: 6, ID: 1}, []byte("payload")) }()
	var resume sync.Once
	defer resume.Do(func() { close(conn.resume) })
	select {
	case <-conn.started:
	case <-time.After(time.Second):
		t.Fatal("frame did not begin")
	}
	if remaining := time.Until(conn.deadline); remaining < 8*time.Second {
		t.Fatal("session deadline reached shared socket", remaining)
	}
	// Expire and shorten the session deadline while the first seven bytes of
	// its frame are already on wire. The whole frame must still finish.
	first.SetWriteDeadline(time.Now().Add(-time.Second))
	<-time.After(time.Until(deadline) + 10*time.Millisecond)
	resume.Do(func() { close(conn.resume) })
	if err := <-sent; err != nil {
		t.Fatal("in-progress frame failed", err)
	}
	if err := u.sendNew(sibling, wire.Metadata{Type: 6, ID: 2}, []byte("payload")); err != nil {
		t.Fatal("sibling failed", err)
	}
	if err := <-received; err != nil {
		t.Fatal(err)
	}
	if u.ctx.Err() != nil {
		t.Fatal("session deadline killed sibling transport")
	}
}

func (v *usage) bucketCount() int {
	n := 0
	if v.buckets != nil {
		for _, b := range v.buckets {
			if b.firstBytes != 0 {
				n++
			}
		}
	}
	return n
}
