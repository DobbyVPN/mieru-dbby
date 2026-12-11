package mierudbby

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

func TestServerStartupFailures(t *testing.T) {
	base := ServerConfig{ListenAddress: "127.0.0.1", Ports: []PortSpec{{Port: 8964, Network: "tcp"}, {Port: 8965, Network: "udp"}}, Users: []User{{Name: "alice", Password: "test-only"}}}
	var reserved net.Listener
	base.Transport.StreamListen = func(ctx context.Context, n, a string) (net.Listener, error) {
		l, e := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
		reserved = l
		return l, e
	}
	base.Transport.PacketListen = func(context.Context, string, string) (net.PacketConn, error) {
		return nil, errors.New("synthetic bind failure")
	}
	s, e := NewServer(base)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.Serve(context.Background()); e == nil {
		t.Fatal("partial startup succeeded")
	}
	if reserved == nil {
		t.Fatal("first listener not bound")
	}
	l, e := net.Listen("tcp", reserved.Addr().String())
	if e != nil {
		t.Fatal("partial startup leaked listener", e)
	}
	l.Close()
	if e = s.WaitReady(context.Background()); e == nil {
		t.Fatal("readiness after failed startup")
	}
	s.Close()
	base.Ports = base.Ports[:1]
	s, e = NewServer(base)
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if e = s.Serve(ctx); !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
	s.Close()
}
func TestRegistryQuotaPolicyAndBounds(t *testing.T) {
	s, e := NewServer(ServerConfig{Ports: []PortSpec{{Port: 8964, Network: "tcp"}}, Users: []User{{Name: "alice", Password: "test-only", Quotas: []Quota{{Days: 1, Megabytes: 1}}}}})
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	u := s.registry.users[0].user
	if !s.quotaOK(u) {
		t.Fatal("empty usage rejected")
	}
	s.account("alice", 2<<20, 0)
	if s.quotaOK(u) {
		t.Fatal("quota not exhausted")
	}
	if e = s.SetUsers([]User{{Name: "alice", Password: "new-test"}, {Name: "alice", Password: "duplicate"}}); e == nil {
		t.Fatal("duplicate accepted")
	}
	if s.registry.users[0].user.Password != "test-only" {
		t.Fatal("invalid reload changed registry")
	}
	for _, a := range []Addr{{Host: "127.0.0.1", Port: 80}, {Host: "10.0.0.1", Port: 80}, {Host: "LOCALHOST.", Port: 80}, {Host: "::1", Port: 80}} {
		if s.policy(context.Background(), u, a, 1, false) == nil {
			t.Fatal("policy allowed", a)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond)
	defer cancel()
	if e = s.WaitReady(ctx); !errors.Is(e, context.DeadlineExceeded) {
		t.Fatal(e)
	}
	if _, e := NewClient(ClientConfig{Username: "a", Password: "b", Servers: []Endpoint{{Host: "a.test", Ports: []PortSpec{{Range: "1-65535", Network: "tcp"}}}}}); e == nil {
		t.Fatal("unbounded endpoints")
	}
}
