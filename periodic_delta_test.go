package mierudbby

import (
	"context"
	"errors"
	"net"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func serviceWorkerCount() int {
	buf := make([]byte, 2<<20)
	n := runtime.Stack(buf, true)
	count := 0
	for _, stack := range strings.Split(string(buf[:n]), "\n\n") {
		for _, name := range []string{"(*Client).maintain(", "(*session).run(", "(*underlay).run(", "(*Server).accept(", "(*Server).serveUnderlay(", "(*Server).proxy("} {
			if strings.Contains(stack, "github.com/DobbyVPN/mieru-dbby."+name) {
				count++
				break
			}
		}
	}
	return count
}

// Reporting is deliberately synchronous: Metrics and SetUsers own no reporter,
// timer, or callback. Reconfiguration cannot create a second periodic worker.
func TestDeltaPeriodicServiceGenerations(t *testing.T) {
	before := serviceWorkerCount()
	for generation := 0; generation < 100; generation++ {
		t.Run(itoa(generation), func(t *testing.T) {
			network := "tcp"
			if generation%2 != 0 {
				network = "udp"
			}
			s, address := startServer(t, network, 0, false)
			c := testClient(t, network, address, 0, false, false, "alice", "test-only")
			transfer(t, c, testContext(t), tcpDestination(t), 256)
			for reconfigure := 0; reconfigure < 3; reconfigure++ {
				if e := s.SetUsers([]User{{Name: "alice", Password: "test-only", AllowLoopbackIP: true}}); e != nil {
					t.Fatal(e)
				}
				if s.Metrics().Upload["alice"] == 0 {
					t.Fatal("independent generation lost metrics")
				}
			}
			var wg sync.WaitGroup
			for i := 0; i < 4; i++ {
				wg.Add(1)
				go func() { defer wg.Done(); c.Close(); s.Close() }()
			}
			wg.Wait()
			if c.r.sessions.Load() != 0 || c.r.bytes.Load() != 0 || s.r.sessions.Load() != 0 || s.r.bytes.Load() != 0 {
				t.Fatal("generation retained service resources")
			}
			// Close returning permits immediate reuse of every listener address.
			if network == "tcp" {
				l, e := net.Listen(network, address)
				if e != nil {
					t.Fatal("immediate rebind", e)
				}
				l.Close()
			} else {
				pc, e := net.ListenPacket(network, address)
				if e != nil {
					t.Fatal("immediate rebind", e)
				}
				pc.Close()
			}
		})
	}
	if after := serviceWorkerCount(); after != before {
		t.Fatalf("surviving service-owned workers: before=%d after=%d", before, after)
	}
}

func TestDeltaRepeatedStartupFailureAndCancellation(t *testing.T) {
	before := serviceWorkerCount()
	for generation := 0; generation < 100; generation++ {
		var reserved net.Listener
		cfg := ServerConfig{ListenAddress: "127.0.0.1", Ports: []PortSpec{{Port: 8964, Network: "tcp"}, {Port: 8965, Network: "udp"}}, Users: []User{{Name: "alice", Password: "test-only"}}, Limits: Limits{ReplayCapacity: ptr(0)}, Transport: Transport{
			StreamListen: func(ctx context.Context, n, a string) (net.Listener, error) {
				l, e := (&net.ListenConfig{}).Listen(ctx, n, "127.0.0.1:0")
				reserved = l
				return l, e
			},
			PacketListen: func(context.Context, string, string) (net.PacketConn, error) {
				return nil, errors.New("synthetic bind failure")
			},
		}}
		s, e := NewServer(cfg)
		if e != nil {
			t.Fatal(e)
		}
		ctx, cancel := context.WithCancel(context.Background())
		if generation%2 != 0 {
			cancel()
		}
		if e = s.Serve(ctx); e == nil {
			t.Fatal("failed generation started")
		}
		cancel()
		s.Close()
		if reserved != nil {
			l, e := net.Listen("tcp", reserved.Addr().String())
			if e != nil {
				t.Fatal("failed startup leaked listener", e)
			}
			l.Close()
		}
		readyCtx, stop := context.WithTimeout(context.Background(), time.Second)
		if e := s.WaitReady(readyCtx); e == nil {
			t.Fatal("failed startup ready")
		}
		stop()
	}
	if after := serviceWorkerCount(); after != before {
		t.Fatalf("failed generations leaked workers: %d -> %d", before, after)
	}
}
