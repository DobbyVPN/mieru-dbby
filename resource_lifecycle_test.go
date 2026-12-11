package mierudbby

import (
	"bytes"
	"context"
	"io"
	"sync"
	"testing"
	"time"
)

func TestCloseWithReaderBackpressure(t *testing.T) {
	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			_, address := startServer(t, network, 0, false)
			c := testClient(t, network, address, 0, false, false, "alice", "test-only")
			conn, e := c.Dial(testContext(t), "tcp", tcpDestination(t))
			if e != nil {
				t.Fatal(e)
			}
			conn.SetDeadline(time.Now().Add(10 * time.Second))
			done := make(chan error, 1)
			go func() { _, e := conn.Write(bytes.Repeat([]byte{0x42}, 8<<20)); done <- e }()
			deadline := time.Now().Add(3 * time.Second)
			for c.r.bytes.Load() < int64(c.cfg.Limits.MaxSessionRecvBytes/2) && time.Now().Before(deadline) {
				time.Sleep(time.Millisecond)
			}
			if c.r.bytes.Load() == 0 {
				t.Fatal("buffered-reader condition was not exercised")
			}
			c.Close()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("Close did not release a blocked writer")
			}
			if c.r.bytes.Load() != 0 || c.r.sessions.Load() != 0 {
				t.Fatalf("retained resources: bytes=%d sessions=%d", c.r.bytes.Load(), c.r.sessions.Load())
			}
		})
	}
}

func TestGracefulShutdownDuringAdmission(t *testing.T) {
	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			s, address := startServer(t, network, 0, false)
			c := testClient(t, network, address, 0, false, false, "alice", "test-only")
			dst := tcpDestination(t)
			transfer(t, c, testContext(t), dst, 128)
			ctx, cancel := context.WithTimeout(context.WithValue(context.Background(), testKey{}, "client"), 2*time.Second)
			defer cancel()
			var wg sync.WaitGroup
			started := make(chan struct{}, 8)
			for i := 0; i < 8; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					started <- struct{}{}
					for j := 0; j < 8; j++ {
						conn, e := c.Dial(ctx, "tcp", dst)
						if e != nil {
							return
						}
						conn.SetDeadline(time.Now().Add(200 * time.Millisecond))
						if _, e = conn.Write([]byte("challenge")); e == nil {
							_, _ = io.ReadFull(conn, make([]byte, 9))
						}
						conn.Close()
					}
				}()
			}
			for i := 0; i < 8; i++ {
				<-started
			}
			shutdownCtx, stop := context.WithTimeout(context.Background(), time.Second)
			defer stop()
			done := make(chan error, 1)
			go func() { done <- s.Shutdown(shutdownCtx) }()
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				cancel()
				t.Fatal("shutdown deadlocked with concurrent admission")
			}
			cancel()
			c.Close()
			wg.Wait()
			if s.r.bytes.Load() != 0 || s.r.sessions.Load() != 0 {
				t.Fatalf("server retained resources: bytes=%d sessions=%d", s.r.bytes.Load(), s.r.sessions.Load())
			}
		})
	}
}
