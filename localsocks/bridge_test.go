package localsocks

import (
	"context"
	"errors"
	mieru "github.com/DobbyVPN/mieru-dbby"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func client(t *testing.T) *mieru.Client {
	t.Helper()
	c, e := mieru.NewClient(mieru.ClientConfig{Username: "alice", Password: "test-only", Servers: []mieru.Endpoint{{Host: "192.0.2.2", Ports: []mieru.PortSpec{{Port: 8964, Network: "tcp"}}}}})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { c.Close() })
	return c
}
func TestReservationAuthenticationLifecycle(t *testing.T) {
	b, e := New(context.Background(), client(t), Options{})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { b.Close() })
	address := b.Addr().String()
	if !strings.Contains(b.ProxyAddress(), "@"+address) {
		t.Fatal("address missing before Open")
	}
	if l, e := net.Listen("tcp", address); e == nil {
		l.Close()
		t.Fatal("reserved address was available")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if e = b.WaitReady(ctx); !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
	if e = b.Open(); e != nil {
		t.Fatal(e)
	}
	if e = b.Open(); e != nil {
		t.Fatal("repeated Open", e)
	}
	for _, tc := range []struct {
		g    []byte
		want byte
	}{{[]byte{5, 1, 0}, 255}, {[]byte{5, 1, 2}, 2}} {
		c, e := net.DialTimeout("tcp", address, time.Second)
		if e != nil {
			t.Fatal(e)
		}
		c.SetDeadline(time.Now().Add(time.Second))
		if _, e = c.Write(tc.g); e != nil {
			t.Fatal(e)
		}
		var h [2]byte
		if _, e = io.ReadFull(c, h[:]); e != nil || h != [2]byte{5, tc.want} {
			t.Fatal(h, e)
		}
		if tc.want == 2 {
			u, p := b.Credentials()
			v := append([]byte{1, byte(len(u))}, u...)
			v = append(v, byte(len(p)))
			v = append(v, p...)
			if _, e = c.Write(v); e != nil {
				t.Fatal(e)
			}
			if _, e = io.ReadFull(c, h[:]); e != nil || h != [2]byte{1, 0} {
				t.Fatal(h, e)
			}
		}
		c.Close()
	}
	b.Close()
	b.Close()
	if e = b.Open(); !errors.Is(e, mieru.ErrClosed) {
		t.Fatal(e)
	}
	l, e := net.Listen("tcp", address)
	if e != nil {
		t.Fatal("reservation leaked", e)
	}
	l.Close()
}
func TestCloseBeforeOpenAndNoAuth(t *testing.T) {
	b, e := New(context.Background(), client(t), Options{Authentication: "none"})
	if e != nil {
		t.Fatal(e)
	}
	a := b.Addr().String()
	b.Close()
	l, e := net.Listen("tcp", a)
	if e != nil {
		t.Fatal(e)
	}
	l.Close()
	if _, e := New(context.Background(), client(t), Options{Authentication: "password"}); e == nil {
		t.Fatal("missing password accepted")
	}
	if _, e := New(context.Background(), client(t), Options{Authentication: "none", ListenAddress: "0.0.0.0:0"}); e == nil {
		t.Fatal("LAN no-auth accepted")
	}
	b, e = New(context.Background(), client(t), Options{Authentication: "none"})
	if e != nil {
		t.Fatal(e)
	}
	defer b.Close()
	b.Open()
	c, e := net.Dial("tcp", b.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(time.Second))
	c.Write([]byte{5, 1, 0})
	var h [2]byte
	if _, e = io.ReadFull(c, h[:]); e != nil || h != [2]byte{5, 0} {
		t.Fatal(h, e)
	}
}

func TestRepeatedCancellationAndClose(t *testing.T) {
	c := client(t)
	for generation := 0; generation < 100; generation++ {
		ctx, cancel := context.WithCancel(context.Background())
		b, e := New(ctx, c, Options{})
		if e != nil {
			t.Fatal(e)
		}
		address := b.Addr().String()
		if generation%2 != 0 {
			if e = b.Open(); e != nil {
				t.Fatal(e)
			}
		}
		cancel()
		b.Close()
		select {
		case <-b.watchDone:
		default:
			t.Fatal("cancellation worker survived Close")
		}
		l, e := net.Listen("tcp", address)
		if e != nil {
			t.Fatal("generation retained socket", e)
		}
		l.Close()
	}
}
