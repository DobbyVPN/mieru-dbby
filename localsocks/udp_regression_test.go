package localsocks

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	mieru "github.com/DobbyVPN/mieru-dbby"
	"github.com/DobbyVPN/mieru-dbby/internal/socks"
)

type observedPacket struct {
	net.PacketConn
	once   sync.Once
	closed chan struct{}
}

func (p *observedPacket) Close() error {
	err := p.PacketConn.Close()
	p.once.Do(func() { close(p.closed) })
	return err
}
func observePacket(pc net.PacketConn) *observedPacket {
	return &observedPacket{PacketConn: pc, closed: make(chan struct{})}
}

func udpBridge(t *testing.T, network string, user mieru.User, options Options) (*Bridge, <-chan *observedPacket) {
	t.Helper()
	egress := make(chan *observedPacket, 1)
	srv, err := mieru.NewServer(mieru.ServerConfig{Ports: []mieru.PortSpec{{Port: 8964, Network: network}}, Users: []mieru.User{user}, Transport: mieru.Transport{
		StreamListen: func(ctx context.Context, n, a string) (net.Listener, error) {
			return (&net.ListenConfig{}).Listen(ctx, n, "127.0.0.1:0")
		},
		PacketListen: func(ctx context.Context, n, a string) (net.PacketConn, error) {
			return (&net.ListenConfig{}).ListenPacket(ctx, n, "127.0.0.1:0")
		},
		EgressPacketListen: func(ctx context.Context, n, a string) (net.PacketConn, error) {
			pc, err := (&net.ListenConfig{}).ListenPacket(ctx, n, "127.0.0.1:0")
			if err != nil {
				return nil, err
			}
			p := observePacket(pc)
			egress <- p
			return p, nil
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan error, 1)
	go func() { served <- srv.Serve(context.Background()) }()
	t.Cleanup(func() { srv.Close(); <-served })
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err = srv.WaitReady(ctx); err != nil {
		t.Fatal(err)
	}
	host, port, _ := net.SplitHostPort(srv.Listeners()[0].Address)
	p, _ := strconv.Atoi(port)
	c, err := mieru.NewClient(mieru.ClientConfig{Username: user.Name, Password: user.Password, Servers: []mieru.Endpoint{{Host: host, Ports: []mieru.PortSpec{{Port: p, Network: network}}}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	options.Authentication = "none"
	b, err := New(context.Background(), c, options)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Close() })
	if err = b.Open(); err != nil {
		t.Fatal(err)
	}
	return b, egress
}

func associateLocal(t *testing.T, b *Bridge) (net.Conn, mieru.Addr, error) {
	t.Helper()
	c, err := net.DialTimeout("tcp", b.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err = c.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	var greeting [2]byte
	if _, err = io.ReadFull(c, greeting[:]); err != nil || greeting != [2]byte{5, 0} {
		t.Fatal(greeting, err)
	}
	request, _ := socks.Request(3, mieru.Addr{Host: "0.0.0.0"})
	if _, err = c.Write(request); err != nil {
		t.Fatal(err)
	}
	addr, err := socks.ReadReply(c)
	return c, addr, err
}

func TestLocalUDPRelayDataAndControlLifetime(t *testing.T) {
	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			relays := make(chan *observedPacket, 1)
			b, egress := udpBridge(t, network, mieru.User{Name: "alice", Password: "test-only", AllowLoopbackIP: true}, Options{Transport: mieru.Transport{PacketListen: func(ctx context.Context, n, a string) (net.PacketConn, error) {
				pc, err := (&net.ListenConfig{}).ListenPacket(ctx, n, a)
				if err != nil {
					return nil, err
				}
				p := observePacket(pc)
				relays <- p
				return p, nil
			}}})
			control, bnd, err := associateLocal(t, b)
			if err != nil {
				t.Fatal(err)
			}
			relay := <-relays
			out := <-egress
			local, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer local.Close()
			destination, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer destination.Close()
			local.SetDeadline(time.Now().Add(time.Second))
			destination.SetDeadline(time.Now().Add(time.Second))
			addr, _ := socks.ParseAddr(destination.LocalAddr().String())
			to := &net.UDPAddr{IP: net.ParseIP(bnd.Host), Port: bnd.Port}
			for _, body := range [][]byte{{}, []byte("relay payload")} {
				packet, _ := socks.UDP(addr, body)
				if _, err = local.WriteTo(packet, to); err != nil {
					t.Fatal(err)
				}
				buf := make([]byte, 1024)
				n, source, err := destination.ReadFrom(buf)
				if err != nil || !bytes.Equal(buf[:n], body) {
					t.Fatal(n, err)
				}
				if _, err = destination.WriteTo(body, source); err != nil {
					t.Fatal(err)
				}
				n, source, err = local.ReadFrom(buf)
				if err != nil || source.String() != to.String() {
					t.Fatal("reply source differs from relay BND", source, err)
				}
				origin, payload, err := socks.ReadUDP(buf[:n])
				if err != nil || origin.String() != addr.String() || !bytes.Equal(payload, body) {
					t.Fatal(origin, payload, err)
				}
			}
			control.Close()
			for _, closed := range []<-chan struct{}{relay.closed, out.closed} {
				select {
				case <-closed:
				case <-time.After(time.Second):
					t.Fatal("UDP relay outlived control close")
				}
			}
		})
	}
}

func TestUDPAssociatePermissionMatrix(t *testing.T) {
	for _, network := range []string{"tcp", "udp"} {
		for _, loopback := range []bool{false, true} {
			for _, private := range []bool{false, true} {
				t.Run(network+"/loopback="+strconv.FormatBool(loopback)+"/private="+strconv.FormatBool(private), func(t *testing.T) {
					b, _ := udpBridge(t, network, mieru.User{Name: "alice", Password: "test-only", AllowLoopbackIP: loopback, AllowPrivateIP: private}, Options{})
					_, _, err := associateLocal(t, b)
					if (err == nil) != loopback {
						t.Fatal("UDP ASSOCIATE must follow AllowLoopbackIP", err)
					}
				})
			}
		}
	}
}

func TestPartialRelayHookCleanupAndCancellation(t *testing.T) {
	for _, kind := range []string{"error", "cancel"} {
		t.Run(kind, func(t *testing.T) {
			returned := make(chan *observedPacket, 1)
			bridgeReady := make(chan *Bridge, 1)
			b, egress := udpBridge(t, "tcp", mieru.User{Name: "alice", Password: "test-only", AllowLoopbackIP: true}, Options{Transport: mieru.Transport{PacketListen: func(ctx context.Context, n, a string) (net.PacketConn, error) {
				pc, err := (&net.ListenConfig{}).ListenPacket(ctx, n, a)
				if err != nil {
					return nil, err
				}
				p := observePacket(pc)
				returned <- p
				if kind == "cancel" {
					(<-bridgeReady).cancel()
					return p, nil
				}
				return p, errors.New("relay setup failed")
			}}})
			bridgeReady <- b
			_, _, err := associateLocal(t, b)
			if err == nil {
				t.Fatal("partial or canceled relay published success")
			}
			p := <-returned
			out := <-egress
			for _, closed := range []<-chan struct{}{p.closed, out.closed} {
				select {
				case <-closed:
				case <-time.After(time.Second):
					t.Fatal("partially returned relay leaked")
				}
			}
		})
	}
}

func TestCloseContextLeavesCleanupOwned(t *testing.T) {
	b, err := New(context.Background(), client(t), Options{Authentication: "none"})
	if err != nil {
		t.Fatal(err)
	}
	b.wg.Add(1) // a deliberately stalled owned worker
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- b.CloseContext(ctx) }()
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("CloseContext ignored deadline")
	}
	b.wg.Done()
	b.Close()
	listener, err := net.Listen("tcp", b.Addr().String())
	if err != nil {
		t.Fatal("cleanup did not release listener", err)
	}
	listener.Close()
}
