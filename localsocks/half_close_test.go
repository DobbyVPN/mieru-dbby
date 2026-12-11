package localsocks

import (
	"bytes"
	"context"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	mieru "github.com/DobbyVPN/mieru-dbby"
	"github.com/DobbyVPN/mieru-dbby/internal/socks"
)

func TestLocalHalfClosePreservesDownload(t *testing.T) {
	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			peers := make(chan net.Conn, 1)
			srv, err := mieru.NewServer(mieru.ServerConfig{
				Ports: []mieru.PortSpec{{Port: 8964, Network: network}},
				Users: []mieru.User{{Name: "alice", Password: "test-only"}},
				Transport: mieru.Transport{
					StreamListen: func(ctx context.Context, n, a string) (net.Listener, error) {
						return (&net.ListenConfig{}).Listen(ctx, n, "127.0.0.1:0")
					},
					PacketListen: func(ctx context.Context, n, a string) (net.PacketConn, error) {
						return (&net.ListenConfig{}).ListenPacket(ctx, n, "127.0.0.1:0")
					},
					EgressDialer: func(context.Context, string, string) (net.Conn, error) {
						a, b := net.Pipe()
						peers <- b
						return a, nil
					},
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			served := make(chan error, 1)
			go func() { served <- srv.Serve(context.Background()) }()
			defer func() { srv.Close(); <-served }()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if err = srv.WaitReady(ctx); err != nil {
				t.Fatal(err)
			}
			host, port, _ := net.SplitHostPort(srv.Listeners()[0].Address)
			p, _ := strconv.Atoi(port)
			client, err := mieru.NewClient(mieru.ClientConfig{Username: "alice", Password: "test-only", Servers: []mieru.Endpoint{{Host: host, Ports: []mieru.PortSpec{{Port: p, Network: network}}}}})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			bridge, err := New(ctx, client, Options{Authentication: "none"})
			if err != nil {
				t.Fatal(err)
			}
			defer bridge.Close()
			if err = bridge.Open(); err != nil {
				t.Fatal(err)
			}
			conn, err := net.Dial("tcp", bridge.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			local := conn.(*net.TCPConn)
			local.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err = local.Write([]byte{5, 1, 0}); err != nil {
				t.Fatal(err)
			}
			var greeting [2]byte
			if _, err = io.ReadFull(local, greeting[:]); err != nil || greeting != [2]byte{5, 0} {
				t.Fatal(greeting, err)
			}
			request, _ := socks.Request(1, mieru.Addr{Host: "198.18.0.1", Port: 80})
			if _, err = local.Write(request); err != nil {
				t.Fatal(err)
			}
			if _, err = socks.ReadReply(local); err != nil {
				t.Fatal(err)
			}
			peer := <-peers
			defer peer.Close()
			peer.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err = local.Write([]byte("request")); err != nil {
				t.Fatal(err)
			}
			upload := make([]byte, len("request"))
			if _, err = io.ReadFull(peer, upload); err != nil || string(upload) != "request" {
				t.Fatal(string(upload), err)
			}
			if err = local.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			// Make the response arrive after FIN has reached the local bridge.
			// The previous bridge closed the remote stream on that FIN.
			<-time.After(20 * time.Millisecond)
			body := bytes.Repeat([]byte("download after local FIN\n"), 32768)
			sent := make(chan error, 1)
			go func() { _, err := peer.Write(body); peer.Close(); sent <- err }()
			got, err := io.ReadAll(local)
			if err != nil || !bytes.Equal(got, body) {
				t.Fatalf("half-close lost download: got=%d want=%d err=%v", len(got), len(body), err)
			}
			if err = <-sent; err != nil {
				t.Fatal("destination download", err)
			}
		})
	}
}
