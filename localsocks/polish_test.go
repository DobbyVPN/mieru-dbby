package localsocks

import (
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	mieru "github.com/DobbyVPN/mieru-dbby"
	"github.com/DobbyVPN/mieru-dbby/internal/socks"
)

func TestPolishBridgeSessionFailureReturnsLocalReadError(t *testing.T) {
	peers := make(chan net.Conn, 1)
	srv, e := mieru.NewServer(mieru.ServerConfig{Ports: []mieru.PortSpec{{Port: 8964, Network: "tcp"}}, Users: []mieru.User{{Name: "alice", Password: "test-only"}}, Transport: mieru.Transport{
		StreamListen: func(ctx context.Context, n, a string) (net.Listener, error) {
			return (&net.ListenConfig{}).Listen(ctx, n, "127.0.0.1:0")
		},
		EgressDialer: func(context.Context, string, string) (net.Conn, error) { a, b := net.Pipe(); peers <- b; return a, nil },
	}})
	if e != nil {
		t.Fatal(e)
	}
	served := make(chan error, 1)
	go func() { served <- srv.Serve(context.Background()) }()
	defer func() { srv.Close(); <-served }()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if e = srv.WaitReady(ctx); e != nil {
		t.Fatal(e)
	}
	host, port, _ := net.SplitHostPort(srv.Listeners()[0].Address)
	p, _ := strconv.Atoi(port)
	client, e := mieru.NewClient(mieru.ClientConfig{Username: "alice", Password: "test-only", Servers: []mieru.Endpoint{{Host: host, Ports: []mieru.PortSpec{{Port: p, Network: "tcp"}}}}})
	if e != nil {
		t.Fatal(e)
	}
	defer client.Close()
	bridge, e := New(ctx, client, Options{Authentication: "none"})
	if e != nil {
		t.Fatal(e)
	}
	defer bridge.Close()
	if e = bridge.Open(); e != nil {
		t.Fatal(e)
	}
	local, e := net.Dial("tcp", bridge.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	defer local.Close()
	local.SetDeadline(time.Now().Add(2 * time.Second))
	if _, e = local.Write([]byte{5, 1, 0}); e != nil {
		t.Fatal(e)
	}
	var greeting [2]byte
	if _, e = io.ReadFull(local, greeting[:]); e != nil || greeting != [2]byte{5, 0} {
		t.Fatal(greeting, e)
	}
	request, _ := socks.Request(1, mieru.Addr{Host: "198.18.0.1", Port: 80})
	if _, e = local.Write(request); e != nil {
		t.Fatal(e)
	}
	if _, e = socks.ReadReply(local); e != nil {
		t.Fatal(e)
	}
	peer := <-peers
	defer peer.Close()
	// Force the same non-EOF session terminal path used by UDP retry exhaustion.
	client.Close()
	if n, e := local.Read(make([]byte, 1)); n != 0 || e == nil || errors.Is(e, io.EOF) {
		t.Fatalf("bridge hid tunnel failure as clean EOF: n=%d err=%v", n, e)
	} else if ne, ok := e.(net.Error); ok && ne.Timeout() {
		t.Fatal("bridge did not propagate failure", e)
	}
}
