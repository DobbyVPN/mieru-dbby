package localsocks

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	mieru "github.com/DobbyVPN/mieru-dbby"
)

func TestAstraM4UnexpectedBridgeListenerFailure(t *testing.T) {
	b, err := New(context.Background(), client(t), Options{Authentication: "none"})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if err = b.Open(); err != nil {
		t.Fatal(err)
	}
	b.listener.Close()
	done := make(chan error, 1)
	go func() { done <- b.Wait() }()
	select {
	case err = <-done:
		if err == nil || !errors.Is(err, net.ErrClosed) || errors.Is(err, mieru.ErrClosed) {
			t.Fatal("bridge listener error lost", err)
		}
	case <-time.After(time.Second):
		t.Fatal("bridge stayed alive after listener failure")
	}
}
