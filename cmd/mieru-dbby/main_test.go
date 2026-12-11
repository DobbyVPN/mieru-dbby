package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type output struct {
	mu    sync.Mutex
	b     bytes.Buffer
	ready chan struct{}
	once  sync.Once
}

func (o *output) Write(b []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	n, e := o.b.Write(b)
	if bytes.Contains(o.b.Bytes(), []byte("MIERU_DBBY_READY ")) {
		o.once.Do(func() { close(o.ready) })
	}
	return n, e
}
func TestReadyOwnership(t *testing.T) {
	p := filepath.Join(t.TempDir(), "ready.json")
	cleanup, e := writeReady(p, []byte(`{"version":1}`))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = writeReady(p, []byte(`{}`)); e == nil {
		t.Fatal("overwrote readiness")
	}
	info, e := os.Stat(p)
	if e != nil || info.Mode().Perm() != 0600 {
		t.Fatal(info, e)
	}
	cleanup()
	if _, e = os.Stat(p); !errors.Is(e, os.ErrNotExist) {
		t.Fatal(e)
	}
	cleanup, e = writeReady(p, []byte(`{}`))
	if e != nil {
		t.Fatal(e)
	}
	os.Remove(p)
	os.WriteFile(p, []byte("replacement"), 0600)
	cleanup()
	if b, e := os.ReadFile(p); e != nil || string(b) != "replacement" {
		t.Fatal("removed unowned artifact", e)
	}
}
func TestClientReadyAndCancellation(t *testing.T) {
	for _, before := range []bool{false, true} {
		dir := t.TempDir()
		path := filepath.Join(dir, "client.json")
		ready := filepath.Join(dir, "ready.json")
		data := `{"client":{"username":"alice","password":"test-only","servers":[{"host":"192.0.2.2","ports":[{"port":8964,"network":"tcp"}]}]},"socks":{"listenAddress":"127.0.0.1:0","authentication":"none"}}`
		os.WriteFile(path, []byte(data), 0600)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		if before {
			cancel()
		}
		out := &output{ready: make(chan struct{})}
		var stderr bytes.Buffer
		done := make(chan error, 1)
		go func() {
			done <- run(ctx, []string{"-config", path, "client", "--socks-ready-file", ready}, out, &stderr)
		}()
		if before {
			if e := <-done; !errors.Is(e, context.Canceled) {
				t.Fatal(e)
			}
			continue
		}
		select {
		case <-out.ready:
		case e := <-done:
			t.Fatal(e)
		case <-time.After(3 * time.Second):
			cancel()
			t.Fatal("not ready")
		}
		b, e := os.ReadFile(ready)
		if e != nil {
			t.Fatal(e)
		}
		var v map[string]any
		if json.Unmarshal(b, &v) != nil || v["version"] != float64(1) || v["role"] != "client" || strings.Contains(string(b), "test-only") {
			t.Fatal(string(b))
		}
		cancel()
		select {
		case e := <-done:
			if e != nil {
				t.Fatal(e)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("shutdown stuck")
		}
		if _, e = os.Stat(ready); !errors.Is(e, os.ErrNotExist) {
			t.Fatal("ready artifact leaked")
		}
	}
}
func TestBadArguments(t *testing.T) {
	for _, args := range [][]string{{}, {"client"}, {"client", "-unknown"}, {"-config", "x.yaml", "server"}} {
		var b bytes.Buffer
		if e := run(context.Background(), args, &b, &b); e == nil {
			t.Fatal(args)
		}
	}
}
