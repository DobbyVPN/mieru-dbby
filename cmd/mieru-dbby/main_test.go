package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestVersion(t *testing.T) {
	for _, arg := range []string{"version", "-version", "--version"} {
		t.Run(arg, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if err := run(context.Background(), []string{arg}, &stdout, &stderr); err != nil {
				t.Fatal(err)
			}
			want := fmt.Sprintf("mieru-dbby %s (commit %s, built %s)\n", version, commit, date)
			if stdout.String() != want {
				t.Fatalf("stdout = %q, want %q", stdout.String(), want)
			}
			if stderr.Len() != 0 {
				t.Fatalf("unexpected stderr: %s", &stderr)
			}
		})
	}
}

func TestVersionWriteError(t *testing.T) {
	want := errors.New("version output failed")
	var stderr bytes.Buffer
	if err := run(context.Background(), []string{"version"}, failingWriter{want}, &stderr); !errors.Is(err, want) {
		t.Fatalf("run error = %v, want %v", err, want)
	}
	if stderr.Len() != 0 {
		t.Fatalf("unexpected stderr: %s", &stderr)
	}
}

type failingWriter struct{ err error }

func (w failingWriter) Write([]byte) (int, error) { return 0, w.err }

func TestVersionArguments(t *testing.T) {
	for _, arg := range []string{"version", "-version", "--version"} {
		for _, args := range [][]string{
			{arg, "extra"},
			{arg, "-config", "missing.json"},
			{"client", arg},
			{"server", arg},
			{"client", "-config", "missing.json", arg},
			{"server", "-config", "missing.json", arg},
		} {
			t.Run(strings.Join(args, " "), func(t *testing.T) {
				var stdout, stderr bytes.Buffer
				if err := run(context.Background(), args, &stdout, &stderr); err == nil {
					t.Fatal("accepted invalid version invocation")
				}
				if stdout.Len() != 0 {
					t.Fatalf("unexpected stdout: %s", &stdout)
				}
				if !strings.Contains(stderr.String(), "mieru-dbby {version|-version|--version}") {
					t.Fatalf("missing version usage in stderr: %s", &stderr)
				}
			})
		}
	}
}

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
	// Windows reports writable files as 0666; Chmod does not set an ACL.
	if e != nil || runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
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

func TestReadyAtomicCompetingPublishers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ready.json")
	data := []byte(`{"version":1,"role":"client","socksAddress":"127.0.0.1:1080"}`)
	stop := make(chan struct{})
	var observations atomic.Int32
	observed := make(chan error, 1)
	go func() {
		for {
			select {
			case <-stop:
				observed <- nil
				return
			default:
			}
			b, err := os.ReadFile(path)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				observed <- err
				return
			}
			observations.Add(1)
			if !bytes.Equal(b, append(append([]byte(nil), data...), '\n')) {
				observed <- fmt.Errorf("observed incomplete readiness: %q", b)
				return
			}
		}
	}()
	var wg sync.WaitGroup
	winners := make(chan func(), 32)
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cleanup, err := writeReady(path, data)
			if err == nil {
				winners <- cleanup
			} else if !errors.Is(err, os.ErrExist) {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	deadline := time.Now().Add(time.Second)
	for observations.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if observations.Load() == 0 {
		t.Error("observer never saw published file")
	}
	close(stop)
	if err := <-observed; err != nil {
		t.Error(err)
	}
	close(winners)
	count := 0
	for cleanup := range winners {
		count++
		cleanup()
	}
	if count != 1 {
		t.Fatal("publication winners", count)
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil || len(entries) != 0 {
		t.Fatal("temporary or owned artifact leaked", entries, err)
	}
}

func TestRoleParsingAndStartupUsage(t *testing.T) {
	for _, args := range [][]string{
		{"-config", "client"}, {"-config", "server"},
		{"-config", "client", "server"}, {"client", "-config", "server"},
		{"server", "-config", "missing.json"}, {"client", "-config", "bad.yaml"},
	} {
		var stdout, stderr bytes.Buffer
		if err := run(context.Background(), args, &stdout, &stderr); err == nil {
			t.Fatal(args)
		}
		if strings.Count(stderr.String(), "usage: mieru-dbby") != 1 {
			t.Fatal("missing/duplicate startup usage", args, stderr.String())
		}
		if len(args) == 2 && !strings.Contains(stderr.String(), "usage:") {
			t.Fatal("flag value became role", args)
		}
	}
}

func TestFlagValuesNamedLikeRolesSelectPositionalRole(t *testing.T) {
	// The filename itself is a role token. Server-only option validation tells
	// us which role was selected, before decoding this deliberately empty file.
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err = os.WriteFile(filepath.Join(dir, "client"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(old)
	for _, args := range [][]string{
		{"-config", "client", "server", "-format", "json", "-socks-ready-file", "ready"},
		{"-config=client", "server", "-format", "json", "-socks-ready-file", "ready"},
		{"server", "-config", "client", "-format", "json", "-socks-ready-file", "ready"},
	} {
		var stdout, stderr bytes.Buffer
		err := run(context.Background(), args, &stdout, &stderr)
		if err == nil || err.Error() != "-socks-ready-file is only supported for client" {
			t.Fatal("selected wrong role", args, err)
		}
	}
}

func TestReadyCleanupClosesHandlesAndPreservesReplacement(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ready")
	cleanup, err := writeReady(path, []byte(`{"ready":true}`))
	if err != nil {
		t.Fatal(err)
	}
	// This removal also proves writeReady retained no Windows handle preventing
	// deletion of the published link. The temporary link preserves identity.
	if err = os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, []byte("replacement"), 0600); err != nil {
		t.Fatal(err)
	}
	cleanup()
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "replacement" {
		t.Fatal("cleanup removed replacement", string(data), err)
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil || len(entries) != 1 {
		t.Fatal("temporary readiness artifact leaked", entries, err)
	}
}

func TestReadyCleanupPreservesTemporaryReplacement(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ready")
	cleanup, err := writeReady(path, []byte(`{"ready":true}`))
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	matches, err := filepath.Glob(filepath.Join(dir, ".mieru-ready-*"))
	if err != nil || len(matches) != 1 {
		t.Fatal(matches, err)
	}
	tmp := matches[0]
	if err := os.Remove(tmp); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tmp, []byte("unowned replacement"), 0600); err != nil {
		t.Fatal(err)
	}
	cleanup()
	if data, err := os.ReadFile(tmp); err != nil || string(data) != "unowned replacement" {
		t.Fatal("deleted unowned temporary replacement", string(data), err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("owned readiness remains", err)
	}
}

func TestReadyRejectsTemporaryReplacementBeforeLink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows prevents replacing the open temporary file")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "ready")
	var replaced string
	cleanup, err := writeReadyLink(path, []byte(`{"ready":true}`), func(tmp, dst string) error {
		replaced = tmp
		if err := os.Remove(tmp); err != nil {
			return err
		}
		if err := os.WriteFile(tmp, []byte("unowned replacement"), 0600); err != nil {
			return err
		}
		return os.Link(tmp, dst)
	})
	if err == nil || cleanup != nil {
		if cleanup != nil {
			cleanup()
		}
		t.Fatal("claimed successful readiness publication from a replaced temporary path", err)
	}
	// Error cleanup must preserve both links to the unowned replacement.
	for _, name := range []string{replaced, path} {
		if data, err := os.ReadFile(name); err != nil || string(data) != "unowned replacement" {
			t.Fatal("removed unowned replacement", name, string(data), err)
		}
	}
}
