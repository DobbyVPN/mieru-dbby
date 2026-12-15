// Command mieru-dbby runs a local client bridge or a standalone multi-user server.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	mieru "github.com/DobbyVPN/mieru-dbby"
	"github.com/DobbyVPN/mieru-dbby/internal/configio"
	"github.com/DobbyVPN/mieru-dbby/internal/lifecycle"
	"github.com/DobbyVPN/mieru-dbby/localsocks"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Set at link time for release builds.
var (
	version = "dev"
	commit  = "unknown"
	date    = "unknown"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if e := run(ctx, os.Args[1:], os.Stdout, os.Stderr); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
func run(ctx context.Context, args []string, out, errOut io.Writer) (runErr error) {
	if len(args) == 1 {
		switch args[0] {
		case "version", "-version", "--version":
			_, err := fmt.Fprintf(out, "mieru-dbby %s (commit %s, built %s)\n", version, commit, date)
			return err
		}
	}
	fs := flag.NewFlagSet("mieru-dbby", flag.ContinueOnError)
	fs.SetOutput(errOut)
	config := fs.String("config", "", "native configuration path")
	format := fs.String("format", "", "json or toml (default: extension)")
	readyFile := fs.String("socks-ready-file", "", "client readiness JSON file")
	shutdown := fs.Duration("shutdown-timeout", 10*time.Second, "graceful shutdown deadline")
	usageShown, started := false, false
	fs.Usage = func() {
		if usageShown {
			return
		}
		usageShown = true
		fmt.Fprintln(errOut, "usage: mieru-dbby {client|server} -config <path> [options]")
		fmt.Fprintln(errOut, "       mieru-dbby {version|-version|--version}")
		fs.PrintDefaults()
	}
	defer func() {
		if runErr != nil && !started {
			fs.Usage()
		}
	}()
	role := ""
	clean := []string{}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if strings.HasPrefix(arg, "-") {
			clean = append(clean, arg)
			name, _, hasValue := strings.Cut(strings.TrimLeft(arg, "-"), "=")
			if fs.Lookup(name) != nil && !hasValue && i+1 < len(args) {
				i++
				clean = append(clean, args[i])
			}
		} else if (arg == "client" || arg == "server") && role == "" {
			role = arg
		} else {
			clean = append(clean, arg)
		}
	}
	if e := fs.Parse(clean); e != nil {
		return e
	}
	if role == "" || *config == "" || fs.NArg() != 0 || *shutdown <= 0 || *shutdown > time.Minute {
		fs.Usage()
		return errors.New("invalid command arguments")
	}
	if *format == "" {
		*format = strings.TrimPrefix(strings.ToLower(filepath.Ext(*config)), ".")
	}
	if *format != "json" && *format != "toml" {
		return errors.New("configuration extension must be .json or .toml, or supply -format")
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	f, e := os.Open(*config)
	if e != nil {
		return e
	}
	defer f.Close()
	life, cancel := context.WithCancel(context.WithoutCancel(ctx))
	defer cancel()
	stopStartup := lifecycle.AfterFunc(ctx, cancel)
	defer stopStartup()
	var closeAll func()
	var graceful func(context.Context) error
	var ready any
	var runtimeErr <-chan error
	if role == "client" {
		var doc struct {
			Client mieru.ClientConfig `json:"client"`
			Socks  localsocks.Options `json:"socks"`
		}
		if e = configio.Decode(f, *format, &doc); e != nil {
			return e
		}
		if doc.Client.UnsafeLegacyUDP {
			fmt.Fprintln(errOut, "warning: unsafeLegacyUDP reuses AEAD nonces and is for compatibility testing only")
		}
		c, e := mieru.NewClient(doc.Client)
		if e != nil {
			return e
		}
		defer c.Close()
		if doc.Socks.ListenAddress == "" {
			doc.Socks.ListenAddress = "127.0.0.1:1080"
		}
		if doc.Socks.Authentication == "" {
			doc.Socks.Authentication = "none"
		}
		b, e := localsocks.New(life, c, doc.Socks)
		if e != nil {
			return e
		}
		defer b.Close()
		if e = b.Open(); e != nil {
			return e
		}
		if e = b.WaitReady(ctx); e != nil {
			return e
		}
		errs := make(chan error, 1)
		go func() { errs <- b.Wait() }()
		runtimeErr = errs
		closeAll = func() { b.Close(); c.Close() }
		graceful = func(ctx context.Context) error {
			stop := lifecycle.AfterFunc(ctx, func() { c.Close() })
			defer stop()
			b.Close()
			return c.Shutdown(ctx)
		}
		ready = struct {
			Version      int    `json:"version"`
			Role         string `json:"role"`
			SocksAddress string `json:"socksAddress"`
		}{1, "client", b.Addr().String()}
	} else {
		if *readyFile != "" {
			return errors.New("-socks-ready-file is only supported for client")
		}
		var doc struct {
			Server mieru.ServerConfig `json:"server"`
		}
		if e = configio.Decode(f, *format, &doc); e != nil {
			return e
		}
		if doc.Server.UnsafeLegacyUDP {
			fmt.Fprintln(errOut, "warning: unsafeLegacyUDP reuses AEAD nonces and is for compatibility testing only")
		}
		s, e := mieru.NewServer(doc.Server)
		if e != nil {
			return e
		}
		defer s.Close()
		errs := make(chan error, 1)
		go func() { errs <- s.Serve(life) }()
		runtimeErr = errs
		if e = s.WaitReady(ctx); e != nil {
			return e
		}
		closeAll = func() { s.Close() }
		graceful = s.Shutdown
		ready = struct {
			Version   int                     `json:"version"`
			Role      string                  `json:"role"`
			Listeners []mieru.ListenerAddress `json:"listeners"`
		}{1, "server", s.Listeners()}
	}
	stopStartup()
	if e = ctx.Err(); e != nil {
		closeAll()
		return e
	}
	data, e := json.Marshal(ready)
	if e != nil {
		return e
	}
	if *readyFile != "" {
		cleanup, e := writeReady(*readyFile, data)
		if e != nil {
			return e
		}
		defer cleanup()
	}
	if _, e = fmt.Fprintf(out, "MIERU_DBBY_READY %s\n", data); e != nil {
		return e
	}
	started = true
	select {
	case <-ctx.Done():
		deadline, cancel := context.WithTimeout(context.WithoutCancel(ctx), *shutdown)
		defer cancel()
		_ = graceful(deadline)
		closeAll()
		return nil
	case e = <-runtimeErr:
		if e == nil {
			e = errors.New("service stopped unexpectedly")
		}
		return e
	}
}

// A same-directory hard link publishes a complete inode with atomic no-replace
// semantics. Keep the temporary link until cleanup to preserve inode identity.
func writeReady(path string, data []byte) (func(), error) {
	return writeReadyLink(path, data, os.Link)
}

func writeReadyLink(path string, data []byte, link func(string, string) error) (func(), error) {
	tmp, e := os.CreateTemp(filepath.Dir(path), ".mieru-ready-*")
	if e != nil {
		return nil, e
	}
	published := false
	defer func() {
		// Windows cannot unlink a file while this handle is open.
		owned, statErr := tmp.Stat()
		tmp.Close()
		if !published && statErr == nil {
			if now, err := os.Lstat(tmp.Name()); err == nil && os.SameFile(owned, now) {
				os.Remove(tmp.Name())
			}
		}
	}()
	// On Windows Chmod only toggles the read-only attribute; access follows
	// the directory ACL. POSIX platforms enforce owner-only mode here.
	if e = tmp.Chmod(0600); e == nil {
		_, e = tmp.Write(append(append([]byte(nil), data...), '\n'))
	}
	if e == nil {
		e = tmp.Sync()
	}
	if e != nil {
		return nil, e
	}
	owned, e := tmp.Stat()
	if e != nil {
		return nil, e
	}
	if e = link(tmp.Name(), path); e != nil {
		return nil, e
	}
	dst, e := os.Lstat(path)
	if e != nil {
		return nil, e
	}
	if !os.SameFile(owned, dst) {
		return nil, errors.New("readiness publication changed file identity")
	}
	published = true
	var once sync.Once
	return func() {
		once.Do(func() {
			if now, err := os.Lstat(path); err == nil && os.SameFile(owned, now) {
				os.Remove(path)
			}
			if nowTmp, err := os.Lstat(tmp.Name()); err == nil && os.SameFile(owned, nowTmp) {
				os.Remove(tmp.Name())
			}
		})
	}, nil
}
