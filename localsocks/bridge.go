// Package localsocks reserves and serves a local SOCKS5 bridge for VPN embedding.
package localsocks

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	mieru "github.com/DobbyVPN/mieru-dbby"
	"github.com/DobbyVPN/mieru-dbby/internal/lifecycle"
	"github.com/DobbyVPN/mieru-dbby/internal/socks"
	"github.com/DobbyVPN/mieru-dbby/internal/wire"
	"io"
	"net"
	"net/url"
	"sync"
	"time"
)

type Options struct {
	ListenAddress  string          `json:"listenAddress" toml:"listenAddress"`
	Authentication string          `json:"authentication" toml:"authentication"`
	Username       string          `json:"username" toml:"username"`
	Password       string          `json:"password" toml:"password"`
	Transport      mieru.Transport `json:"-" toml:"-"`
	// MaxConnections limits concurrent local connections; zero defaults to 256.
	MaxConnections int `json:"maxConnections,omitempty" toml:"maxConnections,omitempty"`
	// OnError runs asynchronously and may be called concurrently, including after
	// Close returns. A callback may call Bridge methods, including Close.
	OnError func(op string, err error) `json:"-" toml:"-"`
}
type Bridge struct {
	ctx            context.Context
	cancel         context.CancelFunc
	client         *mieru.Client
	opts           Options
	listener       net.Listener
	mu             sync.Mutex
	opened, closed bool
	conns          map[net.Conn]bool
	ready, done    chan struct{}
	wg             sync.WaitGroup
	once           sync.Once
	watchDone      chan struct{}
	runtimeErr     error
	errSem         chan struct{}
}

func New(ctx context.Context, c *mieru.Client, o Options) (*Bridge, error) {
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	if c == nil {
		return nil, errors.New("client is required")
	}
	if o.MaxConnections < 0 || o.MaxConnections > 4096 {
		return nil, errors.New("maxConnections must be between 0 and 4096")
	}
	if o.MaxConnections == 0 {
		o.MaxConnections = 256
	}
	if o.ListenAddress == "" {
		o.ListenAddress = "127.0.0.1:0"
	}
	if o.Authentication == "" {
		o.Authentication = "password"
		var b [32]byte
		if _, e := io.ReadFull(rand.Reader, b[:]); e != nil {
			return nil, e
		}
		o.Username = hex.EncodeToString(b[:16])
		o.Password = hex.EncodeToString(b[16:])
	}
	switch o.Authentication {
	case "none":
		h, _, e := net.SplitHostPort(o.ListenAddress)
		if e != nil || !net.ParseIP(h).IsLoopback() {
			return nil, errors.New("no-auth requires a loopback listen address")
		}
	case "password":
		if len(o.Username) < 1 || len(o.Username) > 255 || len(o.Password) < 1 || len(o.Password) > 255 {
			return nil, errors.New("local password authentication requires 1..255-byte credentials")
		}
	default:
		return nil, errors.New("unknown local authentication")
	}
	l, e := lifecycle.OpenTransport(ctx, o.Transport.StreamListen, (&net.ListenConfig{}).Listen, "tcp", o.ListenAddress)
	if e != nil {
		return nil, e
	}
	life, cancel := context.WithCancel(ctx)
	b := &Bridge{ctx: life, cancel: cancel, client: c, opts: o, listener: l, conns: map[net.Conn]bool{}, ready: make(chan struct{}), done: make(chan struct{}), watchDone: make(chan struct{}), errSem: make(chan struct{}, 8)}
	go func() {
		defer close(b.watchDone)
		<-life.Done()
		b.close()
	}()
	return b, nil
}
func (b *Bridge) Addr() net.Addr { return b.listener.Addr() }
func (b *Bridge) ProxyAddress() string {
	if b.opts.Authentication == "none" {
		return b.Addr().String()
	}
	return url.UserPassword(b.opts.Username, b.opts.Password).String() + "@" + b.Addr().String()
}
func (b *Bridge) Credentials() (string, string) { return b.opts.Username, b.opts.Password }
func (b *Bridge) UpstreamIPs() []net.IP         { return b.client.UpstreamIPs() }
func (b *Bridge) IPv6Unavailable() bool         { return false }
func (b *Bridge) Open() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return mieru.ErrClosed
	}
	if b.opened {
		return nil
	}
	if e := b.ctx.Err(); e != nil {
		return e
	}
	b.opened = true
	b.wg.Add(1)
	go b.serve()
	close(b.ready)
	return nil
}
func (b *Bridge) WaitReady(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-b.done:
		b.mu.Lock()
		defer b.mu.Unlock()
		if b.runtimeErr != nil {
			return b.runtimeErr
		}
		return mieru.ErrClosed
	case <-b.ready:
		b.mu.Lock()
		defer b.mu.Unlock()
		if b.runtimeErr != nil {
			return b.runtimeErr
		}
		if b.closed {
			return mieru.ErrClosed
		}
		return nil
	}
}
func (b *Bridge) close() {
	b.once.Do(func() {
		b.mu.Lock()
		b.closed = true
		b.cancel()
		b.listener.Close()
		for c := range b.conns {
			c.Close()
		}
		b.mu.Unlock()
		b.wg.Wait()
		close(b.done)
	})
	<-b.done
}
func (b *Bridge) Close() error {
	b.close()
	<-b.watchDone
	return nil
}
func (b *Bridge) CloseContext(ctx context.Context) error {
	// The lifetime watcher owns cleanup even if this caller stops waiting.
	b.cancel()
	select {
	case <-b.watchDone:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Wait reports an unexpected listener failure after all bridge workers stop.
// Caller-requested Close or context cancellation returns nil.
func (b *Bridge) Wait() error {
	<-b.done
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.runtimeErr
}

func (b *Bridge) reportError(op string, err error) {
	if b.opts.OnError == nil || err == nil {
		return
	}
	select {
	case b.errSem <- struct{}{}:
	default:
		return
	}
	// A bridge worker cannot wait for a callback that may itself call Close.
	go func() {
		defer func() { <-b.errSem }()
		b.opts.OnError(op, err)
	}()
}

func (b *Bridge) serve() {
	defer b.wg.Done()
	for {
		c, e := b.listener.Accept()
		if e != nil {
			b.mu.Lock()
			if !b.closed && b.ctx.Err() == nil {
				b.runtimeErr = e
				b.cancel()
			}
			b.mu.Unlock()
			return
		}
		b.mu.Lock()
		if b.closed {
			b.mu.Unlock()
			c.Close()
			return
		}
		if len(b.conns) >= b.opts.MaxConnections {
			b.mu.Unlock()
			c.Close()
			b.reportError("accept", fmt.Errorf("local SOCKS connection limit of %d reached: %w", b.opts.MaxConnections, mieru.ErrCapacity))
			continue
		}
		b.conns[c] = true
		b.wg.Add(1)
		b.mu.Unlock()
		go func() {
			defer b.wg.Done()
			defer c.Close()
			defer func() { b.mu.Lock(); delete(b.conns, c); b.mu.Unlock() }()
			b.handle(c)
		}()
	}
}
func (b *Bridge) authenticate(c net.Conn) error {
	var h [2]byte
	if _, e := io.ReadFull(c, h[:]); e != nil {
		return e
	}
	if h[0] != 5 || h[1] == 0 {
		return socks.ErrFrame
	}
	methods := make([]byte, int(h[1]))
	if _, e := io.ReadFull(c, methods); e != nil {
		return e
	}
	selected := byte(255)
	want := byte(2)
	if b.opts.Authentication == "none" {
		want = 0
	}
	for _, m := range methods {
		if m == want {
			selected = want
		}
	}
	if e := wire.WriteFull(c, []byte{5, selected}); e != nil {
		return e
	}
	if selected == 255 {
		return socks.ErrFrame
	}
	if selected == 0 {
		return nil
	}
	if _, e := io.ReadFull(c, h[:]); e != nil {
		return e
	}
	if h[0] != 1 || h[1] == 0 {
		return socks.ErrFrame
	}
	user := make([]byte, int(h[1]))
	if _, e := io.ReadFull(c, user); e != nil {
		return e
	}
	var n [1]byte
	if _, e := io.ReadFull(c, n[:]); e != nil {
		return e
	}
	pass := make([]byte, int(n[0]))
	if _, e := io.ReadFull(c, pass); e != nil {
		return e
	}
	status := byte(1)
	if subtle.ConstantTimeCompare(user, []byte(b.opts.Username)) == 1 && subtle.ConstantTimeCompare(pass, []byte(b.opts.Password)) == 1 {
		status = 0
	}
	if e := wire.WriteFull(c, []byte{1, status}); e != nil {
		return e
	}
	if status != 0 {
		return socks.ErrFrame
	}
	return nil
}
func reply(c net.Conn, code byte, a mieru.Addr) error {
	v, e := socks.Request(code, a)
	if e != nil {
		return e
	}
	return wire.WriteFull(c, v)
}
func (b *Bridge) handle(c net.Conn) {
	c.SetDeadline(time.Now().Add(10 * time.Second))
	if b.authenticate(c) != nil {
		return
	}
	cmd, dst, e := socks.ReadRequest(c)
	if e != nil {
		return
	}
	c.SetDeadline(time.Time{})
	ctx, cancel := context.WithCancel(b.ctx)
	defer cancel()
	switch cmd {
	case 1:
		out, e := b.client.Dial(ctx, "tcp", dst.String())
		if e != nil {
			if b.ctx.Err() == nil {
				b.reportError("dial", e)
			}
			_ = reply(c, 4, mieru.Addr{Host: "0.0.0.0"})
			return
		}
		defer out.Close()
		stop := lifecycle.AfterFunc(ctx, func() { out.Close(); c.Close() })
		defer stop()
		a, _ := socks.ParseAddr(c.LocalAddr().String())
		if reply(c, 0, a) != nil {
			return
		}
		done := make(chan struct{})
		halfClosed := make(chan struct{})
		go func() {
			defer close(done)
			_, err := io.Copy(out, c)
			if err != nil {
				closeStream(c, err)
				out.Close()
			} else {
				close(halfClosed)
				_ = out.SetReadDeadline(time.Now().Add(time.Minute))
			}
			// A local TCP FIN ends only upload. The tunneled protocol has no
			// write-half close; keep it live until download EOF or its idle
			// expiry, so an already requested response can finish draining.
		}()
		_, err := io.Copy(c, halfCloseReader{out, halfClosed})
		closeStream(c, err)
		out.Close()
		<-done
	case 3:
		b.associate(ctx, c)
	default:
		_ = reply(c, 7, mieru.Addr{Host: "0.0.0.0"})
	}
}

type halfCloseReader struct {
	net.Conn
	halfClosed <-chan struct{}
}

func (r halfCloseReader) Read(p []byte) (int, error) {
	select {
	case <-r.halfClosed:
		_ = r.Conn.SetReadDeadline(time.Now().Add(time.Minute))
	default:
	}
	return r.Conn.Read(p)
}

// closeStream makes a failed tunnel visible to local TCP readers as an error.
func closeStream(c net.Conn, err error) {
	if err != nil {
		if tcp, ok := c.(*net.TCPConn); ok {
			_ = tcp.SetLinger(0)
		}
	}
	_ = c.Close()
}

func (b *Bridge) associate(ctx context.Context, c net.Conn) {
	hctx, hcancel := context.WithTimeout(ctx, 5*time.Second)
	remote, e := b.client.ListenPacketWithOptions(hctx, mieru.PacketOptions{AllowDomainAddresses: true})
	hcancel()
	if e != nil {
		if b.ctx.Err() == nil {
			b.reportError("udp_associate", e)
		}
		_ = reply(c, 4, mieru.Addr{Host: "0.0.0.0"})
		return
	}
	defer remote.Close()
	relay, e := lifecycle.OpenTransport(ctx, b.opts.Transport.PacketListen, (&net.ListenConfig{}).ListenPacket, "udp", "127.0.0.1:0")
	if e != nil {
		if b.ctx.Err() == nil {
			b.reportError("udp_relay", e)
		}
		_ = reply(c, 4, mieru.Addr{Host: "0.0.0.0"})
		return
	}
	defer relay.Close()
	a, _ := socks.ParseAddr(relay.LocalAddr().String())
	a.Host = "127.0.0.1"
	if reply(c, 0, a) != nil {
		return
	}
	var once sync.Once
	end := func() { once.Do(func() { c.Close(); relay.Close(); remote.Close() }) }
	stop := lifecycle.AfterFunc(ctx, end)
	defer stop()
	var mu sync.Mutex
	var owner net.Addr
	peer, _, _ := net.SplitHostPort(c.RemoteAddr().String())
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		defer end()
		buf := make([]byte, 65536)
		for {
			n, src, e := relay.ReadFrom(buf)
			if e != nil {
				return
			}
			host, _, _ := net.SplitHostPort(src.String())
			if host != peer {
				continue
			}
			mu.Lock()
			if owner == nil {
				owner = src
			}
			ok := owner.String() == src.String()
			mu.Unlock()
			if !ok {
				continue
			}
			dst, p, e := socks.ReadUDP(buf[:n])
			if e != nil {
				continue
			}
			if _, e = remote.WriteTo(p, dst); e != nil {
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		defer end()
		buf := make([]byte, 65535)
		for {
			n, src, e := remote.ReadFrom(buf)
			if e != nil {
				return
			}
			dst, e := socks.ParseAddr(src.String())
			if e != nil {
				return
			}
			packet, e := socks.UDP(dst, buf[:n])
			if e != nil {
				return
			}
			mu.Lock()
			to := owner
			mu.Unlock()
			if to == nil {
				continue
			}
			if _, e = relay.WriteTo(packet, to); e != nil {
				return
			}
		}
	}()
	var discard [256]byte
	for {
		if _, e = c.Read(discard[:]); e != nil {
			break
		}
	}
	end()
	wg.Wait()
}
