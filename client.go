package mierudbby

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	mc "github.com/DobbyVPN/mieru-dbby/cipher"
	"github.com/DobbyVPN/mieru-dbby/internal/lifecycle"
	"github.com/DobbyVPN/mieru-dbby/internal/socks"
	"github.com/DobbyVPN/mieru-dbby/model"
	"github.com/DobbyVPN/mieru-dbby/trafficpattern"
	"io"
	"net"
	"strconv"
	"sync"
	"time"
)

type binding struct {
	host, network string
	port          int
}

const maxUpstreamIPs = 1024

type Client struct {
	pathVersion uint64
	cfg         ClientConfig
	pattern     trafficpattern.Pattern
	r           *resources
	mu          sync.Mutex
	underlays   []*underlay
	endpoints   []binding
	ips         map[string]net.IP
	closed      bool
	draining    bool
	pending     int
	life        context.Context
	cancel      context.CancelFunc
	maintenance bool
	changed     chan struct{}
	workers     sync.WaitGroup
	closeOnce   sync.Once
	done        chan struct{}
}

func NewClient(cfg ClientConfig) (*Client, error) {
	if e := model.ValidateClient(&cfg); e != nil {
		return nil, e
	}
	p, e := trafficpattern.Generate(cfg.TrafficPattern)
	if e != nil {
		return nil, e
	}
	c := &Client{cfg: cfg, pattern: p, r: newResources(cfg.Limits, false), ips: map[string]net.IP{}, done: make(chan struct{}), changed: make(chan struct{})}
	c.life, c.cancel = context.WithCancel(context.Background())
	for _, s := range cfg.Servers {
		ps, _ := model.ExpandPorts(s.Ports)
		for _, p := range ps {
			c.endpoints = append(c.endpoints, binding{s.Host, p.Network, p.Port})
		}
		if ip := net.ParseIP(s.Host); ip != nil {
			c.ips[ip.String()] = append(net.IP(nil), ip...)
		}
	}
	return c, nil
}
func (c *Client) UpstreamIPs() []net.IP {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []net.IP
	for _, ip := range c.ips {
		out = append(out, append(net.IP(nil), ip...))
	}
	return out
}
func (c *Client) UpstreamIPsContext(ctx context.Context) ([]net.IP, error) {
	ips := map[string]net.IP{}
	seen := map[string]bool{}
	for _, b := range c.endpoints {
		if seen[b.host] {
			continue
		}
		seen[b.host] = true
		v, e := resolve(ctx, c.cfg.Transport, b.host)
		if e != nil {
			return nil, e
		}
		for _, ip := range v {
			if ip.To16() != nil {
				ips[ip.String()] = append(net.IP(nil), ip...)
			}
		}
	}
	c.mu.Lock()
	if c.closed || c.draining {
		c.mu.Unlock()
		return nil, ErrClosed
	}
	c.cacheIPs(ips, true)
	c.mu.Unlock()
	return c.UpstreamIPs(), nil
}
func (c *Client) newSession(ctx context.Context) (*session, error) {
retry:
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	c.mu.Lock()
	if c.closed || c.draining {
		c.mu.Unlock()
		return nil, ErrClosed
	}
	if !c.r.admit() {
		c.mu.Unlock()
		return nil, ErrCapacity
	}
	f := 1
	switch c.cfg.Multiplexing {
	case "off":
		f = 0
	case "middle":
		f = 2
	case "high":
		f = 3
	}
	var usable []*underlay
	keep := c.underlays[:0]
	var retired []*underlay
	for _, u := range c.underlays {
		u.mu.Lock()
		ok := !u.closed && u.disabledAt.IsZero() && u.sentBytes.Load() < uint64(512<<20)<<f && u.receivedBytes.Load() < uint64(512<<20)<<f && (!u.udp || time.Since(u.created) < 60*time.Second)
		retire := u.closed || (!ok || f == 0) && len(u.sessions) == 0 && (u.disabledAt.IsZero() || u.disableReason != "")
		if retire {
			u.closed = true
		}
		u.mu.Unlock()
		if retire {
			retired = append(retired, u)
			continue
		}
		keep = append(keep, u)
		if ok {
			usable = append(usable, u)
		}
	}
	c.underlays = keep
	if len(retired) > 0 {
		// Retire detached sockets under client ownership outside mu. The
		// initiating admission can cancel without releasing their capacity.
		c.r.sessions.Add(-1)
		// Detached sockets still occupy underlay capacity until Close completes.
		c.pending += len(retired)
		c.workers.Add(1)
		ch := c.changed
		go func() {
			defer c.workers.Done()
			c.finishRetire(retired)
		}()
		c.mu.Unlock()
		select {
		case <-ch:
			goto retry
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	n, e := trafficpattern.Uniform(len(usable)*f + 1)
	if e != nil {
		c.r.sessions.Add(-1)
		c.mu.Unlock()
		return nil, e
	}
	var u *underlay
	if f > 0 && n < len(usable)*f {
		u = usable[n/f]
	}
	if u == nil && len(c.underlays)+c.pending >= c.cfg.Limits.MaxUnderlays && f > 0 && len(usable) > 0 {
		u = usable[0]
	}
	if u == nil {
		if c.pending >= 256 || len(c.underlays)+c.pending >= c.cfg.Limits.MaxUnderlays {
			c.r.sessions.Add(-1)
			if f > 0 && c.pending > 0 {
				ch := c.changed
				c.mu.Unlock()
				select {
				case <-ch:
					goto retry
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			c.mu.Unlock()
			return nil, ErrCapacity
		}
		version := c.pathVersion
		c.pending++
		c.workers.Add(1)
		c.mu.Unlock()
		u, e = c.connect(ctx)
		c.mu.Lock()
		stale := e == nil && u.udp && version != c.pathVersion
		rejected := e != nil || c.closed || c.draining || stale
		if rejected {
			c.r.sessions.Add(-1)
			c.mu.Unlock()
			if u != nil {
				u.stop()
			}
			c.mu.Lock()
		}
		// A rejected socket was never published for Close to stop. Retain its
		// pending slot and worker until its socket cleanup has fully completed.
		c.pending--
		close(c.changed)
		c.changed = make(chan struct{})
		c.workers.Done()
		if rejected {
			c.mu.Unlock()
			if stale {
				goto retry
			}
			if e != nil {
				return nil, e
			}
			return nil, ErrClosed
		}
		c.underlays = append(c.underlays, u)
		c.cacheIPs(map[string]net.IP{u.upstreamIP.String(): u.upstreamIP}, false)
		if !c.maintenance {
			c.maintenance = true
			c.workers.Add(1)
			go c.maintain()
		}
		c.workers.Add(1)
		go func() { defer c.workers.Done(); u.run() }()
	}
	var id uint32
	u.mu.Lock()
	// A concurrent write may have failed after the eligibility scan.
	if !u.disabledAt.IsZero() {
		u.mu.Unlock()
		c.r.sessions.Add(-1)
		c.mu.Unlock()
		goto retry
	}
	for {
		var b [4]byte
		if _, e = io.ReadFull(rand.Reader, b[:]); e != nil {
			break
		}
		id = binary.BigEndian.Uint32(b[:])
		if id != 0 && u.sessions[u.sid(id, u.peer)] == nil {
			break
		}
	}
	if e != nil || u.closed {
		u.mu.Unlock()
		c.r.sessions.Add(-1)
		c.mu.Unlock()
		if e == nil {
			e = ErrClosed
		}
		return nil, e
	}
	s := newSession(u, id, u.peer, u.key, u.user)
	c.r.track(s)
	u.sessions[u.sid(id, u.peer)] = s
	if u.udp {
		c.r.wg.Add(1)
		go s.run()
	}
	u.mu.Unlock()
	c.mu.Unlock()
	return s, nil
}
func (c *Client) connect(ctx context.Context) (*underlay, error) {
	ctx, cancel := context.WithTimeout(ctx, c.cfg.Limits.DialTimeout)
	defer cancel()
	stop := lifecycle.AfterFunc(c.life, cancel)
	defer stop()
	i, e := trafficpattern.Uniform(len(c.endpoints))
	if e != nil {
		return nil, e
	}
	b := c.endpoints[i]
	ips, e := resolve(ctx, c.cfg.Transport, b.host)
	if e != nil {
		return nil, e
	}
	if len(ips) == 0 {
		return nil, errors.New("no upstream addresses")
	}
	h, e := mc.Credential(c.cfg.Username, c.cfg.Password, c.cfg.HashedPassword)
	if e != nil {
		return nil, e
	}
	var last error
	for _, ip := range ips {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if ip.To16() == nil {
			continue
		}
		address := net.JoinHostPort(ip.String(), strconv.Itoa(b.port))
		u := makeUnderlay(context.WithoutCancel(ctx), c.r, c.pattern, c.cfg.MTU, c.cfg.Limits.MaxSessionRecvBytes, c.cfg.UnsafeLegacyUDP)
		u.key = mc.Derive(h, mc.Slot(time.Now()))
		u.aead, _ = mc.New(u.key[:])
		u.user = User{Name: c.cfg.Username}
		u.udp = b.network == "udp"
		if u.udp {
			u.peer = &net.UDPAddr{IP: ip, Port: b.port}
			u.pc, last = packetDial(ctx, c.cfg.Transport, "udp", address)
		} else {
			u.conn, last = dial(ctx, c.cfg.Transport, "tcp", address, false)
			if last == nil {
				u.peer = u.conn.RemoteAddr()
			}
		}
		if last == nil {
			u.upstreamIP = append(net.IP(nil), ip...)
			c.mu.Lock()
			c.cacheIPs(map[string]net.IP{ip.String(): ip}, false)
			c.mu.Unlock()
			return u, nil
		}
		u.stop()
	}
	return nil, last
}

// cacheIPs holds mu and pins every live underlay before adding DNS/cache entries.
// MaxUnderlays is at most 512, leaving room within the 1024-address bound.
func (c *Client) cacheIPs(fresh map[string]net.IP, refresh bool) {
	ips := make(map[string]net.IP)
	add := func(ip net.IP) {
		if ip.To16() != nil && len(ips) < maxUpstreamIPs {
			ips[ip.String()] = append(net.IP(nil), ip...)
		}
	}
	for _, u := range c.underlays {
		u.mu.Lock()
		if !u.closed {
			add(u.upstreamIP)
		}
		u.mu.Unlock()
	}
	for _, ip := range fresh {
		add(ip)
	}
	if !refresh {
		for _, ip := range c.ips {
			add(ip)
		}
	}
	c.ips = ips
}
func (c *Client) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	if network != "tcp" {
		return nil, model.Invalid("network", "Dial supports tcp")
	}
	a, e := socks.ParseAddr(address)
	if e != nil {
		return nil, e
	}
	return c.proxy(ctx, 1, a, c.cfg.HandshakeNoWait)
}
func (c *Client) proxy(ctx context.Context, cmd byte, a Addr, deferHandshake bool) (net.Conn, error) {
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	s, e := c.newSession(ctx)
	if e != nil {
		return nil, e
	}
	request, e := socks.Request(cmd, a)
	if e != nil {
		s.abort(e)
		return nil, e
	}
	p := &proxyConn{session: s, ctx: ctx, pending: request, timeout: c.cfg.Limits.HandshakeTimeout}
	p.stop = lifecycle.AfterFunc(ctx, func() {
		p.state.Lock()
		defer p.state.Unlock()
		if !p.finished {
			s.interrupt(ctx.Err())
		}
	})
	if deferHandshake {
		return p, nil
	}
	if _, e = p.Write(nil); e == nil {
		e = p.handshake()
	}
	if e != nil {
		p.stop()
		s.interrupt(e)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, e
	}
	return p, nil
}

type proxyConn struct {
	*session
	ctx                 context.Context
	stop                func() bool
	writeLock, readLock sync.Mutex
	state               sync.Mutex
	timeout             time.Duration
	pending             []byte
	finished            bool
}

// pendingError shares the handshake/cancellation boundary with handshake and
// its cancellation callback. Successful handshakes detach from the Dial context;
// pending I/O preserves that context's error even after a frame commits.
func (p *proxyConn) pendingError(err error) error {
	p.state.Lock()
	defer p.state.Unlock()
	if !p.finished {
		if e := p.ctx.Err(); e != nil {
			return e
		}
	}
	return err
}

func (p *proxyConn) Write(b []byte) (n int, err error) {
	p.writeLock.Lock()
	defer p.writeLock.Unlock()
	defer func() { err = p.pendingError(err) }()
	if p.pending != nil {
		if e := p.pendingError(nil); e != nil {
			return 0, e
		}
		p.session.mu.Lock()
		p.session.handshakeDeadline = time.Now().Add(p.timeout)
		p.session.signal()
		p.session.mu.Unlock()
		pre := p.pending
		first := min(len(b), 32768-len(pre))
		v := make([]byte, len(pre)+first)
		copy(v, pre)
		copy(v[len(pre):], b[:first])
		n, e := p.session.Write(v)
		accepted := n
		n = max(0, n-len(pre))
		if e != nil {
			p.session.mu.Lock()
			uncommitted := accepted == 0 && !p.session.opened && !p.session.openSent && p.session.send == 0 && p.session.u.ctx.Err() == nil
			if uncommitted {
				p.session.handshakeDeadline = time.Time{}
				p.session.signal()
			}
			p.session.mu.Unlock()
			if !uncommitted {
				p.pending = nil
				p.session.interrupt(e)
			}
			return n, e
		}
		p.pending = nil
		if n < len(b) {
			more, e := p.session.Write(b[n:])
			return n + more, e
		}
		return n, nil
	}
	return p.session.Write(b)
}
func (p *proxyConn) handshake() error {
	p.state.Lock()
	finished := p.finished
	p.state.Unlock()
	if finished {
		return nil
	}
	_, e := socks.ReadReply(p.session)
	if e != nil {
		return p.pendingError(e)
	}
	p.state.Lock()
	if p.ctx.Err() != nil {
		p.state.Unlock()
		return p.ctx.Err()
	}
	p.finished = true
	p.state.Unlock()
	if p.stop != nil {
		p.stop()
	}
	p.session.mu.Lock()
	p.session.handshakeDeadline = time.Time{}
	p.session.signal()
	p.session.mu.Unlock()
	return nil
}

func (p *proxyConn) Read(b []byte) (int, error) {
	p.readLock.Lock()
	defer p.readLock.Unlock()
	if e := p.handshake(); e != nil {
		p.session.interrupt(e)
		return 0, e
	}
	return p.session.Read(b)
}
func (p *proxyConn) Close() error {
	if p.stop != nil {
		p.stop()
	}
	return p.session.Close()
}

type PacketOptions struct{ AllowDomainAddresses bool }

func (c *Client) ListenPacket(ctx context.Context) (net.PacketConn, error) {
	return c.ListenPacketWithOptions(ctx, PacketOptions{})
}
func (c *Client) ListenPacketWithOptions(ctx context.Context, o PacketOptions) (net.PacketConn, error) {
	conn, e := c.proxy(ctx, 3, Addr{Host: "0.0.0.0"}, false)
	if e != nil {
		return nil, e
	}
	return &packetStream{Conn: conn, allowDomain: o.AllowDomainAddresses}, nil
}

type packetStream struct {
	net.Conn
	allowDomain bool
	rm, wm      sync.Mutex
}

// Interrupted framing invalidates the association. Local teardown must finish
// without waiting for a sibling's TCP frame or an application write.
func (p *packetStream) interrupt(err error) {
	if c, ok := p.Conn.(interface{ interrupt(error) }); ok {
		c.interrupt(err)
	} else {
		_ = p.Conn.Close()
	}
}

func (p *packetStream) WriteTo(b []byte, a net.Addr) (int, error) {
	p.wm.Lock()
	defer p.wm.Unlock()
	dst, e := socks.ParseAddr(a.String())
	if e != nil {
		return 0, e
	}
	v, e := socks.UDP(dst, b)
	if e != nil {
		return 0, e
	}
	v, e = socks.Frame(v)
	if e != nil {
		return 0, e
	}
	n, e := p.Conn.Write(v)
	if e == nil && n != len(v) {
		e = io.ErrShortWrite
	}
	if e != nil {
		if n > 0 {
			p.interrupt(e)
		}
		return 0, e
	}
	return len(b), nil
}
func (p *packetStream) ReadFrom(b []byte) (int, net.Addr, error) {
	p.rm.Lock()
	defer p.rm.Unlock()
	reader := &countingReader{r: p.Conn}
	v, e := socks.ReadFrame(reader)
	if e != nil {
		if reader.n > 0 {
			p.interrupt(e)
		}
		return 0, nil, e
	}
	a, v, e := socks.ReadUDP(v)
	if e != nil {
		p.interrupt(e)
		return 0, nil, e
	}
	var addr net.Addr
	if ip := net.ParseIP(a.Host); ip != nil {
		addr = &net.UDPAddr{IP: ip, Port: a.Port}
	} else if p.allowDomain {
		addr = a
	} else {
		return 0, nil, errors.New("domain source requires AllowDomainAddresses")
	}
	n := copy(b, v)
	if n < len(v) {
		return n, addr, io.ErrShortBuffer
	}
	return n, addr, nil
}
func (c *Client) Close() error {
	c.closeOnce.Do(func() {
		c.mu.Lock()
		c.closed = true
		c.cancel()
		close(c.changed)
		c.changed = make(chan struct{})
		us := append([]*underlay(nil), c.underlays...)
		c.mu.Unlock()
		for _, u := range us {
			u.stop()
		}
		c.workers.Wait()
		c.r.discardAll()
		c.r.wg.Wait()
		close(c.done)
	})
	<-c.done
	return nil
}
func (c *Client) Shutdown(ctx context.Context) error {
	c.mu.Lock()
	c.draining = true
	var ss []*session
	for _, u := range c.underlays {
		u.mu.Lock()
		for _, s := range u.sessions {
			ss = append(ss, s)
		}
		u.mu.Unlock()
	}
	c.mu.Unlock()
	stop := lifecycle.AfterFunc(ctx, func() {
		c.mu.Lock()
		us := append([]*underlay(nil), c.underlays...)
		c.mu.Unlock()
		for _, u := range us {
			u.stop()
		}
	})
	defer stop()
	for _, s := range ss {
		if ctx.Err() != nil {
			break
		}
		s.Close()
	}
	waitSessions(ctx, ss)
	c.Close()
	return ctx.Err()
}

func (c *Client) maintain() {
	defer c.workers.Done()
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	jitter, _ := trafficpattern.Uniform(61)
	interval := time.Duration(120+jitter) * time.Second
	for {
		select {
		case <-c.life.Done():
			return
		case <-ticker.C:
			c.retireIdle(interval)
		}
	}
}

// retireIdle performs one maintenance pass. Detached sockets remain pending
// until stop has finished, including a stop already active on another caller.
func (c *Client) retireIdle(interval time.Duration) {
	c.mu.Lock()
	var retired []*underlay
	keep := c.underlays[:0]
	for _, u := range c.underlays {
		u.mu.Lock()
		retire := u.closed || (u.disableReason != "" && len(u.sessions) == 0)
		if !retire && len(u.sessions) == 0 && time.Since(u.last) >= interval {
			if u.disabledAt.IsZero() {
				u.disabledAt = time.Now()
			} else if time.Since(u.disabledAt) >= interval {
				retire = true
				u.closed = true
			}
		}
		u.mu.Unlock()
		if retire {
			retired = append(retired, u)
		} else {
			keep = append(keep, u)
		}
	}
	c.underlays = keep
	c.pending += len(retired)
	c.mu.Unlock()
	if len(retired) > 0 {
		c.finishRetire(retired)
	}
}

func (c *Client) finishRetire(retired []*underlay) {
	for _, u := range retired {
		u.stop()
	}
	c.mu.Lock()
	c.pending -= len(retired)
	close(c.changed)
	c.changed = make(chan struct{})
	c.mu.Unlock()
}
