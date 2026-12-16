package mierudbby

import (
	"context"
	"errors"
	mc "github.com/DobbyVPN/mieru-dbby/cipher"
	"github.com/DobbyVPN/mieru-dbby/internal/lifecycle"
	"github.com/DobbyVPN/mieru-dbby/replay"
	"io"
	"net"
	"sync"
	"sync/atomic"
)

func resolve(ctx context.Context, t Transport, host string) ([]net.IP, error) {
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}
	var ips []net.IP
	var e error
	if t.Resolver != nil {
		ips, e = t.Resolver(ctx, host)
	} else {
		ips, e = net.DefaultResolver.LookupIP(ctx, "ip", host)
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if e != nil {
		return nil, e
	}
	if len(ips) > 1024 {
		return nil, ErrCapacity
	}
	var out []net.IP
	for _, ip := range ips {
		if ip.To16() != nil {
			out = append(out, append(net.IP(nil), ip...))
		}
	}
	if len(out) == 0 {
		return nil, errors.New("resolver returned no numeric addresses")
	}
	return out, nil
}
func dial(ctx context.Context, t Transport, network, address string, egress bool) (net.Conn, error) {
	f := t.Dialer
	if egress {
		f = t.EgressDialer
	}
	return lifecycle.OpenTransport(ctx, f, (&net.Dialer{}).DialContext, network, address)
}
func listen(ctx context.Context, t Transport, n, a string) (net.Listener, error) {
	return lifecycle.OpenTransport(ctx, t.StreamListen, (&net.ListenConfig{}).Listen, n, a)
}
func packetListen(ctx context.Context, t Transport, n, a string, egress bool) (net.PacketConn, error) {
	f := t.PacketListen
	if egress {
		f = t.EgressPacketListen
	}
	return lifecycle.OpenTransport(ctx, f, (&net.ListenConfig{}).ListenPacket, n, a)
}

type connectedPacket struct{ net.Conn }

func (c *connectedPacket) ReadFrom(b []byte) (int, net.Addr, error) {
	n, e := c.Read(b)
	return n, c.RemoteAddr(), e
}
func (c *connectedPacket) WriteTo(b []byte, a net.Addr) (int, error) {
	if a != nil && a.String() != c.RemoteAddr().String() {
		return 0, net.InvalidAddrError("unexpected packet peer")
	}
	return c.Write(b)
}
func packetDial(ctx context.Context, t Transport, n, a string) (net.PacketConn, error) {
	if t.PacketDialer != nil {
		return lifecycle.OpenTransport(ctx, t.PacketDialer, nil, n, a)
	}
	c, e := dial(ctx, t, n, a, false)
	if e != nil {
		return nil, e
	}
	return &connectedPacket{c}, nil
}

// resources accounts payload ownership before allocating retained buffers.
type resources struct {
	budgetMu                      sync.Mutex
	budgetChange                  chan struct{}
	speculativeIn, speculativeOut int64
	all                           sync.Map
	bytes                         atomic.Int64
	sessions                      atomic.Int64
	maxBytes                      int64
	maxSessions                   int
	nonces                        mc.PacketNonces
	tcp, udp                      *replay.Cache
	wg                            sync.WaitGroup
	safeFailures                  atomic.Uint64
	authFailures                  atomic.Uint64
	replays                       atomic.Uint64
}

func newResources(l Limits, server bool) *resources {
	cap := 65536
	budget := int64(128 << 20)
	maxS := l.MaxSessions
	if server {
		cap = 4194304
		budget = 256 << 20
		maxS = l.MaxConcurrentSessions
	}
	if l.ReplayCapacity != nil {
		cap = *l.ReplayCapacity
	}
	return &resources{budgetChange: make(chan struct{}), maxBytes: budget, maxSessions: maxS, tcp: replay.New(cap), udp: replay.New(cap)}
}

// Each speculative direction has an independent quarter of the aggregate
// budget. Together they leave half available for contiguous input.
func (r *resources) reserve(n int) bool { return r.reservePool(n, nil) }
func (r *resources) reservePool(n int, pool *int64) bool {
	r.budgetMu.Lock()
	defer r.budgetMu.Unlock()
	if n < 0 || r.bytes.Load()+int64(n) > r.maxBytes || pool != nil && *pool+int64(n) > r.maxBytes/4 {
		return false
	}
	r.bytes.Add(int64(n))
	if pool != nil {
		*pool += int64(n)
	}
	return true
}
func (r *resources) releasePool(n int, pool *int64) {
	if n == 0 {
		return
	}
	r.bytes.Add(-int64(n))
	r.budgetMu.Lock()
	if pool != nil {
		*pool -= int64(n)
	}
	close(r.budgetChange)
	r.budgetChange = make(chan struct{})
	r.budgetMu.Unlock()
}

// promote preserves total ownership when a future fragment becomes contiguous.
func (r *resources) promote(n int) {
	if n == 0 {
		return
	}
	r.budgetMu.Lock()
	r.speculativeIn -= int64(n)
	close(r.budgetChange)
	r.budgetChange = make(chan struct{})
	r.budgetMu.Unlock()
}
func (r *resources) payloadChanged() <-chan struct{} {
	r.budgetMu.Lock()
	defer r.budgetMu.Unlock()
	return r.budgetChange
}
func (r *resources) release(n int) { r.releasePool(n, nil) }
func (r *resources) admit() bool {
	for {
		v := r.sessions.Load()
		if v >= int64(r.maxSessions) {
			return false
		}
		if r.sessions.CompareAndSwap(v, v+1) {
			return true
		}
	}
}
func (r *resources) track(s *session) { r.all.Store(s, struct{}{}) }
func (r *resources) releaseSession(s *session) {
	if _, ok := r.all.LoadAndDelete(s); ok {
		r.sessions.Add(-1)
		if s.usage != nil {
			s.u.server.releaseUsage(s.user.Name, s.usage)
		}
	}
}
func (r *resources) discardAll() {
	r.all.Range(func(k, v any) bool { s := k.(*session); s.abort(ErrClosed); s.discard(); return true })
}

type countingReader struct {
	r io.Reader
	n int
}

func (r *countingReader) Read(b []byte) (int, error) { n, err := r.r.Read(b); r.n += n; return n, err }
