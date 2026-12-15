package mierudbby

import (
	"context"
	"crypto/cipher"
	"errors"
	mc "github.com/DobbyVPN/mieru-dbby/cipher"
	"github.com/DobbyVPN/mieru-dbby/internal/lifecycle"
	"github.com/DobbyVPN/mieru-dbby/model"
	"github.com/DobbyVPN/mieru-dbby/trafficpattern"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type accountUser struct {
	user User
	hash mc.Key
}
type registry struct {
	users []accountUser
	mu    sync.Mutex
	slot  int64
	keys  [][3]mc.Key
}

// Each user retains at most 4 KiB of quota buckets, independent of the window.
// A bucket keeps its first occupied second separately; subsequent seconds are
// conservatively charged until the latest occupied second expires. Sparse
// one/two-second buckets therefore expire exactly. Dense boundary buckets can
// overcount for less than width seconds, but never expire traffic early.
const quotaBucketCount = 128
const maxTrackedUsers = 8192

type usageBucket struct {
	first, last      int64
	firstBytes, rest uint64
}
type usage struct {
	current          bool
	active           int
	retention, width int64
	buckets          *[quotaBucketCount]usageBucket
	up, down         uint64
}

func (v *usage) configure(quotas []Quota) {
	retention := int64(0)
	for _, q := range quotas {
		retention = max(retention, int64(q.Days)*86400)
	}
	if retention == 0 {
		v.retention, v.width, v.buckets = 0, 0, nil
		return
	}
	// The extra slot covers the partial bucket at each end of the interval.
	width := (retention + quotaBucketCount - 2) / (quotaBucketCount - 1)
	if v.buckets != nil && v.width == width {
		v.retention = retention
		return
	}
	old := v.buckets
	v.retention, v.width = retention, width
	v.buckets = new([quotaBucketCount]usageBucket)
	if old != nil {
		for _, b := range old {
			v.add(b.first, b.firstBytes)
			v.add(b.last, b.rest)
		}
	}
}

func floorDiv(n, d int64) int64 {
	q := n / d
	if n%d < 0 {
		q--
	}
	return q
}

func (v *usage) add(at int64, n uint64) {
	if n == 0 {
		return
	}
	slot := floorDiv(at, v.width)
	index := (slot%quotaBucketCount + quotaBucketCount) % quotaBucketCount
	b := &v.buckets[index]
	if b.firstBytes != 0 {
		oldSlot := floorDiv(b.first, v.width)
		if oldSlot > slot {
			return // stale, out-of-order accounting cannot evict newer usage
		}
		if oldSlot != slot {
			*b = usageBucket{}
		}
	}
	if b.firstBytes == 0 {
		*b = usageBucket{first: at, last: at, firstBytes: n}
	} else if at == b.first {
		b.firstBytes += n
	} else if at < b.first {
		b.rest += b.firstBytes
		b.first, b.firstBytes = at, n
	} else {
		b.rest += n
		b.last = max(b.last, at)
	}
}

func (v *usage) prune(now int64) {
	if v.buckets == nil {
		return
	}
	for i, b := range v.buckets {
		if b.last <= now-v.retention {
			v.buckets[i] = usageBucket{}
		}
	}
}

const tcpAuthTimeout = 10 * time.Second

type ListenerAddress struct {
	Network string `json:"network"`
	Address string `json:"address"`
}
type Metrics struct {
	Upload, Download                                        map[string]uint64
	AuthenticationFailures, ReplayHits, SafePayloadFailures uint64
	Sessions                                                int64
	BufferedPayloadBytes                                    int64
}
type Server struct {
	startupDone       chan struct{}
	startupOnce       sync.Once
	cfg               ServerConfig
	bindings          []PortSpec
	pattern           trafficpattern.Pattern
	r                 *resources
	mu                sync.Mutex
	registry          *registry
	usage             map[string]*usage
	underlays         map[*underlay]bool
	listeners         []net.Listener
	packets           []net.PacketConn
	ctx               context.Context
	cancel            context.CancelFunc
	closed, serving   bool
	draining          bool
	pendingHandshakes int
	ready             chan struct{}
	readyOnce         sync.Once
	startupErr        error
	runtimeErr        error
	addresses         []ListenerAddress
	workers           sync.WaitGroup
	closeOnce         sync.Once
	closedDone        chan struct{}
}

func buildRegistry(users []User) (*registry, error) {
	if e := model.ValidateUsers(users); e != nil {
		return nil, e
	}
	g := &registry{}
	for _, u := range users {
		u.Quotas = append([]Quota(nil), u.Quotas...)
		h, e := mc.Credential(u.Name, u.Password, u.HashedPassword)
		if e != nil {
			return nil, e
		}
		g.users = append(g.users, accountUser{u, h})
	}
	sort.Slice(g.users, func(i, j int) bool { return g.users[i].user.Name < g.users[j].user.Name })
	return g, nil
}
func NewServer(cfg ServerConfig) (*Server, error) {
	if e := model.ValidateServer(&cfg); e != nil {
		return nil, e
	}
	p, e := trafficpattern.Generate(cfg.TrafficPattern)
	if e != nil {
		return nil, e
	}
	hosts := map[string]string{}
	for k, v := range cfg.DNS.Hosts {
		key := strings.TrimSuffix(strings.ToLower(k), ".")
		if _, exists := hosts[key]; exists {
			return nil, model.Invalid("dns.hosts", "ambiguous normalized hostname")
		}
		hosts[key] = v
	}
	cfg.DNS.Hosts = hosts
	g, e := buildRegistry(cfg.Users)
	if e != nil {
		return nil, e
	}
	bindings, e := model.ExpandPorts(cfg.Ports)
	if e != nil {
		return nil, e
	}
	cfg.Ports = nil // construction owns the validated expansion
	s := &Server{bindings: bindings, cfg: cfg, pattern: p, registry: g, r: newResources(cfg.Limits, true), usage: map[string]*usage{}, underlays: map[*underlay]bool{}, ready: make(chan struct{}), startupDone: make(chan struct{}), closedDone: make(chan struct{})}
	for _, u := range g.users {
		v := &usage{current: true}
		v.configure(u.user.Quotas)
		s.usage[u.user.Name] = v
	}
	return s, nil
}
func (s *Server) SetUsers(users []User) error {
	g, e := buildRegistry(users)
	if e != nil {
		return e
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrClosed
	}
	names := make(map[string]bool, len(g.users))
	for _, u := range g.users {
		names[u.user.Name] = true
	}
	count := len(names)
	for name, v := range s.usage {
		if !names[name] && v.active > 0 {
			count++
		}
	}
	if count > maxTrackedUsers {
		return ErrCapacity
	}
	for name, v := range s.usage {
		v.current = names[name]
		if !v.current && v.active == 0 {
			delete(s.usage, name)
		}
	}
	for _, u := range g.users {
		if s.usage[u.user.Name] == nil {
			s.usage[u.user.Name] = &usage{current: true}
		}
		s.usage[u.user.Name].configure(u.user.Quotas)
	}
	s.registry = g
	return nil
}

// admitUser validates the current credential and policy, checks draining/quota,
// and pins accounting under the same lock used to publish SetUsers.
// Callers preserve the underlay -> server lock order.
func (s *Server) admitUser(authenticated User) (User, *usage, error) {
	hash, err := mc.Credential(authenticated.Name, authenticated.Password, authenticated.HashedPassword)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.draining {
		return User{}, nil, ErrClosed
	}
	if err == nil && s.registry != nil {
		for _, u := range s.registry.users {
			if u.user.Name == authenticated.Name && u.hash == hash {
				v := s.usage[u.user.Name]
				if v == nil || !v.current || !s.quotaOKLocked(u.user, time.Now().Unix()) {
					return User{}, nil, ErrCapacity
				}
				v.active++
				return u.user, v, nil
			}
		}
	}
	return User{}, nil, errors.New("credential revoked")
}

func (s *Server) listenerFailed(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.closed && !s.draining && s.ctx.Err() == nil && s.runtimeErr == nil {
		s.runtimeErr = err
		s.cancel()
	}
}
func (s *Server) discover(nonce, metadata []byte) (cipher.AEAD, mc.Key, User, error) {
	s.mu.Lock()
	ctx := s.ctx
	s.mu.Unlock()
	if ctx == nil {
		ctx = context.Background()
	}
	return s.discoverContext(ctx, nonce, metadata)
}
func (s *Server) discoverContext(ctx context.Context, nonce, metadata []byte) (cipher.AEAD, mc.Key, User, error) {
	var n mc.Nonce
	copy(n[:], nonce)
retry:
	for {
		if err := ctx.Err(); err != nil {
			return nil, mc.Key{}, User{}, err
		}
		s.mu.Lock()
		g := s.registry
		s.mu.Unlock()
		g.mu.Lock()
		slot := mc.Slot(time.Now())
		if g.keys == nil || g.slot != slot {
			g.slot = slot
			g.keys = make([][3]mc.Key, len(g.users))
			for i, u := range g.users {
				if err := ctx.Err(); err != nil {
					g.keys = nil // a later trial must rebuild the incomplete cache
					g.mu.Unlock()
					return nil, mc.Key{}, User{}, err
				}
				for j := 0; j < 3; j++ {
					g.keys[i][j] = mc.Derive(u.hash, slot+int64(j-1)*120)
				}
			}
		}
		keys := g.keys // published slices are immutable; slot changes replace them
		g.mu.Unlock()
		for _, hint := range []bool{true, false} {
			if !hint && s.cfg.UserHintMandatory {
				break
			}
			for i, u := range g.users {
				if err := ctx.Err(); err != nil {
					return nil, mc.Key{}, User{}, err
				}
				if mc.MatchesHint(n, u.user.Name) != hint {
					continue
				}
				for _, k := range keys[i] {
					a, _ := mc.New(k[:])
					if _, e := a.Open(nil, n[:], metadata, nil); e == nil {
						s.mu.Lock()
						same := s.registry == g
						s.mu.Unlock()
						if !same {
							continue retry
						}
						return a, k, u.user, nil
					}
				}
			}
		}
		s.mu.Lock()
		same := s.registry == g
		s.mu.Unlock()
		if !same {
			continue
		}
		return nil, mc.Key{}, User{}, errors.New("authentication failed")
	}
}
func (s *Server) Serve(ctx context.Context) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return ErrClosed
	}
	if s.serving {
		s.mu.Unlock()
		return errors.New("server already serving")
	}
	s.serving = true
	s.ctx, s.cancel = context.WithCancel(ctx)
	s.mu.Unlock()
	var ls []net.Listener
	var ps []net.PacketConn
	var addresses []ListenerAddress
	var startErr error
	for _, p := range s.bindings {
		if s.ctx.Err() != nil {
			startErr = s.ctx.Err()
			break
		}
		a := net.JoinHostPort(s.cfg.ListenAddress, strconv.Itoa(p.Port))
		if p.Network == "tcp" {
			l, e := listen(s.ctx, s.cfg.Transport, "tcp", a)
			if e != nil {
				startErr = e
				break
			}
			ls = append(ls, l)
			addresses = append(addresses, ListenerAddress{"tcp", l.Addr().String()})
		} else {
			pc, e := packetListen(s.ctx, s.cfg.Transport, "udp", a, false)
			if e != nil {
				startErr = e
				break
			}
			ps = append(ps, pc)
			addresses = append(addresses, ListenerAddress{"udp", pc.LocalAddr().String()})
		}
	}
	s.mu.Lock()
	if s.closed || s.ctx.Err() != nil {
		if startErr == nil {
			startErr = s.ctx.Err()
			if startErr == nil {
				startErr = ErrClosed
			}
		}
	}
	if startErr != nil {
		s.startupErr = startErr
		s.mu.Unlock()
		for _, l := range ls {
			l.Close()
		}
		for _, p := range ps {
			p.Close()
		}
		s.startupOnce.Do(func() { close(s.startupDone) })
		s.readyOnce.Do(func() { close(s.ready) })
		s.Close()
		return startErr
	}
	s.listeners = ls
	s.packets = ps
	s.addresses = addresses
	for _, l := range ls {
		s.workers.Add(1)
		go s.accept(l)
	}
	for _, pc := range ps {
		u := makeUnderlay(s.ctx, s.r, s.pattern, s.cfg.MTU, s.cfg.Limits.MaxSessionRecvBytes, s.cfg.UnsafeLegacyUDP)
		u.udp = true
		u.pc = pc
		u.server = s
		s.underlays[u] = true
		s.workers.Add(1)
		go s.serveUnderlay(u)
	}
	s.workers.Add(1)
	go func() {
		defer s.workers.Done()
		<-s.ctx.Done()
		s.closeSockets()
	}()
	s.mu.Unlock()
	s.startupOnce.Do(func() { close(s.startupDone) })
	s.readyOnce.Do(func() { close(s.ready) })
	<-s.ctx.Done()
	s.Close()
	s.mu.Lock()
	runtimeErr := s.runtimeErr
	s.mu.Unlock()
	if runtimeErr != nil {
		return runtimeErr
	}
	if ctx.Err() != nil {
		return nil
	}
	return ErrClosed
}
func (s *Server) accept(l net.Listener) {
	defer s.workers.Done()
	for {
		c, e := l.Accept()
		if e != nil {
			s.listenerFailed(e)
			return
		}
		s.mu.Lock()
		tcpN := 0
		for u := range s.underlays {
			if !u.udp {
				tcpN++
			}
		}
		if s.closed || s.draining || tcpN >= s.cfg.Limits.MaxUnderlays || s.pendingHandshakes >= 256 {
			s.mu.Unlock()
			c.Close()
			continue
		}
		u := makeUnderlay(s.ctx, s.r, s.pattern, s.cfg.MTU, s.cfg.Limits.MaxSessionRecvBytes, s.cfg.UnsafeLegacyUDP)
		u.conn = c
		u.peer = c.RemoteAddr()
		u.server = s
		u.handshaking = true
		u.authDeadline = time.Now().Add(tcpAuthTimeout)
		s.pendingHandshakes++
		s.underlays[u] = true
		s.workers.Add(1)
		s.mu.Unlock()
		go s.serveUnderlay(u)
	}
}
func (s *Server) serveUnderlay(u *underlay) {
	defer s.workers.Done()
	u.run()
	s.mu.Lock()
	delete(s.underlays, u)
	if u.handshaking {
		s.pendingHandshakes--
	}
	s.mu.Unlock()
}
func (s *Server) closeSockets() {
	s.mu.Lock()
	ls := append([]net.Listener(nil), s.listeners...)
	ps := append([]net.PacketConn(nil), s.packets...)
	us := make([]*underlay, 0, len(s.underlays))
	for u := range s.underlays {
		us = append(us, u)
	}
	s.mu.Unlock()
	for _, l := range ls {
		l.Close()
	}
	for _, p := range ps {
		p.Close()
	}
	for _, u := range us {
		u.stop()
	}
}
func (s *Server) Close() error {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		if s.cancel != nil {
			s.cancel()
		}
		if !s.serving {
			s.startupErr = ErrClosed
			s.startupOnce.Do(func() { close(s.startupDone) })
		}
		s.mu.Unlock()
		s.closeSockets()
		<-s.startupDone
		s.closeSockets()
		s.readyOnce.Do(func() { close(s.ready) })
		s.workers.Wait()
		s.r.discardAll()
		s.r.wg.Wait()
		close(s.closedDone)
	})
	<-s.closedDone
	return nil
}
func (s *Server) WaitReady(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-s.ready:
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.startupErr != nil {
			return s.startupErr
		}
		if s.closed {
			return ErrClosed
		}
		return nil
	}
}
func (s *Server) Listeners() []ListenerAddress {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]ListenerAddress(nil), s.addresses...)
}
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	s.draining = true
	ls := append([]net.Listener(nil), s.listeners...)
	us := make([]*underlay, 0, len(s.underlays))
	for u := range s.underlays {
		us = append(us, u)
	}
	s.mu.Unlock()
	// UDP admission takes the underlay lock before checking user quotas.
	// Release the server lock before taking any underlay lock here.
	var ss []*session
	for _, u := range us {
		u.mu.Lock()
		for _, v := range u.sessions {
			ss = append(ss, v)
		}
		u.mu.Unlock()
	}
	for _, l := range ls {
		l.Close()
	}
	stop := lifecycle.AfterFunc(ctx, func() { s.closeSockets() })
	defer stop()
	for _, v := range ss {
		if ctx.Err() != nil {
			break
		}
		v.Close()
	}
	waitSessions(ctx, ss)
	e := s.Close()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return e
}
func (s *Server) quotaOK(u User) bool {
	return s.quotaOKAt(u, time.Now())
}
func (s *Server) quotaOKAt(u User, at time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.quotaOKLocked(u, at.Unix())
}

func (s *Server) releaseUsage(name string, v *usage) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v.active--
	if !v.current && v.active == 0 {
		delete(s.usage, name)
	}
}

func (s *Server) quotaOKLocked(u User, now int64) bool {
	v := s.usage[u.Name]
	if v == nil {
		return false
	}
	if len(u.Quotas) == 0 {
		return true
	}
	v.prune(now)
	for _, q := range u.Quotas {
		var n uint64
		cutoff := now - int64(q.Days)*86400
		if v.buckets != nil {
			for _, b := range v.buckets {
				if b.first > cutoff && b.first <= now {
					n += b.firstBytes
				}
				if b.last > cutoff && b.first <= now {
					n += b.rest
				}
			}
		}
		if n/(1<<20) > uint64(q.Megabytes) {
			return false
		}
	}
	return true
}
func (s *Server) account(name string, up, down int) {
	s.accountAt(name, up, down, time.Now())
}
func (s *Server) accountAt(name string, up, down int, at time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.usage[name]
	if v == nil {
		return
	}
	v.up += uint64(up)
	v.down += uint64(down)
	if v.buckets == nil {
		return
	}
	now := at.Unix()
	v.prune(now)
	v.add(now, uint64(up)+uint64(down))
}
func (s *Server) Metrics() Metrics {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := Metrics{Upload: map[string]uint64{}, Download: map[string]uint64{}, AuthenticationFailures: s.r.authFailures.Load(), ReplayHits: s.r.replays.Load(), SafePayloadFailures: s.r.safeFailures.Load(), Sessions: s.r.sessions.Load(), BufferedPayloadBytes: s.r.bytes.Load()}
	for n, v := range s.usage {
		m.Upload[n] = v.up
		m.Download[n] = v.down
	}
	return m
}
