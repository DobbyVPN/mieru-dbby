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
type usagePoint struct {
	at       int64
	up, down uint64
}
type usage struct {
	tracking      bool
	points        []usagePoint
	overflowUntil int64
	up, down      uint64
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
		hosts[k] = v
	}
	cfg.DNS.Hosts = hosts
	g, e := buildRegistry(cfg.Users)
	if e != nil {
		return nil, e
	}
	s := &Server{cfg: cfg, pattern: p, registry: g, r: newResources(cfg.Limits, true), usage: map[string]*usage{}, underlays: map[*underlay]bool{}, ready: make(chan struct{}), startupDone: make(chan struct{}), closedDone: make(chan struct{})}
	for _, u := range g.users {
		s.usage[u.user.Name] = &usage{tracking: len(u.user.Quotas) > 0}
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
	if len(s.usage)+len(g.users) > 8192 {
		return ErrCapacity
	}
	for _, u := range g.users {
		if s.usage[u.user.Name] == nil {
			s.usage[u.user.Name] = &usage{}
		}
		v := s.usage[u.user.Name]
		v.tracking = len(u.user.Quotas) > 0
		if !v.tracking {
			v.points, v.overflowUntil = nil, 0
		}
	}
	s.registry = g
	return nil
}
func (s *Server) discover(nonce, metadata []byte) (cipher.AEAD, mc.Key, User, error) {
	var n mc.Nonce
	copy(n[:], nonce)
	for {
		s.mu.Lock()
		g := s.registry
		s.mu.Unlock()
		g.mu.Lock()
		slot := mc.Slot(time.Now())
		if g.keys == nil || g.slot != slot {
			g.slot = slot
			g.keys = make([][3]mc.Key, len(g.users))
			for i, u := range g.users {
				for j := 0; j < 3; j++ {
					g.keys[i][j] = mc.Derive(u.hash, slot+int64(j-1)*120)
				}
			}
		}
		keys := append([][3]mc.Key(nil), g.keys...)
		g.mu.Unlock()
		for _, hint := range []bool{true, false} {
			if !hint && s.cfg.UserHintMandatory {
				break
			}
			for i, u := range g.users {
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
							goto retry
						}
						return a, k, u.user, nil
					}
				}
			}
		}
		return nil, mc.Key{}, User{}, errors.New("authentication failed")
	retry:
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
	ports, _ := model.ExpandPorts(s.cfg.Ports)
	var ls []net.Listener
	var ps []net.PacketConn
	var addresses []ListenerAddress
	var startErr error
	for _, p := range ports {
		if s.ctx.Err() != nil {
			startErr = s.ctx.Err()
			break
		}
		a := net.JoinHostPort(s.cfg.ListenAddress, itoa(p.Port))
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
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.usage[u.Name]
	if v == nil {
		return false
	}
	if len(u.Quotas) == 0 {
		return true
	}
	now := time.Now().Unix()
	if v.overflowUntil > now {
		return false
	}
	for _, q := range u.Quotas {
		var n uint64
		for _, p := range v.points {
			if p.at > now-int64(q.Days)*86400 {
				n += p.up + p.down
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
	if !v.tracking {
		return
	}
	now := at.Unix()
	old := 0
	for old < len(v.points) && v.points[old].at <= now-3660*86400 {
		old++
	}
	if old > 0 {
		copy(v.points, v.points[old:])
		v.points = v.points[:len(v.points)-old]
	}
	if n := len(v.points); n > 0 && v.points[n-1].at == now {
		v.points[n-1].up += uint64(up)
		v.points[n-1].down += uint64(down)
	} else if n < 4096 {
		v.points = append(v.points, usagePoint{now, uint64(up), uint64(down)})
	} else {
		v.overflowUntil = now + 3660*86400
	}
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
