package mierudbby

import (
	"bytes"
	"context"
	"crypto/cipher"
	"errors"
	mc "github.com/DobbyVPN/mieru-dbby/cipher"
	"github.com/DobbyVPN/mieru-dbby/internal/lifecycle"
	"github.com/DobbyVPN/mieru-dbby/internal/wire"
	"github.com/DobbyVPN/mieru-dbby/trafficpattern"
	"io"
	"log/slog"
	"math"
	"net"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	udpClosedSessionTTL      = 4 * time.Minute
	udpClosedSessionCapacity = 65536
)

type sessionID struct {
	id   uint32
	peer string
}
type closedSession struct {
	id      sessionID
	expires time.Time
}

// frameMutex serializes whole frames and permits cancellation while waiting.
// Its zero value is ready to use, including by package-level test fixtures.
type frameMutex struct {
	once sync.Once
	gate chan struct{}
}

func (m *frameMutex) channel() chan struct{} {
	m.once.Do(func() { m.gate = make(chan struct{}, 1) })
	return m.gate
}
func (m *frameMutex) Lock()   { m.channel() <- struct{}{} }
func (m *frameMutex) Unlock() { <-m.channel() }

func (u *underlay) lockFrame(ctx context.Context, s *session, application bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	gate := u.writeMu.channel()
	for {
		var changed <-chan struct{}
		var canceled <-chan struct{}
		var wd time.Time
		if s != nil {
			s.mu.Lock()
			changed = s.changed
			if application && s.closed {
				s.mu.Unlock()
				return ErrClosed
			}
			if application && !u.udp {
				canceled = s.ctx.Done()
			}
			wd = earlierDeadline(s.wd, s.handshakeDeadline)
			s.mu.Unlock()
		}
		var timer *time.Timer
		var expiry <-chan time.Time
		if application && !u.udp && !wd.IsZero() {
			if !time.Now().Before(wd) {
				return os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(time.Until(wd))
			expiry = timer.C
		}
		acquired := false
		select {
		case gate <- struct{}{}:
			acquired = true
		case <-changed:
		case <-canceled:
			if timer != nil {
				timer.Stop()
			}
			return ErrClosed
		case <-expiry: // Re-read the deadline: it may have been extended.
		case <-ctx.Done():
			if timer != nil {
				timer.Stop()
			}
			return ErrClosed
		}
		if timer != nil {
			timer.Stop()
		}
		if acquired {
			return nil
		}
	}
}

type underlay struct {
	upstreamIP               net.IP
	authDeadline             time.Time
	nonceRewrite             func([]byte) error
	ctx                      context.Context
	cancel                   context.CancelFunc
	r                        *resources
	server                   *Server
	conn                     net.Conn
	pc                       net.PacketConn
	peer                     net.Addr
	udp, legacy              bool
	key                      mc.Key
	aead                     cipher.AEAD
	user                     User
	mtu, recvLimit           int
	pattern                  trafficpattern.Pattern
	created, last            time.Time
	clock                    func() time.Time
	disabledAt               time.Time
	disableReason            string // empty preserves the normal idle retirement interval
	sentBytes, receivedBytes atomic.Uint64
	mu                       sync.Mutex
	writeMu                  frameMutex
	sessions                 map[sessionID]*session
	closedSessions           map[sessionID]struct{}
	closedSessionOrder       []closedSession
	stopOnce, closeOnce      sync.Once
	closed                   bool
	handshaking              bool
	admission                chan struct{}
	done                     chan struct{}
	sendCipher, recvCipher   wire.Stream
	failedPeers              map[string]bool
}

func makeUnderlay(ctx context.Context, r *resources, p trafficpattern.Pattern, mtu, limit int, legacy bool) *underlay {
	ctx, cancel := context.WithCancel(ctx)
	return &underlay{clock: time.Now, ctx: ctx, cancel: cancel, r: r, mtu: mtu, recvLimit: limit, pattern: p, legacy: legacy, created: time.Now(), last: time.Now(), sessions: map[sessionID]*session{}, nonceRewrite: p.NonceRewriter(), done: make(chan struct{}), failedPeers: map[string]bool{}}
}
func (u *underlay) sid(id uint32, peer net.Addr) sessionID {
	v := sessionID{id: id}
	if u.udp && u.server != nil {
		v.peer = peer.String()
	}
	return v
}
func (u *underlay) localAddr() net.Addr {
	if u.udp {
		return u.pc.LocalAddr()
	}
	return u.conn.LocalAddr()
}
func (u *underlay) remove(s *session) {
	u.mu.Lock()
	id := u.sid(s.id, s.peer)
	if u.sessions[id] == s {
		delete(u.sessions, id)
		if u.udp && u.server != nil {
			now := u.clock()
			u.pruneClosedSessions(now)
			if u.closedSessions == nil {
				u.closedSessions = make(map[sessionID]struct{})
			}
			u.closedSessions[id] = struct{}{}
			u.closedSessionOrder = append(u.closedSessionOrder, closedSession{id, now.Add(udpClosedSessionTTL)})
		}
	}
	u.last = time.Now()
	remaining, reason := len(u.sessions), u.disableReason
	u.mu.Unlock()
	if u.server == nil && u.udp {
		if observer, ok := u.pc.(interface{ UDPPathSessionEnded(string, int, error) }); ok {
			s.mu.Lock()
			err := s.err
			s.mu.Unlock()
			observer.UDPPathSessionEnded(reason, remaining, err)
		}
	}
}

// pruneClosedSessions runs under mu. Closures are ordered by the monotonic clock.
func (u *underlay) pruneClosedSessions(now time.Time) {
	for len(u.closedSessionOrder) > 0 && !now.Before(u.closedSessionOrder[0].expires) {
		delete(u.closedSessions, u.closedSessionOrder[0].id)
		u.closedSessionOrder[0] = closedSession{}
		u.closedSessionOrder = u.closedSessionOrder[1:]
	}
}

// All socket-close callers wait for the same underlying closure to finish.
func (u *underlay) closeSocket() {
	u.closeOnce.Do(func() {
		if u.conn != nil {
			u.conn.Close()
		}
		if u.pc != nil {
			u.pc.Close()
		}
	})
}
func (u *underlay) stop() {
	u.stopOnce.Do(func() {
		u.mu.Lock()
		u.closed = true
		ss := make([]*session, 0, len(u.sessions))
		for _, s := range u.sessions {
			ss = append(ss, s)
		}
		u.mu.Unlock()
		u.cancel()
		u.closeSocket()
		for _, s := range ss {
			s.abort(ErrClosed)
		}
	})
}
func (u *underlay) send(s *session, m wire.Metadata, b []byte) error {
	return u.sendFrame(s, m, b, false)
}
func (u *underlay) sendNew(s *session, m wire.Metadata, b []byte) error {
	return u.sendFrame(s, m, b, true)
}
func (u *underlay) sendFrame(s *session, m wire.Metadata, b []byte, allocate bool) error {
	return u.sendRaw(s, s.peer, s.key, s.aead, s.user, m, b, allocate)
}

func (u *underlay) sendControl(peer net.Addr, key mc.Key, aead cipher.AEAD, user User, m wire.Metadata) error {
	return u.sendRaw(nil, peer, key, aead, user, m, nil, false)
}

func (u *underlay) sendRaw(s *session, peer net.Addr, key mc.Key, aead cipher.AEAD, user User, m wire.Metadata, b []byte, allocate bool) error {
	application := s != nil && (m.Type == 2 || m.Type == 6 || m.Type == 7 || m.Type >= 10)
	ctx := u.ctx
	if !application {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
	}
	if err := u.lockFrame(ctx, s, application); err != nil {
		return err
	}
	defer u.writeMu.Unlock()
	if u.ctx.Err() != nil {
		return ErrClosed
	}
	u.mu.Lock()
	u.last = time.Now()
	u.mu.Unlock()
	var wd time.Time
	if s != nil {
		s.mu.Lock()
		if s.closed && m.Type != 4 && m.Type != 5 {
			s.mu.Unlock()
			return ErrClosed
		}
		m.Ack = 0
		if u.udp {
			m.Ack = s.recv
		}
		m.Window = uint16(max(0, 4096-len(s.reorder)-len(s.incoming)))
		if s.inBytes >= u.recvLimit {
			m.Window = 0
		}
		if m.Type == 4 {
			s.closeAttempted = true
		}
		wd = earlierDeadline(s.wd, s.handshakeDeadline)
		s.mu.Unlock()
		if !u.udp && application && !wd.IsZero() && !time.Now().Before(wd) {
			return os.ErrDeadlineExceeded
		}
	}
	m.Timestamp = uint32(u.clock().Unix() / 60)
	m.Length = uint16(len(b))
	if m.Type >= 10 {
		m.Mode = byte(u.pattern.Mode)
		m.Extracted = uint16(len(b))
		m.Rotation = u.pattern.Rotation
		h, e := trafficpattern.RandomMask(u.pattern.Mode)
		if e != nil {
			return e
		}
		m.Mask = h
		m.Length = uint16(((len(b) + u.pattern.Mode + 2) / (u.pattern.Mode + 3)) * 8)
	}
	preCap, postCap := min(255, u.pattern.Middle), min(255, u.pattern.End)
	if u.udp {
		preCap = min(preCap, max(0, u.mtu-int(m.Length)-88))
	}
	if m.Control() {
		preCap = 0
	}
	pre, e := u.pattern.Pad(preCap, false, u.udp, user.Name, len(b))
	if e != nil {
		return e
	}
	if u.udp {
		postCap = min(postCap, max(0, u.mtu-int(m.Length)-88-len(pre)))
	}
	post, e := u.pattern.Pad(postCap, m.Control(), u.udp, user.Name, len(b))
	if e != nil {
		return e
	}
	m.Prefix = byte(len(pre))
	m.Suffix = byte(len(post))
	if aead == nil {
		aead, e = mc.New(key[:])
		if e != nil {
			return e
		}
	}
	if u.udp {
		rw := u.nonceRewrite
		if u.server != nil {
			if s != nil {
				rw = s.nonceRewrite
			} else {
				rw = u.pattern.NonceRewriter()
			}
		}
		n, e := u.r.nonces.Next(user.Name, rw)
		if e != nil {
			return e
		}
		v, e := wire.Datagram(aead, n, m, b, pre, post, u.legacy, u.pattern.Polarity)
		if e != nil {
			return e
		}
		if len(v) > u.mtu {
			return wire.ErrProtocol
		}
		_ = u.pc.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if s != nil {
			s.mu.Lock()
			if application && s.closed {
				s.mu.Unlock()
				return ErrClosed
			}
			sentAt := s.clock()
			if o := s.out[m.Seq]; o != nil && m.Type != 8 && m.Type != 9 {
				o.last = sentAt
			}
			s.heartbeat = sentAt.Add(s.idleInterval)
			if m.Type == 4 {
				s.closeSent = true
			}
			if m.Type == 2 {
				s.openInFlight = true
			}
			s.mu.Unlock()
		}
		nbytes, e := u.pc.WriteTo(v, peer)
		if e != nil && u.server == nil && lostUDPPath(e) {
			u.mu.Lock()
			if u.disabledAt.IsZero() {
				u.disabledAt = time.Now()
				u.disableReason = "network_unreachable"
			}
			u.mu.Unlock()
		}
		u.sentBytes.Add(uint64(nbytes))
		if e == nil && nbytes != len(v) {
			e = io.ErrShortWrite
		}
		if s != nil {
			if e == nil {
				s.controlSent(m.Type)
			} else if m.Type == 2 {
				s.mu.Lock()
				s.openInFlight = false
				s.mu.Unlock()
			}
		}
		return e
	}
	if !u.sendCipher.Started {
		u.sendCipher.AEAD = aead
		n, e := mc.Fresh(user.Name, u.pattern.Rewrite)
		if e != nil {
			return e
		}
		u.sendCipher.Nonce = n
	}
	// Recheck after preparation, before committing a sequence or advancing the
	// shared implicit cipher. Controls have their own bounded socket deadline.
	if s != nil {
		s.mu.Lock()
		wd = earlierDeadline(s.wd, s.handshakeDeadline)
		if application && s.closed {
			s.mu.Unlock()
			return ErrClosed
		}
		if application && !wd.IsZero() && !time.Now().Before(wd) {
			s.mu.Unlock()
			return os.ErrDeadlineExceeded
		}
		if allocate {
			seq, err := s.next(m.Type)
			if err != nil {
				s.mu.Unlock()
				return err
			}
			m.Seq = seq.Seq
		}
		s.mu.Unlock()
	}

	v, e := u.sendCipher.Encode(m, b, pre, post, u.pattern.Polarity)
	if e != nil {
		return e
	}
	u.sentBytes.Add(uint64(len(v)))
	// An implicit frame must finish atomically. A session deadline bounds lock
	// acquisition/preparation only; applying it here could truncate this frame
	// and destroy every sibling's cipher stream on the shared connection.
	_ = u.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if u.pattern.Fragment && m.Control() {
		a := int(math.Sqrt(float64(len(v)))) + 1
		upper := max(a, len(v)/2)
		for len(v) > 0 {
			x, er := trafficpattern.Uniform(upper - a + 1)
			if er != nil {
				return er
			}
			n := min(len(v), a+x)
			if e = wire.WriteFull(u.conn, v[:n]); e != nil {
				u.cancel()
				u.closeSocket()
				return e
			}
			v = v[n:]
			ms, er := trafficpattern.Uniform(u.pattern.Sleep + 1)
			if er != nil {
				return er
			}
			if ms > 0 {
				t := time.NewTimer(time.Duration(ms) * time.Millisecond)
				select {
				case <-u.ctx.Done():
					t.Stop()
					return ErrClosed
				case <-t.C:
				}
			}
		}
		if s != nil {
			s.controlSent(m.Type)
		}
		return nil
	}
	e = wire.WriteFull(u.conn, v)
	if e != nil {
		u.cancel()
		u.closeSocket()
	}
	if e == nil && s != nil {
		s.controlSent(m.Type)
	}
	return e
}
func (u *underlay) run() {
	defer close(u.done)
	defer u.stop()
	if u.udp {
		u.readUDP()
	} else {
		u.readTCP()
	}
}
func (u *underlay) readTCP() {
	r := io.Reader(timeoutReader{u})
	var stopAuth func() bool
	admissionCtx := u.ctx
	if u.server != nil {
		head := make([]byte, 72)
		deadline := u.authDeadline
		if deadline.IsZero() {
			deadline = time.Now().Add(tcpAuthTimeout)
		}
		_ = u.conn.SetReadDeadline(deadline)
		u.authDeadline = deadline
		// This budget also covers discovery, the first body, admission and
		// failure discard. Ordinary read timeouts start only after admission.
		authCtx, cancelAuth := context.WithDeadline(u.ctx, deadline)
		admissionCtx = authCtx
		stop := lifecycle.AfterFunc(authCtx, func() { u.closeSocket() })
		stopAuth = func() bool {
			stopped := stop()
			cancelAuth()
			return stopped
		}
		defer stopAuth()
		// Authentication has an absolute budget, even with idle expiry disabled.
		if _, e := io.ReadFull(u.conn, head); e != nil {
			return
		}
		if u.r.tcp.Check(head, "", time.Now()) {
			u.r.replays.Add(1)
			u.drain()
			return
		}
		a, k, user, e := u.server.discoverContext(authCtx, head[:24], head[24:])
		if e != nil {
			u.r.authFailures.Add(1)
			u.drain()
			return
		}
		u.key = k
		u.aead = a
		u.user = user
		u.recvCipher.AEAD = a
		r = io.MultiReader(bytes.NewReader(head), u.conn)
	} else {
		a := u.aead
		if a == nil {
			var e error
			a, e = mc.New(u.key[:])
			if e != nil {
				return
			}
			u.aead = a
		}
		u.recvCipher.AEAD = a
	}
	first := true
	for {
		if !first || u.server == nil {
			_ = u.conn.SetReadDeadline(u.nextReadDeadline())
		}
		counted := &countingReader{r: r}
		seg, e := u.recvCipher.Read(counted, func(b []byte, initial bool) error {
			if initial && u.server != nil {
				return nil
			}
			dup := u.r.tcp.Check(b, "", time.Now())
			if dup {
				u.r.replays.Add(1)
				if initial {
					return errors.New("initial replay")
				}
			}
			return nil
		})
		u.receivedBytes.Add(uint64(counted.n))
		if e != nil {
			if ne, ok := e.(net.Error); ok && ne.Timeout() { // Partial implicit records cannot safely be resumed.
				return
			}
			if !errors.Is(e, wire.ErrProtocol) && !errors.Is(e, io.EOF) && u.ctx.Err() == nil {
				u.drain()
			}
			return
		}
		if !wire.Fresh(seg.Meta.Timestamp, time.Now()) {
			return
		}
		if first && u.server != nil && seg.Meta.Type != 2 {
			return
		}
		if first && u.server != nil && !time.Now().Before(u.authDeadline) {
			return
		}
		first = false
		u.mu.Lock()
		u.last = time.Now()
		u.mu.Unlock()
		if e = u.dispatchContext(admissionCtx, seg, u.peer, u.key, u.aead, u.user); e != nil {
			return
		}
		if stopAuth != nil {
			if !stopAuth() || !time.Now().Before(u.authDeadline) {
				return
			}
			stopAuth = nil
			u.authDeadline = time.Time{}
			admissionCtx = u.ctx
			r = timeoutReader{u}
		}
		if u.server != nil && u.handshaking {
			u.server.mu.Lock()
			u.handshaking = false
			u.server.pendingHandshakes--
			u.server.mu.Unlock()
		}
	}
}
func (u *underlay) readTimeout() time.Duration {
	if u.server != nil && u.server.cfg.TCPIdleTimeout != 0 {
		return u.server.cfg.TCPIdleTimeout
	}
	host, _ := os.Hostname()
	return time.Duration(60+trafficpattern.FI(61, host+" 3.40.0")) * time.Second
}
func (u *underlay) drain() {
	host, _ := os.Hostname()
	hint := host + " 3.40.0"
	x, _ := trafficpattern.R(9000)
	d := time.Duration(1000+x+trafficpattern.FI(50000, hint)) * time.Millisecond
	cap := 1 << uint(12+trafficpattern.FI(4, hint))
	x, _ = trafficpattern.R(cap - 254)
	minimum := x + trafficpattern.FI(256, hint)
	if minimum == 0 {
		return
	}
	deadline := earlierDeadline(time.Now().Add(d), u.authDeadline)
	_ = u.conn.SetReadDeadline(deadline)
	buf := make([]byte, min(cap, 4096))
	for total := 0; total < minimum && total < cap; {
		n, e := u.conn.Read(buf[:min(len(buf), cap-total)])
		total += n
		if e != nil {
			return
		}
	}
}
func (u *underlay) payloadFailure(peer net.Addr) {
	if u.legacy {
		return
	}
	u.r.safeFailures.Add(1)
	p := peer.String()
	if len(u.failedPeers) < 4096 && !u.failedPeers[p] {
		u.failedPeers[p] = true
		slog.Debug("safe UDP payload authentication failed", "peer", p)
	}
}
func (u *underlay) readUDP() {
	buf := make([]byte, 1501)
	for {
		n, peer, e := u.pc.ReadFrom(buf)
		if e != nil {
			if u.server != nil {
				u.server.listenerFailed(e)
			}
			return
		}
		if n < 72 || n > 1500 {
			continue
		}
		u.receivedBytes.Add(uint64(n))
		if u.server == nil && u.peer.String() != peer.String() {
			continue
		}
		packet := buf[:n]
		var seg wire.Segment
		var key mc.Key
		var user User
		var auth cipher.AEAD
		if u.server == nil {
			key, user, auth = u.key, u.user, u.aead
			if auth == nil {
				auth, _ = mc.New(key[:])
			}
			seg, e = wire.OpenDatagram(auth, packet, u.legacy)
		} else {
			u.mu.Lock()
			var candidates []*session
			seen := map[mc.Key]bool{}
			for _, s := range u.sessions {
				if s.peer.String() == peer.String() && !seen[s.key] {
					seen[s.key] = true
					candidates = append(candidates, s)
				}
			}
			u.mu.Unlock()
			e = errors.New("no key")
			for _, s := range candidates {
				auth = s.aead
				if auth == nil {
					auth, _ = mc.New(s.key[:])
				}
				seg, e = wire.OpenDatagram(auth, packet, u.legacy)
				if e == nil || errors.Is(e, wire.ErrPayloadAuth) {
					key, user = s.key, s.user
					break
				}
			}
			if e != nil && !errors.Is(e, wire.ErrPayloadAuth) {
				auth, key, user, e = u.server.discover(packet[:24], packet[24:72])
				if e == nil {
					seg, e = wire.OpenDatagram(auth, packet, u.legacy)
				}
			}
		}
		if e != nil {
			if errors.Is(e, wire.ErrPayloadAuth) {
				u.payloadFailure(peer)
			} else {
				u.r.authFailures.Add(1)
			}
			continue
		}
		if !wire.Fresh(seg.Meta.Timestamp, time.Now()) {
			continue
		}
		if u.server != nil && !wire.ClientType(seg.Meta.Type) {
			continue
		}
		if u.r.udp.Check(packet[:16], peer.String(), time.Now()) {
			u.r.replays.Add(1)
			continue
		}
		_ = u.dispatch(seg, peer, key, user)
	}
}
func (u *underlay) dispatch(seg wire.Segment, peer net.Addr, key mc.Key, user User) error {
	return u.dispatchContext(u.ctx, seg, peer, key, nil, user)
}
func (u *underlay) dispatchContext(ctx context.Context, seg wire.Segment, peer net.Addr, key mc.Key, auth cipher.AEAD, user User) error {
	m := seg.Meta
	u.mu.Lock()
	id := u.sid(m.ID, peer)
	s := u.sessions[id]
	if s != nil && (s.key != key || s.user.Name != user.Name) {
		u.mu.Unlock()
		return wire.ErrProtocol
	}
	if s == nil && m.Type == 2 && u.server != nil {
		if u.udp {
			u.pruneClosedSessions(u.clock())
			_, closed := u.closedSessions[id]
			// Reserve a tombstone slot for every live session. At capacity, defer
			// new opens rather than evicting closures before their full TTL.
			if closed || len(u.closedSessions)+len(u.sessions) >= udpClosedSessionCapacity {
				u.mu.Unlock()
				return nil
			}
		}
		if u.closed || ctx.Err() != nil {
			u.mu.Unlock()
			return ctx.Err()
		}
		if u.admission == nil {
			u.admission = make(chan struct{}, u.server.cfg.Limits.AcceptBacklog)
		}
		admission := u.admission
		u.mu.Unlock()
		if u.udp {
			select {
			case admission <- struct{}{}:
			default:
				return nil
			}
		}
		releaseAdmission := u.udp
		defer func() {
			if releaseAdmission {
				<-admission
			}
		}()
		u.mu.Lock()
		if u.closed || ctx.Err() != nil {
			u.mu.Unlock()
			return ErrClosed
		}
		if !u.r.admit() {
			u.mu.Unlock()
			if u.udp {
				return nil
			}
			return u.sendControl(peer, key, auth, user, wire.Metadata{Type: 4, ID: m.ID, Status: 1})
		}
		current, usage, err := u.server.admitUser(user)
		if err != nil {
			u.r.sessions.Add(-1)
			u.mu.Unlock()
			if errors.Is(err, ErrClosed) {
				// Draining refuses new admissions without stopping siblings.
				return nil
			}
			status := byte(0)
			if errors.Is(err, ErrCapacity) {
				status = 1
			}
			return u.sendControl(peer, key, auth, user, wire.Metadata{Type: 4, ID: m.ID, Status: status})
		}
		user = current
		handedOff := false
		s = newSession(u, m.ID, peer, key, user)
		s.usage = usage
		s.proxyActive = true
		if u.udp {
			s.admissionRelease = func() { <-admission }
		}
		releaseAdmission = false
		defer func() {
			if !handedOff {
				s.discard()
				s.proxyDone()
			}
		}()
		u.r.track(s)
		s.opened = true
		u.mu.Unlock()
		// Admission owns the opening payload before publishing a live session.
		// A dropped UDP open leaves no registration, response or tombstone.
		if e := s.receiveContext(ctx, seg); e != nil {
			s.finalize(e)
			if u.udp && errors.Is(e, ErrCapacity) {
				return nil
			}
			return e
		}
		u.mu.Lock()
		u.server.mu.Lock()
		draining := u.server.draining || u.server.closed
		if u.closed || ctx.Err() != nil || u.sessions[id] != nil || draining {
			u.server.mu.Unlock()
			u.mu.Unlock()
			s.finalize(ErrClosed)
			return ctx.Err()
		}
		s.established = true
		u.sessions[id] = s
		// Register workers under the same server lock that starts draining.
		u.r.wg.Add(1)
		if u.udp {
			u.r.wg.Add(1)
		}
		u.server.mu.Unlock()
		u.mu.Unlock()
		if u.udp {
			go s.run()
		}
		e := s.queue(3, 0, nil)
		if e != nil {
			u.r.wg.Done()
			s.abort(e)
			return e
		}
		handedOff = true
		go func() {
			defer u.r.wg.Done()
			u.server.proxy(s)
		}()
		return nil
	}
	u.mu.Unlock()
	if s == nil {
		if u.udp && m.Type == 4 {
			return u.sendControl(peer, key, auth, user, wire.Metadata{Type: 5, ID: m.ID})
		}
		if m.Type >= 6 {
			return u.sendControl(peer, key, auth, user, wire.Metadata{Type: 4, ID: m.ID, Seq: m.Ack})
		}
		return nil
	}
	if m.Type == 2 {
		return nil
	}
	return s.receive(seg)
}

// timeoutReader keeps partial implicit records intact across ordinary timeouts.
type timeoutReader struct{ u *underlay }

func (r timeoutReader) Read(b []byte) (int, error) {
	for {
		n, e := r.u.conn.Read(b)
		if ne, ok := e.(net.Error); ok && ne.Timeout() && r.u.ctx.Err() == nil {
			if r.u.server != nil && r.u.server.cfg.TCPIdleTimeout != 0 {
				r.u.mu.Lock()
				idle := time.Since(r.u.last) >= r.u.server.cfg.TCPIdleTimeout
				r.u.mu.Unlock()
				if idle {
					return n, e
				}
			}
			_ = r.u.conn.SetReadDeadline(r.u.nextReadDeadline())
			if n > 0 {
				return n, nil
			}
			continue
		}
		return n, e
	}
}

// nextReadDeadline uses remaining idle time, including activity from writes.
func (u *underlay) nextReadDeadline() time.Time {
	if u.server != nil && u.server.cfg.TCPIdleTimeout != 0 {
		u.mu.Lock()
		last := u.last
		u.mu.Unlock()
		return last.Add(u.server.cfg.TCPIdleTimeout)
	}
	return time.Now().Add(u.readTimeout())
}

// On Windows a UDP write returns WSAENETUNREACH, not Go's synthetic errno.
// Peer errors, timeouts and congestion are not evidence of a lost network.
func lostUDPPath(err error) bool {
	const wsaNetUnreachable syscall.Errno = 10051
	return errors.Is(err, syscall.ENETUNREACH) || (runtime.GOOS == "windows" && errors.Is(err, wsaNetUnreachable))
}
