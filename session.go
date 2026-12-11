package mierudbby

import (
	"context"
	mc "github.com/DobbyVPN/mieru-dbby/cipher"
	"github.com/DobbyVPN/mieru-dbby/internal/wire"
	"github.com/DobbyVPN/mieru-dbby/trafficpattern"
	"io"
	"math"
	"net"
	"os"
	"sort"
	"sync"
	"time"
)

type outgoing struct {
	m              wire.Metadata
	b              []byte
	last           time.Time
	attempts, dups int
	handed         chan struct{}
}
type session struct {
	nonceRewrite                                  func([]byte) error
	u                                             *underlay
	id                                            uint32
	peer                                          net.Addr
	key                                           mc.Key
	user                                          User
	mu                                            sync.Mutex
	writeMu                                       sync.Mutex
	changed                                       chan struct{}
	wake                                          chan struct{}
	done                                          chan struct{}
	closed, closing, opened, established, seenLow bool
	err                                           error
	send, recv                                    uint32
	incoming                                      [][]byte
	buffer                                        []byte
	inBytes, outBytes                             int
	reorder                                       map[uint32]wire.Segment
	pending                                       []*outgoing
	out                                           map[uint32]*outgoing
	peerWindow, cwnd                              int
	slow                                          bool
	wmax, acked                                   int
	reduced                                       time.Time
	srtt, rttvar                                  int64
	ackDue, heartbeat, lastRecv                   time.Time
	rd, wd                                        time.Time
}

func newSession(u *underlay, id uint32, peer net.Addr, key mc.Key, user User) *session {
	return &session{u: u, id: id, peer: peer, key: key, user: user, changed: make(chan struct{}), nonceRewrite: u.pattern.NonceRewriter(), wake: make(chan struct{}, 1), done: make(chan struct{}), reorder: map[uint32]wire.Segment{}, out: map[uint32]*outgoing{}, peerWindow: 16, cwnd: 16, slow: true, lastRecv: time.Now(), heartbeat: time.Now().Add(5 * time.Second)}
}
func (s *session) signal() {
	close(s.changed)
	s.changed = make(chan struct{})
	select {
	case s.wake <- struct{}{}:
	default:
	}
}
func (s *session) LocalAddr() net.Addr  { return s.u.localAddr() }
func (s *session) RemoteAddr() net.Addr { return s.peer }
func (s *session) SetDeadline(t time.Time) error {
	s.mu.Lock()
	s.rd = t
	s.wd = t
	s.signal()
	s.mu.Unlock()
	return nil
}
func (s *session) SetReadDeadline(t time.Time) error {
	s.mu.Lock()
	s.rd = t
	s.signal()
	s.mu.Unlock()
	return nil
}
func (s *session) SetWriteDeadline(t time.Time) error {
	s.mu.Lock()
	s.wd = t
	s.signal()
	s.mu.Unlock()
	return nil
}
func waitChange(ch <-chan struct{}, d time.Time) error {
	if d.IsZero() {
		<-ch
		return nil
	}
	left := time.Until(d)
	if left <= 0 {
		return os.ErrDeadlineExceeded
	}
	t := time.NewTimer(left)
	defer t.Stop()
	select {
	case <-ch:
		return nil
	case <-t.C:
		return os.ErrDeadlineExceeded
	}
}
func (s *session) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	for {
		s.mu.Lock()
		if len(s.buffer) == 0 && len(s.incoming) > 0 {
			s.buffer = s.incoming[0]
			s.incoming[0] = nil
			s.incoming = s.incoming[1:]
		}
		if len(s.buffer) > 0 {
			n := copy(b, s.buffer)
			s.buffer = s.buffer[n:]
			if len(s.buffer) == 0 {
				s.buffer = nil
			}
			s.inBytes -= n
			if s.closed && s.inBytes == 0 {
				s.u.r.releaseSession(s)
			}
			s.u.r.release(n)
			if s.u.server != nil {
				s.u.server.account(s.user.Name, n, 0)
			}
			s.signal()
			s.mu.Unlock()
			return n, nil
		}
		if s.closed {
			e := s.err
			if e == nil {
				e = io.EOF
			}
			s.mu.Unlock()
			return 0, e
		}
		ch, d := s.changed, s.rd
		s.mu.Unlock()
		if e := waitChange(ch, d); e != nil {
			return 0, e
		}
	}
}
func (s *session) next(t byte) (wire.Metadata, error) {
	if s.send == math.MaxUint32 {
		return wire.Metadata{}, ErrSequence
	}
	m := wire.Metadata{Type: t, ID: s.id, Seq: s.send}
	s.send++
	return m, nil
}
func (s *session) dataType() byte {
	mode := s.u.pattern.Mode
	if s.u.server != nil {
		if mode != 0 && s.seenLow {
			return 11
		}
		return 7
	}
	if mode != 0 {
		return 10
	}
	return 6
}
func (s *session) Write(b []byte) (int, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if len(b) == 0 {
		return 0, nil
	}
	s.mu.Lock()
	if s.closed || s.closing {
		s.mu.Unlock()
		return 0, ErrClosed
	}
	first := !s.opened
	s.opened = true
	s.mu.Unlock()
	sent := 0
	if first && s.u.server == nil {
		n := 0
		if s.u.pattern.Mode == 0 && len(b) <= 1024 {
			n = len(b)
		}
		s.mu.Lock()
		m, e := s.next(2)
		s.mu.Unlock()
		if e != nil {
			return 0, e
		}
		if e = s.enqueue(m, b[:n], nil); e != nil {
			return 0, e
		}
		sent = n
		if sent == len(b) {
			s.countWrite(sent)
			return sent, nil
		}
	}
	for sent < len(b) {
		chunk := min(32768, len(b)-sent)
		s.mu.Lock()
		typ := s.dataType()
		s.mu.Unlock()
		mode := 0
		if typ >= 10 {
			mode = s.u.pattern.Mode
		}
		cap := wire.MaxFragment(s.u.udp, s.u.mtu, mode)
		if cap <= 0 {
			return sent, wire.ErrProtocol
		}
		frags := (chunk + cap - 1) / cap
		for j := 0; j < frags; j++ {
			n := min(cap, chunk-j*cap)
			s.mu.Lock()
			m, e := s.next(typ)
			m.Fragment = byte(frags - j - 1)
			s.mu.Unlock()
			if e != nil {
				return sent, e
			}
			if e = s.enqueue(m, b[sent:sent+n], nil); e != nil {
				return sent, e
			}
			sent += n
		}
	}
	s.countWrite(sent)
	return sent, nil
}
func (s *session) countWrite(n int) {
	if s.u.server != nil {
		s.u.server.account(s.user.Name, 0, n)
	}
}
func (s *session) enqueue(m wire.Metadata, b []byte, handed chan struct{}) error {
	if !s.u.udp {
		return s.u.send(s, m, b)
	}
	for {
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return ErrClosed
		}
		if !s.wd.IsZero() && !time.Now().Before(s.wd) {
			s.mu.Unlock()
			return os.ErrDeadlineExceeded
		}
		charge := 3 * len(b)
		if len(s.pending) < 1024 && s.inBytes+s.outBytes+charge <= s.u.recvLimit && s.u.r.reserve(charge) {
			s.outBytes += charge
			s.pending = append(s.pending, &outgoing{m: m, b: append([]byte(nil), b...), handed: handed})
			s.signal()
			s.mu.Unlock()
			return nil
		}
		ch, d := s.changed, s.wd
		s.mu.Unlock()
		if e := waitChange(ch, d); e != nil {
			return e
		}
	}
}
func (s *session) abort(e error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	s.err = e
	s.u.r.release(s.outBytes)
	s.outBytes = 0
	s.pending = nil
	s.out = nil
	for _, v := range s.reorder {
		s.inBytes -= len(v.Body)
		s.u.r.release(len(v.Body))
	}
	s.reorder = nil
	close(s.done)
	s.signal()
	s.mu.Unlock()
	s.u.remove(s)
	s.mu.Lock()
	if s.inBytes == 0 {
		s.u.r.releaseSession(s)
	}
	s.mu.Unlock()
}
func (s *session) discard() {
	s.mu.Lock()
	s.u.r.release(s.inBytes)
	s.inBytes = 0
	s.buffer = nil
	s.incoming = nil
	if s.closed {
		s.u.r.releaseSession(s)
	}
	s.mu.Unlock()
}
func (s *session) Close() error {
	s.mu.Lock()
	if s.closed || s.closing {
		s.mu.Unlock()
		return nil
	}
	s.closing = true
	m, e := s.next(4)
	s.mu.Unlock()
	if e == nil {
		if s.u.udp {
			handed := make(chan struct{})
			s.mu.Lock()
			if !s.closed && len(s.pending) < 1024 {
				s.pending = append(s.pending, &outgoing{m: m, handed: handed})
				s.signal()
			} else {
				close(handed)
			}
			s.mu.Unlock()
			t := time.NewTimer(time.Second)
			select {
			case <-handed:
			case <-s.done:
			case <-t.C:
				_ = s.u.send(s, m, nil)
			}
			t.Stop()
		} else {
			_ = s.u.send(s, m, nil)
		}
	}
	s.abort(nil)
	return nil
}
func (s *session) receive(seg wire.Segment) error {
	m := seg.Meta
	clientType := wire.ClientType(m.Type)
	if (s.u.server == nil && clientType && m.Type != 4 && m.Type != 5) || (s.u.server != nil && !clientType) {
		s.abort(wire.ErrProtocol)
		return wire.ErrProtocol
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.lastRecv = time.Now()
	if m.Type >= 10 {
		s.seenLow = true
	}
	if m.Type == 4 || m.Type == 5 {
		s.mu.Unlock()
		if m.Status != 0 {
			s.abort(ErrCapacity)
			return nil
		}
		if m.Type == 4 {
			s.mu.Lock()
			reply, e := s.next(5)
			s.mu.Unlock()
			if e == nil {
				_ = s.u.send(s, reply, nil)
			}
		}
		return s.Close()
	}
	oldOutstanding, oldWindow := len(s.out), s.peerWindow
	if s.u.udp && m.Type >= 6 {
		s.acknowledge(m.Ack, m.Type == 8 || m.Type == 9)
		s.peerWindow = int(m.Window)
	}
	if m.Type == 8 || m.Type == 9 {
		if len(s.out) != oldOutstanding || s.peerWindow != oldWindow {
			s.signal()
		} else {
			s.signalNoWake()
		}
		s.mu.Unlock()
		return nil
	}
	if !s.u.udp {
		if m.Seq != s.recv {
			s.mu.Unlock()
			s.abort(wire.ErrProtocol)
			return wire.ErrProtocol
		}
		s.recv++
		for {
			if s.closed {
				s.mu.Unlock()
				return ErrClosed
			}
			if len(s.incoming) < 4096 && s.inBytes+s.outBytes+len(seg.Body) <= s.u.recvLimit && s.u.r.reserve(len(seg.Body)) {
				break
			}
			ch := s.changed
			s.mu.Unlock()
			select {
			case <-ch:
			case <-s.u.ctx.Done():
				return ErrClosed
			}
			s.mu.Lock()
		}
		s.inBytes += len(seg.Body)
		if len(seg.Body) > 0 {
			s.incoming = append(s.incoming, seg.Body)
		}
		if m.Type == 3 {
			s.established = true
		}
		s.signal()
		s.mu.Unlock()
		return nil
	}
	if m.Type == 3 || m.Type == 7 || m.Type == 11 {
		s.established = true
	}
	if m.Seq < s.recv {
		if s.ackDue.IsZero() {
			s.ackDue = time.Now().Add(time.Millisecond)
		}
		s.signal()
		s.mu.Unlock()
		return nil
	}
	if _, ok := s.reorder[m.Seq]; ok {
		s.mu.Unlock()
		return nil
	}
	if uint64(m.Seq)-uint64(s.recv) >= 4096 || len(s.reorder)+len(s.incoming) >= 4096 || s.inBytes+s.outBytes+len(seg.Body) > s.u.recvLimit || !s.u.r.reserve(len(seg.Body)) {
		s.mu.Unlock()
		return nil
	}
	s.reorder[m.Seq] = seg
	s.inBytes += len(seg.Body)
	for {
		v, ok := s.reorder[s.recv]
		if !ok {
			break
		}
		delete(s.reorder, s.recv)
		s.recv++
		if len(v.Body) > 0 {
			s.incoming = append(s.incoming, v.Body)
		}
	}
	if s.ackDue.IsZero() {
		s.ackDue = time.Now().Add(time.Millisecond)
	}
	s.signal()
	s.mu.Unlock()
	return nil
}
func (s *session) acknowledge(bound uint32, standalone bool) {
	if bound > s.send {
		return
	}
	keys := make([]uint32, 0, len(s.out))
	for k := range s.out {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
	for _, k := range keys {
		o := s.out[k]
		if k < bound {
			s.sample(time.Since(o.last))
			delete(s.out, k)
			charge := 3 * len(o.b)
			s.outBytes -= charge
			s.u.r.release(charge)
			if s.slow {
				s.cwnd = min(4096, s.cwnd+1)
			} else {
				s.acked++
				t := time.Since(s.reduced).Seconds()
				k0 := math.Cbrt(float64(s.wmax) * 0.3 / 0.4)
				s.cwnd = max(16, min(4096, int(math.Floor(0.4*math.Pow(t-k0, 3)+float64(s.wmax)))+s.acked/16))
			}
		} else if k == bound && standalone {
			o.dups++
		}
	}
}
func (s *session) sample(d time.Duration) {
	n := d.Microseconds()
	if n <= 0 {
		return
	}
	if s.srtt == 0 {
		s.srtt = n
		s.rttvar = n / 2
	} else {
		delta := s.srtt - n
		if delta < 0 {
			delta = -delta
		}
		s.rttvar = int64(float32(s.rttvar)*0.75 + float32(delta)*0.25)
		s.srtt = int64(float32(s.srtt)*0.875 + float32(n)*0.125)
	}
}
func (s *session) rto(k int) time.Duration {
	base := 2 * time.Second
	if s.srtt > 0 {
		base = time.Duration(1.5 * float64(time.Duration(s.srtt+max(4*s.rttvar, 10000)+1000)*time.Microsecond))
	}
	return min(10*time.Second, base*time.Duration(math.Floor(math.Pow(1.5, float64(k)))))
}
func (s *session) run() {
	defer s.u.r.wg.Done()
	timer := time.NewTimer(time.Millisecond)
	defer timer.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-s.u.ctx.Done():
			s.abort(ErrClosed)
			return
		case <-s.wake:
		case <-timer.C:
		}
		next, e := s.output()
		if e != nil {
			s.abort(e)
			return
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(max(time.Millisecond, time.Until(next)))
	}
}
func (s *session) output() (time.Time, error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return time.Now().Add(time.Hour), ErrClosed
	}
	now := time.Now()
	next := minTime(s.heartbeat, s.lastRecv.Add(60*time.Second))
	if now.Sub(s.lastRecv) > 60*time.Second {
		s.mu.Unlock()
		return next, context.DeadlineExceeded
	}
	var frames []*outgoing
	keys := make([]uint32, 0, len(s.out))
	for k := range s.out {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
	timerLoss, fastLoss := false, false
	for _, k := range keys {
		o := s.out[k]
		deadline := o.last.Add(s.rto(o.attempts))
		if o.attempts >= 20 {
			s.mu.Unlock()
			return next, context.DeadlineExceeded
		}
		due := !now.Before(deadline)
		fast := o.dups >= 3 && o.attempts == 1
		if due || fast {
			o.attempts++
			o.last = now
			o.dups = 0
			frames = append(frames, o)
			timerLoss = timerLoss || due
			fastLoss = fastLoss || fast
			deadline = now.Add(s.rto(o.attempts))
		}
		next = minTime(next, deadline)
	}
	if timerLoss {
		s.cwnd = 16
		s.slow = true
	} else if fastLoss {
		s.wmax = s.cwnd
		s.cwnd = max(16, int(float64(s.cwnd)*0.7))
		s.slow = false
		s.acked = 0
		s.reduced = now
	}
	window := max(0, min(s.cwnd-len(s.out), s.peerWindow))
	for len(s.pending) > 0 && len(s.out) < 4095 && len(frames) < window {
		o := s.pending[0]
		if s.u.server == nil && !s.established && o.m.Type != 2 {
			break
		}
		s.pending = s.pending[1:]
		o.attempts = 1
		o.last = now
		s.out[o.m.Seq] = o
		frames = append(frames, o)
		next = minTime(next, now.Add(min(s.rto(1), 10*time.Millisecond)))
	}
	ack := (s.established || s.u.server != nil) && (!s.ackDue.IsZero() && !now.Before(s.ackDue) || !now.Before(s.heartbeat))
	if ack {
		typ := byte(8)
		if s.u.server != nil {
			typ = 9
		}
		seq := uint32(0)
		if s.send > 0 {
			seq = s.send - 1
		}
		frames = append(frames, &outgoing{m: wire.Metadata{Type: typ, ID: s.id, Seq: seq}})
		s.ackDue = time.Time{}
	}
	if !s.ackDue.IsZero() {
		next = minTime(next, s.ackDue)
	}
	if len(frames) > 0 {
		s.heartbeat = now.Add(heartbeatDelay())
		next = minTime(next, s.heartbeat)
	}
	s.signalNoWake()
	s.mu.Unlock()
	for _, o := range frames {
		if e := s.u.send(s, o.m, o.b); e != nil {
			return next, e
		}
		if o.handed != nil {
			s.mu.Lock()
			if o.handed != nil {
				close(o.handed)
				o.handed = nil
			}
			s.mu.Unlock()
		}
	}
	return next, nil
}
func (s *session) signalNoWake() { close(s.changed); s.changed = make(chan struct{}) }
func minTime(a, b time.Time) time.Time {
	if a.IsZero() || b.Before(a) {
		return b
	}
	return a
}
func heartbeatDelay() time.Duration {
	v, e := trafficpattern.Uniform(2001)
	if e != nil {
		return 5 * time.Second
	}
	return 5*time.Second + time.Duration(v-1000)*time.Millisecond
}
