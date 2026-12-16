package mierudbby

import (
	"context"
	"crypto/cipher"
	"fmt"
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
}
type session struct {
	admissionRelease                              func()
	admissionOnce                                 sync.Once
	usage                                         *usage
	ctx                                           context.Context
	cancel                                        context.CancelFunc
	proxyActive                                   bool
	nonceRewrite                                  func([]byte) error
	u                                             *underlay
	id                                            uint32
	peer                                          net.Addr
	key                                           mc.Key
	aead                                          cipher.AEAD
	user                                          User
	mu                                            sync.Mutex
	outputMu                                      sync.Mutex
	writeMu                                       sync.Mutex
	changed                                       chan struct{}
	wake                                          chan struct{}
	done                                          chan struct{}
	closed, closing, opened, established, seenLow bool
	discarding                                    bool
	interrupted                                   bool
	aborting                                      bool
	err                                           error
	send, recv                                    uint32
	incoming                                      [][]byte
	buffer                                        []byte
	inBytes, outBytes                             int
	futureBytes                                   int
	reorder                                       map[uint32]wire.Segment
	pending                                       []*outgoing
	out                                           map[uint32]*outgoing
	peerWindow, cwnd                              int
	slow                                          bool
	wmax, acked                                   int
	reduced                                       time.Time
	srtt, rttvar                                  int64
	ackDue, heartbeat, lastRecv                   time.Time
	idleInterval                                  time.Duration
	clock                                         func() time.Time
	closeRequest                                  *outgoing
	closeSent, closeAttempted, openSent           bool
	openInFlight                                  bool
	drainProgress                                 time.Time
	remoteClose                                   bool
	remoteCompleting                              bool
	closeTarget                                   uint32
	graceDeadline                                 time.Time
	rd, wd                                        time.Time
	handshakeDeadline                             time.Time
}

func newSession(u *underlay, id uint32, peer net.Addr, key mc.Key, user User) *session {
	aead, _ := mc.New(key[:])
	idle := heartbeatDelay()
	now := u.clock()
	ctx, cancel := context.WithCancel(u.ctx)
	return &session{ctx: ctx, cancel: cancel, idleInterval: idle, u: u, id: id, peer: peer, key: key, aead: aead, user: user, changed: make(chan struct{}), nonceRewrite: u.pattern.NonceRewriter(), wake: make(chan struct{}, 1), done: make(chan struct{}), reorder: map[uint32]wire.Segment{}, out: map[uint32]*outgoing{}, peerWindow: 16, cwnd: 16, slow: true, lastRecv: now, heartbeat: now.Add(idle), clock: u.clock}
}
func (s *session) signal() {
	s.signalNoWake()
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
	return waitPayloadChange(ch, nil, d)
}
func waitPayloadChange(ch, budget <-chan struct{}, d time.Time) error {
	if d.IsZero() {
		select {
		case <-ch:
		case <-budget:
		}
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
	case <-budget:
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
			s.releasePermit()
			s.u.r.release(n)
			if s.u.server != nil {
				s.u.server.account(s.user.Name, n, 0)
			}
			s.signal()
			s.mu.Unlock()
			return n, nil
		}
		// Abort retains the readable tail until finalization unless local close
		// or interruption has explicitly relinquished receive ownership.
		if s.closed || s.closing && (!s.aborting || s.discarding) {
			e := s.err
			if !s.closed && s.aborting && s.discarding {
				// Release the reader without changing abort's captured result.
				e = ErrClosed
			}
			if e == nil {
				e = io.EOF
				if !s.closed {
					e = ErrClosed
				}
			}
			s.mu.Unlock()
			return 0, e
		}
		ch, d := s.changed, earlierDeadline(s.rd, s.handshakeDeadline)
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
		e := s.writeError()
		s.mu.Unlock()
		return 0, e
	}
	first := !s.opened
	s.mu.Unlock()
	sent := 0
	defer func() { s.countWrite(sent) }()
	if first && s.u.server == nil {
		n := 0
		if s.u.pattern.Mode == 0 && len(b) <= 1024 {
			n = len(b)
		}
		if e := s.queue(2, 0, b[:n]); e != nil {
			return 0, e
		}
		s.mu.Lock()
		s.opened = true
		s.mu.Unlock()
		sent = n
		if sent == len(b) {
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
			if e := s.queue(typ, byte(frags-j-1), b[sent:sent+n]); e != nil {
				return sent, e
			}
			sent += n
		}
	}
	return sent, nil
}
func (s *session) countWrite(n int) {
	if s.u.server != nil {
		s.u.server.account(s.user.Name, 0, n)
	}
}

// queue allocates a sequence only after accepting the bytes. A Close waking a
// blocked writer must not leave an unsent hole in the receive stream.
func (s *session) queue(typ, fragment byte, b []byte) error {
	for {
		s.mu.Lock()
		if s.closed || s.closing {
			e := s.writeError()
			s.mu.Unlock()
			return e
		}
		wd := earlierDeadline(s.wd, s.handshakeDeadline)
		if !wd.IsZero() && !time.Now().Before(wd) {
			s.mu.Unlock()
			return os.ErrDeadlineExceeded
		}
		charge := 3 * len(b)
		if s.u.udp && (charge > s.u.recvLimit || int64(charge) > s.u.r.maxBytes/4) {
			s.mu.Unlock()
			return ErrCapacity
		}
		budget := s.u.r.payloadChanged()
		if !s.u.udp || len(s.pending) < 1024 && s.outBytes+charge <= s.u.recvLimit && s.u.r.reservePool(charge, &s.u.r.speculativeOut) {
			if !s.u.udp {
				s.mu.Unlock()
				return s.u.sendNew(s, wire.Metadata{Type: typ, ID: s.id, Fragment: fragment}, b)
			}
			m, e := s.next(typ)
			m.Fragment = fragment
			if e != nil {
				if s.u.udp {
					s.u.r.releasePool(charge, &s.u.r.speculativeOut)
				}
				s.mu.Unlock()
				return e
			}
			s.outBytes += charge
			s.pending = append(s.pending, &outgoing{m: m, b: append([]byte(nil), b...)})
			s.signal()
			s.mu.Unlock()
			return nil
		}
		ch, d := s.changed, wd
		s.mu.Unlock()
		if e := waitPayloadChange(ch, budget, d); e != nil {
			return e
		}
	}
}

func (s *session) finalize(e error) {
	s.mu.Lock()
	// A terminal owner captures its result before making a control observable.
	if s.remoteCompleting || s.aborting {
		e = s.err
	}
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	s.err = e
	s.cancel()
	s.u.r.releasePool(s.outBytes, &s.u.r.speculativeOut)
	s.outBytes = 0
	s.pending = nil
	s.out = nil
	s.u.r.promote(s.futureBytes)
	s.futureBytes = 0
	for _, v := range s.reorder {
		s.inBytes -= len(v.Body)
		s.u.r.release(len(v.Body))
	}
	s.reorder = nil
	close(s.done)
	s.signal()
	s.mu.Unlock()
	s.finishAdmission()
	s.u.remove(s)
	s.mu.Lock()
	s.releasePermit()
	s.mu.Unlock()
}
func (s *session) discard() {
	s.mu.Lock()
	s.discardLocked()
	s.mu.Unlock()
}
func (s *session) discardLocked() {
	s.u.r.promote(s.futureBytes)
	s.futureBytes = 0
	s.u.r.release(s.inBytes)
	s.inBytes = 0
	s.buffer = nil
	s.incoming = nil
	s.discarding = true
	for seq, seg := range s.reorder {
		seg.Body = nil
		s.reorder[seq] = seg
	}
	s.releasePermit()
	s.signal()
}

// releasePermit runs under mu; buffered readers and egress workers both own it.
func (s *session) releasePermit() {
	if s.closed && s.inBytes == 0 && !s.proxyActive {
		s.u.r.releaseSession(s)
	}
}
func (s *session) finishAdmission() {
	s.admissionOnce.Do(func() {
		if s.admissionRelease != nil {
			s.admissionRelease()
		}
	})
}
func (s *session) proxyDone() {
	s.finishAdmission()
	s.mu.Lock()
	s.proxyActive = false
	s.releasePermit()
	s.mu.Unlock()
}
func (s *session) writeError() error {
	if s.err != nil {
		return s.err
	}
	return ErrClosed
}

func (s *session) prepareCloseLocked() (wire.Metadata, bool) {
	if s.closeAttempted || (s.u.server == nil && !s.openSent) || s.u.ctx.Err() != nil {
		return wire.Metadata{}, false
	}
	if s.closeRequest == nil {
		v, err := s.next(4)
		if err != nil {
			return wire.Metadata{}, false
		}
		s.closeRequest = &outgoing{m: v}
	}
	s.closeAttempted = true
	return s.closeRequest.m, true
}

// interrupt releases local ownership immediately. A bounded, owned worker sends
// the terminal control after any in-flight frame, preserving sibling framing.
func (s *session) interrupt(err error) {
	s.mu.Lock()
	s.discardLocked()
	if s.closed || s.closing {
		if s.closed && !s.aborting {
			s.err = err
		}
		s.mu.Unlock()
		return
	}
	s.closing = true
	s.interrupted = true
	s.cancel()
	m, notify := s.prepareCloseLocked()
	s.signal()
	s.mu.Unlock()
	s.finalize(err)
	if notify {
		s.notifyClose(m)
	}
}

// notifyClose owns a bounded worker, including when an interrupted OPEN finishes
// after local finalization. The frame lock keeps its CLOSE behind that OPEN.
func (s *session) notifyClose(m wire.Metadata) {
	// stop publishes closed under this lock before shutdown waits on wg.
	s.u.mu.Lock()
	notify := !s.u.closed && s.u.ctx.Err() == nil
	if notify {
		s.u.r.wg.Add(1)
	}
	s.u.mu.Unlock()
	if notify {
		go func() {
			defer s.u.r.wg.Done()
			_ = s.u.send(s, m, nil)
		}()
	}
}

// abort sends at most one close, using the sequence already reserved by Close.
// Underlay teardown cancels the context first, so it never writes a dead stream.
func (s *session) abort(e error) {
	// Claim terminal ownership before waiting for an active scheduling round or
	// the shared frame writer. Interruption and graceful Close must see it even
	// while the terminal frame is still waiting to be written.
	s.mu.Lock()
	if s.closed || s.aborting || s.interrupted || s.remoteCompleting {
		s.mu.Unlock()
		return
	}
	s.aborting, s.closing = true, true
	s.err = e
	s.cancel()
	s.signal()
	s.mu.Unlock()
	s.outputMu.Lock()
	defer s.outputMu.Unlock()
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	m, send := s.prepareCloseLocked()
	s.mu.Unlock()
	if send {
		_ = s.u.send(s, m, nil)
	}
	s.finalize(e)
}

func (s *session) Close() error {
	s.mu.Lock()
	// Explicit application close relinquishes inbound ownership. Remote close
	// alone continues to preserve the readable tail for an open application.
	if s.u.server == nil {
		s.discardLocked()
	}
	if s.closed || s.closing {
		s.mu.Unlock()
		return nil
	}
	s.closing = true
	s.cancel()
	s.drainProgress = s.clock()
	s.signal()
	s.mu.Unlock()
	// Let any already accepted TCP write finish, and wake any queued UDP writer.
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.mu.Lock()
	if s.closed || s.aborting {
		s.mu.Unlock()
		return nil
	}
	m, e := s.next(4)
	if e == nil {
		s.closeRequest = &outgoing{m: m}
	}
	// A peer may acknowledge OPEN and retire it from out before WriteTo returns.
	// Retain the graceful terminal request until that in-flight send resolves.
	unopened := s.u.server == nil && !s.openSent && !s.openInFlight && (!s.u.udp || len(s.pending) == 0 && len(s.out) == 0)
	s.signal()
	s.mu.Unlock()
	if e != nil || unopened {
		s.finalize(e)
		return nil
	}
	if !s.u.udp {
		s.outputMu.Lock()
		s.mu.Lock()
		send := !s.closed && !s.aborting
		s.mu.Unlock()
		if send {
			e = s.u.send(s, m, nil)
			s.finalize(e)
		}
		s.outputMu.Unlock()
	}
	return nil
}

// moveContiguous is called with mu held. Delivery backpressure is never a gap.
func (s *session) moveContiguous(now time.Time) {
	before := s.recv
	for len(s.incoming) < 4096 {
		v, ok := s.reorder[s.recv]
		if !ok {
			break
		}
		delete(s.reorder, s.recv)
		s.futureBytes -= len(v.Body)
		s.u.r.promote(len(v.Body))
		s.recv++
		if len(v.Body) > 0 {
			s.incoming = append(s.incoming, v.Body)
		}
	}
	if s.remoteClose && s.recv > before {
		s.graceDeadline = now.Add(s.gapGrace())
	}
}
func (s *session) gapGrace() time.Duration {
	if s.srtt == 0 {
		return 500 * time.Millisecond
	}
	return max(100*time.Millisecond, min(time.Second, 2*s.rto(1)))
}
func (s *session) closeReply() error {
	s.mu.Lock()
	m, e := s.next(5)
	s.mu.Unlock()
	if e == nil {
		e = s.u.send(s, m, nil)
	}
	return e
}

// claimRemote runs under mu. Readiness, result and response sequence are one
// transition, shared by receive and output; neither may send before claiming.
func (s *session) claimRemote(e error) (wire.Metadata, bool) {
	if s.closed || s.aborting || s.remoteCompleting {
		return wire.Metadata{}, false
	}
	s.remoteCompleting = true
	s.err = e
	m, _ := s.next(5)
	return m, true
}
func (s *session) finishRemote(m wire.Metadata, claimed bool) {
	if !claimed {
		return
	}
	if m.Type == 5 {
		_ = s.u.send(s, m, nil)
	}
	s.finalize(nil)
}

func (s *session) receive(seg wire.Segment) error {
	return s.receiveContext(s.u.ctx, seg)
}

func (s *session) receiveContext(ctx context.Context, seg wire.Segment) error {
	m := seg.Meta
	clientType := wire.ClientType(m.Type)
	if (s.u.server == nil && clientType && m.Type != 4 && m.Type != 5) || (s.u.server != nil && !clientType) {
		s.abort(wire.ErrProtocol)
		return wire.ErrProtocol
	}
	s.mu.Lock()
	if s.closed || s.aborting || s.remoteCompleting {
		closed := s.closed
		s.mu.Unlock()
		if closed && s.u.udp && m.Type == 4 {
			_ = s.closeReply()
		}
		return nil
	}
	now := s.clock()
	s.lastRecv = now
	if m.Type >= 10 {
		s.seenLow = true
	}
	if m.Type == 5 {
		valid := !s.u.udp || s.closeSent
		// A response acknowledges our close; it cannot erase a remote tail gap.
		pendingGap := valid && s.remoteClose && s.recv < s.closeTarget
		if pendingGap && s.closeRequest != nil {
			delete(s.out, s.closeRequest.m.Seq)
			s.signal()
		}
		s.mu.Unlock()
		if valid && !pendingGap {
			s.finalize(nil)
		}
		return nil
	}
	if m.Type == 4 {
		if !s.u.udp || m.Status == 1 {
			var e error
			if m.Status == 1 {
				e = ErrCapacity
			}
			reply, claimed := s.claimRemote(e)
			s.mu.Unlock()
			s.finishRemote(reply, claimed)
			return nil
		}
		target := max(s.closeTarget, m.Seq)
		for k := range s.reorder {
			if k < math.MaxUint32 {
				target = max(target, k+1)
			} else {
				target = math.MaxUint32
			}
		}
		if !s.remoteClose {
			s.graceDeadline = now.Add(s.gapGrace())
		}
		s.remoteClose, s.closeTarget = true, target
		s.moveContiguous(now)
		ready := s.recv >= s.closeTarget
		var reply wire.Metadata
		var claimed bool
		if ready {
			reply, claimed = s.claimRemote(nil)
		}
		s.signal()
		s.mu.Unlock()
		if ready {
			s.finishRemote(reply, claimed)
		}
		return nil
	}
	if s.discarding {
		seg.Body = nil
	}
	oldWindow := s.peerWindow
	if s.u.udp && m.Type >= 6 {
		s.acknowledge(m.Ack, m.Type == 8 || m.Type == 9)
		s.peerWindow = int(m.Window)
		if s.closing && oldWindow == 0 && s.peerWindow > 0 {
			s.drainProgress = now
		}
	}
	if m.Type == 8 || m.Type == 9 {
		s.signal()
		s.mu.Unlock()
		return nil
	}
	if !s.u.udp {
		if m.Seq != s.recv {
			s.mu.Unlock()
			s.abort(wire.ErrProtocol)
			return wire.ErrProtocol
		}
		if len(seg.Body) > s.u.recvLimit || int64(len(seg.Body)) > s.u.r.maxBytes {
			s.mu.Unlock()
			return ErrCapacity
		}
		s.recv++
		for {
			if s.closed || s.aborting || s.remoteCompleting {
				s.mu.Unlock()
				// Terminal ownership stopped admission under receive backpressure.
				// Its frame is consumed; siblings remain usable.
				return nil
			}
			if err := ctx.Err(); err != nil {
				s.mu.Unlock()
				return err
			}
			budget := s.u.r.payloadChanged()
			if s.discarding {
				seg.Body = nil
			}
			if len(s.incoming) < 4096 && s.inBytes+len(seg.Body) <= s.u.recvLimit && s.u.r.reserve(len(seg.Body)) {
				break
			}
			ch := s.changed
			s.mu.Unlock()
			select {
			case <-ch:
			case <-budget:
			case <-ctx.Done():
				return ctx.Err()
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
			s.ackDue = now.Add(time.Millisecond)
		}
		s.signal()
		s.mu.Unlock()
		return nil
	}
	if _, ok := s.reorder[m.Seq]; ok {
		if s.ackDue.IsZero() {
			s.ackDue = now.Add(time.Millisecond)
		}
		s.signal()
		s.mu.Unlock()
		return nil
	}
	// Future fragments use only half the receive capacity, regardless of the
	// local MTU: a peer may send larger fragments. Keep a queue slot for recv.
	slots := 4096
	future := m.Seq > s.recv
	if future {
		slots--
	}
	if uint64(m.Seq)-uint64(s.recv) >= 4096 || len(s.reorder)+len(s.incoming) >= slots || s.inBytes+len(seg.Body) > s.u.recvLimit || future && s.futureBytes+len(seg.Body) > s.u.recvLimit/2 {
		s.mu.Unlock()
		if m.Type == 2 {
			return ErrCapacity
		}
		return nil
	}
	reserved := false
	if future {
		reserved = s.u.r.reservePool(len(seg.Body), &s.u.r.speculativeIn)
	} else {
		reserved = s.u.r.reserve(len(seg.Body))
	}
	if !reserved {
		s.mu.Unlock()
		if m.Type == 2 {
			return ErrCapacity
		}
		return nil
	}
	// Contiguous input uses the delivery reserve immediately; future input is
	// promoted when the gap closes.
	if !future { // reserve() already charged it as contiguous.
		if len(seg.Body) > 0 {
			s.incoming = append(s.incoming, seg.Body)
		}
		s.recv++
		if s.remoteClose {
			s.graceDeadline = now.Add(s.gapGrace())
		}
	} else {
		s.reorder[m.Seq] = seg
		s.futureBytes += len(seg.Body)
	}
	s.inBytes += len(seg.Body)
	if s.remoteClose && m.Seq < math.MaxUint32 {
		s.closeTarget = max(s.closeTarget, m.Seq+1)
	}
	s.moveContiguous(now)
	ready := s.remoteClose && s.recv >= s.closeTarget
	var reply wire.Metadata
	var claimed bool
	if ready {
		reply, claimed = s.claimRemote(nil)
	}
	if s.ackDue.IsZero() {
		s.ackDue = now.Add(time.Millisecond)
	}
	s.signal()
	s.mu.Unlock()
	if ready {
		s.finishRemote(reply, claimed)
	}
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
		if o.m.Type == 4 {
			continue
		}
		if k < bound {
			if o.attempts == 1 {
				s.sample(s.clock().Sub(o.last))
			}
			if s.closing {
				s.drainProgress = s.clock()
			}
			delete(s.out, k)
			charge := 3 * len(o.b)
			s.outBytes -= charge
			s.u.r.releasePool(charge, &s.u.r.speculativeOut)
			if s.slow {
				s.cwnd = min(4096, s.cwnd+1)
			} else {
				s.acked++
				t := s.clock().Sub(s.reduced).Seconds()
				k0 := math.Cbrt(float64(s.wmax) * 0.3 / 0.4)
				s.cwnd = max(16, min(4096, int(math.Floor(0.4*math.Pow(t-k0, 3)+float64(s.wmax)))+s.acked/16))
			}
		} else if k == bound && standalone && o.attempts == 1 {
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
		base = time.Duration(s.srtt+max(4*s.rttvar, 10000)+1000) * time.Microsecond
	}
	return min(5*time.Second, time.Duration(float64(base)*math.Pow(1.5, float64(k-1))))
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
func (s *session) signalNoWake() { close(s.changed); s.changed = make(chan struct{}) }
func minTime(a, b time.Time) time.Time {
	if a.IsZero() || b.Before(a) {
		return b
	}
	return a
}
func earlierDeadline(a, b time.Time) time.Time {
	if b.IsZero() {
		return a
	}
	return minTime(a, b)
}
func heartbeatDelay() time.Duration {
	v, e := trafficpattern.Uniform(2001)
	if e != nil {
		return 5 * time.Second
	}
	return 5*time.Second + time.Duration(v-1000)*time.Millisecond
}

// output owns one scheduling round. All deadlines use elapsed time from the
// injected monotonic clock; wire timestamps are refreshed by the underlay.
func (s *session) output() (time.Time, error) {
	s.outputMu.Lock()
	defer s.outputMu.Unlock()
	s.mu.Lock()
	now := s.clock()
	next := s.lastRecv.Add(60 * time.Second)
	if s.closed || s.aborting || s.remoteCompleting {
		s.mu.Unlock()
		return next, nil
	}
	if !now.Before(next) {
		s.mu.Unlock()
		return next, context.DeadlineExceeded
	}
	s.moveContiguous(now)
	if s.remoteClose {
		ready := s.recv >= s.closeTarget
		// A queued contiguous segment needs delivery space, not a loss timeout.
		blocked := len(s.incoming) >= 4096
		expired := !now.Before(s.graceDeadline) && !blocked
		if ready || expired {
			var e error
			if !ready {
				e = io.ErrUnexpectedEOF
			}
			reply, claimed := s.claimRemote(e)
			s.mu.Unlock()
			s.finishRemote(reply, claimed)
			return next, nil
		}
		if !blocked {
			next = minTime(next, s.graceDeadline)
		}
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
		if o.m.Type != 4 && o.attempts >= 20 {
			s.mu.Unlock()
			return next, fmt.Errorf("UDP transmit retries exhausted after %d sends: %w", o.attempts, context.DeadlineExceeded)
		}
		due := !now.Before(deadline)
		fast := o.dups >= 3 && o.attempts == 1 && o.m.Type != 4
		if due || fast {
			if o.m.Type == 4 && o.attempts >= 3 {
				delete(s.out, k)
				if s.remoteClose && s.recv < s.closeTarget {
					continue
				}
				s.mu.Unlock()
				s.finalize(nil)
				return next, nil
			}
			if o.m.Type != 4 && s.closing && o.attempts >= 3 && now.Sub(s.drainProgress) >= 3*time.Second {
				s.mu.Unlock()
				return next, context.DeadlineExceeded
			}
			o.attempts++
			o.last, o.dups = now, 0
			frames = append(frames, o)
			timerLoss = timerLoss || due
			fastLoss = fastLoss || fast
			deadline = now.Add(s.rto(o.attempts))
		}
		next = minTime(next, deadline)
	}
	if timerLoss {
		s.cwnd, s.slow = 16, true
	} else if fastLoss {
		s.wmax = s.cwnd
		s.cwnd = max(16, int(float64(s.cwnd)*0.7))
		s.slow, s.acked, s.reduced = false, 0, now
	}
	window := max(0, min(s.cwnd-len(s.out), s.peerWindow))
	for len(s.pending) > 0 && len(s.out) < 4095 {
		o := s.pending[0]
		if s.u.server == nil && !s.established && o.m.Type != 2 {
			break
		}
		if len(frames) >= window {
			break
		}
		s.pending[0] = nil
		s.pending = s.pending[1:]
		o.attempts, o.last = 1, now
		s.out[o.m.Seq] = o
		frames = append(frames, o)
		next = minTime(next, now.Add(s.rto(1)))
	}
	if s.closing && s.closeRequest != nil && s.closeRequest.attempts == 0 && len(s.pending) == 0 && len(s.out) == 0 && (s.established || s.u.server != nil) {
		o := s.closeRequest
		o.attempts, o.last = 1, now
		s.out[o.m.Seq] = o
		frames = append(frames, o)
		next = minTime(next, now.Add(s.rto(1)))
	}
	if s.closing && len(s.out) == 0 && len(s.pending) > 0 && s.peerWindow == 0 {
		deadline := s.drainProgress.Add(3 * time.Second)
		if !now.Before(deadline) {
			s.mu.Unlock()
			return next, context.DeadlineExceeded
		}
		next = minTime(next, deadline)
	}
	active := s.established || s.u.server != nil
	ack := active && (!s.ackDue.IsZero() && !now.Before(s.ackDue) || !now.Before(s.heartbeat))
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
		// Redraw jitter only for standalone ACKs, retaining it for data sends.
		s.idleInterval = heartbeatDelay()
	}
	if len(frames) > 0 {
		s.heartbeat = now.Add(s.idleInterval)
	}
	if active {
		next = minTime(next, s.heartbeat)
		if !s.ackDue.IsZero() {
			next = minTime(next, s.ackDue)
		}
	}
	s.signalNoWake()
	s.mu.Unlock()
	for _, o := range frames {
		if e := s.u.send(s, o.m, o.b); e != nil {
			return next, e
		}
	}
	// Encoding and serialized socket writes may take measurable time. Rebuild
	// deadlines from each actual send, never from an obsolete batch timestamp.
	s.mu.Lock()
	next = s.nextOutputDeadline()
	s.mu.Unlock()
	return next, nil
}

func waitSessions(ctx context.Context, sessions []*session) {
	for _, s := range sessions {
		select {
		case <-s.done:
		case <-ctx.Done():
			return
		}
	}
}

// UDP close is also prepublished before WriteTo to accept a racing response.
func (s *session) controlSent(typ byte) {
	if typ != 2 && typ != 4 {
		return
	}
	s.mu.Lock()
	var m wire.Metadata
	notify := false
	if typ == 2 {
		s.openInFlight = false
		s.openSent = true
		if s.interrupted && !s.closeAttempted && s.u.ctx.Err() == nil {
			var err error
			m, err = s.next(4)
			notify = err == nil
			s.closeAttempted = true
		}
	} else {
		s.closeSent = true
	}
	s.mu.Unlock()
	if notify {
		s.notifyClose(m)
	}
}

// nextOutputDeadline runs under mu after actual serialized sends.
func (s *session) nextOutputDeadline() time.Time {
	next := s.lastRecv.Add(60 * time.Second)
	for _, o := range s.out {
		next = minTime(next, o.last.Add(s.rto(o.attempts)))
	}
	if s.established || s.u.server != nil {
		next = minTime(next, s.heartbeat)
		if !s.ackDue.IsZero() {
			next = minTime(next, s.ackDue)
		}
	}
	if s.remoteClose && len(s.incoming) < 4096 {
		next = minTime(next, s.graceDeadline)
	}
	if s.closing && len(s.out) == 0 && len(s.pending) > 0 && s.peerWindow == 0 {
		next = minTime(next, s.drainProgress.Add(3*time.Second))
	}
	return next
}
