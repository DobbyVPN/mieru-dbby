package mierudbby

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	mc "github.com/DobbyVPN/mieru-dbby/cipher"
	"github.com/DobbyVPN/mieru-dbby/internal/wire"
)

// Deterministic session-level faults identify actual authenticated wire records.
// Time advances directly to the next event; no wall-clock retry wait is needed.
func TestDeltaCloseLossRecovery(t *testing.T) {
	for _, fault := range []string{"final-data", "final-ACK", "close-request", "close-response", "simultaneous"} {
		t.Run(fault, func(t *testing.T) {
			a, now, pa := unitUDP(t)
			b, _, pb := unitUDP(t)
			b.clock = a.clock
			b.u.clock = a.clock
			b.lastRecv = *now
			b.heartbeat = now.Add(5 * time.Second)
			b.u.server = &Server{usage: map[string]*usage{"": {}}}
			body := bytes.Repeat([]byte("0123456789abcdef"), 4096)
			if n, e := a.Write(body); n != len(body) || e != nil {
				t.Fatal(n, e)
			}
			last := a.pending[len(a.pending)-1].m.Seq
			a.Close()
			matched := false
			ia, ib := 0, 0
			nextA, nextB := *now, *now
			budget := now.Add(30 * time.Second)
			var sibling *session
			// An admitted sibling remains registered throughout the close exchange.
			sibling = newSession(a.u, 2, a.peer, a.key, a.user)
			sibling.clock = a.clock
			sibling.established = true
			sibling.opened = true
			sibling.openSent = true
			a.u.r.admit()
			a.u.r.track(sibling)
			a.u.sessions[a.u.sid(2, a.peer)] = sibling
			defer func() { sibling.finalize(nil); sibling.discard() }()
			for (!a.closed || !b.closed) && now.Before(budget) {
				nextA = outputOK(t, a)
				nextB = outputOK(t, b)
				hadPackets := ia < len(pa.packets) || ib < len(pb.packets)
				*now = now.Add(time.Millisecond)
				for ia < len(pa.packets) {
					v := pa.packets[ia]
					ia++
					m := v.segment.Meta
					if !matched && (fault == "final-data" && m.Type == 6 && m.Seq == last || fault == "close-request" && m.Type == 4) {
						matched = true
						continue
					}
					if b.closed {
						if e := b.u.dispatch(v.segment, b.peer, b.key, b.user); e != nil {
							t.Fatal(e)
						}
					} else if e := b.receive(v.segment); e != nil {
						t.Fatal(e)
					}
				}
				if fault == "simultaneous" && b.recv == last+1 && !b.closing && !b.closed {
					b.Close()
					matched = true
				}
				for ib < len(pb.packets) {
					v := pb.packets[ib]
					ib++
					m := v.segment.Meta
					if !matched && (fault == "final-ACK" && m.Type == 9 && m.Ack == last+1 || fault == "close-response" && m.Type == 5) {
						matched = true
						continue
					}
					if e := a.receive(v.segment); e != nil {
						t.Fatal(e)
					}
				}
				if !hadPackets {
					next := minTime(nextA, nextB)
					if next.After(*now) {
						*now = next
					}
				}
			}
			if !matched {
				t.Fatal("fault UNEXERCISED")
			}
			if !a.closed || !b.closed {
				t.Fatal("close did not terminate within event budget")
			}
			got, e := io.ReadAll(b)
			if e != nil || !bytes.Equal(got, body) {
				t.Fatalf("got %d of %d bytes: %v", len(got), len(body), e)
			}
			if sibling.closed {
				t.Fatal("sibling was terminated")
			}
			sibling.queue(6, 0, []byte("live"))
			outputOK(t, sibling)
			if pa.packets[len(pa.packets)-1].segment.Meta.ID != 2 {
				t.Fatal("sibling could not send")
			}
			if countType(pa, 4) > 3 {
				t.Fatal("close attempt cap")
			}
			t.Logf("observed %s; exact %d bytes and normal EOF", fault, len(got))
		})
	}
}

type lossEvidence struct {
	mu               sync.Mutex
	used             map[[56]byte]bool
	reuse            bool
	packets, dropped [2]int
	records          [2][]wire.Metadata
}
type lossPacketConn struct {
	net.PacketConn
	evidence  *lossEvidence
	direction int
}

func (p *lossPacketConn) WriteTo(b []byte, a net.Addr) (int, error) {
	h, _ := mc.Credential("alice", "test-only", "")
	var seg wire.Segment
	var key mc.Key
	var e error
	for _, offset := range []int64{0, -120, 120} {
		key = mc.Derive(h, mc.Slot(time.Now())+offset)
		aead, _ := mc.New(key[:])
		seg, e = wire.OpenDatagram(aead, b, false)
		if e == nil {
			break
		}
	}
	if e != nil {
		return 0, fmt.Errorf("fault harness cannot authenticate record: %w", e)
	}
	var n mc.Nonce
	copy(n[:], b[:24])
	nonces := []mc.Nonce{n}
	if len(seg.Body) > 0 {
		nonces = append(nonces, mc.Inc(n))
	}
	v := p.evidence
	v.mu.Lock()
	for _, nonce := range nonces {
		var id [56]byte
		copy(id[:32], key[:])
		copy(id[32:], nonce[:])
		if v.used[id] {
			v.reuse = true
		}
		v.used[id] = true
	}
	v.records[p.direction] = append(v.records[p.direction], seg.Meta)
	v.packets[p.direction]++
	// Exactly one drop per block of 20. A fixed hash selects each block's
	// position independently of retry batch sizes. Linear periodic/rotating
	// schedules can repeatedly erase one sequence for the entire retry budget.
	index := v.packets[p.direction] - 1
	blockHash := sha256.Sum256([]byte(fmt.Sprintf("loss:%d:%d", p.direction, index/20)))
	drop := index%20 == int(binary.BigEndian.Uint64(blockHash[:8])%20)
	if drop {
		v.dropped[p.direction]++
	}
	v.mu.Unlock()
	if drop {
		return len(b), nil
	}
	return p.PacketConn.WriteTo(b, a)
}

func TestDeltaLive512KiBUnderFivePercentLoss(t *testing.T) {
	for _, direction := range []string{"upload", "download"} {
		t.Run(direction, func(t *testing.T) {
			body := make([]byte, 524288)
			for i := range body {
				body[i] = byte(i*31 + 17)
			}
			dst, e := net.Listen("tcp", "127.0.0.1:0")
			if e != nil {
				t.Fatal(e)
			}
			defer dst.Close()
			destination := make(chan struct {
				body []byte
				err  error
			}, 1)
			go func() {
				c, e := dst.Accept()
				if e != nil {
					destination <- struct {
						body []byte
						err  error
					}{nil, e}
					return
				}
				defer c.Close()
				c.SetDeadline(time.Now().Add(20 * time.Second))
				if direction == "download" {
					_, e = c.Write(body)
					destination <- struct {
						body []byte
						err  error
					}{nil, e}
				} else {
					b, e := io.ReadAll(c)
					destination <- struct {
						body []byte
						err  error
					}{b, e}
				}
			}()
			ev := &lossEvidence{used: map[[56]byte]bool{}}
			pattern := &TrafficPattern{Seed: ptr(int32(0)), Padding: &Padding{MaxMiddlePaddingLen: ptr(0), MaxEndPaddingLen: ptr(0)}}
			s, e := NewServer(ServerConfig{ListenAddress: "127.0.0.1", Ports: []PortSpec{{Port: 8964, Network: "udp"}}, Users: []User{{Name: "alice", Password: "test-only", AllowLoopbackIP: true}}, TrafficPattern: pattern, Limits: Limits{ReplayCapacity: ptr(128)}, Transport: Transport{PacketListen: func(ctx context.Context, n, a string) (net.PacketConn, error) {
				pc, e := (&net.ListenConfig{}).ListenPacket(ctx, n, "127.0.0.1:0")
				if e != nil {
					return nil, e
				}
				return &lossPacketConn{pc, ev, 1}, nil
			}}})
			if e != nil {
				t.Fatal(e)
			}
			defer s.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
			defer cancel()
			served := make(chan error, 1)
			go func() { served <- s.Serve(ctx) }()
			if e = s.WaitReady(ctx); e != nil {
				t.Fatal(e)
			}
			host, port, _ := net.SplitHostPort(s.Listeners()[0].Address)
			p, _ := strconv.Atoi(port)
			c, e := NewClient(ClientConfig{Username: "alice", Password: "test-only", Servers: []Endpoint{{Host: host, Ports: []PortSpec{{Port: p, Network: "udp"}}}}, TrafficPattern: pattern, Limits: Limits{ReplayCapacity: ptr(128)}, Transport: Transport{PacketDialer: func(ctx context.Context, n, a string) (net.PacketConn, error) {
				conn, e := (&net.Dialer{}).DialContext(ctx, n, a)
				if e != nil {
					return nil, e
				}
				return &lossPacketConn{&connectedPacket{conn}, ev, 0}, nil
			}}})
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			conn, e := c.Dial(ctx, "tcp", dst.Addr().String())
			if e != nil {
				t.Fatal(e)
			}
			conn.SetDeadline(time.Now().Add(20 * time.Second))
			clientSession := conn.(*proxyConn).session
			var serverSession *session
			s.mu.Lock()
			for u := range s.underlays {
				u.mu.Lock()
				for _, v := range u.sessions {
					serverSession = v
				}
				u.mu.Unlock()
			}
			s.mu.Unlock()
			diagnose := func() {
				for _, ss := range []*session{clientSession, serverSession} {
					ss.mu.Lock()
					t.Logf("session: server=%v closed=%v closing=%v err=%v send=%d recv=%d out=%d pending=%d target=%d srtt=%d progress=%s", ss.u.server != nil, ss.closed, ss.closing, ss.err, ss.send, ss.recv, len(ss.out), len(ss.pending), ss.closeTarget, ss.srtt, time.Since(ss.drainProgress))
					ss.mu.Unlock()
				}
				ev.mu.Lock()
				defer ev.mu.Unlock()
				for dir, records := range ev.records {
					counts := map[uint32]int{}
					var final wire.Metadata
					for _, m := range records {
						if m.Type == 6 || m.Type == 7 {
							counts[m.Seq]++
						}
						final = m
					}
					retries := map[uint32]int{}
					for seq, n := range counts {
						if n >= 3 {
							retries[seq] = n
						}
					}
					t.Logf("wire dir=%d packets=%d drops=%d last=%+v repeated=%v", dir, ev.packets[dir], ev.dropped[dir], final, retries)
				}
			}
			var got []byte
			if direction == "upload" {
				if n, e := conn.Write(body); n != len(body) || e != nil {
					t.Fatal(n, e)
				}
				conn.Close()
			} else {
				got, e = io.ReadAll(conn)
				if e != nil {
					diagnose()
					t.Fatalf("read %d bytes: %v", len(got), e)
				}
				conn.Close()
			}
			select {
			case result := <-destination:
				if result.err != nil {
					t.Fatal(result.err)
				}
				if direction == "upload" {
					got = result.body
				}
			case <-ctx.Done():
				t.Fatal("destination completion", ctx.Err())
			}
			if len(got) != 524288 || sha256.Sum256(got) != sha256.Sum256(body) {
				diagnose()
				t.Fatalf("truncated/damaged %s: %d / 524288", direction, len(got))
			}
			ev.mu.Lock()
			packets, dropped, reuse := ev.packets, ev.dropped, ev.reuse
			ev.mu.Unlock()
			if dropped[0] == 0 || dropped[1] == 0 {
				t.Fatalf("5%% loss UNEXERCISED: packets=%v dropped=%v", packets, dropped)
			}
			if reuse {
				t.Fatal("nonce reuse observed")
			}
			t.Logf("%s: 524288 bytes, exact digest, no truncation, no nonce reuse; per-direction packets=%v drops=%v (one hash-selected drop per 20)", direction, packets, dropped)
			c.Close()
			s.Close()
			<-served
		})
	}
}

func TestDeltaAuthenticatedRemovedSessionClose(t *testing.T) {
	_, address := startServer(t, "udp", 0, false)
	peer, e := net.ResolveUDPAddr("udp", address)
	if e != nil {
		t.Fatal(e)
	}
	pc, e := net.ListenPacket("udp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer pc.Close()
	h, _ := mc.Credential("alice", "test-only", "")
	key := mc.Derive(h, mc.Slot(time.Now()))
	aead, _ := mc.New(key[:])
	n, _ := mc.Fresh("alice", nil)
	packet, e := wire.Datagram(aead, n, wire.Metadata{Type: 4, ID: 0x1234, Seq: 77, Timestamp: uint32(time.Now().Unix() / 60)}, nil, nil, nil, false, 0)
	if e != nil {
		t.Fatal(e)
	}
	pc.SetDeadline(time.Now().Add(time.Second))
	pc.WriteTo(packet, peer)
	buf := make([]byte, 1501)
	nread, _, e := pc.ReadFrom(buf)
	if e != nil {
		t.Fatal(e)
	}
	seg, e := wire.OpenDatagram(aead, buf[:nread], false)
	if e != nil || seg.Meta.Type != 5 || seg.Meta.ID != 0x1234 || seg.Meta.Seq != 0 || seg.Meta.Status != 0 || len(seg.Body) != 0 {
		t.Fatal(seg.Meta, e)
	}
	packet[30] ^= 1
	pc.WriteTo(packet, peer)
	pc.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if _, _, e = pc.ReadFrom(buf); e == nil {
		t.Fatal("response to unauthenticated noise")
	}
}
