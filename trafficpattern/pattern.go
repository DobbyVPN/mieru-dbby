// Package trafficpattern derives and applies per-direction traffic shaping.
package trafficpattern

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"github.com/DobbyVPN/mieru-dbby/internal/codec"
	"github.com/DobbyVPN/mieru-dbby/model"
	"io"
	"math"
	"math/big"
	"math/bits"
	"os"
)

type Pattern struct {
	Seed                                                    int32
	Fragment                                                bool
	Sleep, NonceType, NonceMin, NonceMax, Middle, End, Mode int
	AllUDP                                                  bool
	Rotation                                                byte
	Prefixes                                                [][]byte
	Polarity                                                byte
	host                                                    string
}

func FI(n int, hint string) int {
	if n <= 0 {
		return 0
	}
	h := sha256.Sum256([]byte(hint))
	h[0] &= 0x7f
	return int(binary.BigEndian.Uint32(h[:4])) % n
}
func Generate(t *model.TrafficPattern) (Pattern, error) {
	host, _ := os.Hostname()
	return generate(t, host)
}
func generate(t *model.TrafficPattern, host string) (Pattern, error) {
	if t == nil {
		t = &model.TrafficPattern{}
	}
	p := Pattern{host: host}
	p.Seed = int32(FI(2147483647, host+" 3.40.0"))
	if t.Seed != nil {
		p.Seed = *t.Seed
	}
	f := func(n int, s string) int { return FI(n, fmt.Sprintf("%d:%s", p.Seed, s)) }
	unlock := t.UnlockAll != nil && *t.UnlockAll
	check := func(v *int, a, b int, name string) error {
		if v != nil && (*v < a || *v > b) {
			return model.Invalid("trafficPattern."+name, "out of range")
		}
		return nil
	}
	p.NonceType = f(2, "nonce.type") + 1
	p.AllUDP = f(2, "nonce.applyToAllUDPPacket") == 1
	p.NonceMin = f(7, "nonce.minLen") + 6
	p.Middle = max(0, f(256, "padding.maxMiddlePaddingLen")-128)
	p.End = 255
	if unlock {
		p.Fragment = f(2, "tcpFragment.enable") == 1
		p.Sleep = f(100, "tcpFragment.maxSleepMs") + 1
		p.NonceType = f(3, "nonce.type")
		p.NonceMin = f(13, "nonce.minLen")
		p.End = f(256, "padding.maxEndPaddingLen")
		p.Mode = f(5, "lowEntropy.mode")
	}
	k := f(31, "lowEntropy.maskRotation")
	p.Rotation = byte(k)
	if k > 15 {
		p.Rotation = byte((k - 15) * 16)
	}
	if v := t.TCPFragment; v != nil {
		if e := check(v.MaxSleepMs, 0, 100, "tcpFragment.maxSleepMs"); e != nil {
			return p, e
		}
		if v.Enable != nil {
			p.Fragment = *v.Enable
		}
		if v.MaxSleepMs != nil {
			p.Sleep = *v.MaxSleepMs
		}
	}
	if v := t.Nonce; v != nil {
		for _, x := range []struct {
			p    *int
			a, b int
			n    string
		}{{v.Type, 0, 3, "nonce.type"}, {v.MinLen, 0, 12, "nonce.minLen"}, {v.MaxLen, 0, 12, "nonce.maxLen"}} {
			if e := check(x.p, x.a, x.b, x.n); e != nil {
				return p, e
			}
		}
		if v.MinLen != nil && v.MaxLen != nil && *v.MinLen > *v.MaxLen {
			return p, model.Invalid("nonce.minLen", "exceeds explicit maximum")
		}
		if v.Type != nil {
			p.NonceType = *v.Type
		}
		if v.ApplyToAllUDPPacket != nil {
			p.AllUDP = *v.ApplyToAllUDPPacket
		}
		if v.MinLen != nil {
			p.NonceMin = *v.MinLen
		}
		if len(v.CustomHexStrings) > 1024 {
			return p, model.Invalid("nonce.customHexStrings", "too many prefixes")
		}
		for _, s := range v.CustomHexStrings {
			b, e := hex.DecodeString(s)
			if e != nil || len(b) > 12 {
				return p, model.Invalid("nonce.customHexStrings", "invalid hex prefix")
			}
			p.Prefixes = append(p.Prefixes, b)
		}
	}
	p.NonceMax = p.NonceMin + f(13-p.NonceMin, "nonce.maxLen")
	if t.Nonce != nil && t.Nonce.MaxLen != nil {
		p.NonceMax = *t.Nonce.MaxLen
	}
	if v := t.Padding; v != nil {
		if e := check(v.MaxMiddlePaddingLen, 0, 255, "padding.maxMiddlePaddingLen"); e != nil {
			return p, e
		}
		if e := check(v.MaxEndPaddingLen, 0, 255, "padding.maxEndPaddingLen"); e != nil {
			return p, e
		}
		if v.MaxMiddlePaddingLen != nil {
			p.Middle = *v.MaxMiddlePaddingLen
		}
		if v.MaxEndPaddingLen != nil {
			p.End = *v.MaxEndPaddingLen
		}
	}
	if v := t.LowEntropy; v != nil {
		if e := check(v.Mode, 0, 4, "lowEntropy.mode"); e != nil {
			return p, e
		}
		if v.MaskRotation != nil {
			if *v.MaskRotation < 0 || *v.MaskRotation > 240 || !codec.ValidRotation(byte(*v.MaskRotation)) {
				return p, model.Invalid("lowEntropy.maskRotation", "invalid rotation")
			}
			p.Rotation = byte(*v.MaskRotation)
		}
		if v.Mode != nil {
			p.Mode = *v.Mode
		}
	}
	p.Polarity = byte(FI(2, host+" 3.40.0"))
	return p, nil
}
func Uniform(n int) (int, error) {
	if n <= 0 {
		return 0, nil
	}
	v, e := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if e != nil {
		return 0, e
	}
	return int(v.Int64()), nil
}
func R(n int) (int, error) {
	if n <= 0 {
		return 0, nil
	}
	k, e := Uniform(n + 1)
	if e != nil {
		return 0, e
	}
	var b [8]byte
	if _, e = io.ReadFull(rand.Reader, b[:]); e != nil {
		return 0, e
	}
	u := float64(binary.BigEndian.Uint64(b[:])>>11) / (1 << 53)
	return int(float64(k) * math.Pow(u, 1.5)), nil
}
func printable(b []byte, r io.Reader) error {
	for i, v := range b {
		if v >= 0x20 && v <= 0x7e {
			continue
		}
		if v&0x80 != 0 && v&0x7f >= 0x20 && v&0x7f <= 0x7e {
			b[i] = v & 0x7f
			continue
		}
		for {
			var s [2]byte
			if _, e := io.ReadFull(r, s[:]); e != nil {
				return e
			}
			x := binary.BigEndian.Uint16(s[:])
			if x < 65455 {
				b[i] = 0x20 + byte(x%95)
				break
			}
		}
	}
	return nil
}
func (p Pattern) Rewrite(n []byte) error { return p.rewrite(n, rand.Reader) }
func (p Pattern) rewrite(n []byte, r io.Reader) error {
	if len(n) < 24 {
		return io.ErrShortBuffer
	}
	if p.NonceType == 3 {
		if len(p.Prefixes) == 0 {
			return nil
		}
		i, e := Uniform(len(p.Prefixes))
		if e != nil {
			return e
		}
		copy(n, p.Prefixes[i])
		return nil
	}
	lo, hi := min(p.NonceMin, p.NonceMax), min(24, p.NonceMax)
	v, e := Uniform(hi - lo + 1)
	if e != nil {
		return e
	}
	b := n[:lo+v]
	switch p.NonceType {
	case 1:
		return printable(b, r)
	case 2:
		const a = "WKYu29q87rl6ifoVgGGyiAN7JwYx8sgTSAebhHsySEeTfZKzWDOzhX6D1xneQlx0"
		for i := range b {
			b[i] = a[b[i]&63]
		}
	}
	return nil
}
func RandomMask(mode int) (uint32, error) {
	ones := 12 + 4*mode
	if mode < 1 || mode > 4 {
		return 0, codec.ErrInvalid
	}
	var h uint32
	for i := 0; i < 32; i++ {
		v, e := Uniform(32 - i)
		if e != nil {
			return 0, e
		}
		if v < ones {
			h |= uint32(1) << i
			ones--
		}
	}
	return h, nil
}
func (p Pattern) Pad(cap int, control, udp bool, user string, payload int) ([]byte, error) {
	if cap <= 0 {
		return nil, nil
	}
	n, e := R(cap + 1)
	if e != nil {
		return nil, e
	}
	if !control {
		b := make([]byte, n)
		_, e = io.ReadFull(rand.Reader, b)
		return b, e
	}
	if FI(2, user+" 3.40.0") == 0 {
		run := min(cap, 24+FI(17, p.host+" 3.40.0"))
		x, e := R(cap - run + 1)
		if e != nil {
			return nil, e
		}
		b := make([]byte, run+x)
		if _, e = io.ReadFull(rand.Reader, b); e != nil {
			return nil, e
		}
		off, e := Uniform(len(b) - run)
		if e != nil {
			return nil, e
		}
		return b, printable(b[off:off+run], rand.Reader)
	}
	size := 64 + payload
	if udp {
		size = 88 + payload
	}
	sim := make([]byte, size)
	if _, e = io.ReadFull(rand.Reader, sim); e != nil {
		return nil, e
	}
	one := 0
	for _, v := range sim {
		one += bits.OnesCount8(v)
	}
	minor, bit := one, 1
	if size*8-one <= one {
		minor = size*8 - one
		bit = 0
	}
	minBytes := (max(0, int(math.Floor(float64(minor)/0.325-float64(size*8)))) + 7) / 8
	n = cap
	if minBytes < cap {
		x, e := R(cap - minBytes + 1)
		if e != nil {
			return nil, e
		}
		n = minBytes + x
	}
	b := make([]byte, n)
	if bit == 0 {
		for i := range b {
			b[i] = 255
		}
	}
	flips := max(0, min(int(math.Floor(float64((size+n)*8)*0.325))-minor, n*8))
	for i := 0; i < flips; i++ {
		j, e := Uniform(n * 8)
		if e != nil {
			return nil, e
		}
		if bit == 0 {
			b[j/8] &= ^(byte(1) << uint(j%8))
		} else {
			b[j/8] |= byte(1) << uint(j%8)
		}
	}
	return b, nil
}

// NonceRewriter owns the first-only state of one cipher context. Its owner
// serializes calls; client UDP uses one per underlay, server UDP one per session.
func (p Pattern) NonceRewriter() func([]byte) error {
	first := true
	return func(n []byte) error {
		if !first && !p.AllUDP {
			return nil
		}
		if e := p.Rewrite(n); e != nil {
			return e
		}
		first = false
		return nil
	}
}
