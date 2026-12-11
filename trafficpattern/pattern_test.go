package trafficpattern

import (
	"bytes"
	"github.com/DobbyVPN/mieru-dbby/model"
	"testing"
)

func ptr[T any](v T) *T { return &v }
func TestSeedZero(t *testing.T) {
	p, e := generate(&model.TrafficPattern{Seed: ptr(int32(0))}, "ignored")
	if e != nil {
		t.Fatal(e)
	}
	if p.Fragment || p.Sleep != 0 || p.NonceType != 1 || !p.AllUDP || p.NonceMin != 9 || p.NonceMax != 11 || p.Middle != 77 || p.End != 255 || p.Mode != 0 || p.Rotation != 0xa0 {
		t.Fatalf("unexpected seed-zero pattern: %+v", p)
	}
	q, _ := generate(&model.TrafficPattern{Seed: ptr(int32(0))}, "other")
	q.host = p.host
	q.Polarity = p.Polarity
	if q.Seed != p.Seed || q.Rotation != p.Rotation || q.NonceMin != p.NonceMin {
		t.Fatal("host affected explicit seed")
	}
}
func TestExplicitZeroAndFixed(t *testing.T) {
	p, e := Generate(&model.TrafficPattern{Seed: ptr(int32(0)), Padding: &model.Padding{MaxMiddlePaddingLen: ptr(0), MaxEndPaddingLen: ptr(0)}, Nonce: &model.NoncePattern{Type: ptr(3), ApplyToAllUDPPacket: ptr(false), CustomHexStrings: []string{"aabb"}}})
	if e != nil {
		t.Fatal(e)
	}
	n := make([]byte, 24)
	if e = p.rewrite(n, bytes.NewReader(make([]byte, 100))); e != nil {
		t.Fatal(e)
	}
	if !bytes.Equal(n[:2], []byte{0xaa, 0xbb}) || p.AllUDP || p.Middle != 0 || p.End != 0 {
		t.Fatal(p, n)
	}
	rewrite := p.NonceRewriter()
	first, next := make([]byte, 24), make([]byte, 24)
	if e := rewrite(first); e != nil {
		t.Fatal(e)
	}
	if e := rewrite(next); e != nil {
		t.Fatal(e)
	}
	if !bytes.Equal(first[:2], []byte{0xaa, 0xbb}) || !bytes.Equal(next[:2], []byte{0, 0}) {
		t.Fatal(first, next)
	}
	if _, e = Generate(&model.TrafficPattern{Nonce: &model.NoncePattern{MinLen: ptr(12), MaxLen: ptr(1)}}); e == nil {
		t.Fatal("explicit contradictory bounds")
	}
	if _, e = Generate(&model.TrafficPattern{LowEntropy: &model.LowEntropy{MaskRotation: ptr(17)}}); e == nil {
		t.Fatal("invalid rotation")
	}
}
func TestMaskAndPadding(t *testing.T) {
	for mode := 1; mode <= 4; mode++ {
		for i := 0; i < 100; i++ {
			h, e := RandomMask(mode)
			if e != nil {
				t.Fatal(e)
			}
			count := 0
			for v := h; v != 0; v &= v - 1 {
				count++
			}
			if count != 12+4*mode {
				t.Fatal(count)
			}
		}
	}
	p, _ := Generate(nil)
	for cap := 0; cap < 256; cap++ {
		for _, control := range []bool{false, true} {
			b, e := p.Pad(cap, control, true, "alice", 20)
			if e != nil || len(b) > cap {
				t.Fatal(cap, len(b), e)
			}
		}
	}
}
