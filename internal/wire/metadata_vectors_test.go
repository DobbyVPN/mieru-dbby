package wire

import (
	"bytes"
	"encoding/hex"
	"testing"
	"time"
)

func metahx(s string) []byte { b, _ := hex.DecodeString(s); return b }

const openHex = "020001b055160102030400000000000003020000000000000000000000000000"
const dataHex = "060001b0551601020304102030400a0b0c0d0102020100030200000000000000"
const ackHex = "080001b055160102030400000000000000010010000000000000000000000000"
const lowHex = "0a0101b0551601020304102030400a0b0c0d0102020100100255555555000510"

func TestMetadataAndFreshness(t *testing.T) {
	for _, s := range []string{openHex, dataHex, ackHex, lowHex} {
		m, e := Parse(metahx(s))
		if e != nil {
			t.Fatal(e)
		}
		b, e := m.Marshal()
		if e != nil || !bytes.Equal(b, metahx(s)) {
			t.Fatal(m, b, e)
		}
	}
	m, _ := Parse(metahx(dataHex))
	if m.ID != 0x01020304 || m.Seq != 0x10203040 || m.Ack != 0x0a0b0c0d || m.Window != 258 || m.Fragment != 2 || m.Prefix != 1 || m.Length != 3 || m.Suffix != 2 {
		t.Fatal(m)
	}
	m, _ = Parse(metahx(lowHex))
	if m.Mode != 1 || m.Length != 16 || m.Extracted != 5 || m.Mask != 0x55555555 || m.Rotation != 16 {
		t.Fatal(m)
	}
	for ts := uint32(0x01b05514); ts <= 0x01b05518; ts++ {
		want := ts >= 0x01b05515 && ts <= 0x01b05517
		if Fresh(ts, time.Unix(1700000040, 0)) != want {
			t.Fatal(ts)
		}
	}
	for _, row := range []struct {
		ts, m uint32
		want  bool
	}{{0, 0, false}, {0, 1, true}, {0, 0xffffffff, true}, {0xffffffff, 0, true}, {0xffffffff, 0xfffffffe, true}, {0xffffffff, 0xffffffff, false}, {1, 0, true}} {
		if FreshMinute(row.ts, row.m) != row.want {
			t.Fatal(row)
		}
	}
	for _, n := range []int{31, 33} {
		if _, e := Parse(make([]byte, n)); e == nil {
			t.Fatal(n)
		}
	}
	for _, typ := range []byte{2, 3, 4, 5} {
		m := Metadata{Type: typ, ID: 1, Length: 1024}
		if _, e := m.Marshal(); e != nil {
			t.Fatal(e)
		}
		m.Length++
		if _, e := m.Marshal(); e == nil {
			t.Fatal("control overlength")
		}
	}
	b := metahx(dataHex)
	b[1] = 0xff
	for i := 25; i < 32; i++ {
		b[i] = 255
	}
	if _, e := Parse(b); e != nil {
		t.Fatal("reserved bytes rejected")
	}
	for _, change := range []func([]byte){func(b []byte) { b[31] = 17 }, func(b []byte) { b[28] &= 0xfe }, func(b []byte) { b[23] = 8 }, func(b []byte) { b[1] = 5 }, func(b []byte) { b[29] = 0x80; b[30] = 1 }, func(b []byte) { b[30] = 0; b[29] = 0 }} {
		b := metahx(lowHex)
		change(b)
		if _, e := Parse(b); e == nil {
			t.Fatalf("invalid low metadata %x", b)
		}
	}
	b = metahx(dataHex)
	b[22] = 255
	b[23] = 255
	if _, e := Parse(b); e != nil {
		t.Fatal("ordinary 65535 is legal")
	}
	if MaxFragment(false, 1400, 1) != 32764 || MaxFragment(true, 1400, 0) != 1312 {
		t.Fatal("fragment bounds")
	}
}
