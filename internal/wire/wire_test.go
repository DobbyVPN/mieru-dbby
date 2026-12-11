package wire

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	mc "github.com/DobbyVPN/mieru-dbby/cipher"
	"testing"
)

func hx(s string) []byte { b, _ := hex.DecodeString(s); return b }

func TestCompleteRecords(t *testing.T) {
	a, _ := mc.New(hx("79f348e6c86a1a75b0ab525e60768912c92b692ccff59009272e5de9d1537a94"))
	var n mc.Nonce
	copy(n[:], hx("000102030405060708090a0b0c0d0e0f101112131415ffff"))
	m, _ := Parse(hx(openHex))
	want := hx("000102030405060708090a0b0c0d0e0f101112131415ffff3f8604b4e6fc798178e0446d76c1e23802bdc13dff95ed19b2b171ae43ff55372968a1188860fe90e9af94a4e07c5148cdb3c5b26b3a4d443447989a50927e8379c37ea55a")
	v, e := Datagram(a, n, m, hx("00ff41"), nil, hx("a55a"), false, 0)
	if e != nil || len(v) != 93 || !bytes.Equal(v, want) {
		t.Fatalf("%x %v", v, e)
	}
	s, e := OpenDatagram(a, v, false)
	if e != nil || !bytes.Equal(s.Body, hx("00ff41")) {
		t.Fatal(s, e)
	}
	if _, e = OpenDatagram(a, append(v, 0), false); e == nil {
		t.Fatal("trailing bytes accepted")
	}
	if _, e = OpenDatagram(a, v, true); e == nil {
		t.Fatal("mismatched mode")
	}
	legacy, e := Datagram(a, n, m, hx("00ff41"), nil, hx("a55a"), true, 0)
	if e != nil || !bytes.Equal(legacy[72:91], hx("3d7944185b53db44cbe3653b5bd792ec9b6c96")) {
		t.Fatal(e)
	}
	w := Stream{AEAD: a, Nonce: n}
	v, e = w.Encode(m, hx("00ff41"), nil, hx("a55a"), 0)
	if e != nil || !bytes.Equal(v, want) {
		t.Fatal(v, e)
	}
	ack, _ := Parse(hx(ackHex))
	v, e = w.Encode(ack, nil, nil, nil, 0)
	wantAck := hx("d64bcbefd76989e64d8b336938be45a7d07b0b86b8bbc3729072125968f8a7d3a0afbec1e6dff00c0323413253db4ce5")
	if e != nil || !bytes.Equal(v, wantAck) {
		t.Fatal(v, e)
	}
	reader := Stream{AEAD: a}
	r := bytes.NewReader(append(want, wantAck...))
	for i := 0; i < 2; i++ {
		if _, e := reader.Read(r, nil); e != nil {
			t.Fatal(e)
		}
	}
}
func TestCompleteLowDatagram(t *testing.T) {
	a, _ := mc.New(hx("79f348e6c86a1a75b0ab525e60768912c92b692ccff59009272e5de9d1537a94"))
	var n mc.Nonce
	copy(n[:], hx("000102030405060708090a0b0c0d0e0f1011121314151617"))
	m, _ := Parse(hx(lowHex))
	want := hx("000102030405060708090a0b0c0d0e0f1011121314151617e5d385fdccbfe0b9f75a56580e3af845810df8ac5ebebb0882731e213e4312cae954e58d52c954e44129d438bebf5fda11500105440545004000000000000082229eb6323ee121e92e2c796933d69b03532233")
	b, e := Datagram(a, n, m, hx("00ff418001"), hx("11"), hx("2233"), false, 0)
	if e != nil || len(b) != 107 || !bytes.Equal(b, want) {
		t.Fatalf("%x %v", b, e)
	}
	sum := sha256.Sum256(b)
	if !bytes.Equal(sum[:], hx("d507f2cc2406faa7cc8e15c2b2ee4572bbc60029e5252a005308a28cb6bdb618")) {
		t.Fatal(sum)
	}
	s, e := OpenDatagram(a, b, false)
	if e != nil || !bytes.Equal(s.Body, hx("00ff418001")) {
		t.Fatal(s, e)
	}
}

type shortWriter struct{ bytes.Buffer }

func (w *shortWriter) Write(b []byte) (int, error) { return w.Buffer.Write(b[:min(3, len(b))]) }
func TestShortWrites(t *testing.T) {
	w := &shortWriter{}
	b := bytes.Repeat([]byte{1, 2, 3}, 100)
	if e := WriteFull(w, b); e != nil || !bytes.Equal(w.Bytes(), b) {
		t.Fatal(e)
	}
}

func TestStreamAuthenticationFailureDoesNotCommitNonce(t *testing.T) {
	a, _ := mc.New(hx("79f348e6c86a1a75b0ab525e60768912c92b692ccff59009272e5de9d1537a94"))
	valid := hx("000102030405060708090a0b0c0d0e0f101112131415ffff3f8604b4e6fc798178e0446d76c1e23802bdc13dff95ed19b2b171ae43ff55372968a1188860fe90e9af94a4e07c5148cdb3c5b26b3a4d443447989a50927e8379c37ea55a")
	bad := append([]byte(nil), valid...)
	bad[71] ^= 1
	s := Stream{AEAD: a}
	if _, e := s.Read(bytes.NewReader(bad), nil); e == nil || s.Started || s.Nonce != (mc.Nonce{}) {
		t.Fatal("failed initial metadata committed state", e)
	}
	if _, e := s.Read(bytes.NewReader(valid), nil); e != nil {
		t.Fatal(e)
	}
	last := s.Nonce
	ack := hx("d64bcbefd76989e64d8b336938be45a7d07b0b86b8bbc3729072125968f8a7d3a0afbec1e6dff00c0323413253db4ce5")
	bad = append([]byte(nil), ack...)
	bad[len(bad)-1] ^= 1
	if _, e := s.Read(bytes.NewReader(bad), nil); e == nil || s.Nonce != last {
		t.Fatal("failed subsequent metadata committed state", e)
	}
	if _, e := s.Read(bytes.NewReader(ack), nil); e != nil || s.Nonce != mc.Inc(last) {
		t.Fatal("cipher-level retry failed", e)
	}
	// Transport still disposes of a stream after authentication failure; this
	// test exercises state ownership without allowing a live TCP retry.
}
