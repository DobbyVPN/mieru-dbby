package cipher

import (
	"bytes"
	"encoding/hex"
	"sync"
	"testing"
	"time"
)

func hx(s string) []byte { b, _ := hex.DecodeString(s); return b }
func TestScheduleHintAndCarry(t *testing.T) {
	h, e := Credential("alice", "test-only", "")
	if e != nil || !bytes.Equal(h[:], hx("3d13bbb840f05e50f98ddbf7a1d0e3f6b0bbcbaaf4719cab48400c85132f6bf0")) {
		t.Fatal(h, e)
	}
	pre, err := Credential("alice", "", "3D13BBB840F05E50F98DDBF7A1D0E3F6B0BBCBAAF4719CAB48400C85132F6BF0")
	if err != nil || pre != h {
		t.Fatal(pre, err)
	}
	for _, r := range []struct {
		slot      int64
		salt, key string
	}{{1699999920, "bf71147373a00aa9438b806fc65fef28ecd092f6ea992578e28dbbaeb914fa61", "06fc61aa6a8260412e4e3807fd0579c7afe2b87b5b4d3ece43f9ab530b9fa317"}, {1700000040, "a93a74ae995047bb8ec3d7f2584a97d4bfffe25c81d83d19552e1bee60cda822", "79f348e6c86a1a75b0ab525e60768912c92b692ccff59009272e5de9d1537a94"}, {1700000160, "2112b9b256a032448e53a023924713e19f9fef67e59cb6448bd3faff128f485d", "6619b3280ed33dc03228dac3c805c81f02b29496cb55872ccf692c443088ad12"}} {
		salt, key := Salt(r.slot), Derive(h, r.slot)
		if !bytes.Equal(salt[:], hx(r.salt)) || !bytes.Equal(key[:], hx(r.key)) {
			t.Fatalf("slot %d: %x %x", r.slot, salt, key)
		}
	}
	if Slot(time.Unix(1700000099, 999999999)) != 1700000040 || Slot(time.Unix(1700000100, 0)) != 1700000160 {
		t.Fatal("midpoint")
	}
	var n Nonce
	copy(n[:], hx("000102030405060708090a0b0c0d0e0f1011121314151617"))
	Hint(&n, "alice")
	if !bytes.Equal(n[:], hx("000102030405060708090a0b0c0d0e0f101112134e3b9a70")) || !MatchesHint(n, "alice") || MatchesHint(n, "bob") {
		t.Fatal(n)
	}
	for _, s := range []string{"000000000000000000000000000000000000000000000000", "0000000000000000000000000000000000000000000012ff", "00000000000000000000000000000000000000000000ffff", "ffffffffffffffffffffffffffffffffffffffffffffffff", "000102030405060708090a0b0c0d0e0f101112131415ffff"} {
		var n Nonce
		copy(n[:], hx(s))
		inc := Inc(n)
		if Dec(inc) != n {
			t.Fatal(s)
		}
		want := map[string]string{"000000000000000000000000000000000000000000000000": "000000000000000000000000000000000000000000000001", "0000000000000000000000000000000000000000000012ff": "000000000000000000000000000000000000000000001300", "00000000000000000000000000000000000000000000ffff": "000000000000000000000000000000000000000000010000", "ffffffffffffffffffffffffffffffffffffffffffffffff": "000000000000000000000000000000000000000000000000", "000102030405060708090a0b0c0d0e0f101112131415ffff": "000102030405060708090a0b0c0d0e0f1011121314160000"}[s]
		if !bytes.Equal(inc[:], hx(want)) {
			t.Fatalf("%s -> %x", s, inc)
		}
	}
	if _, e = New(make([]byte, 31)); e == nil {
		t.Fatal("short key")
	}
	if _, e = Credential("alice", "", "abcd"); e == nil {
		t.Fatal("short hash")
	}
}
func TestAEADBlocks(t *testing.T) {
	a, e := New(hx("79f348e6c86a1a75b0ab525e60768912c92b692ccff59009272e5de9d1537a94"))
	if e != nil {
		t.Fatal(e)
	}
	var n Nonce
	copy(n[:], hx("000102030405060708090a0b0c0d0e0f101112131415ffff"))
	rows := []struct {
		nonce       Nonce
		plain, want string
	}{{n, "020001b055160102030400000000000003020000000000000000000000000000", "3f8604b4e6fc798178e0446d76c1e23802bdc13dff95ed19b2b171ae43ff55372968a1188860fe90e9af94a4e07c5148"}, {Inc(n), "00ff41", "cdb3c5b26b3a4d443447989a50927e8379c37e"}, {Inc(Inc(n)), "080001b055160102030400000000000000010010000000000000000000000000", "d64bcbefd76989e64d8b336938be45a7d07b0b86b8bbc3729072125968f8a7d3a0afbec1e6dff00c0323413253db4ce5"}, {n, "00ff41", "3d7944185b53db44cbe3653b5bd792ec9b6c96"}}
	for _, r := range rows {
		b := a.Seal(nil, r.nonce[:], hx(r.plain), nil)
		if !bytes.Equal(b, hx(r.want)) {
			t.Fatalf("%x", b)
		}
		v, e := a.Open(nil, r.nonce[:], b, nil)
		if e != nil || !bytes.Equal(v, hx(r.plain)) {
			t.Fatal(v, e)
		}
	}
	np := Inc(n)
	if _, e = a.Open(nil, np[:], hx(rows[3].want), nil); e == nil {
		t.Fatal("legacy accepted under safe nonce")
	}
	if _, e = a.Open(nil, n[:], hx(rows[1].want), nil); e == nil {
		t.Fatal("safe accepted under legacy nonce")
	}
}
func TestNonceAllocation(t *testing.T) {
	var a Allocator
	var k Key
	var n Nonce
	n[23] = 2
	if e := a.Reserve(k, n, true, false); e != nil {
		t.Fatal(e)
	}
	if e := a.Reserve(k, Inc(n), false, false); e != ErrNonceReuse {
		t.Fatal("payload overlap missed", e)
	}
	if e := a.Reserve(k, Dec(n), true, false); e != ErrNonceReuse {
		t.Fatal("metadata overlap missed", e)
	}
	if e := a.Reserve(k, n, true, false); e != ErrNonceReuse {
		t.Fatal("reuse missed")
	}
	k[0] = 1
	if e := a.Reserve(k, n, true, false); e != nil {
		t.Fatal(e)
	}
	a.Capacity = 4
	n[23] = 10
	if e := a.Reserve(k, n, true, false); e != ErrNonceReuse {
		t.Fatal("budget")
	}
	n, e := fresh(bytes.NewReader(make([]byte, 24)), "alice", func(b []byte) error { b[0] = 0xaa; return nil })
	if e != nil || n[0] != 0xaa || !MatchesHint(n, "alice") {
		t.Fatal(n, e)
	}
}

func TestDeterministicNonceOverlap(t *testing.T) {
	var a Allocator
	var k Key
	var n Nonce
	n[23] = 255
	if e := a.Reserve(k, n, true, false); e != nil {
		t.Fatal(e)
	}
	for _, v := range []Nonce{n, Inc(n), Dec(n)} {
		if e := a.Reserve(k, v, true, false); e != ErrNonceReuse {
			t.Fatal("overlap missed", v, e)
		}
	}
	a.Capacity = 2
	n[23] = 20
	if e := a.Reserve(k, n, false, false); e != ErrNonceReuse {
		t.Fatal("budget not enforced")
	}
}

func Dec(n Nonce) Nonce {
	for i := 23; i >= 0; i-- {
		v := n[i]
		n[i]--
		if v != 0 {
			break
		}
	}
	return n
}

// Allocator checks explicitly supplied nonces in deterministic audits/fixtures.
// Live UDP traffic uses PacketNonces and does not retain reservation maps.
type Allocator struct {
	mu       sync.Mutex
	used     map[[56]byte]struct{}
	perKey   map[Key]int
	Capacity int
}

func (a *Allocator) Reserve(k Key, n Nonce, payload, legacy bool) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.used == nil {
		a.used = make(map[[56]byte]struct{})
		a.perKey = make(map[Key]int)
	}
	cap := a.Capacity
	if cap == 0 {
		cap = 1 << 20
	}
	ns := []Nonce{n}
	if payload && !legacy {
		ns = append(ns, Inc(n))
	}
	if len(a.used)+len(ns) > cap || a.perKey[k]+len(ns) > 1<<18 {
		return ErrNonceReuse
	}
	ids := make([][56]byte, len(ns))
	for i, v := range ns {
		copy(ids[i][:32], k[:])
		copy(ids[i][32:], v[:])
		if _, ok := a.used[ids[i]]; ok {
			return ErrNonceReuse
		}
	}
	for _, id := range ids {
		a.used[id] = struct{}{}
	}
	a.perKey[k] += len(ids)
	return nil
}
