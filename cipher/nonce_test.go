package cipher

import (
	"bytes"
	"encoding/hex"
	"testing"
	"time"
)

func nh(s string) []byte { b, _ := hex.DecodeString(s); return b }
func TestNonceAndCredentialFixtures(t *testing.T) {
	h, e := Credential("alice", "test-only", "")
	if e != nil || !bytes.Equal(h[:], nh("3d13bbb840f05e50f98ddbf7a1d0e3f6b0bbcbaaf4719cab48400c85132f6bf0")) {
		t.Fatal(h, e)
	}
	pre, e := Credential("alice", "", "3D13BBB840F05E50F98DDBF7A1D0E3F6B0BBCBAAF4719CAB48400C85132F6BF0")
	if e != nil || pre != h {
		t.Fatal(pre, e)
	}
	for _, r := range []struct {
		at   int64
		salt string
	}{{1699999920, "bf71147373a00aa9438b806fc65fef28ecd092f6ea992578e28dbbaeb914fa61"}, {1700000040, "a93a74ae995047bb8ec3d7f2584a97d4bfffe25c81d83d19552e1bee60cda822"}, {1700000160, "2112b9b256a032448e53a023924713e19f9fef67e59cb6448bd3faff128f485d"}} {
		s := Salt(r.at)
		if !bytes.Equal(s[:], nh(r.salt)) {
			t.Fatal(s)
		}
	}
	if Slot(time.Unix(1700000099, 999999999)) != 1700000040 || Slot(time.Unix(1700000100, 0)) != 1700000160 {
		t.Fatal("slot midpoint")
	}
	var n Nonce
	copy(n[:], nh("000102030405060708090a0b0c0d0e0f1011121314151617"))
	Hint(&n, "alice")
	if !bytes.Equal(n[:], nh("000102030405060708090a0b0c0d0e0f101112134e3b9a70")) || !MatchesHint(n, "alice") || MatchesHint(n, "bob") {
		t.Fatal(n)
	}
	for _, r := range []struct{ n, want string }{{"000000000000000000000000000000000000000000000000", "000000000000000000000000000000000000000000000001"}, {"0000000000000000000000000000000000000000000012ff", "000000000000000000000000000000000000000000001300"}, {"00000000000000000000000000000000000000000000ffff", "000000000000000000000000000000000000000000010000"}, {"ffffffffffffffffffffffffffffffffffffffffffffffff", "000000000000000000000000000000000000000000000000"}, {"000102030405060708090a0b0c0d0e0f101112131415ffff", "000102030405060708090a0b0c0d0e0f1011121314160000"}} {
		var n Nonce
		copy(n[:], nh(r.n))
		v := Inc(n)
		if !bytes.Equal(v[:], nh(r.want)) || Dec(v) != n {
			t.Fatal(v)
		}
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
