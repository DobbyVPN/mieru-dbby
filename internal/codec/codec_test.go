package codec

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func hx(s string) []byte {
	b, e := hex.DecodeString(s)
	if e != nil {
		panic(e)
	}
	return b
}
func TestCorpus(t *testing.T) {
	rows := []struct {
		src               string
		mask              uint32
		zero, one, d0, d1 string
	}{
		{"0102030405", 0x55555555, "00010004000500100000000000000022", "aaabaaaeaaafaabaffffffffffff5577", "bb2d28135893798684a246012f48bb9e7fb531fdbff82d17877e132726896f63", "d8c75bd9560327af871b503b74c44ccb1d9cefdb3518b1bafb48b06019cafade"},
		{"010203040506", 0x1f1f1f1f, "0004010006010005000000000000000c", "e0e4e1e0e6e1e0e5fffffffffffff1cd", "4177606fd1e67da63ab0115dffa975afb4c5ec8340940b691130d055e00d22df", "de7b6455a7b26c7de39917dbaf9e505045ea695e840183a2312024fb0bef4175"},
		{"01020304050607", 0x3f3f3f3f, "0010080301001406000000000000000e", "c0d0c8c3c1c0d4c6fffffffffffff98f", "a9b7303ff6cfb63d0d12c82285ba73f23760fcb6a47679cb693c2aa6aa1e25ce", "7d64c957d8e0f69b0ce65af50976774bb4f7407dcc3c246010c8d35f101a86ce"},
		{"0102030405060708", 0x7f7f7f7f, "0040403020140c070000000000000010", "80c0c0b0a0948c87fffffffffffffd11", "066eb481c5998285642214534be9df7c6d711598a1b7b193307edea4e4e43420", "6e30af1b56a90f486db678902061a8fcfbcb402d1e72eacbd1799edf9bc96ac5"},
	}
	rotations := []byte{}
	for r := 0; r <= 15; r++ {
		rotations = append(rotations, byte(r))
	}
	for r := 16; r <= 240; r += 16 {
		rotations = append(rotations, byte(r))
	}
	count := 0
	for i, row := range rows {
		for p := byte(0); p <= 1; p++ {
			sum := sha256.New()
			for _, r := range rotations {
				b, e := Encode(hx(row.src), i+1, row.mask, r, p)
				if e != nil {
					t.Fatal(e)
				}
				sum.Write(b)
				v, e := Decode(b, len(hx(row.src)), i+1, row.mask, r)
				if e != nil || !bytes.Equal(v, hx(row.src)) {
					t.Fatalf("mode %d p%d rot%02x round trip: %x %v", i+1, p, r, v, e)
				}
				if r == 16 {
					want := row.zero
					if p == 1 {
						want = row.one
					}
					if !bytes.Equal(b, hx(want)) {
						t.Fatalf("left rotation vector %d p%d: %x", i+1, p, b)
					}
				}
				count++
			}
			want := row.d0
			if p == 1 {
				want = row.d1
			}
			if !bytes.Equal(sum.Sum(nil), hx(want)) {
				t.Fatalf("digest mode%d p%d: %x", i+1, p, sum.Sum(nil))
			}
		}
	}
	if count != 248 {
		t.Fatal(count)
	}
}
func TestSimpleAndNegative(t *testing.T) {
	for _, row := range []struct {
		src       string
		r         byte
		zero, one string
	}{{"abcdef01", 0, "0000abcd0000ef01", "ffffabcdffffef01"}, {"abcdef0123", 1, "0000abcd0000ef010000000000000023", "ffffabcdffffef01ffffffffffffff23"}} {
		for p := byte(0); p <= 1; p++ {
			b, e := Encode(hx(row.src), 1, 0xffff, row.r, p)
			want := row.zero
			if p == 1 {
				want = row.one
			}
			if e != nil || !bytes.Equal(b, hx(want)) {
				t.Fatalf("simple p%d: %x %v", p, b, e)
			}
		}
	}
	for _, x := range []struct {
		mode int
		mask uint32
		r    byte
		n    int
		body string
	}{{1, 0x55555555, 17, 5, "00010004000500100000000000000022"}, {1, 0x55555554, 16, 5, "00010004000500100000000000000022"}, {1, 0x55555555, 16, 5, "0001000400050010"}, {1, 0x55555555, 16, 5, "80010004000500100000000000000022"}, {0, 0x55555555, 0, 4, "0000000000000000"}} {
		if _, e := Decode(hx(x.body), x.n, x.mode, x.mask, x.r); e == nil {
			t.Fatalf("accepted invalid %+v", x)
		}
	}
	if _, e := Encode(make([]byte, 32764), 1, 0xffff, 0, 0); e != nil {
		t.Fatal(e)
	}
	if _, e := Encode(make([]byte, 32765), 1, 0xffff, 0, 0); e == nil {
		t.Fatal("length overflow accepted")
	}
}
func FuzzDecode(f *testing.F) {
	f.Add([]byte{0, 0, 0, 0, 0, 0, 0, 0}, 4, byte(1), uint32(0xffff), byte(0))
	f.Fuzz(func(t *testing.T, b []byte, n int, m byte, h uint32, r byte) { _, _ = Decode(b, n, int(m), h, r) })
}
