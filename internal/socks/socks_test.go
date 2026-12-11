package socks

import (
	"bytes"
	"encoding/hex"
	"github.com/DobbyVPN/mieru-dbby/model"
	"io"
	"testing"
)

func hx(s string) []byte { b, _ := hex.DecodeString(s); return b }
func TestRequestVectors(t *testing.T) {
	for _, row := range []struct {
		cmd byte
		a   model.Addr
		hex string
	}{{1, model.Addr{Host: "127.0.0.1", Port: 8080}, "050100017f0000011f90"}, {1, model.Addr{Host: "::1", Port: 443}, "050100040000000000000000000000000000000101bb"}, {1, model.Addr{Host: "a.test", Port: 443}, "0501000306612e7465737401bb"}, {3, model.Addr{Host: "0.0.0.0"}, "05030001000000000000"}} {
		b, e := Request(row.cmd, row.a)
		if e != nil || !bytes.Equal(b, hx(row.hex)) {
			t.Fatal(row, b, e)
		}
		cmd, a, e := ReadRequest(bytes.NewReader(b))
		if e != nil || cmd != row.cmd || a.String() != row.a.String() {
			t.Fatal(cmd, a, e)
		}
	}
}
func TestPacketVectors(t *testing.T) {
	for _, row := range []struct {
		a       model.Addr
		p, want string
	}{{model.Addr{Host: "127.0.0.1", Port: 53}, "", "00000a000000017f0000010035ff"}, {model.Addr{Host: "a.test", Port: 53}, "00ff", "00000f0000000306612e74657374003500ffff"}} {
		p, e := UDP(row.a, hx(row.p))
		if e != nil {
			t.Fatal(e)
		}
		fr, e := Frame(p)
		if e != nil || !bytes.Equal(fr, hx(row.want)) {
			t.Fatalf("%x %v", fr, e)
		}
		v, e := ReadFrame(bytes.NewReader(fr))
		if e != nil {
			t.Fatal(e)
		}
		a, v, e := ReadUDP(v)
		if e != nil || a.String() != row.a.String() || !bytes.Equal(v, hx(row.p)) {
			t.Fatal(a, v, e)
		}
	}
	for _, r := range []struct{ p, w string }{{"00ff41", "00000300ff41ff"}, {"", "000000ff"}} {
		v, e := Frame(hx(r.p))
		if e != nil || !bytes.Equal(v, hx(r.w)) {
			t.Fatal(v, e)
		}
		out, e := ReadFrame(bytes.NewReader(v))
		if e != nil || !bytes.Equal(out, hx(r.p)) {
			t.Fatal(out, e)
		}
	}
	for _, s := range []string{"010000ff", "000000fe", "00000300ff"} {
		if _, e := ReadFrame(bytes.NewReader(hx(s))); e == nil {
			t.Fatal(s)
		}
	}
	if _, _, e := ReadUDP(nil); e == nil {
		t.Fatal("empty frame accepted as UDP")
	}
	for _, s := range []string{"010000017f0000010035", "000001017f0000010035", "00000003000035", "00000002000035", "000000017f00000100"} {
		if _, _, e := ReadUDP(hx(s)); e == nil {
			t.Fatal(s)
		}
	}
	v, _ := Frame([]byte("one"))
	w, _ := Frame([]byte("two"))
	r := bytes.NewReader(append(v, w...))
	for _, want := range []string{"one", "two"} {
		b, e := ReadFrame(r)
		if e != nil || string(b) != want {
			t.Fatal(b, e)
		}
	}
	if _, e := ReadFrame(r); e != io.EOF {
		t.Fatal(e)
	}
}
