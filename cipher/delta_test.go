package cipher

import (
	"bytes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"testing"

	"github.com/DobbyVPN/mieru-dbby/trafficpattern"
)

func TestCredentialInputOwnership(t *testing.T) {
	backing := hx("746573742d6f6e6c79a5a5a5a5a5a5a5a5")
	before := append([]byte(nil), backing...)
	got := credentialBytes([]byte("alice"), backing[:9])
	if !bytes.Equal(backing, before) || !bytes.Equal(got[:], hx("3d13bbb840f05e50f98ddbf7a1d0e3f6b0bbcbaaf4719cab48400c85132f6bf0")) {
		t.Fatal("credential or caller storage changed")
	}
	for _, password := range [][]byte{backing[:9], backing[:0]} {
		username := backing[3:8] // overlapping caller view
		input := append(append(append([]byte(nil), password...), 0), username...)
		if h := credentialBytes(username, password); h != sha256.Sum256(input) || !bytes.Equal(backing, before) {
			t.Fatal("overlapping or empty view mutated")
		}
	}
	backing[0] ^= 0xff
	if !bytes.Equal(got[:], hx("3d13bbb840f05e50f98ddbf7a1d0e3f6b0bbcbaaf4719cab48400c85132f6bf0")) {
		t.Fatal("returned hash aliases password")
	}
}

func TestImplicitFailureStateExactFixture(t *testing.T) {
	c, e := NewContext(hx("79f348e6c86a1a75b0ab525e60768912c92b692ccff59009272e5de9d1537a94"))
	if e != nil {
		t.Fatal(e)
	}
	c.SetImplicit(true)
	n := "000102030405060708090a0b0c0d0e0f101112131415ffff"
	m := "3f8604b4e6fc798178e0446d76c1e23802bdc13dff95ed19b2b171ae43ff55372968a1188860fe90e9af94a4e07c5148"
	rows := []struct{ input, plain, nonce string }{
		{n + m[:len(m)-1] + "9", "", ""},
		{n + m, "020001b055160102030400000000000003020000000000000000000000000000", n},
		{"cdb3c5b26b3a4d443447989a50927e8379c37f", "", n},
		{"cdb3c5b26b3a4d443447989a50927e8379c37e", "00ff41", "000102030405060708090a0b0c0d0e0f1011121314160000"},
		{"d64bcbefd76989e64d8b336938be45a7d07b0b86b8bbc3729072125968f8a7d3a0afbec1e6dff00c0323413253db4ce5", "080001b055160102030400000000000000010010000000000000000000000000", "000102030405060708090a0b0c0d0e0f1011121314160001"},
	}
	if p, e := c.Decrypt([]byte{1, 2, 3}); e == nil || p != nil || c.initialized {
		t.Fatal("short input initialized receiver")
	}
	for i, row := range rows {
		input := hx(row.input)
		p, e := c.Decrypt(input)
		if row.plain == "" {
			if e == nil || p != nil {
				t.Fatalf("step %d: wanted authentication failure", i+1)
			}
		} else if e != nil || !bytes.Equal(p, hx(row.plain)) {
			t.Fatalf("step %d: %x %v", i+1, p, e)
		}
		if c.initialized != (row.nonce != "") || row.nonce != "" && !bytes.Equal(c.nonce[:], hx(row.nonce)) {
			t.Fatalf("step %d counter = %x", i+1, c.nonce)
		}
		old := c.nonce
		for j := range p {
			p[j] ^= 0xff
		}
		for j := range input {
			input[j] ^= 0xff
		}
		if c.nonce != old {
			t.Fatal("counter aliases caller storage")
		}
	}
	for i := range c.nonce {
		c.nonce[i] = 0xff
	}
	old := c.nonce
	if p, e := c.Decrypt(make([]byte, 16)); e == nil || p != nil || c.nonce != old {
		t.Fatal("whole-counter failed wrap changed state")
	}
	zero := Inc(old)
	if zero != (Nonce{}) {
		t.Fatal("whole-counter wrap")
	}
	valid := c.aead.Seal(nil, zero[:], []byte("wrap"), nil)
	if p, e := c.Decrypt(valid); e != nil || string(p) != "wrap" || c.nonce != zero {
		t.Fatal("valid wrap", e)
	}
	c.SetImplicit(false)
	if c.initialized || c.nonce != (Nonce{}) {
		t.Fatal("disable retained nonce")
	}
	c.SetImplicit(true)
	if p, e := c.Decrypt(valid); e == nil || p != nil || c.initialized {
		t.Fatal("reenabled context accepted implicit continuation")
	}
	if _, e := c.Decrypt(hx(n + m)); e != nil {
		t.Fatal("fresh explicit retry", e)
	}
}

func TestPatternCloneAndTemplateIsolation(t *testing.T) {
	c, _ := NewContext(make([]byte, 32))
	p := trafficpattern.Pattern{NonceType: 3, Prefixes: [][]byte{{0xaa, 0xbb}}}
	c.ApplyPattern(p)
	p.Prefixes[0][0] = 0xff
	fresh := func(c *Context) Nonce {
		t.Helper()
		n, e := c.fresh(bytes.NewReader(make([]byte, 24)))
		if e != nil {
			t.Fatal(e)
		}
		return n
	}
	want := Nonce{0xaa, 0xbb}
	if fresh(c) != want {
		t.Fatal("pattern does not own prefix")
	}
	clone := c.Clone()
	if fresh(c) != (Nonce{}) || fresh(clone) != (Nonce{}) {
		t.Fatal("clone lost applied state")
	}
	c.ApplyPattern(*c.pattern)
	if fresh(c) != want || fresh(clone) != (Nonce{}) {
		t.Fatal("equal reapplication or clone isolation")
	}
	c.SetUser("alice")
	c.SetImplicit(true)
	if _, e := c.Encrypt([]byte("one")); e != nil {
		t.Fatal(e)
	}
	clone = c.Clone()
	old := clone.nonce
	c.ApplyPattern(*c.pattern)
	v, e := c.Encrypt([]byte("two"))
	if e != nil || len(v) != 19 || c.nonce != Inc(old) || clone.nonce != old {
		t.Fatal("pattern reset live counter or clone aliases it")
	}
	if _, e := clone.Encrypt([]byte("two")); e != nil || clone.nonce != c.nonce {
		t.Fatal("clone did not own counter", e)
	}
	clone.pattern.Prefixes[0][0] ^= 0xff
	if clone.pattern.Prefixes[0][0] == c.pattern.Prefixes[0][0] {
		t.Fatal("clone pattern aliases")
	}
	for i := 0; i < 3; i++ {
		stateless := c.Stateless()
		if stateless.user != "" || stateless.pattern != nil || stateless.applied || stateless.initialized || stateless.implicit || stateless.nonce != (Nonce{}) {
			t.Fatal("template leaked context")
		}
		stateless.SetUser("bob")
		stateless.ApplyPattern(p)
	}
	if c.user != "alice" {
		t.Fatal("derived user contaminated template")
	}
}

// Context owns mutable state for a single serialized cipher direction. The
// AEAD capability is immutable and may be shared by independent contexts.
type Context struct {
	aead                  cipher.AEAD
	implicit, initialized bool
	nonce                 Nonce
	user                  string
	pattern               *trafficpattern.Pattern
	applied               bool
}

func NewContext(key []byte) (*Context, error) {
	a, e := New(key)
	if e != nil {
		return nil, e
	}
	return &Context{aead: a}, nil
}
func (c *Context) SetImplicit(on bool) {
	c.implicit = on
	if !on {
		c.nonce, c.initialized = Nonce{}, false
	}
}
func (c *Context) SetUser(user string) { c.user = user }
func (c *Context) ApplyPattern(p trafficpattern.Pattern) {
	v := ownPattern(p)
	c.pattern, c.applied = &v, false
}
func ownPattern(p trafficpattern.Pattern) trafficpattern.Pattern {
	prefixes := p.Prefixes
	p.Prefixes = make([][]byte, len(prefixes))
	for i, b := range prefixes {
		p.Prefixes[i] = append([]byte(nil), b...)
	}
	return p
}
func (c *Context) Clone() *Context {
	v := *c
	if c.pattern != nil {
		p := ownPattern(*c.pattern)
		v.pattern = &p
	}
	return &v
}
func (c *Context) Stateless() *Context { return &Context{aead: c.aead} }
func (c *Context) fresh(r io.Reader) (Nonce, error) {
	var rewrite func([]byte) error
	if c.pattern != nil && (!c.applied || c.pattern.AllUDP) {
		rewrite = c.pattern.Rewrite
	}
	n, e := fresh(r, c.user, rewrite)
	if e == nil {
		c.applied = true
	}
	return n, e
}
func (c *Context) Encrypt(plaintext []byte) ([]byte, error) {
	var n Nonce
	explicit := !c.implicit || !c.initialized
	if explicit {
		var e error
		n, e = c.fresh(rand.Reader)
		if e != nil {
			return nil, e
		}
	} else {
		n = Inc(c.nonce)
	}
	var out []byte
	if explicit {
		out = append(out, n[:]...)
	}
	out = c.aead.Seal(out, n[:], plaintext, nil)
	if c.implicit {
		c.nonce, c.initialized = n, true
	}
	return out, nil
}
func (c *Context) Decrypt(input []byte) ([]byte, error) {
	if c.implicit {
		return OpenImplicit(c.aead, &c.nonce, &c.initialized, input)
	}
	if len(input) < 24 {
		return nil, errors.New("short explicit nonce")
	}
	return c.aead.Open(nil, input[:24], input[24:], nil)
}
