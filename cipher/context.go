package cipher

import (
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"io"

	"github.com/DobbyVPN/mieru-dbby/trafficpattern"
)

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

// OpenImplicit commits a candidate counter only after authentication. Array
// values own every carry byte and cannot alias input or returned plaintext.
func OpenImplicit(a cipher.AEAD, nonce *Nonce, initialized *bool, input []byte) ([]byte, error) {
	n := Inc(*nonce)
	if !*initialized {
		if len(input) < 24 {
			return nil, errors.New("short explicit nonce")
		}
		copy(n[:], input[:24])
		input = input[24:]
	}
	out, e := a.Open(nil, n[:], input, nil)
	if e != nil {
		return nil, e
	}
	*nonce, *initialized = n, true
	return out, nil
}
