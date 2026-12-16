// Package cipher implements the credential schedule and XChaCha20-Poly1305 contexts.
package cipher

import (
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/pbkdf2"
	"io"
	"time"
)

type Nonce [24]byte
type Key [32]byte

var ErrNonceReuse = errors.New("nonce overlap or allocation budget exhausted")

func Credential(username, password, hashed string) (Key, error) {
	if hashed != "" {
		b, e := hex.DecodeString(hashed)
		if e != nil || len(b) != 32 {
			return Key{}, errors.New("invalid hashed credential")
		}
		var h Key
		copy(h[:], b)
		return h, nil
	}
	return credentialBytes([]byte(username), []byte(password)), nil
}

// credentialBytes reads both views without appending into caller capacity.
func credentialBytes(username, password []byte) Key {
	h := sha256.New()
	h.Write(password)
	h.Write([]byte{0})
	h.Write(username)
	var out Key
	copy(out[:], h.Sum(nil))
	return out
}

func Slot(t time.Time) int64 {
	s := t.Unix()
	q := s / 120
	r := s % 120
	if r < 0 {
		q--
		r += 120
	}
	if r >= 60 {
		q++
	}
	return q * 120
}
func Salt(slot int64) Key {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(slot))
	return sha256.Sum256(b[:])
}

func Inc(n Nonce) Nonce {
	for i := 23; i >= 0; i-- {
		n[i]++
		if n[i] != 0 {
			break
		}
	}
	return n
}
func Hint(n *Nonce, user string) {
	if user == "" {
		return
	}
	h := sha256.New()
	h.Write([]byte(user))
	h.Write(n[:16])
	copy(n[20:], h.Sum(nil)[:4])
}
func MatchesHint(n Nonce, user string) bool {
	v := n
	Hint(&v, user)
	return subtle.ConstantTimeCompare(v[20:], n[20:]) == 1
}
func Fresh(user string, rewrite func([]byte) error) (Nonce, error) {
	return fresh(rand.Reader, user, rewrite)
}
func fresh(r io.Reader, user string, rewrite func([]byte) error) (Nonce, error) {
	var n Nonce
	if _, e := io.ReadFull(r, n[:]); e != nil {
		return n, e
	}
	if rewrite != nil {
		if e := rewrite(n[:]); e != nil {
			return n, e
		}
	}
	Hint(&n, user)
	return n, nil
}

func Derive(h Key, slot int64) Key {
	s := Salt(slot)
	var k Key
	copy(k[:], pbkdf2.Key(h[:], s[:], 64, 32, sha256.New))
	return k
}
func New(key []byte) (cipher.AEAD, error) { return chacha20poly1305.NewX(key) }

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
