// Package cipher implements the credential schedule and XChaCha20-Poly1305 contexts.
package cipher

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"sync"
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
