package cipher

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"math"
	"sync"
)

// PacketNonces owns an instance-wide counter and a randomly keyed 64-bit
// permutation, shared across keys and directions. No operation nonce is retained.
// Independent instances still have a residual collision risk when shaping and
// hints leave only 64 variable bits; they cannot coordinate global uniqueness.
type PacketNonces struct {
	once      sync.Once
	mu        sync.Mutex
	next      uint64
	key       [32]byte
	exhausted bool
	err       error
}

// permute is an eight-round balanced Feistel network. Every round is invertible
// regardless of its round function, so distinct inputs always have distinct
// outputs. SHA-256 supplies a keyed, domain-separated 32-bit round function.
func (g *PacketNonces) permute(counter uint64) uint64 {
	left, right := uint32(counter>>32), uint32(counter)
	var input [37]byte
	copy(input[:32], g.key[:])
	for round := byte(0); round < 8; round++ {
		input[32] = round
		binary.BigEndian.PutUint32(input[33:], right)
		h := sha256.Sum256(input[:])
		left, right = right, left^binary.BigEndian.Uint32(h[:4])
	}
	return uint64(left)<<32 | uint64(right)
}

func (g *PacketNonces) reserve() (uint64, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.exhausted {
		return 0, ErrNonceReuse
	}
	counter := g.next
	if counter == math.MaxUint64 {
		g.exhausted = true
	} else {
		g.next++
	}
	return counter, nil
}

func (g *PacketNonces) Next(user string, rewrite func([]byte) error) (Nonce, error) {
	g.once.Do(func() { _, g.err = io.ReadFull(rand.Reader, g.key[:]) })
	if g.err != nil {
		return Nonce{}, g.err
	}
	n, err := fresh(rand.Reader, "", rewrite)
	if err != nil {
		return Nonce{}, err
	}
	for {
		counter, err := g.reserve()
		if err != nil {
			return Nonce{}, err
		}
		binary.BigEndian.PutUint64(n[12:20], g.permute(counter))
		Hint(&n, user)
		if binary.BigEndian.Uint32(n[20:24]) != math.MaxUint32 {
			return n, nil
		}
		// Never let the payload's N+1 carry into the permuted counter. Burn
		// this counter and retry. Refresh the tail for senders without a hint.
		if _, err := io.ReadFull(rand.Reader, n[20:24]); err != nil {
			return Nonce{}, err
		}
	}
}
