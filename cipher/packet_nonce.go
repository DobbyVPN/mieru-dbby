package cipher

import (
	"crypto/rand"
	"encoding/binary"
	"io"
	"math"
	"sync"
	"sync/atomic"
)

// PacketNonces owns an instance-wide even counter, shared across keys and
// directions. No operation nonce is retained. The random starting offset keeps
// independently started instances from following identical shaped sequences.
// Independent instances still have a residual collision risk when shaping and
// hints leave only 64 variable bits; they cannot coordinate global uniqueness.
type PacketNonces struct {
	once sync.Once
	next atomic.Uint64
	err  error
}

func (g *PacketNonces) Next(user string, rewrite func([]byte) error) (Nonce, error) {
	g.once.Do(func() {
		var salt [16]byte
		_, g.err = io.ReadFull(rand.Reader, salt[:])
		// Start in the lower half, even: every instance has at least 2^62
		// packets available before the counter's fail-closed exhaustion.
		g.next.Store(binary.BigEndian.Uint64(salt[8:]) & (math.MaxInt64 - 1))
	})
	if g.err != nil {
		return Nonce{}, g.err
	}
	n, err := fresh(rand.Reader, "", rewrite)
	if err != nil {
		return Nonce{}, err
	}
	for {
		counter := g.next.Load()
		if counter == math.MaxUint64-1 {
			return Nonce{}, ErrNonceReuse
		}
		if g.next.CompareAndSwap(counter, counter+2) {
			binary.BigEndian.PutUint64(n[12:20], counter)
			Hint(&n, user)
			return n, nil
		}
	}
}
