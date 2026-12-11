package cipher

import (
	"bytes"
	"encoding/binary"
	"math"
	"reflect"
	"sync"
	"testing"
)

func TestAstraM2MillionPacketNoncesAndHintCarry(t *testing.T) {
	var generator PacketNonces
	prefix := bytes.Repeat([]byte{0xa5}, 12)
	var previous uint64
	for i := 0; i < 1000001; i++ {
		n, err := generator.Next("alice", func(n []byte) error { copy(n, prefix); return nil })
		if err != nil {
			t.Fatalf("packet %d: %v", i, err)
		}
		counter := binary.BigEndian.Uint64(n[12:20])
		if counter&1 != 0 || i > 0 && counter != previous+2 || !MatchesHint(n, "alice") || !bytes.Equal(n[:12], prefix) {
			t.Fatal("counter, rewrite or hint", i, n)
		}
		if i%2 == 0 { // force the full four-byte hint carry into the counter
			for j := 20; j < 24; j++ {
				n[j] = 255
			}
		}
		payload := Inc(n)
		pc := binary.BigEndian.Uint64(payload[12:20])
		if payload == n || pc < counter || pc > counter+1 || i > 0 && pc <= previous+1 {
			t.Fatal("metadata/payload collision", i, n, payload)
		}
		if i%2 == 0 && pc != counter+1 {
			t.Fatal("forced carry was not exercised")
		}
		// All previous operations have counter <= previous+1. Both of this
		// packet's counters exceed that bound, proving disjointness without a
		// million-entry test map. The two operations also differ within a packet.
		previous = counter
	}
	// Retained generator state is fixed; no reservation history can grow.
	typ := reflect.TypeOf(&generator).Elem()
	for i := 0; i < typ.NumField(); i++ {
		kind := typ.Field(i).Type.Kind()
		if kind == reflect.Map || kind == reflect.Slice || kind == reflect.Pointer {
			t.Fatal("generator retains variable-sized state", typ.Field(i).Name)
		}
	}
	generator.next.Store(math.MaxUint64 - 3)
	last, err := generator.Next("alice", nil)
	if err != nil || binary.BigEndian.Uint64(last[12:20]) != math.MaxUint64-3 {
		t.Fatal(last, err)
	}
	for i := 0; i < 2; i++ {
		if _, err = generator.Next("alice", nil); err != ErrNonceReuse {
			t.Fatal("counter wrapped", err)
		}
	}
}

func TestAstraM2ConcurrentPacketNonceAllocation(t *testing.T) {
	var g PacketNonces
	var wg sync.WaitGroup
	allocated := make(chan uint64, 4096)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 512; j++ {
				n, err := g.Next("alice", nil)
				if err != nil {
					t.Error(err)
					return
				}
				allocated <- binary.BigEndian.Uint64(n[12:20])
			}
		}()
	}
	wg.Wait()
	close(allocated)
	seen := map[uint64]bool{}
	for n := range allocated {
		if seen[n] || n&1 != 0 {
			t.Fatal("concurrent reuse", n)
		}
		seen[n] = true
	}
	if len(seen) != 4096 {
		t.Fatal(len(seen))
	}
}
