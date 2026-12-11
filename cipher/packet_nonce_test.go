package cipher

import (
	"bytes"
	"encoding/binary"
	"math"
	"reflect"
	"sync"
	"testing"
)

func TestPacketNoncePermutationAndSafePayloadSeparation(t *testing.T) {
	var generator PacketNonces
	prefix := bytes.Repeat([]byte{0xa5}, 12)
	const packets = 100001
	seen := make(map[uint64]bool, packets)
	var previous uint64
	rises, falls := 0, 0
	for i := 0; i < packets; i++ {
		n, err := generator.Next("alice", func(n []byte) error { copy(n, prefix); return nil })
		if err != nil {
			t.Fatalf("packet %d: %v", i, err)
		}
		counter := binary.BigEndian.Uint64(n[12:20])
		if seen[counter] || !MatchesHint(n, "alice") || !bytes.Equal(n[:12], prefix) {
			t.Fatal("permutation collision, rewrite or hint", i, n)
		}
		seen[counter] = true
		if i > 0 {
			if counter > previous {
				rises++
			} else {
				falls++
			}
		}
		if binary.BigEndian.Uint32(n[20:24]) == math.MaxUint32 {
			t.Fatal("unsafe payload carry", n)
		}
		payload := Inc(n)
		if payload == n || !bytes.Equal(payload[12:20], n[12:20]) {
			t.Fatal("payload changed the unique counter", n, payload)
		}
		previous = counter
	}
	if rises < packets/4 || falls < packets/4 {
		t.Fatal("counter is distinguishably monotonic", rises, falls)
	}
	// Retained generator state is fixed; no reservation history can grow.
	typ := reflect.TypeOf(&generator).Elem()
	for i := 0; i < typ.NumField(); i++ {
		kind := typ.Field(i).Type.Kind()
		if kind == reflect.Map || kind == reflect.Slice || kind == reflect.Pointer {
			t.Fatal("generator retains variable-sized state", typ.Field(i).Name)
		}
	}
	generator.next = math.MaxUint64 - 1
	for _, counter := range []uint64{math.MaxUint64 - 1, math.MaxUint64} {
		last, err := generator.Next("", func(n []byte) error { clear(n[20:24]); return nil })
		if err != nil || binary.BigEndian.Uint64(last[12:20]) != generator.permute(counter) {
			t.Fatal(last, err)
		}
	}
	for i := 0; i < 2; i++ {
		if _, err := generator.Next("alice", nil); err != ErrNonceReuse {
			t.Fatal("counter wrapped", err)
		}
	}
}

func TestPacketNonceRejectsPayloadCarry(t *testing.T) {
	var g PacketNonces
	n, err := g.Next("", func(n []byte) error {
		for i := 20; i < 24; i++ {
			n[i] = 255
		}
		return nil
	})
	if err != nil || g.next < 2 || binary.BigEndian.Uint32(n[20:24]) == math.MaxUint32 {
		t.Fatal("forbidden tail was not retried", n, g.next, err)
	}
	// Burn the final counter on a forbidden tail: retry must fail closed.
	g.next = math.MaxUint64
	if _, err = g.Next("", func(n []byte) error {
		for i := 20; i < 24; i++ {
			n[i] = 255
		}
		return nil
	}); err != ErrNonceReuse {
		t.Fatal("carry retry wrapped the counter", err)
	}
}

func TestConcurrentPacketNonceAllocation(t *testing.T) {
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
		if seen[n] {
			t.Fatal("concurrent reuse", n)
		}
		seen[n] = true
	}
	if len(seen) != 4096 {
		t.Fatal(len(seen))
	}
}
