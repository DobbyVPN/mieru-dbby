package replay

import (
	"testing"
	"time"
)

func TestGenerationsAndTags(t *testing.T) {
	now := time.Unix(1000, 0)
	c := New(2)
	a, b, d := make([]byte, 16), make([]byte, 16), make([]byte, 16)
	b[0] = 1
	d[0] = 2
	if c.Check(a, "x", now) || c.Check(a, "x", now) {
		t.Fatal("same-source resend rejected")
	}
	if !c.Check(a, "y", now) {
		t.Fatal("cross-source replay accepted")
	}
	if c.Check(b, "", now) {
		t.Fatal("new entry")
	}
	empty := New(2)
	if empty.Check(b, "", now) || !empty.Check(b, "", now) {
		t.Fatal("empty tag")
	}
	if c.Check(d, "", now) {
		t.Fatal("new entry")
	}
	if !c.Check(a, "", now) {
		t.Fatal("previous generation missed")
	}
	if c.Check(a, "", now.Add(721*time.Second)) {
		t.Fatal("stale generations survived")
	}
	if New(0).Check(a, "", now) {
		t.Fatal("disabled")
	}
}

func TestCrossSourceReplayCannotTakeOwnershipAfterRotation(t *testing.T) {
	now := time.Unix(1000, 0)
	c := New(2)
	nonce := make([]byte, 24)
	other := make([]byte, 24)
	other[0] = 1
	original := "192.0.2.1:1000"
	replayer := "192.0.2.2:2000"
	if c.Check(nonce, original, now) || c.Check(nonce, original, now) {
		t.Fatal("same-source retry rejected")
	}
	c.Check(other, original, now)
	for i := 0; i < 2; i++ {
		if !c.Check(nonce, replayer, now) {
			t.Fatalf("cross-source replay %d accepted", i+1)
		}
	}
	if c.Check(nonce, original, now) {
		t.Fatal("original source lost ownership")
	}
}
