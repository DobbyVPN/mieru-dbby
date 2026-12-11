package lifecycle

import (
	"context"
	"sync/atomic"
	"testing"
)

func TestCancellationCallbackStopAndJoin(t *testing.T) {
	for generation := 0; generation < 100; generation++ {
		ctx, cancel := context.WithCancel(context.Background())
		var calls atomic.Int32
		stop := AfterFunc(ctx, func() { calls.Add(1) })
		if !stop() {
			t.Fatal("fresh generation already stopped")
		}
		cancel()
		stop()
		if calls.Load() != 0 {
			t.Fatal("callback after completed stop")
		}
		ctx, cancel = context.WithCancel(context.Background())
		started, release := make(chan struct{}), make(chan struct{})
		stop = AfterFunc(ctx, func() { close(started); <-release; calls.Add(1) })
		cancel()
		<-started
		joined := make(chan struct{})
		go func() { stop(); close(joined) }()
		select {
		case <-joined:
			t.Fatal("stop returned before callback")
		default:
		}
		close(release)
		<-joined
		if calls.Load() != 1 {
			t.Fatal("callback generation duplicated")
		}
	}
}
