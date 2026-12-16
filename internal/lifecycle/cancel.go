// Package lifecycle owns cancellation callbacks through their completion.
package lifecycle

import (
	"context"
	"errors"
	"io"
	"sync"
)

// AfterFunc returns a stop function that also joins a callback already running.
// A callback must be bounded and must not invoke its own stop function.
func AfterFunc(ctx context.Context, callback func()) func() bool {
	done := make(chan struct{})
	var complete sync.Once
	finish := func() { complete.Do(func() { close(done) }) }
	stop := context.AfterFunc(ctx, func() {
		defer finish()
		callback()
	})
	return func() bool {
		stopped := stop()
		if stopped {
			finish()
		}
		<-done
		return stopped
	}
}

func OpenTransport[T io.Closer](ctx context.Context, hook, fallback func(context.Context, string, string) (T, error), network, address string) (T, error) {
	var zero T
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if hook == nil {
		hook = fallback
	}
	v, err := hook(ctx, network, address)
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	if err != nil {
		if any(v) != nil {
			v.Close()
		}
		return zero, err
	}
	if any(v) == nil {
		return zero, errors.New("transport returned nil")
	}
	return v, nil
}
