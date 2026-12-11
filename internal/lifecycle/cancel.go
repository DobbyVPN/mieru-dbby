// Package lifecycle owns cancellation callbacks through their completion.
package lifecycle

import (
	"context"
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
