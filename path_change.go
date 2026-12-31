package mierudbby

import "time"

// InvalidateUDPPath prevents new admissions on existing UDP sockets. No
// session is moved, closed or replayed. A dial racing this call is reselected
// before it can carry a request. TCP underlays are unaffected.
func (c *Client) InvalidateUDPPath() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.draining {
		return 0
	}
	c.pathVersion++
	count := 0
	for _, u := range c.underlays {
		if !u.udp {
			continue
		}
		u.mu.Lock()
		if !u.closed && u.disabledAt.IsZero() {
			u.disabledAt = time.Now()
			u.disableReason = "path_changed"
			count++
		}
		u.mu.Unlock()
	}
	return count
}
