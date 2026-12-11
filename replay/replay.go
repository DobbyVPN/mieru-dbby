// Package replay provides a bounded, two-generation replay filter.
package replay

import (
	"hash/fnv"
	"sync"
	"time"
)

type Cache struct {
	mu                sync.Mutex
	capacity          int
	expire            time.Time
	current, previous map[uint64]string
}

func New(capacity int) *Cache {
	if capacity < 0 {
		capacity = 0
	}
	return &Cache{capacity: capacity}
}
func (c *Cache) Check(block []byte, tag string, now time.Time) bool {
	if c == nil || c.capacity == 0 || len(block) < 16 {
		return false
	}
	if len(tag) > 128 {
		return true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.current == nil || now.Sub(c.expire) > 360*time.Second {
		c.current = make(map[uint64]string)
		c.previous = nil
		c.expire = now.Add(360 * time.Second)
	} else if len(c.current) >= c.capacity || now.After(c.expire) {
		c.previous = c.current
		c.current = make(map[uint64]string)
		c.expire = now.Add(360 * time.Second)
	}
	h := fnv.New64a()
	h.Write(block[:16])
	k := h.Sum64()
	if t, ok := c.current[k]; ok {
		return t == "" || tag == "" || t != tag
	}
	if t, ok := c.previous[k]; ok {
		// Keep the original owner when promoting a previous-generation entry.
		// A rejected source must not become the owner of subsequent retries.
		c.current[k] = t
		return t == "" || tag == "" || t != tag
	}
	c.current[k] = tag
	return false
}
