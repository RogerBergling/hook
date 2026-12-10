// Package events implements a tiny in-process fan-out hub for admin live
// updates. Slow subscribers are dropped rather than blocking capture.
package events

import (
	"sync"
	"time"
)

// Event is a compact notification emitted after a request is stored.
type Event struct {
	Type       string    `json:"type"`
	ID         int64     `json:"id"`
	UID        string    `json:"uid"`
	ReceivedAt time.Time `json:"received_at"`
	ClientIP   string    `json:"client_ip"`
	Method     string    `json:"method"`
	Host       string    `json:"host"`
	Path       string    `json:"path"`
	Status     int       `json:"status"`
	BodySize   int64     `json:"body_size"`
	SessionID  string    `json:"session_id"`
}

// Hub fans events out to subscribers.
type Hub struct {
	mu        sync.Mutex
	clients   map[chan Event]struct{}
	latest    Event
	hasLatest bool
}

// NewHub creates an empty hub.
func NewHub() *Hub {
	return &Hub{clients: make(map[chan Event]struct{})}
}

// Publish sends ev to every subscriber without blocking.
func (h *Hub) Publish(ev Event) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.latest = ev
	h.hasLatest = true
	for ch := range h.clients {
		select {
		case ch <- ev:
		default:
		}
	}
}

// Latest returns the most recently published event. It lets short-polling
// clients catch up without keeping a proxy connection open.
func (h *Hub) Latest() (Event, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.latest, h.hasLatest
}

// Subscribe returns a channel and a cancel function. The caller must call
// cancel when done.
func (h *Hub) Subscribe() (<-chan Event, func()) {
	ch := make(chan Event, 64)
	h.mu.Lock()
	h.clients[ch] = struct{}{}
	h.mu.Unlock()
	return ch, func() {
		h.mu.Lock()
		if _, ok := h.clients[ch]; ok {
			delete(h.clients, ch)
			close(ch)
		}
		h.mu.Unlock()
	}
}
