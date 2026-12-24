package monitor

import (
	"sync"
	"time"

	"github.com/fuchuan9982/LinuxOps/internal/model"
)

// History is a bounded, concurrency-safe in-memory metric history.
type History struct {
	mu       sync.RWMutex
	capacity int
	items    []model.Metric
}

func NewHistory(capacity int) *History {
	if capacity < 1 {
		capacity = 1
	}
	return &History{capacity: capacity, items: make([]model.Metric, 0, capacity)}
}

func (h *History) Add(m model.Metric) {
	if h == nil {
		return
	}
	if m.At.IsZero() {
		m.At = time.Now()
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.items) == h.capacity {
		copy(h.items, h.items[1:])
		h.items[len(h.items)-1] = m
		return
	}
	h.items = append(h.items, m)
}

// Recent returns a copy of the newest n samples, in chronological order.
func (h *History) Recent(n int) []model.Metric {
	if h == nil || n <= 0 {
		return nil
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	start := len(h.items) - n
	if start < 0 {
		start = 0
	}
	out := make([]model.Metric, len(h.items)-start)
	copy(out, h.items[start:])
	return out
}
