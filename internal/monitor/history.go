package monitor

import (
	"sync"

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

// Add appends a metric and drops the oldest sample when the capacity is reached.
func (h *History) Add(m model.Metric) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.items) == h.capacity {
		copy(h.items, h.items[1:])
		h.items = h.items[:len(h.items)-1]
	}
	h.items = append(h.items, m)
}

// Recent returns up to n newest samples in chronological order.
func (h *History) Recent(n int) []model.Metric {
	if h == nil || n <= 0 {
		return nil
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	if n > len(h.items) {
		n = len(h.items)
	}
	start := len(h.items) - n
	out := make([]model.Metric, n)
	copy(out, h.items[start:])
	return out
}
