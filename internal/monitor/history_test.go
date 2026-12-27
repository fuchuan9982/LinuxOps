package monitor

import (
	"sync"
	"testing"
	"time"

	"github.com/fuchuan9982/LinuxOps/internal/model"
)

func TestHistoryKeepsNewestSamplesInOrder(t *testing.T) {
	h := NewHistory(3)
	for i := 1; i <= 4; i++ {
		h.Add(model.Metric{At: time.Unix(int64(i), 0), CPUPercent: float64(i)})
	}
	got := h.Recent(10)
	if len(got) != 3 || got[0].CPUPercent != 2 || got[2].CPUPercent != 4 {
		t.Fatalf("unexpected recent samples: %#v", got)
	}
}

func TestHistoryReturnsIndependentCopy(t *testing.T) {
	h := NewHistory(2)
	h.Add(model.Metric{CPUPercent: 10})
	got := h.Recent(1)
	got[0].CPUPercent = 99
	if again := h.Recent(1); again[0].CPUPercent != 10 {
		t.Fatalf("history was modified through returned slice: %#v", again)
	}
}

func TestHistoryConcurrentAddAndRecent(t *testing.T) {
	h := NewHistory(60)
	var wg sync.WaitGroup
	for worker := 0; worker < 8; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				h.Add(model.Metric{CPUPercent: float64(worker*200 + i)})
				_ = h.Recent(10)
			}
		}(worker)
	}
	wg.Wait()
	if got := h.Recent(100); len(got) != 60 {
		t.Fatalf("expected bounded history of 60, got %d", len(got))
	}
}
