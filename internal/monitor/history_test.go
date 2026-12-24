package monitor

import (
	"sync"
	"testing"
	"time"

	"github.com/fuchuan9982/LinuxOps/internal/model"
)

func TestHistoryKeepsNewestSamples(t *testing.T) {
	h := NewHistory(3)
	for i := 1; i <= 5; i++ {
		h.Add(model.Metric{At: time.Unix(int64(i), 0), CPUPercent: float64(i)})
	}
	got := h.Recent(10)
	if len(got) != 3 || got[0].CPUPercent != 3 || got[2].CPUPercent != 5 {
		t.Fatalf("unexpected recent history: %#v", got)
	}
	got[0].CPUPercent = 99
	if h.Recent(1)[0].CPUPercent != 5 {
		t.Fatal("Recent must return an independent copy")
	}
}

func TestHistoryConcurrentAccess(t *testing.T) {
	h := NewHistory(32)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				h.Add(model.Metric{At: time.Now()})
				_ = h.Recent(10)
			}
		}()
	}
	wg.Wait()
	if got := len(h.Recent(100)); got != 32 {
		t.Fatalf("history size = %d, want 32", got)
	}
}
