package monitor

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fuchuan9982/LinuxOps/internal/model"
)

// Exercise the intended upper inventory size without opening network sessions.
func TestCollect500HostsStress(t *testing.T) {
	servers := make([]model.Server, 500)
	for i := range servers {
		servers[i] = model.Server{ID: fmt.Sprintf("srv-%03d", i), Enabled: true}
	}
	var active, peak, sampled atomic.Int32
	got := Collect(context.Background(), servers, 100, func(ctx context.Context, s model.Server) (model.Metric, error) {
		n := active.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		time.Sleep(100 * time.Microsecond)
		sampled.Add(1)
		active.Add(-1)
		return model.Metric{CPUPercent: float64(sampled.Load())}, nil
	})
	if len(got) != 500 {
		t.Fatalf("want 500 results, got %d", len(got))
	}
	if peak.Load() > 64 || peak.Load() < 2 {
		t.Fatalf("concurrency cap not enforced: peak=%d", peak.Load())
	}
	if sampled.Load() != 500 {
		t.Fatalf("want 500 samples, got %d", sampled.Load())
	}
	for i, result := range got {
		if result.Server.ID != servers[i].ID || result.Err != nil {
			t.Fatalf("result order/status mismatch at %d: %+v", i, result)
		}
	}
}
