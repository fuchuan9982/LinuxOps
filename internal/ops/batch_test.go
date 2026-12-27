package ops

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fuchuan9982/LinuxOps/internal/model"
)

func TestRunBatchBoundedAndOrdered(t *testing.T) {
	hosts := make([]model.Server, 120)
	for i := range hosts {
		hosts[i] = model.Server{ID: fmt.Sprint(i), Name: fmt.Sprintf("host-%d", i), Enabled: true}
	}
	var active, peak atomic.Int64
	got := RunBatch(context.Background(), hosts, 100, time.Second, func(ctx context.Context, s model.Server) (string, error) {
		n := active.Add(1)
		for {
			old := peak.Load()
			if n <= old || peak.CompareAndSwap(old, n) {
				break
			}
		}
		defer active.Add(-1)
		time.Sleep(time.Millisecond)
		return s.ID, nil
	})
	if peak.Load() > 64 || peak.Load() < 2 {
		t.Fatalf("peak=%d", peak.Load())
	}
	for i, r := range got {
		if r.Status != "success" || r.Output != hosts[i].ID || r.Server.ID != hosts[i].ID {
			t.Fatalf("result %d: %+v", i, r)
		}
	}
}

func TestRunBatchCancellationAndDisabled(t *testing.T) {
	hosts := []model.Server{{ID: "a", Enabled: true}, {ID: "b", Enabled: false}, {ID: "c", Enabled: true}}
	ctx, cancel := context.WithCancel(context.Background())
	got := RunBatch(ctx, hosts, 1, time.Second, func(ctx context.Context, s model.Server) (string, error) { cancel(); return "ok", nil })
	if got[0].Status != "success" || got[1].Status != "skipped" || got[2].Status != "cancelled" {
		t.Fatalf("results: %+v", got)
	}
}
