package inspection

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fuchuan9982/LinuxOps/internal/model"
)

func TestCollect500HostsBoundedAndOrdered(t *testing.T) {
	servers := make([]model.Server, 500)
	for i := range servers {
		servers[i] = model.Server{ID: fmt.Sprint(i), Name: fmt.Sprintf("host-%03d", i), Enabled: true}
	}
	var active, peak, count atomic.Int64
	results := Collect(context.Background(), servers, 100, func(ctx context.Context, s model.Server) (model.Inspection, error) {
		n := active.Add(1)
		for {
			old := peak.Load()
			if n <= old || peak.CompareAndSwap(old, n) {
				break
			}
		}
		defer active.Add(-1)
		count.Add(1)
		time.Sleep(100 * time.Microsecond)
		return model.Inspection{ServerID: s.ID, ServerName: s.Name}, nil
	})
	if len(results) != 500 || count.Load() != 500 {
		t.Fatalf("results=%d sampled=%d", len(results), count.Load())
	}
	if peak.Load() > 64 || peak.Load() < 2 {
		t.Fatalf("peak concurrency=%d", peak.Load())
	}
	for i, r := range results {
		if r.Server.ID != servers[i].ID || r.Err != nil {
			t.Fatalf("result %d mismatch: %+v", i, r)
		}
	}
}

func TestCollectDisabledAndCancelled(t *testing.T) {
	servers := []model.Server{{ID: "a", Enabled: true}, {ID: "b", Enabled: false}, {ID: "c", Enabled: true}}
	ctx, cancel := context.WithCancel(context.Background())
	results := Collect(ctx, servers, 1, func(ctx context.Context, s model.Server) (model.Inspection, error) {
		cancel()
		return model.Inspection{ServerID: s.ID}, nil
	})
	if results[1].Err == nil {
		t.Fatal("disabled host should have an error")
	}
	if results[2].Err == nil {
		t.Fatal("cancelled host should have an error")
	}
}
