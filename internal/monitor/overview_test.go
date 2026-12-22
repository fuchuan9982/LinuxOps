package monitor

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fuchuan9982/LinuxOps/internal/model"
)

func TestCollectBoundsConcurrencyAndPreservesOrder(t *testing.T) {
	servers := make([]model.Server, 30)
	for i := range servers {
		servers[i] = model.Server{ID: string(rune('a' + i)), Enabled: true}
	}
	var active, peak atomic.Int32
	got := Collect(context.Background(), servers, 4, func(ctx context.Context, s model.Server) (model.Metric, error) {
		n := active.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		time.Sleep(time.Millisecond)
		active.Add(-1)
		return model.Metric{CPUPercent: float64(s.ID[0])}, nil
	})
	if peak.Load() > 4 || peak.Load() < 2 {
		t.Fatalf("unexpected peak concurrency: %d", peak.Load())
	}
	for i, r := range got {
		if r.Server.ID != servers[i].ID || r.Err != nil || r.Metric.CPUPercent != float64(servers[i].ID[0]) {
			t.Fatalf("result %d not aligned with input: %+v", i, r)
		}
	}
}

func TestCollectReportsDisabledAndSamplingErrors(t *testing.T) {
	servers := []model.Server{{ID: "on", Enabled: true}, {ID: "off", Enabled: false}}
	wantErr := errors.New("offline")
	got := Collect(context.Background(), servers, 2, func(context.Context, model.Server) (model.Metric, error) {
		return model.Metric{}, wantErr
	})
	if !errors.Is(got[0].Err, wantErr) {
		t.Fatalf("sample error lost: %v", got[0].Err)
	}
	if got[1].Err == nil || got[1].Err.Error() != "server disabled" {
		t.Fatalf("disabled host not reported: %v", got[1].Err)
	}
}

func TestCollectCancellationMarksUnstartedHosts(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	servers := []model.Server{{ID: "one", Enabled: true}, {ID: "two", Enabled: true}}
	called := atomic.Bool{}
	got := Collect(ctx, servers, 1, func(context.Context, model.Server) (model.Metric, error) {
		called.Store(true)
		return model.Metric{}, nil
	})
	if called.Load() {
		t.Fatal("sampler ran after cancellation")
	}
	for _, r := range got {
		if !errors.Is(r.Err, context.Canceled) {
			t.Fatalf("expected cancellation, got %v", r.Err)
		}
	}
}
