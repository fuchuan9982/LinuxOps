package batch

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fuchuan9982/LinuxOps/internal/model"
	"github.com/fuchuan9982/LinuxOps/internal/sshclient"
)

func TestExecuteMarksAllTargetsCancelledWhenContextAlreadyCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	servers := []model.Server{
		{ID: "a", Name: "alpha", Address: "192.0.2.1", Username: "ubuntu", Port: 22, Enabled: true},
		{ID: "b", Name: "beta", Address: "192.0.2.2", Username: "ubuntu", Port: 22, Enabled: true},
	}
	got := (Runner{Concurrency: 2, Timeout: time.Second}).Execute(ctx, servers, "hostname", nil)
	if len(got) != len(servers) {
		t.Fatalf("got %d results, want %d", len(got), len(servers))
	}
	for i, result := range got {
		if result.Status != "cancelled" {
			t.Errorf("result %d status = %q, want cancelled", i, result.Status)
		}
		if result.ServerID != servers[i].ID {
			t.Errorf("result %d server ID = %q, want %q", i, result.ServerID, servers[i].ID)
		}
	}
}

func TestExecuteSkipsDisabledServers(t *testing.T) {
	got := (Runner{Concurrency: 1}).Execute(context.Background(), []model.Server{{ID: "disabled", Enabled: false}}, "true", nil)
	if len(got) != 1 {
		t.Fatalf("got %d results, want one slot", len(got))
	}
	if got[0].Status != "" {
		t.Fatalf("disabled server should not execute, got status %q", got[0].Status)
	}
}

func TestExecuteBoundsConcurrencyAndPreservesOrder(t *testing.T) {
	servers := make([]model.Server, 12)
	for i := range servers {
		servers[i] = model.Server{ID: string(rune('a' + i)), Name: "n", Enabled: true}
	}
	var running, peak atomic.Int32
	dialErr := errors.New("test dial stop")
	runner := Runner{Concurrency: 3, Dial: func(ctx context.Context, s model.Server, _ string, _ time.Duration) (*sshclient.Client, error) {
		cur := running.Add(1)
		for {
			p := peak.Load()
			if cur <= p || peak.CompareAndSwap(p, cur) {
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
		running.Add(-1)
		return nil, dialErr
	}}
	got := runner.Execute(context.Background(), servers, "true", nil)
	if peak.Load() > 3 {
		t.Fatalf("concurrency exceeded: peak %d", peak.Load())
	}
	for i, res := range got {
		if res.ServerID != servers[i].ID || res.Status != "failed" || res.Error != dialErr.Error() {
			t.Fatalf("result %d = %+v", i, res)
		}
	}
}

func TestExecuteRunsPrepareFailureWithoutDialing(t *testing.T) {
	called := false
	runner := Runner{Concurrency: 1, Dial: func(context.Context, model.Server, string, time.Duration) (*sshclient.Client, error) {
		called = true
		return nil, nil
	}}
	got := runner.Execute(context.Background(), []model.Server{{ID: "a", Enabled: true}}, "true", func(*model.Server) error {
		return errors.New("vault unavailable")
	})
	if called || len(got) != 1 || got[0].Status != "failed" || got[0].Error != "vault unavailable" {
		t.Fatalf("called=%v got=%+v", called, got)
	}
}

func TestStatusForContextErrors(t *testing.T) {
	if got := statusForError(context.Canceled); got != "cancelled" {
		t.Errorf("cancel status = %q", got)
	}
	if got := statusForError(context.DeadlineExceeded); got != "timeout" {
		t.Errorf("timeout status = %q", got)
	}
	if got := statusForError(context.DeadlineExceeded); got == "failed" {
		t.Errorf("deadline should not be marked as ordinary failure")
	}
}
