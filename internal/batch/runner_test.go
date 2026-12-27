package batch

import (
	"context"
	"testing"
	"time"

	"github.com/fuchuan9982/LinuxOps/internal/model"
)

func TestExecuteMarksAllTargetsCancelledWhenContextAlreadyCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	servers := []model.Server{
		{ID: "a", Name: "alpha", Address: "192.0.2.1", Username: "ubuntu", Port: 22, Enabled: true},
		{ID: "b", Name: "beta", Address: "192.0.2.2", Username: "ubuntu", Port: 22, Enabled: true},
	}
	got := (Runner{Concurrency: 2, Timeout: time.Second}).Execute(ctx, servers, "hostname", func(model.Server) string { return "" })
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
	got := (Runner{Concurrency: 1}).Execute(context.Background(), []model.Server{{ID: "disabled", Enabled: false}}, "true", func(model.Server) string { return "" })
	if len(got) != 1 {
		t.Fatalf("got %d results, want one slot", len(got))
	}
	if got[0].Status != "" {
		t.Fatalf("disabled server should not execute, got status %q", got[0].Status)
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