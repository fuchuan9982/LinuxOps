package monitor

import (
	"testing"
	"time"
)

func TestParseOutput(t *testing.T) {
	at := time.Date(2026, 12, 22, 1, 2, 3, 0, time.UTC)
	got := ParseOutput("CPU 12.5\nMEM 45.0\nSWAP 0\nDISK 70\nLOAD 1.25\nUP 1234.5\nRX 1000\nTX 2000\n", at)
	if got.CPUPercent != 12.5 || got.MemoryPercent != 45 || got.SwapPercent != 0 || got.DiskPercent != 70 || got.Load1 != 1.25 {
		t.Fatalf("unexpected metrics: %#v", got)
	}
	if got.Uptime != "1234.5" || got.RXBytes != 1000 || got.TXBytes != 2000 || !got.At.Equal(at) {
		t.Fatalf("unexpected counters/timestamp: %#v", got)
	}
}