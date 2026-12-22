package monitor

import (
	"github.com/fuchuan9982/LinuxOps/internal/model"
	"reflect"
	"testing"
)

func TestAlertsAtAndAboveThreshold(t *testing.T) {
	got := Alerts(model.Metric{CPUPercent: 85, MemoryPercent: 92, SwapPercent: 51, DiskPercent: 10}, DefaultThresholds())
	want := []string{"CPU 85.0%（阈值 85.0%）", "内存 92.0%（阈值 90.0%）", "Swap 51.0%（阈值 50.0%）"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("alerts=%v want=%v", got, want)
	}
}

func TestAlertsCanBeDisabled(t *testing.T) {
	got := Alerts(model.Metric{CPUPercent: 99, MemoryPercent: 99, SwapPercent: 99, DiskPercent: 99}, Thresholds{})
	if len(got) != 0 {
		t.Fatalf("expected disabled alerts, got %v", got)
	}
}
[exit status 0]