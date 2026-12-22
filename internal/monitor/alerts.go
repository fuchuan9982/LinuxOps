package monitor

import (
	"fmt"
	"github.com/fuchuan9982/LinuxOps/internal/model"
)

// Thresholds defines warning levels for percentage-based resource metrics.
type Thresholds struct{ CPU, Memory, Swap, Disk float64 }

// DefaultThresholds are conservative warning levels, not hard failure limits.
func DefaultThresholds() Thresholds { return Thresholds{CPU: 85, Memory: 90, Swap: 50, Disk: 85} }

// Alerts returns deterministic warnings for metrics at or above configured limits.
// A zero or negative threshold disables that check.
func Alerts(m model.Metric, limits Thresholds) []string {
	checks := []struct {
		name         string
		value, limit float64
	}{
		{"CPU", m.CPUPercent, limits.CPU}, {"内存", m.MemoryPercent, limits.Memory},
		{"Swap", m.SwapPercent, limits.Swap}, {"磁盘", m.DiskPercent, limits.Disk},
	}
	var out []string
	for _, c := range checks {
		if c.limit > 0 && c.value >= c.limit {
			out = append(out, fmt.Sprintf("%s %.1f%%（阈值 %.1f%%）", c.name, c.value, c.limit))
		}
	}
	return out
}
[exit status 0]