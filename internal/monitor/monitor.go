package monitor

import (
	"context"
	"github.com/fuchuan9982/LinuxOps/internal/model"
	"github.com/fuchuan9982/LinuxOps/internal/sshclient"
	"strconv"
	"strings"
	"time"
)

// Network counters are cumulative bytes since boot; loopback is excluded.
const metrics = `cpu1=$(awk '/^cpu /{idle=$5+$6; total=$2+$3+$4+$5+$6+$7+$8; print total,idle; exit}' /proc/stat); sleep 1; cpu2=$(awk '/^cpu /{idle=$5+$6; total=$2+$3+$4+$5+$6+$7+$8; print total,idle; exit}' /proc/stat); awk -v a="$cpu1" -v b="$cpu2" 'BEGIN{split(a,x);split(b,y);dt=y[1]-x[1];di=y[2]-x[2];if(dt>0)printf "CPU %.2f\n",(dt-di)/dt*100;else print "CPU 0"}'; free -b | awk '/Mem:/{printf "MEM %.2f\n",$3/$2*100} /Swap:/{if($2>0)printf "SWAP %.2f\n",$3/$2*100;else print "SWAP 0"}'; df -P / | awk 'NR==2{gsub("%","",$5);print "DISK "$5}'; awk '{print "LOAD "$1}' /proc/loadavg; cat /proc/uptime | awk '{print "UP "$1}'; awk 'NR>2 && $1!="lo:" {gsub(/:/,"",$1); rx+=$2; tx+=$10} END {printf "RX %d\nTX %d\n",rx,tx}' /proc/net/dev`

func Sample(c *sshclient.Client) (model.Metric, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return SampleContext(ctx, c)
}

// SampleContext bounds remote command execution and lets a stopped monitor
// interrupt an in-flight SSH command instead of waiting for it indefinitely.
func SampleContext(ctx context.Context, c *sshclient.Client) (model.Metric, error) {
	m := model.Metric{At: time.Now()}
	o, _, e := c.RunContext(ctx, metrics)
	if e != nil {
		return m, e
	}
	return ParseOutput(o, m.At), nil
}

func ParseOutput(o string, at time.Time) model.Metric {
	m := model.Metric{At: at}
	for _, l := range strings.Split(o, "\n") {
		p := strings.Fields(l)
		if len(p) != 2 {
			continue
		}
		v, _ := strconv.ParseFloat(p[1], 64)
		switch p[0] {
		case "CPU":
			m.CPUPercent = v
		case "MEM":
			m.MemoryPercent = v
		case "SWAP":
			m.SwapPercent = v
		case "DISK":
			m.DiskPercent = v
		case "LOAD":
			m.Load1 = v
		case "UP":
			m.Uptime = p[1]
		case "RX":
			m.RXBytes, _ = strconv.ParseUint(p[1], 10, 64)
		case "TX":
			m.TXBytes, _ = strconv.ParseUint(p[1], 10, 64)
		}
	}
	return m
}

// RetryDelay returns a bounded exponential backoff for failed monitor polls.
// A successful poll should reset the failure count to zero.
func RetryDelay(base time.Duration, failures int) time.Duration {
	if base < 5*time.Second {
		base = 5 * time.Second
	}
	if failures < 1 {
		return base
	}
	if failures > 6 {
		failures = 6
	}
	d := base * time.Duration(1<<uint(failures))
	if d > 5*time.Minute {
		return 5 * time.Minute
	}
	return d
}
