package monitor

import (
	"github.com/fuchuan9982/LinuxOps/internal/model"
	"github.com/fuchuan9982/LinuxOps/internal/sshclient"
	"strconv"
	"strings"
	"time"
)

// Network counters are cumulative bytes since boot; loopback is excluded.
const metrics = `awk '/^cpu /{t=$2+$3+$4+$5+$6+$7+$8; i=$5; printf "CPU %.2f\\n",(t-i)/t*100}' /proc/stat; free -b | awk '/Mem:/{printf "MEM %.2f\\n",$3/$2*100} /Swap:/{if($2>0)printf "SWAP %.2f\\n",$3/$2*100;else print "SWAP 0"}'; df -P / | awk 'NR==2{gsub("%","",$5);print "DISK "$5}'; awk '{print "LOAD "$1}' /proc/loadavg; cat /proc/uptime | awk '{print "UP "$1}'; awk -F'[: ]+' 'NR>2 && $1!="lo" {rx+=$3; tx+=$11} END {printf "RX %d\\nTX %d\\n",rx,tx}' /proc/net/dev`

func Sample(c *sshclient.Client) (model.Metric, error) {
	o, _, e := c.Run(metrics)
	m := model.Metric{At: time.Now()}
	if e != nil {
		return m, e
	}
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
	return m, nil
}
