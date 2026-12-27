package inspection

import (
	"context"
	"github.com/fuchuan9982/LinuxOps/internal/model"
	"github.com/fuchuan9982/LinuxOps/internal/sshclient"
	"strings"
	"time"
)

const command = `printf 'HOSTNAME\n'; hostname; printf '\nOS\n'; . /etc/os-release 2>/dev/null; echo "${PRETTY_NAME:-unknown}"; printf '\nKERNEL\n'; uname -r; printf '\nCPU\n'; nproc; printf '\nMEMORY\n'; free -h; printf '\nDISK\n'; df -hP; printf '\nINODES\n'; df -iP; printf '\nLOAD\n'; uptime; printf '\nFAILED_UNITS\n'; systemctl --failed --no-legend 2>/dev/null | head -30; printf '\nUPDATES\n'; if command -v apt-get >/dev/null; then apt list --upgradable 2>/dev/null | tail -n +2 | wc -l; elif command -v dnf >/dev/null; then dnf -q check-update 2>/dev/null | wc -l; else echo unknown; fi`

func Run(c *sshclient.Client, s model.Server) (model.Inspection, error) {
	return RunContext(context.Background(), c, s)
}

func RunContext(ctx context.Context, c *sshclient.Client, s model.Server) (model.Inspection, error) {
	out, _, e := c.RunContext(ctx, command)
	r := model.Inspection{ServerID: s.ID, ServerName: s.Name, Address: s.Address, CollectedAt: time.Now()}
	if e != nil {
		r.Warnings = append(r.Warnings, e.Error())
		return r, e
	}
	section := ""
	for _, line := range strings.Split(out, "\n") {
		t := strings.TrimSpace(line)
		switch t {
		case "HOSTNAME", "OS", "KERNEL", "CPU", "MEMORY", "DISK", "INODES", "LOAD", "FAILED_UNITS", "UPDATES":
			section = t
			continue
		}
		if t == "" {
			continue
		}
		switch section {
		case "HOSTNAME":
			r.Hostname = t
		case "OS":
			r.OS = t
		case "KERNEL":
			r.Kernel = t
		case "CPU":
			r.CPU = t
		case "MEMORY":
			r.Memory += t + "\n"
		case "DISK":
			r.Disk += t + "\n"
		case "INODES":
			r.Inodes += t + "\n"
		case "LOAD":
			r.Load = t
		case "FAILED_UNITS":
			r.FailedUnits += t + "\n"
		case "UPDATES":
			r.Updates = t
		}
	}
	if strings.TrimSpace(r.FailedUnits) != "" {
		r.Warnings = append(r.Warnings, "存在失败的 systemd 单元")
	}
	return r, nil
}
