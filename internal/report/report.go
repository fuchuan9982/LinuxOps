package report

import (
	"encoding/csv"
	"github.com/fuchuan9982/LinuxOps/internal/model"
	"os"
)

func ExportTasks(path string, tasks []model.Task) error {
	f, e := os.Create(path)
	if e != nil {
		return e
	}
	defer f.Close()
	w := csv.NewWriter(f)
	defer w.Flush()
	_ = w.Write([]string{"task", "server", "address", "status", "exit_code", "started_at", "finished_at", "error", "output"})
	for _, t := range tasks {
		for _, r := range t.Results {
			if e = w.Write([]string{t.Name, r.ServerName, r.Address, r.Status, itoa(r.ExitCode), r.StartedAt.Format("2006-01-02 15:04:05"), r.FinishedAt.Format("2006-01-02 15:04:05"), r.Error, r.Output}); e != nil {
				return e
			}
		}
	}
	return w.Error()
}
func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	neg := ""
	if i < 0 {
		neg = "-"
		i = -i
	}
	b := []byte{}
	for i > 0 {
		b = append(b, byte('0'+i%10))
		i /= 10
	}
	for a, z := 0, len(b)-1; a < z; a, z = a+1, z-1 {
		b[a], b[z] = b[z], b[a]
	}
	return neg + string(b)
}
