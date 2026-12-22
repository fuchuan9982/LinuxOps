package report

import (
	"encoding/csv"
	"os"
	"strings"

	"github.com/fuchuan9982/LinuxOps/internal/model"
)

// ExportInspections writes collected read-only inspection results as a UTF-8 CSV.
// On Unix-like systems, the report is restricted to the current user. On Windows, file access follows the ACL of the user's profile directory.
func ExportInspections(path string, results []model.Inspection) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := f.Chmod(0600); err != nil {
		return err
	}
	w := csv.NewWriter(f)
	if err := w.Write([]string{"collected_at", "server_id", "server_name", "address", "hostname", "os", "kernel", "cpu_cores", "memory", "disk", "inodes", "load", "updates", "failed_units", "warnings"}); err != nil {
		return err
	}
	for _, r := range results {
		if err := w.Write([]string{
			r.CollectedAt.Format("2006-01-02 15:04:05"), r.ServerID, r.ServerName, r.Address,
			r.Hostname, r.OS, r.Kernel, r.CPU, r.Memory, r.Disk, r.Inodes, r.Load,
			r.Updates, r.FailedUnits, strings.Join(r.Warnings, " | "),
		}); err != nil {
			return err
		}
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return err
	}
	return f.Sync()
}
