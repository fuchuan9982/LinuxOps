package report

import (
	"encoding/csv"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/fuchuan9982/LinuxOps/internal/model"
)

func TestExportInspections(t *testing.T) {
	path := filepath.Join(t.TempDir(), "inspection.csv")
	at := time.Date(2026, 12, 22, 10, 30, 0, 0, time.Local)
	input := []model.Inspection{{
		ServerID: "srv-1", ServerName: "生产节点", Address: "192.0.2.10", Hostname: "node-a",
		OS: "Ubuntu 22.04", Kernel: "6.8.0", CPU: "2", Memory: "Mem: 2Gi", Disk: "/dev/sda 50G",
		Inodes: "Filesystem Inodes IUsed", Load: "0.10", Updates: "3", FailedUnits: "ssh.service",
		Warnings: []string{"存在失败服务", "有可用更新"}, CollectedAt: at,
	}}
	if err := ExportInspections(path, input); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rows, err := csv.NewReader(f).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("expected header and one row, got %d", len(rows))
	}
	if rows[1][1] != "srv-1" || rows[1][2] != "生产节点" || rows[1][12] != "3" || rows[1][14] != "存在失败服务 | 有可用更新" {
		t.Fatalf("unexpected exported row: %#v", rows[1])
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		t.Fatalf("report permissions too broad: %o", info.Mode().Perm())
	}
}

func TestExportInspectionHTML(t *testing.T) {
	path := filepath.Join(t.TempDir(), "inspection.html")
	input := []model.Inspection{{ServerID: "srv-1", ServerName: "<生产节点>", Address: "192.0.2.1", OS: "Ubuntu 22.04", Warnings: []string{"<script>alert(1)</script>"}, CollectedAt: time.Now()}}
	if err := ExportInspectionHTML(path, input); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	content := string(b)
	if strings.Contains(content, "<script>alert(1)</script>") || !strings.Contains(content, "&lt;script&gt;") || !strings.Contains(content, "LinuxOps 服务器巡检报告") {
		t.Fatalf("HTML escaping or report content failed: %s", content)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		t.Fatalf("report permissions too broad: %o", info.Mode().Perm())
	}
}
