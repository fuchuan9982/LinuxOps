package storage

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fuchuan9982/LinuxOps/internal/model"
)

func writeCSV(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "servers.csv")
	if err := os.WriteFile(p, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestImportCSVValidAndDefaults(t *testing.T) {
	p := writeCSV(t, "id,name,address,username,group,enabled\ns1,Ubuntu,192.0.2.10,ubuntu,prod,true\n")
	got, err := ImportCSV(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Port != 22 || !got[0].Enabled {
		t.Fatalf("unexpected import: %#v", got)
	}
}

func TestImportCSVRejectsSecrets(t *testing.T) {
	for _, header := range []string{"password", "api_key", "access-token", "key passphrase", "ssh_private_key", "authorization"} {
		p := writeCSV(t, "id,name,address,username,"+header+"\ns1,host,192.0.2.1,root,secret\n")
		if _, err := ImportCSV(p); err == nil || !strings.Contains(err.Error(), "敏感列") {
			t.Errorf("expected sensitive column rejection for %q, got %v", header, err)
		}
	}
}

func TestImportCSVRejectsDuplicateIDAndInvalidPort(t *testing.T) {
	for _, body := range []string{
		"id,name,address,username\ns1,a,192.0.2.1,root\ns1,b,192.0.2.2,root\n",
		"id,name,address,username,port\ns1,a,192.0.2.1,root,65536\n",
		"id,name,address,username\ns1,,192.0.2.1,root\n",
	} {
		if _, err := ImportCSV(writeCSV(t, body)); err == nil {
			t.Fatalf("expected rejection for %q", body)
		}
	}
}

func TestExportCSVDoesNotExportPassword(t *testing.T) {
	p := filepath.Join(t.TempDir(), "out.csv")
	err := ExportCSV(p, []model.Server{{ID: "s1", Name: "host", Address: "192.0.2.1", Username: "root", Password: "must-not-export", Port: 22, Enabled: true}})
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "must-not-export") || strings.Contains(strings.ToLower(string(b)), "password") {
		t.Fatalf("secret leaked in CSV: %s", b)
	}
}