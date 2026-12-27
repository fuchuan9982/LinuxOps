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
func TestImportAutoCSVHostsFormat(t *testing.T) {
	p := writeCSV(t, "group,name,host,port,user\nUbuntu生产,web-01,192.0.2.10,22,ubuntu\nRocky,db-01,192.0.2.20,,rocky\n")
	result, err := ImportAutoCSV(p)
	if err != nil {
		t.Fatal(err)
	}
	if result.Format != FormatHosts {
		t.Fatalf("format = %q, want hosts", result.Format)
	}
	if len(result.Servers) != 2 {
		t.Fatalf("got %d servers", len(result.Servers))
	}
	if result.Servers[0].ID != "csv-web-01-192.0.2.10" || result.Servers[0].Port != 22 || result.Servers[0].Username != "ubuntu" {
		t.Fatalf("unexpected server: %+v", result.Servers[0])
	}
	if result.Servers[1].Port != 22 || result.Servers[1].Name != "db-01" {
		t.Fatalf("unexpected default: %+v", result.Servers[1])
	}
}

func TestImportAutoCSVAssetFormatAndBOM(t *testing.T) {
	p := writeCSV(t, "\ufeffid,name,address,username,port\ns1,Host,192.0.2.1,root,2222\n")
	result, err := ImportAutoCSV(p)
	if err != nil {
		t.Fatal(err)
	}
	if result.Format != FormatAsset || len(result.Servers) != 1 || result.Servers[0].Port != 2222 {
		t.Fatalf("unexpected result: %+v", result)
	}
}

func TestImportAutoCSVRejectsSensitiveAndUnknown(t *testing.T) {
	if _, err := ImportAutoCSV(writeCSV(t, "host,user,password\n192.0.2.1,root,secret\n")); err == nil || !strings.Contains(err.Error(), "敏感列") {
		t.Fatalf("expected sensitive rejection, got %v", err)
	}
	if _, err := ImportAutoCSV(writeCSV(t, "foo,bar\n1,2\n")); err == nil || !strings.Contains(err.Error(), "无法识别") {
		t.Fatalf("expected unknown format error, got %v", err)
	}
}

func TestImportAutoCSVWarnsDuplicateAddressesAndUniqueIDs(t *testing.T) {
	p := writeCSV(t, "group,name,host,user\ng,a,192.0.2.1,root\ng,b,192.0.2.1,root\ng,a,10.0.0.1,root\n")
	result, err := ImportAutoCSV(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Warnings) == 0 {
		t.Fatal("expected duplicate address warning")
	}
	ids := map[string]bool{}
	for _, s := range result.Servers {
		if ids[s.ID] {
			t.Fatalf("duplicate generated ID %q", s.ID)
		}
		ids[s.ID] = true
	}
}

func TestWriteCSVTemplatesCanBeAutoImported(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "templates")
	files, err := WriteCSVTemplates(dir)
	if err != nil || len(files) != 2 {
		t.Fatalf("files=%v err=%v", files, err)
	}
	for _, f := range files {
		if _, err := ImportAutoCSV(f); err != nil {
			t.Fatalf("template %s not importable: %v", f, err)
		}
	}
}
