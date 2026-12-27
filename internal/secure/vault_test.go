package secure

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestVaultHasReadsPresenceWithoutDecrypting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "credentials.dat")
	v, err := OpenVault(path)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := v.Has("s1"); err != nil || ok {
		t.Fatalf("missing entry: ok=%v err=%v", ok, err)
	}
	body, _ := json.Marshal(vaultFile{Version: 1, Items: map[string][]byte{"s1": {1, 2, 3}}})
	if err := os.WriteFile(path, body, 0600); err != nil {
		t.Fatal(err)
	}
	if ok, err := v.Has("s1"); err != nil || !ok {
		t.Fatalf("existing entry: ok=%v err=%v", ok, err)
	}
	if _, err := v.Has("bad\x00id"); err == nil {
		t.Fatal("invalid credential ID should error")
	}
}
