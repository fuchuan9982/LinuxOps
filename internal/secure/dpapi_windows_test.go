//go:build windows

package secure

import (
	"path/filepath"
	"testing"
)

func TestDPAPIVaultRoundTripAndDelete(t *testing.T) {
	cipher, err := Protect([]byte("dpapi-secret"))
	if err != nil {
		t.Fatalf("Protect: %v", err)
	}
	plain, err := Unprotect(cipher)
	if err != nil || string(plain) != "dpapi-secret" {
		t.Fatalf("Unprotect = %q, %v", plain, err)
	}

	path := filepath.Join(t.TempDir(), "credentials.dat")
	v, err := OpenVault(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Set("s1", "password-value"); err != nil {
		t.Fatalf("Vault.Set: %v", err)
	}
	if err := v.Set("s1:key-passphrase", "passphrase-value"); err != nil {
		t.Fatalf("Vault.Set passphrase: %v", err)
	}
	got, err := v.Get("s1")
	if err != nil || got != "password-value" {
		t.Fatalf("Vault.Get = %q, %v", got, err)
	}
	if ok, err := v.Has("s1:key-passphrase"); err != nil || !ok {
		t.Fatalf("Vault.Has = %v, %v", ok, err)
	}
	if err := v.Delete("s1"); err != nil {
		t.Fatalf("Vault.Delete: %v", err)
	}
	if ok, err := v.Has("s1"); err != nil || ok {
		t.Fatalf("deleted credential still present: %v, %v", ok, err)
	}
	if _, err := v.Get("s1"); err == nil {
		t.Fatal("expected missing credential error")
	}
}
