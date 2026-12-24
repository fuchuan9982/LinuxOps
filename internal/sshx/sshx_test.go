package sshx

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func writeKey(t *testing.T, passphrase string) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var block *pem.Block
	if passphrase != "" {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte(passphrase))
	} else {
		block, err = ssh.MarshalPrivateKey(priv, "")
	}
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "id_ed25519")
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestAuthMethods(t *testing.T) {
	plain := writeKey(t, "")
	if m, err := authMethods(Auth{KeyPath: plain}); err != nil || len(m) != 1 {
		t.Fatalf("plain key: %v %d", err, len(m))
	}
	enc := writeKey(t, "secret")
	if _, err := authMethods(Auth{KeyPath: enc}); err == nil {
		t.Fatal("encrypted key without passphrase should error")
	}
	if m, err := authMethods(Auth{KeyPath: enc, KeyPassphrase: "secret", Password: "pw"}); err != nil || len(m) != 2 {
		t.Fatalf("encrypted key + password: %v %d", err, len(m))
	}
	if _, err := authMethods(Auth{}); err == nil {
		t.Fatal("empty auth should error")
	}
}

func TestRunValidation(t *testing.T) {
	if _, err := Run(context.Background(), Target{}, Auth{Password: "x"}, "id", time.Second); err == nil {
		t.Fatal("empty target should error")
	}
	if (Target{Host: "::1"}).Addr() != "[::1]:22" {
		t.Fatal("IPv6 addr bracketing broken")
	}
}
