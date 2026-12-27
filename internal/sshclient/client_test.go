package sshclient

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fuchuan9982/LinuxOps/internal/model"
	"golang.org/x/crypto/ssh"
)

func TestRunContextHonorsAlreadyCancelledContextBeforeSessionCreation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var client *Client
	_, code, err := client.RunContext(ctx, "hostname")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got error %v, want context.Canceled", err)
	}
	if code != -1 {
		t.Fatalf("got exit code %d, want -1", code)
	}
}
func writeEncryptedKey(t *testing.T, passphrase string) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte(passphrase))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "id_ed25519")
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestExpandHome(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	got, err := expandHome("~/.ssh/id_ed25519")
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(home, ".ssh", "id_ed25519"); got != want {
		t.Fatalf("expandHome = %q, want %q", got, want)
	}
}

func TestDialParsesEncryptedPrivateKeyWithPassphrase(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".ssh", "known_hosts"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	keyPath := writeEncryptedKey(t, "secret-passphrase")
	server := model.Server{Address: "127.0.0.1", Port: 1, Username: "ubuntu", KeyPath: keyPath}

	if _, err := Dial(server, "", time.Second); err == nil || !strings.Contains(err.Error(), "解析私钥失败") {
		t.Fatalf("encrypted key without passphrase error = %v", err)
	}
	_, err := Dial(server, "secret-passphrase", 200*time.Millisecond)
	if err == nil {
		t.Fatal("expected connection failure after successful key parsing")
	}
	if strings.Contains(err.Error(), "解析私钥失败") {
		t.Fatalf("passphrase should parse key, got %v", err)
	}
}
