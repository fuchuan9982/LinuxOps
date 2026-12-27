package pathutil

import (
	"os"
	"path/filepath"
	"testing"
)

func TestExpandHome(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	got, err := ExpandHome("~/.ssh/id_ed25519")
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(home, ".ssh", "id_ed25519"); got != want {
		t.Fatalf("ExpandHome = %q, want %q", got, want)
	}
	if got, _ := ExpandHome("relative/key"); got != "relative/key" {
		t.Fatalf("relative path changed: %q", got)
	}
	if got, _ := ExpandHome(""); got != "" {
		t.Fatalf("empty path changed: %q", got)
	}
	_ = os.Getenv("HOME")
}
