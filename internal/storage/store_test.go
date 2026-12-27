package storage

import (
	"github.com/fuchuan9982/LinuxOps/internal/model"
	"path/filepath"
	"testing"
)

func TestStoreRoundTrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "cfg", "state.json")
	s, e := Open(p)
	if e != nil {
		t.Fatal(e)
	}
	s.UpsertServer(model.Server{ID: "a", Address: "127.0.0.1", Port: 22, Enabled: true})
	if e = s.Save(); e != nil {
		t.Fatal(e)
	}
	s2, e := Open(p)
	if e != nil {
		t.Fatal(e)
	}
	if len(s2.Snapshot().Servers) != 1 {
		t.Fatal("server not persisted")
	}
}
