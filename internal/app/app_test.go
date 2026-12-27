package app

import (
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/fuchuan9982/LinuxOps/internal/model"
)

type fakeStore struct {
	items map[string]string
}

func newFakeStore() *fakeStore { return &fakeStore{items: map[string]string{}} }
func (f *fakeStore) Get(id string) (string, error) {
	v, ok := f.items[id]
	if !ok {
		return "", os.ErrNotExist
	}
	return v, nil
}
func (f *fakeStore) Set(id, secret string) error { f.items[id] = secret; return nil }
func (f *fakeStore) Delete(id string) error      { delete(f.items, id); return nil }
func (f *fakeStore) Has(id string) (bool, error) {
	_, ok := f.items[id]
	return ok, nil
}

func TestCredentialLifecycleAndPresence(t *testing.T) {
	store := newFakeStore()
	if err := ApplyCredentials(store, "s1", CredentialChanges{Password: "pw", KeyPassphrase: "phrase"}); err != nil {
		t.Fatal(err)
	}
	state, err := CredentialStatus(store, "s1")
	if err != nil || !state.PasswordSet || !state.KeyPassphraseSet {
		t.Fatalf("status=%+v err=%v", state, err)
	}
	if got := state.Summary(); !strings.Contains(got, "密码：已设置") || !strings.Contains(got, "私钥口令：已设置") {
		t.Fatalf("summary=%q", got)
	}
	// Empty values preserve existing credentials.
	if err := ApplyCredentials(store, "s1", CredentialChanges{}); err != nil {
		t.Fatal(err)
	}
	if store.items["s1"] != "pw" || store.items["s1:key-passphrase"] != "phrase" {
		t.Fatalf("credentials changed unexpectedly: %#v", store.items)
	}
	// Update password only.
	if err := ApplyCredentials(store, "s1", CredentialChanges{Password: "pw2"}); err != nil {
		t.Fatal(err)
	}
	if store.items["s1"] != "pw2" || store.items["s1:key-passphrase"] != "phrase" {
		t.Fatalf("unexpected update: %#v", store.items)
	}
	// Explicit clear passphrase only.
	if err := ApplyCredentials(store, "s1", CredentialChanges{ClearKeyPassphrase: true}); err != nil {
		t.Fatal(err)
	}
	state, _ = CredentialStatus(store, "s1")
	if !state.PasswordSet || state.KeyPassphraseSet {
		t.Fatalf("clear did not apply: %+v", state)
	}
	// Clear missing entry is safe.
	if err := ApplyCredentials(store, "s1", CredentialChanges{ClearKeyPassphrase: true, ClearPassword: true}); err != nil {
		t.Fatal(err)
	}
	state, _ = CredentialStatus(store, "s1")
	if state.PasswordSet || state.KeyPassphraseSet {
		t.Fatalf("expected all cleared: %+v", state)
	}
}

func TestLoadSecretsAndDeleteCredentials(t *testing.T) {
	store := newFakeStore()
	store.items["s1"] = "pw"
	store.items["s1:key-passphrase"] = "phrase"
	var s model.Server
	s.ID = "s1"
	if err := LoadSecrets(store, &s); err != nil {
		t.Fatal(err)
	}
	if s.Password != "pw" || s.KeyPassphrase != "phrase" {
		t.Fatalf("loaded secrets wrong: %+v", s)
	}
	if err := DeleteCredentials(store, "s1"); err != nil {
		t.Fatal(err)
	}
	state, _ := CredentialStatus(store, "s1")
	if state.PasswordSet || state.KeyPassphraseSet {
		t.Fatalf("expected deleted credentials: %+v", state)
	}
}

func TestCredentialStatusFallsBackToGetWithoutHas(t *testing.T) {
	store := &basicStore{items: map[string]string{"s1": "x"}}
	state, err := CredentialStatus(store, "s1")
	if err != nil || !state.PasswordSet || state.KeyPassphraseSet {
		t.Fatalf("state=%+v err=%v", state, err)
	}
}

type basicStore struct{ items map[string]string }

func (b *basicStore) Get(id string) (string, error) {
	v, ok := b.items[id]
	if !ok {
		return "", os.ErrNotExist
	}
	return v, nil
}
func (b *basicStore) Set(id, secret string) error { b.items[id] = secret; return nil }
func (b *basicStore) Delete(id string) error      { delete(b.items, id); return nil }

func TestParsePortRejectsTrailingCharacters(t *testing.T) {
	for _, bad := range []string{"22abc", "0", "65536", "-1", "2 2"} {
		if _, err := ParsePort(bad); err == nil {
			t.Errorf("ParsePort(%q) should fail", bad)
		}
	}
	if p, err := ParsePort(" 2222 "); err != nil || p != 2222 {
		t.Fatalf("valid port: %d %v", p, err)
	}
	if p, err := ParsePort(""); err != nil || p != 22 {
		t.Fatalf("default port: %d %v", p, err)
	}
}

func TestParseMonitorInterval(t *testing.T) {
	if n, err := ParseMonitorInterval(""); err != nil || n != 10 {
		t.Fatalf("default=%d err=%v", n, err)
	}
	if _, err := ParseMonitorInterval("10s"); err == nil {
		t.Fatal("non-numeric interval should fail")
	}
	if _, err := ParseMonitorInterval("4"); err == nil {
		t.Fatal("out-of-range interval should fail")
	}
	if n, err := ParseMonitorInterval("300"); err != nil || n != 300 {
		t.Fatalf("max interval=%d err=%v", n, err)
	}
}

func TestBuildServerValidationAndMetadataPreservation(t *testing.T) {
	existing := &model.Server{Enabled: false, Tags: []string{"prod"}}
	s, err := BuildServer(ServerInput{ID: " s1 ", Name: " web ", Address: " 192.0.2.1 ", Username: " ubuntu ", PortText: "2222", Group: " prod "}, existing)
	if err != nil {
		t.Fatal(err)
	}
	if s.ID != "s1" || s.Name != "web" || s.Address != "192.0.2.1" || s.Username != "ubuntu" || s.Port != 2222 || s.Group != "prod" {
		t.Fatalf("unexpected server: %+v", s)
	}
	if s.Enabled || !reflect.DeepEqual(s.Tags, []string{"prod"}) {
		t.Fatalf("metadata not preserved: %+v", s)
	}
	base := ServerInput{ID: "s1", Name: "n", Address: "192.0.2.1", Username: "u", PortText: "22"}
	for _, mutate := range []func(*ServerInput){
		func(v *ServerInput) { v.ID = "" },
		func(v *ServerInput) { v.ID = "bad\\id" },
		func(v *ServerInput) { v.ID = strings.Repeat("x", 129) },
		func(v *ServerInput) { v.Name = "" },
		func(v *ServerInput) { v.Address = "bad host" },
		func(v *ServerInput) { v.Username = "bad user" },
		func(v *ServerInput) { v.PortText = "22x" },
	} {
		in := base
		mutate(&in)
		if _, err := BuildServer(in, nil); err == nil {
			t.Errorf("expected validation failure for %+v", in)
		}
	}
}

func TestFilterAndSortAssetRows(t *testing.T) {
	servers := []model.Server{
		{ID: "b", Name: "Beta", Address: "10.0.0.2", Username: "u", Group: "Prod", Port: 22, Enabled: true},
		{ID: "a", Name: "alpha", Address: "10.0.0.1", Username: "u", Group: "Test", Port: 2200, Enabled: false},
	}
	filtered := FilterServers(servers, "beta", "prod")
	if len(filtered) != 1 || filtered[0].ID != "b" {
		t.Fatalf("filter=%+v", filtered)
	}
	rows := []AssetRow{
		{Server: servers[0], Credentials: CredentialState{PasswordSet: false}},
		{Server: servers[1], Credentials: CredentialState{PasswordSet: true, KeyPassphraseSet: true}},
	}
	SortAssetRows(rows, AssetColumnName, false)
	if rows[0].Server.ID != "a" || rows[1].Server.ID != "b" {
		t.Fatalf("name sort: %+v", rows)
	}
	SortAssetRows(rows, AssetColumnPort, true)
	if rows[0].Server.ID != "a" {
		t.Fatalf("port desc sort: %+v", rows)
	}
	SortAssetRows(rows, AssetColumnPassword, false)
	if rows[0].Server.ID != "b" {
		t.Fatalf("password sort: %+v", rows)
	}
}

func TestResolveTargetsModes(t *testing.T) {
	servers := []model.Server{
		{ID: "a", Name: "alpha", Address: "10.0.0.1", Enabled: true},
		{ID: "b", Name: "beta", Address: "10.0.0.2", Enabled: false},
	}
	strict := TargetOptions{}
	if _, err := ResolveTargets("alpha", servers, strict); err == nil {
		t.Fatal("strict mode must only accept asset IDs")
	}
	flexible := TargetOptions{MatchName: true, MatchAddress: true}
	got, err := ResolveTargets("10.0.0.1, alpha, a", servers, flexible)
	if err != nil || len(got) != 1 || got[0].ID != "a" {
		t.Fatalf("dedupe/match failed: %+v err=%v", got, err)
	}
	byID, err := ResolveTargets("a,a", servers, strict)
	if err != nil || len(byID) != 1 || byID[0].ID != "a" {
		t.Fatalf("strict ID resolution failed: %+v err=%v", byID, err)
	}
	both, err := ResolveTargets("a,10.0.0.2", servers, TargetOptions{MatchName: true, MatchAddress: true, AllowDisabled: true})
	if err != nil || len(both) != 2 || both[0].ID != "a" || both[1].ID != "b" {
		t.Fatalf("multi-target resolution failed: %+v err=%v", both, err)
	}
	if _, err := ResolveTargets("beta", servers, flexible); err == nil || !strings.Contains(err.Error(), "已停用") {
		t.Fatalf("disabled target should error: %v", err)
	}
	got, err = ResolveTargets("beta", servers, TargetOptions{MatchName: true, AllowDisabled: true, Max: 1})
	if err != nil || len(got) != 1 || got[0].Enabled {
		t.Fatalf("allow disabled failed: %+v err=%v", got, err)
	}
	if _, err := ResolveTargets("a,beta", servers, TargetOptions{AllowDisabled: true, Max: 1}); err == nil {
		t.Fatal("max limit should error")
	}
	if _, err := ResolveTargets("", servers, strict); err == nil {
		t.Fatal("empty list should error")
	}
}

func TestCredentialStoreErrorsArePropagated(t *testing.T) {
	store := &failingStore{}
	if _, err := CredentialStatus(store, "s1"); err == nil {
		t.Fatal("expected status error")
	}
	if err := ApplyCredentials(store, "s1", CredentialChanges{Password: "x"}); err == nil {
		t.Fatal("expected set error")
	}
}

type failingStore struct{}

func (*failingStore) Get(string) (string, error) { return "", errors.New("boom") }
func (*failingStore) Set(string, string) error   { return errors.New("boom") }
func (*failingStore) Delete(string) error        { return errors.New("boom") }
