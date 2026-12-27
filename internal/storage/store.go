package storage

import (
	"encoding/json"
	"github.com/fuchuan9982/LinuxOps/internal/model"
	"os"
	"path/filepath"
	"sync"
)

type State struct {
	Servers []model.Server `json:"servers"`
	Groups  []string       `json:"groups"`
	Tasks   []model.Task   `json:"tasks"`
}
type Store struct {
	mu    sync.RWMutex
	path  string
	state State
}

func Open(path string) (*Store, error) {
	s := &Store{path: path}
	b, e := os.ReadFile(path)
	if e == nil {
		e = json.Unmarshal(b, &s.state)
		if e != nil {
			return nil, e
		}
	} else if !os.IsNotExist(e) {
		return nil, e
	}
	if s.state.Servers == nil {
		s.state.Servers = []model.Server{}
	}
	if s.state.Tasks == nil {
		s.state.Tasks = []model.Task{}
	}
	return s, nil
}
func (s *Store) Snapshot() State {
	s.mu.RLock()
	defer s.mu.RUnlock()
	b, _ := json.Marshal(s.state)
	var x State
	_ = json.Unmarshal(b, &x)
	return x
}
func (s *Store) Save() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := os.MkdirAll(filepath.Dir(s.path), 0700); e != nil {
		return e
	}
	b, e := json.MarshalIndent(s.state, "", "  ")
	if e != nil {
		return e
	}
	tmp := s.path + ".tmp"
	if e = os.WriteFile(tmp, b, 0600); e != nil {
		return e
	}
	return os.Rename(tmp, s.path)
}
func (s *Store) UpsertServer(v model.Server) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.Servers {
		if s.state.Servers[i].ID == v.ID {
			s.state.Servers[i] = v
			return
		}
	}
	s.state.Servers = append(s.state.Servers, v)
}
func (s *Store) DeleteServer(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.state.Servers[:0]
	for _, v := range s.state.Servers {
		if v.ID != id {
			out = append(out, v)
		}
	}
	s.state.Servers = out
}
func (s *Store) AddTask(t model.Task) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state.Tasks = append(s.state.Tasks, t)
	if len(s.state.Tasks) > 500 {
		s.state.Tasks = s.state.Tasks[len(s.state.Tasks)-500:]
	}
}
