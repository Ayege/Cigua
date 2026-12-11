package store

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"sync"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// Suppressions is a SuppressionStore (ADR-0030). With Path set it keeps the
// list in one JSON file, rewritten atomically on every change, so
// suppressions survive a restart; with Path empty it is in memory only.
// Suppressions are few and short-lived (30 days at most), so a file is
// enough. Run one writer (the store-mode worker) per file.
type Suppressions struct {
	Path string

	mu     sync.Mutex
	loaded bool
	m      map[string]domain.Suppression
}

var _ ports.SuppressionStore = (*Suppressions)(nil)

// Create implements ports.SuppressionStore.
func (s *Suppressions) Create(_ context.Context, x domain.Suppression) error {
	return s.change(func(m map[string]domain.Suppression) bool { m[x.ID] = x; return true })
}

// Delete implements ports.SuppressionStore.
func (s *Suppressions) Delete(_ context.Context, id string) (bool, error) {
	found := false
	err := s.change(func(m map[string]domain.Suppression) bool {
		_, found = m[id]
		delete(m, id)
		return found
	})
	return found, err
}

// List implements ports.SuppressionStore, oldest first.
func (s *Suppressions) List(_ context.Context) ([]domain.Suppression, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.load(); err != nil {
		return nil, err
	}
	out := make([]domain.Suppression, 0, len(s.m))
	for _, x := range s.m {
		out = append(out, x)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.Before(out[j].Created) })
	return out, nil
}

// change applies fn and saves when it reports a change. On a failed save the
// in-memory state is reloaded from the file so both stay equal.
func (s *Suppressions) change(fn func(map[string]domain.Suppression) bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.load(); err != nil {
		return err
	}
	if !fn(s.m) {
		return nil
	}
	if err := s.save(); err != nil {
		s.loaded = false
		return err
	}
	return nil
}

func (s *Suppressions) load() error {
	if s.loaded {
		return nil
	}
	s.m = map[string]domain.Suppression{}
	if s.Path != "" {
		b, err := os.ReadFile(s.Path)
		switch {
		case errors.Is(err, fs.ErrNotExist):
		case err != nil:
			return err
		default:
			var list []domain.Suppression
			if err := json.Unmarshal(b, &list); err != nil {
				return err
			}
			for _, x := range list {
				s.m[x.ID] = x
			}
		}
	}
	s.loaded = true
	return nil
}

func (s *Suppressions) save() error {
	if s.Path == "" {
		return nil
	}
	list := make([]domain.Suppression, 0, len(s.m))
	for _, x := range s.m {
		list = append(list, x)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	b, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(s.Path, b)
}

// writeAtomic writes b to a temporary file beside path (mode 0600, synced)
// and renames it over path, so a reader never sees a partial file. It
// creates path's directory. Every file this package writes goes through it.
func writeAtomic(path string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) //nolint:errcheck // gone after a successful rename
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
