package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"sync"
	"time"

	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/internal/atomicfile"
)

// PolicyMarks is the guard's rollback state for signed policy directories
// (B232, ADR-0045): the newest signed_at loaded for each directory, kept in
// a JSON file so a restarted guard refuses an older bundle. Keep the file
// outside the policy directory, where whoever writes the bundles cannot
// write. It is also a ports.PolicyMarkStore for one pod: a shared store
// (JetStream, Kubernetes) keeps the marks of all of them (B480).
type PolicyMarks struct {
	Path string

	mu sync.Mutex // serializes Raise's read, compare and write
}

var _ ports.PolicyMarkStore = (*PolicyMarks)(nil)

type policyMarksFile struct {
	SignedAt map[string]time.Time `json:"signed_at"`
}

// Load returns the marks by directory; none when the file does not exist.
func (m *PolicyMarks) Load() (map[string]time.Time, error) {
	b, err := os.ReadFile(m.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return map[string]time.Time{}, nil
	}
	if err != nil {
		return nil, err
	}
	var f policyMarksFile
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("policy state %s: %w", m.Path, err)
	}
	if f.SignedAt == nil {
		f.SignedAt = map[string]time.Time{}
	}
	return f.SignedAt, nil
}

// Save replaces the file with marks.
func (m *PolicyMarks) Save(marks map[string]time.Time) error {
	b, err := json.MarshalIndent(policyMarksFile{SignedAt: marks}, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.Write(m.Path, b)
}

// Marks implements ports.PolicyMarkStore.
func (m *PolicyMarks) Marks(_ context.Context, dirs []string) (map[string]time.Time, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	all, err := m.Load()
	if err != nil {
		return nil, err
	}
	out := map[string]time.Time{}
	for _, d := range dirs {
		if at, ok := all[d]; ok {
			out[d] = at
		}
	}
	return out, nil
}

// Raise implements ports.PolicyMarkStore.
func (m *PolicyMarks) Raise(_ context.Context, dir string, at time.Time) (time.Time, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	all, err := m.Load()
	if err != nil {
		return time.Time{}, err
	}
	if cur, ok := all[dir]; ok && !at.After(cur) {
		return cur, nil
	}
	all[dir] = at.UTC()
	return all[dir], m.Save(all)
}
