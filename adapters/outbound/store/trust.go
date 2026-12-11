// Package store holds simple persistent adapters for local (CLI/CI) use.
package store

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"sort"
	"sync"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/internal/atomicfile"
)

// FileTrust is a JSON-file TrustStore (default .cigua/trust.json). In the
// cluster the SkillTrust CRD plays this role.
type FileTrust struct {
	Path string
	mu   sync.Mutex
}

var _ ports.TrustStore = (*FileTrust)(nil)

func (f *FileTrust) load() (map[string]domain.TrustDecision, error) {
	m := map[string]domain.TrustDecision{}
	b, err := os.ReadFile(f.Path)
	if errors.Is(err, os.ErrNotExist) {
		return m, nil
	}
	if err != nil {
		return nil, err
	}
	return m, json.Unmarshal(b, &m)
}

// Get implements ports.TrustStore.
func (f *FileTrust) Get(_ context.Context, digest string) (domain.TrustDecision, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m, err := f.load()
	d, ok := m[digest]
	return d, ok, err
}

// Put implements ports.TrustStore.
func (f *FileTrust) Put(_ context.Context, d domain.TrustDecision) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	m, err := f.load()
	if err != nil {
		return err
	}
	m[d.Digest] = d
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.Write(f.Path, b)
}

// List implements ports.TrustStore.
func (f *FileTrust) List(context.Context) ([]domain.TrustDecision, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m, err := f.load()
	out := make([]domain.TrustDecision, 0, len(m))
	for _, d := range m {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, err
}
