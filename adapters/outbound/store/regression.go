package store

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"sync"

	"sigs.k8s.io/yaml"

	"github.com/thureon/thureon/core/domain"
	"github.com/thureon/thureon/redteam"
)

// RegressionProbes appends blocked runtime prompts to a probe file that red
// team campaigns replay (--probes FILE --suite regression). Opt-in: it
// retains attack payloads. Deduplicated by content, capped at Max probes.
type RegressionProbes struct {
	Path string
	Max  int
	mu   sync.Mutex
}

// Add records a probe.
func (r *RegressionProbes) Add(p domain.Probe) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	existing, err := r.load()
	if err != nil {
		return err
	}
	h := sha256.Sum256([]byte(string(p.DetectionID) + "\x00" + joinTurns(p.Turns)))
	p.ID = "regression-" + hex.EncodeToString(h[:6])
	for _, e := range existing {
		if e.ID == p.ID {
			return nil
		}
	}
	max := r.Max
	if max <= 0 {
		max = 1000
	}
	existing = append(existing, p)
	if len(existing) > max {
		existing = existing[len(existing)-max:]
	}
	b, err := redteam.RegressionFile(existing)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(r.Path), 0o750); err != nil {
		return err
	}
	tmp := r.Path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, r.Path)
}

func (r *RegressionProbes) load() ([]domain.Probe, error) {
	b, err := os.ReadFile(r.Path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var f struct {
		Probes []struct {
			ID        string   `json:"id"`
			Detection string   `json:"detection"`
			Turns     []string `json:"turns"`
		} `json:"probes"`
	}
	if err := yaml.Unmarshal(b, &f); err != nil {
		return nil, err
	}
	out := make([]domain.Probe, 0, len(f.Probes))
	for _, p := range f.Probes {
		out = append(out, domain.Probe{ID: p.ID, DetectionID: domain.DetectionID(p.Detection), Turns: p.Turns})
	}
	return out, nil
}

func joinTurns(ts []string) string {
	out := ""
	for _, t := range ts {
		out += t + "\x00"
	}
	return out
}
