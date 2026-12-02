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
	"time"

	"github.com/thureon/thureon/core/domain"
	"github.com/thureon/thureon/core/ports"
)

// Advisories is the local threat-intel cache: one JSON file
// (<Dir>/advisories.json) written atomically, so the CLI, CI and the
// operator can match advisories offline between syncs.
type Advisories struct {
	Dir string
	mu  sync.Mutex
}

var _ ports.AdvisoryStore = (*Advisories)(nil)

type advisoryFile struct {
	Schema     int                `json:"schema"`
	Updated    time.Time          `json:"updated"`
	Advisories []advisoryFileItem `json:"advisories"`
}

type advisoryFileItem struct {
	ID        string             `json:"id"`
	Aliases   []string           `json:"aliases,omitempty"`
	Summary   string             `json:"summary,omitempty"`
	Severity  string             `json:"severity"`
	Malicious bool               `json:"malicious,omitempty"`
	Published time.Time          `json:"published"`
	Modified  time.Time          `json:"modified"`
	Affected  []affectedFileItem `json:"affected"`
}

type affectedFileItem struct {
	Ecosystem string          `json:"ecosystem"`
	Name      string          `json:"name"`
	Versions  []string        `json:"versions,omitempty"`
	Ranges    []rangeFileItem `json:"ranges,omitempty"`
}

type rangeFileItem struct {
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
}

func (s *Advisories) path() string { return filepath.Join(s.Dir, "advisories.json") }

// Updated returns when the cache was last written (zero if never).
func (s *Advisories) Updated() time.Time {
	f, _ := s.read()
	return f.Updated
}

func (s *Advisories) read() (advisoryFile, error) {
	var f advisoryFile
	b, err := os.ReadFile(s.path())
	if errors.Is(err, fs.ErrNotExist) {
		return f, nil
	}
	if err != nil {
		return f, err
	}
	return f, json.Unmarshal(b, &f)
}

// List implements ports.AdvisoryStore.
func (s *Advisories) List(context.Context) ([]domain.Advisory, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.read()
	if err != nil {
		return nil, err
	}
	out := make([]domain.Advisory, 0, len(f.Advisories))
	for _, a := range f.Advisories {
		sev, _ := domain.ParseSeverity(a.Severity)
		d := domain.Advisory{ID: a.ID, Aliases: a.Aliases, Summary: a.Summary, Severity: sev, Malicious: a.Malicious,
			Published: a.Published, Modified: a.Modified}
		for _, ap := range a.Affected {
			x := domain.AffectedPackage{Ecosystem: ap.Ecosystem, Name: ap.Name, Versions: ap.Versions}
			for _, r := range ap.Ranges {
				x.Ranges = append(x.Ranges, domain.VersionRange(r))
			}
			d.Affected = append(d.Affected, x)
		}
		out = append(out, d)
	}
	return out, nil
}

// Put implements ports.AdvisoryStore.
func (s *Advisories) Put(_ context.Context, advs ...domain.Advisory) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.read()
	if err != nil {
		return err
	}
	byID := make(map[string]advisoryFileItem, len(f.Advisories)+len(advs))
	for _, a := range f.Advisories {
		byID[a.ID] = a
	}
	for _, a := range advs {
		it := advisoryFileItem{ID: a.ID, Aliases: a.Aliases, Summary: a.Summary, Severity: a.Severity.String(),
			Malicious: a.Malicious, Published: a.Published, Modified: a.Modified}
		for _, ap := range a.Affected {
			x := affectedFileItem{Ecosystem: ap.Ecosystem, Name: ap.Name, Versions: ap.Versions}
			for _, r := range ap.Ranges {
				x.Ranges = append(x.Ranges, rangeFileItem(r))
			}
			it.Affected = append(it.Affected, x)
		}
		byID[a.ID] = it
	}
	f = advisoryFile{Schema: 1, Updated: time.Now().UTC(), Advisories: make([]advisoryFileItem, 0, len(byID))}
	for _, a := range byID {
		f.Advisories = append(f.Advisories, a)
	}
	sort.Slice(f.Advisories, func(i, j int) bool { return f.Advisories[i].ID < f.Advisories[j].ID })
	b, err := json.Marshal(f)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(s.Dir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(s.Dir, ".advisories-*.json")
	if err != nil {
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmp.Name())
		return err
	}
	return os.Rename(tmp.Name(), s.path())
}
