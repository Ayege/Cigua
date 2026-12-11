package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"time"

	"github.com/ayege/cigua/internal/atomicfile"
)

// PolicyMarks is the guard's rollback state for signed policy directories
// (B232, ADR-0045): the newest signed_at loaded for each directory, kept in
// a JSON file so a restarted guard refuses an older bundle. Keep the file
// outside the policy directory, where whoever writes the bundles cannot
// write.
type PolicyMarks struct{ Path string }

type policyMarksFile struct {
	SignedAt map[string]time.Time `json:"signed_at"`
}

// Load returns the marks by directory; none when the file does not exist.
func (m PolicyMarks) Load() (map[string]time.Time, error) {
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
func (m PolicyMarks) Save(marks map[string]time.Time) error {
	b, err := json.MarshalIndent(policyMarksFile{SignedAt: marks}, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.Write(m.Path, b)
}
