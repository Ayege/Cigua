// Package feedbackfile keeps feedback cases (ADR-0035) in a JSON Lines file:
// one case per line, rewritten atomically on every change. The file holds
// masked reproductions of prompts, so it is created with mode 0600.
package feedbackfile

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// Store is a ports.FeedbackStore over one file.
type Store struct {
	Path string
	mu   sync.Mutex
}

var _ ports.FeedbackStore = (*Store)(nil)

type record struct {
	ID          string    `json:"id"`
	Time        time.Time `json:"time"`
	Label       string    `json:"label"`
	Detection   string    `json:"detection"`
	Direction   string    `json:"direction"`
	Content     string    `json:"content"`
	Language    string    `json:"language,omitempty"`
	Note        string    `json:"note,omitempty"`
	DecisionRef string    `json:"decision,omitempty"`
	Reporter    string    `json:"reporter,omitempty"`
	Masked      int       `json:"masked,omitempty"`
	Status      string    `json:"status"`
	Reviewer    string    `json:"reviewer,omitempty"`
	ReviewedAt  time.Time `json:"reviewedAt,omitzero"`
	Reason      string    `json:"reason,omitempty"`
}

func toRecord(c domain.FeedbackCase) record {
	return record{ID: c.ID, Time: c.Time, Label: string(c.Label), Detection: string(c.DetectionID), Direction: string(c.Direction),
		Content: c.Content, Language: c.Language, Note: c.Note, DecisionRef: c.DecisionRef, Reporter: c.Reporter, Masked: c.Masked,
		Status: string(c.Status), Reviewer: c.Reviewer, ReviewedAt: c.ReviewedAt, Reason: c.Reason}
}

func (r record) toCase() domain.FeedbackCase {
	return domain.FeedbackCase{ID: r.ID, Time: r.Time, Label: domain.FeedbackLabel(r.Label), DetectionID: domain.DetectionID(r.Detection),
		Direction: domain.Direction(r.Direction), Content: r.Content, Language: r.Language, Note: r.Note, DecisionRef: r.DecisionRef,
		Reporter: r.Reporter, Masked: r.Masked, Status: domain.FeedbackStatus(r.Status), Reviewer: r.Reviewer, ReviewedAt: r.ReviewedAt, Reason: r.Reason}
}

// List reads every case. A missing file is an empty store.
func (s *Store) List(context.Context) ([]domain.FeedbackCase, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.read()
}

func (s *Store) read() ([]domain.FeedbackCase, error) {
	b, err := os.ReadFile(s.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []domain.FeedbackCase
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 1<<20), 4<<20)
	for n := 1; sc.Scan(); n++ {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var r record
		if err := json.Unmarshal(line, &r); err != nil {
			return nil, fmt.Errorf("%s:%d: %w", s.Path, n, err)
		}
		out = append(out, r.toCase())
	}
	return out, sc.Err()
}

// Put adds c, or replaces the case with the same id, and rewrites the file.
func (s *Store) Put(_ context.Context, c domain.FeedbackCase) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	all, err := s.read()
	if err != nil {
		return err
	}
	replaced := false
	for i := range all {
		if all[i].ID == c.ID {
			all[i], replaced = c, true
		}
	}
	if !replaced {
		all = append(all, c)
	}
	var buf bytes.Buffer
	for _, x := range all {
		line, err := json.Marshal(toRecord(x))
		if err != nil {
			return err
		}
		buf.Write(append(line, '\n'))
	}
	if err := os.MkdirAll(filepath.Dir(s.Path), 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.Path), ".feedback-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }() // no-op after the rename
	if _, err := tmp.Write(buf.Bytes()); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), s.Path)
}
