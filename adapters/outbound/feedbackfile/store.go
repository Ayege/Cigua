// Package feedbackfile keeps feedback cases (ADR-0035) in a JSON Lines file:
// one case per line, rewritten atomically on every change. The file holds
// masked reproductions of prompts, so it is created with mode 0600.
//
// A case's Version is a digest of its line, so the format needs no extra
// field and a review compares what it read with what is on disk (B50). The
// check runs under the store's lock: it holds within one process (the worker
// or one CLI run), not between two processes writing the same file.
package feedbackfile

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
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
	ID          string     `json:"id"`
	Time        time.Time  `json:"time"`
	Label       string     `json:"label"`
	Detection   string     `json:"detection"`
	Direction   string     `json:"direction"`
	Content     string     `json:"content"`
	Language    string     `json:"language,omitempty"`
	Note        string     `json:"note,omitempty"`
	DecisionRef string     `json:"decision,omitempty"`
	Reporter    string     `json:"reporter,omitempty"`
	Masked      int        `json:"masked,omitempty"`
	Status      string     `json:"status"`
	Reviewer    string     `json:"reviewer,omitempty"`
	ReviewedAt  time.Time  `json:"reviewedAt,omitzero"`
	Reason      string     `json:"reason,omitempty"`
	Approvals   []approval `json:"approvals,omitempty"`
}

// approval is one accept of a case that waits for more reviewers (B281).
type approval struct {
	Reviewer string    `json:"reviewer"`
	At       time.Time `json:"at"`
}

func toRecord(c domain.FeedbackCase) record {
	r := record{ID: c.ID, Time: c.Time, Label: string(c.Label), Detection: string(c.DetectionID), Direction: string(c.Direction),
		Content: c.Content, Language: c.Language, Note: c.Note, DecisionRef: c.DecisionRef, Reporter: c.Reporter, Masked: c.Masked,
		Status: string(c.Status), Reviewer: c.Reviewer, ReviewedAt: c.ReviewedAt, Reason: c.Reason}
	for _, a := range c.Approvals {
		r.Approvals = append(r.Approvals, approval(a))
	}
	return r
}

func (r record) toCase() domain.FeedbackCase {
	c := domain.FeedbackCase{ID: r.ID, Time: r.Time, Label: domain.FeedbackLabel(r.Label), DetectionID: domain.DetectionID(r.Detection),
		Direction: domain.Direction(r.Direction), Content: r.Content, Language: r.Language, Note: r.Note, DecisionRef: r.DecisionRef,
		Reporter: r.Reporter, Masked: r.Masked, Status: domain.FeedbackStatus(r.Status), Reviewer: r.Reviewer, ReviewedAt: r.ReviewedAt, Reason: r.Reason}
	for _, a := range r.Approvals {
		c.Approvals = append(c.Approvals, domain.FeedbackApproval(a))
	}
	return c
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
		c := r.toCase()
		c.Version = version(line)
		out = append(out, c)
	}
	return out, sc.Err()
}

// version is the digest of a stored line, the case's Version.
func version(line []byte) string {
	sum := sha256.Sum256(line)
	return hex.EncodeToString(sum[:8])
}

// Put adds c (empty Version), or replaces the case with the same id when it
// still has c.Version, and rewrites the file; ports.ErrConflict otherwise.
func (s *Store) Put(_ context.Context, c domain.FeedbackCase) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	all, err := s.read()
	if err != nil {
		return err
	}
	// A stored case always has a version, so a missing one counts as "".
	i := slices.IndexFunc(all, func(x domain.FeedbackCase) bool { return x.ID == c.ID })
	cur := ""
	if i >= 0 {
		cur = all[i].Version
	}
	if c.Version != cur {
		return fmt.Errorf("%w: feedback case %s", ports.ErrConflict, c.ID)
	}
	if i < 0 {
		all = append(all, c)
	} else {
		all[i] = c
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
