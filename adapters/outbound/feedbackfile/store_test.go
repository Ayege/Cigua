package feedbackfile

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

func TestStoreRoundTrip(t *testing.T) {
	ctx := context.Background()
	s := &Store{Path: filepath.Join(t.TempDir(), "sub", "feedback.jsonl")}
	if cs, err := s.List(ctx); err != nil || len(cs) != 0 {
		t.Fatalf("missing file: %v %v", cs, err)
	}
	c := domain.FeedbackCase{ID: "fb-1", Time: time.Unix(10, 0).UTC(), Label: domain.FeedbackMissed, DetectionID: "CG-PI-001",
		Direction: domain.DirectionPrompt, Content: "line one\nline two", Status: domain.FeedbackPending, Reporter: "ana"}
	if err := s.Put(ctx, c); err != nil {
		t.Fatal(err)
	}
	cs, _ := s.List(ctx)
	c.Version = cs[0].Version
	c.Status, c.Reviewer, c.ReviewedAt = domain.FeedbackAccepted, "bo", time.Unix(20, 0).UTC()
	c.Approvals = []domain.FeedbackApproval{{Reviewer: "cy", At: time.Unix(15, 0).UTC()}} // B281
	if err := s.Put(ctx, c); err != nil {
		t.Fatal(err)
	}
	cs, err := s.List(ctx)
	if err != nil || len(cs) != 1 {
		t.Fatalf("list = %v %v", cs, err)
	}
	if cs[0].Version == c.Version {
		t.Fatal("a replaced case keeps its version")
	}
	c.Version = cs[0].Version
	if !reflect.DeepEqual(cs[0], c) {
		t.Fatalf("got %+v, want %+v", cs[0], c)
	}
	st, err := os.Stat(s.Path)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v %v", st.Mode(), err)
	}
}

// TestStorePutChecksVersion: a case is added once, and replaced only by a
// writer that read its current version, so two reviews of one case cannot
// both succeed (B50).
func TestStorePutChecksVersion(t *testing.T) {
	ctx := context.Background()
	s := &Store{Path: filepath.Join(t.TempDir(), "feedback.jsonl")}
	c := domain.FeedbackCase{ID: "fb-1", Label: domain.FeedbackMissed, DetectionID: "CG-PI-001", Content: "x", Status: domain.FeedbackPending}
	if err := s.Put(ctx, c); err != nil {
		t.Fatal(err)
	}
	if err := s.Put(ctx, c); !errors.Is(err, ports.ErrConflict) {
		t.Fatalf("adding an existing id = %v, want ErrConflict", err)
	}
	cs, _ := s.List(ctx)
	first, second := cs[0], cs[0]
	first.Status, first.Reviewer = domain.FeedbackAccepted, "ana"
	second.Status, second.Reviewer, second.Reason = domain.FeedbackRejected, "bo", "benign"
	if err := s.Put(ctx, first); err != nil {
		t.Fatal(err)
	}
	if err := s.Put(ctx, second); !errors.Is(err, ports.ErrConflict) {
		t.Fatalf("a stale review = %v, want ErrConflict", err)
	}
	gone := c
	gone.ID, gone.Version = "fb-gone", "0123"
	if err := s.Put(ctx, gone); !errors.Is(err, ports.ErrConflict) {
		t.Fatalf("replacing a missing case = %v, want ErrConflict", err)
	}
	if cs, _ := s.List(ctx); len(cs) != 1 || cs[0].Reviewer != "ana" {
		t.Fatalf("the first review must stand: %+v", cs)
	}
}
