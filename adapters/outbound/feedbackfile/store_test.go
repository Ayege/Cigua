package feedbackfile

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ayege/cigua/core/domain"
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
	c.Status, c.Reviewer, c.ReviewedAt = domain.FeedbackAccepted, "bo", time.Unix(20, 0).UTC()
	if err := s.Put(ctx, c); err != nil {
		t.Fatal(err)
	}
	cs, err := s.List(ctx)
	if err != nil || len(cs) != 1 {
		t.Fatalf("list = %v %v", cs, err)
	}
	if cs[0] != c {
		t.Fatalf("got %+v, want %+v", cs[0], c)
	}
	st, err := os.Stat(s.Path)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v %v", st.Mode(), err)
	}
}
