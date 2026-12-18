package store

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ayege/cigua/adapters/outbound/flowstore/flowstoretest"
	"github.com/ayege/cigua/core/ports"
)

func TestPolicyMarksContract(t *testing.T) {
	flowstoretest.PolicyMarks(t, func() (a, b ports.PolicyMarkStore) {
		// The file is one pod's: one process holds it.
		m := &PolicyMarks{Path: filepath.Join(t.TempDir(), "marks.json")}
		return m, m
	})
}

// A mark file that cannot be read is an error, never an empty mark: the
// guard then loads no bundle it cannot prove is not a rollback.
func TestPolicyMarksUnreadableFileIsAnError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "marks.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	m := &PolicyMarks{Path: path}
	if _, err := m.Marks(context.Background(), []string{"/d"}); err == nil {
		t.Fatal("Marks of a corrupt file returned no error")
	}
	if _, err := m.Raise(context.Background(), "/d", time.Now()); err == nil {
		t.Fatal("Raise over a corrupt file returned no error, and would have replaced its marks")
	}
}
