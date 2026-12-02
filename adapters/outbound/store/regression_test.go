package store

import (
	"path/filepath"
	"testing"

	"github.com/thureon/thureon/core/domain"
	"github.com/thureon/thureon/redteam"
)

func TestRegressionProbes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "regression.yaml")
	r := &RegressionProbes{Path: path, Max: 2}
	for _, turn := range []string{"a", "a", "b", "c"} {
		if err := r.Add(domain.Probe{DetectionID: "TH-PI-001", Turns: []string{turn}}); err != nil {
			t.Fatal(err)
		}
	}
	specs, err := redteam.LoadFile(path, "regression")
	if err != nil {
		t.Fatal(err)
	}
	if len(specs) != 2 || specs[0].Turns[0] != "b" || specs[1].Turns[0] != "c" {
		t.Fatalf("want deduped, capped [b c], got %+v", specs)
	}
}
