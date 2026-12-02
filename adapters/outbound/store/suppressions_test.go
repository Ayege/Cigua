package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/ayege/cigua/core/domain"
)

func TestSuppressionsSurviveRestart(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "sub", "suppressions.json")
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	a := &Suppressions{Path: path}
	for i, id := range []string{"s2", "s1"} {
		if err := a.Create(ctx, domain.Suppression{ID: id, Collection: "findings", Query: "agent:x", Reason: "r", By: "alice",
			Created: t0.Add(time.Duration(i) * time.Minute), Expires: t0.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	if ok, err := a.Delete(ctx, "nope"); ok || err != nil {
		t.Fatal("delete of an unknown id", ok, err)
	}
	b := &Suppressions{Path: path} // a restarted process
	got, err := b.List(ctx)
	if err != nil || len(got) != 2 || got[0].ID != "s2" || got[0].By != "alice" || !got[1].Expires.Equal(t0.Add(time.Hour)) {
		t.Fatalf("reloaded: %+v %v", got, err)
	}
	if ok, err := b.Delete(ctx, "s2"); !ok || err != nil {
		t.Fatal("delete", ok, err)
	}
	got, _ = (&Suppressions{Path: path}).List(ctx)
	if len(got) != 1 || got[0].ID != "s1" {
		t.Fatalf("after delete: %+v", got)
	}
	mem := &Suppressions{}
	_ = mem.Create(ctx, domain.Suppression{ID: "m"})
	if got, _ := mem.List(ctx); len(got) != 1 {
		t.Fatal("memory mode")
	}
}
