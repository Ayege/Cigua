package wiring

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ayege/cigua/adapters/outbound/store"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

// B260: the guard resolves `detector: auto` when it loads profiles, from
// the running detectors and the Bench scorecards, and again on a reload.
func TestGuardResolvesDetectorAuto(t *testing.T) {
	ctx := context.Background()
	dir, cards := t.TempDir(), t.TempDir()
	write := func(action string) {
		y := "apiVersion: cigua.dev/v1beta1\nkind: SecurityProfile\nmetadata:\n  name: default\nspec:\n  defaultAction: " + action +
			"\n  detectorTimeoutMs: 50\n  detections:\n  - {id: CG-CODE-001, detector: auto}\n"
		if err := os.WriteFile(filepath.Join(dir, "p.yaml"), []byte(y), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("block")
	sc := domain.Scorecard{Detector: app.DetectorCodeSafety, Version: "0.1.0", Suite: "builtins-seed", P95: time.Millisecond,
		Detections: []domain.DetectionScore{{ID: "CG-CODE-001", F1: 1, Recall: 1}}}
	if err := (store.Scorecards{Dir: cards}).Put(ctx, sc); err != nil {
		t.Fatal(err)
	}
	plugins := filepath.Join(t.TempDir(), "plugins.yaml")
	if err := os.WriteFile(plugins, []byte("plugins: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	g, err := BuildGuard(ctx, GuardOptions{ConfigDir: dir, PluginsFile: plugins, ScorecardDir: cards})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	if r := g.Engine.Route("").Profile.Rule("CG-CODE-001"); r.Detector != app.DetectorCodeSafety {
		t.Fatalf("at start: %+v, want detector %s", r, app.DetectorCodeSafety)
	}
	write("flag")
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(filepath.Join(dir, "p.yaml"), future, future)
	if changed, err := g.Reload(); err != nil || !changed {
		t.Fatalf("reload: changed=%v err=%v", changed, err)
	}
	if p := g.Engine.Route("").Profile; p.DefaultAction != domain.ActionFlag || p.Rule("CG-CODE-001").Detector != app.DetectorCodeSafety {
		t.Fatalf("after a reload: %+v", p)
	}
}
