package wiring

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/thureon/thureon/core/domain"
)

func TestGlobMatch(t *testing.T) {
	for _, c := range []struct {
		p, s string
		want bool
	}{
		{"spiffe://acme.dev/ns/support/*", "spiffe://acme.dev/ns/support/sa/bot", true},
		{"spiffe://acme.dev/ns/support/*", "spiffe://acme.dev/ns/billing/sa/bot", false},
		{"*", "anything", true},
		{"spiffe://a.b/x", "spiffe://a.b/x", true},
		{"spiffe://a.b/x", "spiffe://aXb/x", false},
	} {
		if got := globMatch(c.p, c.s); got != c.want {
			t.Errorf("globMatch(%q, %q) = %v", c.p, c.s, got)
		}
	}
}

func TestReloadSwapsConfigWithoutRace(t *testing.T) {
	dir := t.TempDir()
	write := func(action string) {
		y := "apiVersion: thureon.dev/v1alpha1\nkind: SecurityProfile\nmetadata:\n  name: default\nspec:\n  defaultAction: " + action + "\n"
		if err := os.WriteFile(filepath.Join(dir, "p.yaml"), []byte(y), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("block")
	empty := filepath.Join(t.TempDir(), "plugins.yaml")
	_ = os.WriteFile(empty, []byte("plugins: []\n"), 0o600)
	g, err := BuildGuard(context.Background(), GuardOptions{ConfigDir: dir, PluginsFile: empty})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	if g.Engine.Profile("").DefaultAction != domain.ActionBlock {
		t.Fatal("initial profile not loaded")
	}
	done := make(chan struct{})
	go func() { // concurrent readers
		for {
			select {
			case <-done:
				return
			default:
				_ = g.Engine.Profile("x")
				_, _ = g.Engine.AgentPolicy("a")
			}
		}
	}()
	time.Sleep(10 * time.Millisecond)
	write("flag")
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(filepath.Join(dir, "p.yaml"), future, future)
	changed, err := g.Reload()
	close(done)
	if err != nil || !changed {
		t.Fatalf("reload: changed=%v err=%v", changed, err)
	}
	if g.Engine.Profile("").DefaultAction != domain.ActionFlag {
		t.Fatal("reloaded profile not active")
	}
	if changed, _ := g.Reload(); changed {
		t.Fatal("unchanged directory must not reload")
	}
	write("nonsense")
	_ = os.Chtimes(filepath.Join(dir, "p.yaml"), future.Add(time.Second), future.Add(time.Second))
	if _, err := g.Reload(); err == nil || g.Engine.Profile("").DefaultAction != domain.ActionFlag {
		t.Fatal("invalid config must be rejected and the previous config kept")
	}
}
