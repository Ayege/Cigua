package pluginrt

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadConfigShadow(t *testing.T) {
	tests := []struct {
		name, yaml, wantErr string
	}{
		{"shadow candidate", `plugins:
  - {name: ml, kind: Detector, endpoint: "a:1"}
  - {name: ml-v3, kind: Detector, endpoint: "a:2", shadow: true, replaces: ml}`, ""},
		{"sampled shadow", `plugins:
  - {name: ml, kind: Detector, endpoint: "a:1"}
  - {name: ml-v3, kind: Detector, endpoint: "a:2", shadow: true, replaces: ml, shadowPercent: 10}`, ""},
		{"percent out of range", `plugins:
  - {name: ml-v3, kind: Detector, endpoint: "a:2", shadow: true, shadowPercent: 101}`, "from 1 to 100"},
		{"percent without shadow", `plugins:
  - {name: ml, kind: Detector, endpoint: "a:2", shadowPercent: 10}`, "needs shadow"},
		{"replaces without shadow", `plugins:
  - {name: ml-v3, kind: Detector, endpoint: "a:2", replaces: ml}`, "replaces needs shadow"},
		{"shadow scanner", `plugins:
  - {name: s, kind: Scanner, command: [x], shadow: true}`, "Detector plugins only"},
		{"replaces itself", `plugins:
  - {name: ml, kind: Detector, endpoint: "a:2", shadow: true, replaces: ml}`, "cannot replace itself"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "plugins.yaml")
			if err := os.WriteFile(p, []byte(tt.yaml), 0o600); err != nil {
				t.Fatal(err)
			}
			c, err := LoadConfig(p)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
				if !c.Plugins[1].Shadow || c.Plugins[1].Replaces != "ml" {
					t.Fatalf("plugins = %+v", c.Plugins)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("err = %v, want %q", err, tt.wantErr)
			}
		})
	}
}
