package pluginrt

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// TestContainerArgs pins the full argv of an image-based scanner (B177):
// a non-root user, memory, CPU, PID and tmpfs limits on top of the existing
// sandbox flags, for a filesystem scan and an endpoint scan.
func TestContainerArgs(t *testing.T) {
	spec := PluginSpec{Name: "img", Kind: "Scanner", Image: "example/scanner@sha256:abc", Env: map[string]string{"Z": "2", "A": "1"}}
	got := containerArgs(spec, "/data/models", "/target", []byte(`{"k":"v"}`))
	want := []string{
		"run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
		"--user", "65532:65532", "--memory", "4g", "--memory-swap", "4g", "--cpus", "2", "--pids-limit", "512",
		"--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=1g",
		"-v", "/data/models:/target:ro",
		"-e", "CIGUA_TARGET=/target", "-e", `CIGUA_CONFIG={"k":"v"}`, "-e", "A=1", "-e", "Z=2",
		"example/scanner@sha256:abc",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("filesystem scan argv:\n got %q\nwant %q", got, want)
	}

	// An endpoint scan keeps the network, has no mount, and takes the
	// plugin's own limits.
	spec.Env = nil
	spec.Sandbox = Sandbox{User: "1000:1000", Memory: "512m", CPUs: "0.5", PidsLimit: 64, TmpSize: "64m"}
	got = containerArgs(spec, "", "https://llm.example/v1", []byte("null"))
	want = []string{
		"run", "--rm", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
		"--user", "1000:1000", "--memory", "512m", "--memory-swap", "512m", "--cpus", "0.5", "--pids-limit", "64",
		"--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=64m",
		"-e", "CIGUA_TARGET=https://llm.example/v1", "-e", "CIGUA_CONFIG=null",
		"example/scanner@sha256:abc",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("endpoint scan argv:\n got %q\nwant %q", got, want)
	}
}

func TestSandboxIsValidated(t *testing.T) {
	bad := map[string]Sandbox{
		"root user":         {User: "0"},
		"root uid with gid": {User: "0:65532"},
		"root group":        {User: "65532:0"},
		"user name":         {User: "nobody"},
		"memory no unit":    {Memory: "512"},
		"memory zero":       {Memory: "0m"},
		"memory unit":       {Memory: "1t"},
		"cpus zero":         {CPUs: "0"},
		"cpus negative":     {CPUs: "-1"},
		"cpus text":         {CPUs: "two"},
		"pids negative":     {PidsLimit: -1},
		"tmp size no unit":  {TmpSize: "64"},
	}
	for name, sb := range bad {
		if _, err := NewProcessScanners([]PluginSpec{{Name: "s", Kind: "Scanner", Image: "x@sha256:1", Sandbox: sb}}); err == nil || !strings.Contains(err.Error(), "sandbox") {
			t.Errorf("%s: sandbox %+v accepted (err %v)", name, sb, err)
		}
	}
	good := []Sandbox{{}, {User: "1000"}, {User: "1000:1000", Memory: "8g", CPUs: "1.5", PidsLimit: 1, TmpSize: "512k"}}
	for _, sb := range good {
		if _, err := NewProcessScanners([]PluginSpec{{Name: "s", Kind: "Scanner", Image: "x@sha256:1", Sandbox: sb}}); err != nil {
			t.Errorf("sandbox %+v refused: %v", sb, err)
		}
	}
}

func TestLoadConfigChecksSandbox(t *testing.T) {
	dir := t.TempDir()
	cases := map[string]string{
		"plugins:\n- {name: s, kind: Scanner, image: 'x@sha256:1', sandbox: {user: '0'}}\n":     "sandbox",
		"plugins:\n- {name: d, kind: Detector, endpoint: 'x:1', sandbox: {memory: '1g'}}\n":     "Scanner plugins only",
		"plugins:\n- {name: s, kind: Scanner, image: 'x@sha256:1', sandbox: {pidLimit: 10}}\n":  "unknown field",
		"plugins:\n- {name: s, kind: Scanner, image: 'x@sha256:1', sandbox: {memory: '2g'}}\n":  "",
		"plugins:\n- {name: s, kind: Scanner, command: [s], sandbox: {user: '1000:1000'}}\n":    "image-based",
		"plugins:\n- {name: s, kind: Scanner, image: 'x@sha256:1', sandbox: {cpus: '0.25'}}\n":  "",
		"plugins:\n- {name: s, kind: Scanner, image: 'x@sha256:1', sandbox: {tmpSize: '2g'}}\n": "",
	}
	i := 0
	for doc, wantErr := range cases {
		i++
		p := filepath.Join(dir, "p"+string(rune('a'+i))+".yaml")
		if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := LoadConfig(p)
		switch {
		case wantErr == "" && err != nil:
			t.Errorf("%q refused: %v", doc, err)
		case wantErr != "" && (err == nil || !strings.Contains(err.Error(), wantErr)):
			t.Errorf("%q: err = %v, want %q", doc, err, wantErr)
		}
	}
}

// TestExamplePluginsFileLoads keeps the documented example valid.
func TestExamplePluginsFileLoads(t *testing.T) {
	c, err := LoadConfig(filepath.Join("..", "..", "..", "examples", "plugins.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewProcessScanners(c.OfKind("Scanner")); err != nil {
		t.Fatal(err)
	}
}
