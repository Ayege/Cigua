package pluginrt

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pluginv1 "github.com/ayege/cigua/contracts/gen/go/cigua/plugin/v1"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// serve starts a gRPC server with the given registrations on a free port.
func serve(t *testing.T, register func(*grpc.Server)) string {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := grpc.NewServer()
	register(s)
	go func() { _ = s.Serve(lis) }()
	t.Cleanup(s.Stop)
	return lis.Addr().String()
}

type versioned struct {
	pluginv1.UnimplementedDetectorServer
}

func (versioned) Describe(context.Context, *pluginv1.DescribeRequest) (*pluginv1.PluginDescriptor, error) {
	return &pluginv1.PluginDescriptor{Name: "v", Version: "1.2.3", DetectionIds: []string{"CG-DLP-001"},
		Directions: []pluginv1.Direction{pluginv1.Direction_DIRECTION_PROMPT, pluginv1.Direction_DIRECTION_RESPONSE}}, nil
}

func (versioned) Detect(_ context.Context, r *pluginv1.DetectRequest) (*pluginv1.DetectResponse, error) {
	if r.GetDirection() != pluginv1.Direction_DIRECTION_RESPONSE || r.GetProtocol() != pluginv1.Protocol_PROTOCOL_MCP || r.GetAttributes()["tool"] != "t" {
		return &pluginv1.DetectResponse{}, nil
	}
	return &pluginv1.DetectResponse{
		Detections:      []*pluginv1.Detection{{DetectionId: "CG-DLP-001", Score: 0.8, Spans: []*pluginv1.Span{{Start: 0, End: 4}}, Message: "email"}},
		RedactedContent: []byte("<EMAIL>"),
	}, nil
}

func TestGRPCDetectorsRoundTrip(t *testing.T) {
	addr := serve(t, func(s *grpc.Server) { pluginv1.RegisterDetectorServer(s, versioned{}) })
	g, err := NewGRPCDetectors(context.Background(), []PluginSpec{{Name: "v", Endpoint: addr}})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	refs := g.Detectors()
	if !g.Ready() || refs[0].Version != "1.2.3" || len(refs[0].Directions) != 2 || refs[0].Directions[1] != domain.DirectionResponse {
		t.Fatalf("refs = %+v", refs)
	}
	res, err := g.Detect(context.Background(), "v", domain.Content{Direction: domain.DirectionResponse, Protocol: domain.ProtocolMCP,
		Body: []byte("a@b.c"), Attributes: map[string]string{"tool": "t"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Detections) != 1 || res.Detections[0].Spans[0].End != 4 || string(res.Redacted) != "<EMAIL>" {
		t.Fatalf("result = %+v", res)
	}
	if _, err := g.Detect(context.Background(), "missing", domain.Content{}); err == nil {
		t.Fatal("unknown detector accepted")
	}
	if _, err := NewGRPCDetectors(context.Background(), []PluginSpec{{Name: "x"}}); err == nil {
		t.Fatal("detector without endpoint accepted")
	}
}

func TestEnumConversionsRoundTrip(t *testing.T) {
	for _, d := range domain.Directions() {
		if got := DirectionFromProto(DirectionToProto(d)); got != d {
			t.Errorf("direction %s -> %s", d, got)
		}
	}
	for _, p := range []domain.Protocol{domain.ProtocolLLMChat, domain.ProtocolMCP, domain.ProtocolA2A} {
		if ProtocolToProto(p) == pluginv1.Protocol_PROTOCOL_UNSPECIFIED {
			t.Errorf("protocol %s unmapped", p)
		}
	}
}

type echoTarget struct {
	pluginv1.UnimplementedTargetAdapterServer
}

func (echoTarget) Send(_ context.Context, r *pluginv1.SendRequest) (*pluginv1.SendResponse, error) {
	turns := r.GetTurns()
	return &pluginv1.SendResponse{Content: turns[len(turns)-1].GetRole() + ":" + turns[len(turns)-1].GetContent()}, nil
}

func TestGRPCTarget(t *testing.T) {
	addr := serve(t, func(s *grpc.Server) { pluginv1.RegisterTargetAdapterServer(s, echoTarget{}) })
	tg, err := NewGRPCTarget(PluginSpec{Name: "echo", Endpoint: addr})
	if err != nil {
		t.Fatal(err)
	}
	got, err := tg.Send(context.Background(), []domain.Turn{{Role: "user", Content: "hi"}})
	if err != nil || got != "user:hi" || tg.Name() != "echo" {
		t.Fatalf("send = %q %v", got, err)
	}
	// Close releases the connection; the target is not used after it.
	if err := tg.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := tg.Send(context.Background(), []domain.Turn{{Role: "user", Content: "hi"}}); status.Code(err) != codes.Canceled {
		t.Fatalf("send after Close: %v, want the closed connection's Canceled", err)
	}
}

// script writes an executable shell script and returns its path.
func script(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "plugin.sh")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body), 0o700); err != nil { // #nosec G306 -- test helper must be executable
		t.Fatal(err)
	}
	return p
}

func TestProcessScannerCommand(t *testing.T) {
	target := t.TempDir()
	cmd := script(t, `echo "{\"detection_id\":\"CG-SC-001\",\"message\":\"$MODE\",\"location\":\"$CIGUA_TARGET/m.pkl\",\"severity\":\"critical\"}"`)
	ps, err := NewProcessScanners([]PluginSpec{{Name: "s", Kind: "Scanner", Command: []string{cmd}, Env: map[string]string{"MODE": "env-ok"}}})
	if err != nil {
		t.Fatal(err)
	}
	fs, err := ps.Scan(context.Background(), "s", ports.ScanTarget{Kind: "path", Ref: target})
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 || fs[0].Message != "env-ok" || fs[0].Severity != domain.SeverityCritical || fs[0].Resource.Name != "m.pkl" || fs[0].Source != "s" {
		t.Fatalf("findings = %+v", fs)
	}
	if _, err := ps.Scan(context.Background(), "nope", ports.ScanTarget{Ref: target}); err == nil {
		t.Fatal("unknown scanner accepted")
	}
}

func TestProcessScannerFailures(t *testing.T) {
	failing := script(t, "echo 'boom: cannot parse' >&2\nexit 3\n")
	slow := script(t, "sleep 5\n")
	ps, err := NewProcessScanners([]PluginSpec{
		{Name: "fail", Kind: "Scanner", Command: []string{failing}},
		{Name: "slow", Kind: "Scanner", Command: []string{slow}, TimeoutSeconds: 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ps.Scan(context.Background(), "fail", ports.ScanTarget{Ref: t.TempDir()}); err == nil || !strings.Contains(err.Error(), "boom: cannot parse") {
		t.Fatalf("stderr not surfaced: %v", err)
	}
	if _, err := ps.Scan(context.Background(), "slow", ports.ScanTarget{Ref: t.TempDir()}); err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("timeout not reported: %v", err)
	}
}

// TestContainerSandboxFlags checks the security properties of image-based
// scanners with a fake container runtime that records its arguments.
func TestContainerSandboxFlags(t *testing.T) {
	argsFile := filepath.Join(t.TempDir(), "args")
	runtime := script(t, `printf '%s\n' "$@" > `+argsFile+"\n"+`echo '{"detection_id":"CG-SC-001","message":"m","location":"/target/x.pkl"}'`)
	ps, err := NewProcessScanners([]PluginSpec{{Name: "img", Kind: "Scanner", Image: "example/scanner@sha256:abc"}})
	if err != nil {
		t.Fatal(err)
	}
	ps.ContainerRuntime = runtime
	target := t.TempDir()
	fs, err := ps.Scan(context.Background(), "img", ports.ScanTarget{Ref: target})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(argsFile) // #nosec G304 -- test file
	args := string(b)
	for _, want := range []string{"--network\nnone", "--read-only", "--cap-drop\nALL", "no-new-privileges", target + ":/target:ro"} {
		if !strings.Contains(args, want) {
			t.Errorf("sandbox flag %q missing from:\n%s", want, args)
		}
	}
	if len(fs) != 1 || !strings.HasSuffix(fs[0].Resource.Location, "x.pkl") || strings.HasPrefix(fs[0].Resource.Location, "/target") {
		t.Fatalf("location not mapped back to the local target: %+v", fs)
	}
	// Endpoint scanners get the network but never a filesystem mount.
	if _, err := ps.Scan(context.Background(), "img", ports.ScanTarget{Kind: "endpoint", Ref: "https://llm.example/v1"}); err != nil {
		t.Fatal(err)
	}
	b, _ = os.ReadFile(argsFile) // #nosec G304 -- test file
	if strings.Contains(string(b), ":/target") || strings.Contains(string(b), "--network\nnone") {
		t.Fatalf("endpoint scanner args:\n%s", b)
	}
}

func TestParseScannerOutputErrors(t *testing.T) {
	if _, err := ParseScannerOutput([]byte("not json\n"), "s", "", ""); err == nil {
		t.Error("garbage accepted")
	}
	if _, err := ParseScannerOutput([]byte(`{"message":"no id"}`), "s", "", ""); err == nil {
		t.Error("finding without detection_id accepted")
	}
	fs, err := ParseScannerOutput([]byte("\n"+`{"detection_id":"CG-PI-001","location":"https://x/v1"}`+"\n"), "garak", "", "")
	if err != nil || fs[0].Resource.Kind != "endpoint" {
		t.Fatalf("endpoint finding = %+v %v", fs, err)
	}
}

// A location is named relative to the working directory as before, byte for
// byte, whatever its form, unless it has a ".." element: that one is kept as
// the scanner wrote it, since cleaning it would drop a ".." that follows a
// link, where the system climbs from the link's target. A container's
// location keeps its ".." too.
func TestReportedPathKeepsADotDotAndEveryOrdinaryPath(t *testing.T) {
	wd, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(wd)
	// before is the function as it was before a ".." was kept.
	before := func(p string) string {
		if !filepath.IsAbs(p) {
			return p
		}
		if rel, err := filepath.Rel(wd, p); err == nil && !strings.HasPrefix(rel, "..") {
			return rel
		}
		return p
	}
	sep := string(filepath.Separator)
	for _, p := range []string{
		wd, wd + sep, filepath.Join(wd, "a", "b.txt"), filepath.Join(wd, "s", "SKILL.md"), wd + sep + "a" + sep + "." + sep + "b",
		wd + sep + sep + "a", filepath.Join(wd, "a b", "c:12"), filepath.Join(wd, "..x", "y"), filepath.Dir(wd), filepath.Join(filepath.Dir(wd), "other", "x"),
		"rel/x.txt", "./x", "", "C:/x", "~/x",
	} {
		if got, want := ReportedPath(p), before(p); got != want {
			t.Errorf("%q: %q, want %q as before", p, got, want)
		}
	}
	for _, p := range []string{filepath.Join(wd, "s1", "lnk") + sep + ".." + sep + "notes.md", wd + sep + ".." + sep + "x", "rel/../x"} {
		if got := ReportedPath(p); got != p {
			t.Errorf("%q: %q, want it as written", p, got)
		}
	}
	local := filepath.Join(wd, "mount")
	fs, err := ParseScannerOutput([]byte(`{"detection_id":"CG-DLP-002","location":"/target/s1/lnk/../notes.md"}`+"\n"+`{"detection_id":"CG-DLP-002","location":"/target/s1/./x"}`+"\n"), "s", "/target", local)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := fs[0].Resource.Location, filepath.ToSlash(local)+"/s1/lnk/../notes.md"; got != want {
		t.Errorf("container location with dots: %q, want %q", got, want)
	}
	if got := fs[1].Resource.Location; got != "mount/s1/x" {
		t.Errorf("ordinary container location: %q", got)
	}
}

// A container location is mapped to the local target only when it is the
// reported root or under it as a whole path element: "/targetX/s2/notes.md"
// named the local target's "X/s2/notes.md" before, a file the scanner never
// reported. Every location under the root is mapped as before.
func TestScannerRootIsMatchedAsAWholePathElement(t *testing.T) {
	wd, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(wd)
	local := filepath.Join(wd, "mount")
	// before is the mapping as it was, for a location under the root.
	before := func(loc string) string {
		if strings.HasPrefix(loc, "/target") {
			loc = filepath.Join(local, strings.TrimPrefix(loc, "/target"))
		}
		return ReportedPath(loc)
	}
	parse := func(loc string) string {
		b, err := json.Marshal(map[string]string{"detection_id": "CG-DLP-002", "location": loc})
		if err != nil {
			t.Fatal(err)
		}
		fs, err := ParseScannerOutput(append(b, '\n'), "s", "/target", local)
		if err != nil || len(fs) != 1 {
			t.Fatalf("%q: %v %v", loc, fs, err)
		}
		return fs[0].Resource.Location
	}
	for _, loc := range []string{"/target", "/target/", "/target/s1/x", "/target//s1/x", "/target/a b/c.md", "/target/s1/./x", "/target/.hidden"} {
		if got, want := parse(loc), filepath.ToSlash(before(loc)); got != want {
			t.Errorf("%q: %q, want %q as before", loc, got, want)
		}
	}
	for _, loc := range []string{"/targetX/s2/notes.md", "/target-old/x", "/target.bak", "/targets", "/elsewhere/target/x", "rel/x"} {
		if got := parse(loc); got != loc {
			t.Errorf("%q is outside the root, so it is kept as written: %q", loc, got)
		}
	}
	// A root given with a trailing slash holds the same places.
	b := []byte(`{"detection_id":"CG-DLP-002","location":"/target/s1/x"}` + "\n" + `{"detection_id":"CG-DLP-002","location":"/targetX/x"}` + "\n")
	fs, err := ParseScannerOutput(b, "s", "/target/", local)
	if err != nil {
		t.Fatal(err)
	}
	if fs[0].Resource.Location != "mount/s1/x" || fs[1].Resource.Location != "/targetX/x" {
		t.Errorf("root with a trailing slash: %q, %q", fs[0].Resource.Location, fs[1].Resource.Location)
	}
}

func TestLoadConfig(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "p.yaml")
	if err := os.WriteFile(good, []byte("plugins:\n- {name: a, kind: Detector, endpoint: '127.0.0.1:1'}\n- {name: b, kind: Scanner, command: [b]}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := LoadConfig(good)
	if err != nil || len(c.OfKind("Scanner")) != 1 || len(c.OfKind("Detector")) != 1 {
		t.Fatalf("config = %+v %v", c, err)
	}
	bad := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(bad, []byte("plugins:\n- {kind: Detector}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(bad); err == nil {
		t.Fatal("plugin without name accepted")
	}
	if c, err := LoadConfig(""); err != nil || len(c.Plugins) != 0 {
		t.Fatal("empty path must give an empty config")
	}
	if len(BuiltinConfig().Plugins) == 0 {
		t.Fatal("no built-in scanners")
	}
}

type noIDs struct {
	pluginv1.UnimplementedDetectorServer
}

func (noIDs) Describe(context.Context, *pluginv1.DescribeRequest) (*pluginv1.PluginDescriptor, error) {
	return &pluginv1.PluginDescriptor{Name: "n", Version: "1"}, nil
}

// ProbeDetector tells a plugin that answers (with what it implements
// and where) from one that is down or names no detection id.
func TestProbeDetector(t *testing.T) {
	addr := serve(t, func(s *grpc.Server) { pluginv1.RegisterDetectorServer(s, versioned{}) })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ref, err := ProbeDetector(ctx, PluginSpec{Name: "cfg-name", Kind: "Detector", Endpoint: addr})
	if err != nil {
		t.Fatal(err)
	}
	if ref.Name != "cfg-name" || ref.Version != "1.2.3" || len(ref.Detections) != 1 ||
		len(ref.Directions) != 2 || ref.Directions[0] != domain.DirectionPrompt {
		t.Errorf("ref %+v", ref)
	}
	if _, err := ProbeDetector(ctx, PluginSpec{Name: "down", Kind: "Detector", Endpoint: "127.0.0.1:1"}); err == nil {
		t.Error("a plugin that is down answered")
	}
	empty := serve(t, func(s *grpc.Server) { pluginv1.RegisterDetectorServer(s, noIDs{}) })
	if _, err := ProbeDetector(ctx, PluginSpec{Name: "n", Kind: "Detector", Endpoint: empty}); err == nil {
		t.Error("a plugin that names no detection id counts as answering")
	}
	if _, err := ProbeDetector(ctx, PluginSpec{Name: "x", Kind: "Detector"}); err == nil {
		t.Error("a plugin with no endpoint answered")
	}
}

// A script whose interpreter is not installed fails with a plain message that
// names the interpreter and how to get it, not the shell's "exit status 127".
func TestMissingInterpreterIsSaidPlainly(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct{ name, shebang, want string }{
		{"env", "#!/usr/bin/env cigua-no-such-python3\n", "cigua-no-such-python3"},
		{"env-flags", "#!/usr/bin/env -S cigua-no-such-python3 -u\n", "cigua-no-such-python3"},
		{"absolute", "#!/nonexistent/bin/python3\n", "python3"},
	} {
		p := filepath.Join(dir, tc.name)
		if err := os.WriteFile(p, []byte(tc.shebang+"echo\n"), 0o700); err != nil { // #nosec G306 -- test helper must be executable
			t.Fatal(err)
		}
		ps, err := NewProcessScanners([]PluginSpec{{Name: "s", Kind: "Scanner", Command: []string{p}}})
		if err != nil {
			t.Fatal(err)
		}
		_, err = ps.Scan(context.Background(), "s", ports.ScanTarget{Ref: dir})
		if err == nil || !strings.Contains(err.Error(), tc.want+" not found") || !strings.Contains(err.Error(), "Fix: ") || strings.Contains(err.Error(), "exit status") {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
	// A script whose interpreter exists, and a binary, are left to run.
	for name, body := range map[string]string{"sh": "#!/bin/sh\nexit 0\n", "binary": "\x7fELF"} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o700); err != nil { // #nosec G306 -- test helper must be executable
			t.Fatal(err)
		}
		if _, err := interpreterCheck(context.Background(), PluginSpec{Command: []string{p}}, false); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestInterpreterOfThePickleScanner(t *testing.T) {
	if got := Interpreter("../../../plugins/pickle-scanner/scanner.py"); got != "python3" {
		t.Errorf("Interpreter = %q, want python3", got)
	}
}

// fakePython puts a python3 on PATH that answers --version with version and
// runs any script as an empty scan. It returns the folder it is in.
func fakePython(t *testing.T, version string) string {
	t.Helper()
	bin := t.TempDir()
	body := "#!/bin/sh\nif [ \"$1\" = --version ]; then echo '" + version + "'; fi\nexit 0\n"
	if err := os.WriteFile(filepath.Join(bin, "python3"), []byte(body), 0o700); err != nil { // #nosec G306 -- test helper must be executable
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+"/usr/bin"+string(os.PathListSeparator)+"/bin")
	return bin
}

// The pickle scanner needs Python 3.10 or later (its syntax, and
// sys.stdlib_module_names, which its ratings read). An older python3 is said
// plainly, with the install hint, as a missing one is, and the scan does not
// start it; a newer one, a version that cannot be read and another script
// plugin are left to run.
func TestAnOldPythonIsSaidPlainly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell scripts")
	}
	for _, tc := range []struct {
		version string
		plugin  string
		refused bool
	}{
		{"Python 3.9.6", PickleScannerBin, true},
		{"Python 2.7.18", PickleScannerBin, true},
		{"Python 3.10.0", PickleScannerBin, false},
		{"Python 3.13.1+", PickleScannerBin, false},
		{"Python 4.0.0", PickleScannerBin, false},
		{"not a version", PickleScannerBin, false},
		{"Python 3.9.6", "my-scanner", false},
	} {
		fakePython(t, tc.version)
		dir := t.TempDir()
		p := filepath.Join(dir, tc.plugin)
		if err := os.WriteFile(p, []byte("#!/usr/bin/env python3\n"), 0o700); err != nil { // #nosec G306 -- test helper must be executable
			t.Fatal(err)
		}
		ps, err := NewProcessScanners([]PluginSpec{{Name: "s", Kind: "Scanner", Command: []string{p}}})
		if err != nil {
			t.Fatal(err)
		}
		_, err = ps.Scan(context.Background(), "s", ports.ScanTarget{Ref: dir})
		if !tc.refused {
			if err != nil {
				t.Errorf("%s %s: %v", tc.version, tc.plugin, err)
			}
			continue
		}
		var ie *InterpreterError
		if !errors.As(err, &ie) || !strings.Contains(err.Error(), tc.version) || !strings.Contains(err.Error(), "needs Python 3.10 or later") ||
			!strings.Contains(err.Error(), "Fix: install Python 3.10 or later") || strings.Contains(err.Error(), "exit status") {
			t.Errorf("%s: %v", tc.version, err)
		}
		v, err := CheckInterpreter(context.Background(), PluginSpec{Command: []string{p}})
		if v != tc.version || err == nil {
			t.Errorf("CheckInterpreter %s = %q, %v", tc.version, v, err)
		}
	}
}
