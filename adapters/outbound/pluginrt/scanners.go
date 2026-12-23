package pluginrt

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// ScannerFinding is the scanner output contract (one JSON object per line).
// Schema: contracts/schemas/scanner-finding.schema.json.
type ScannerFinding struct {
	DetectionID string            `json:"detection_id"`
	Message     string            `json:"message"`
	Location    string            `json:"location"`
	Line        int               `json:"line,omitempty"`
	Severity    string            `json:"severity,omitempty"`
	Evidence    string            `json:"evidence,omitempty"`
	Attributes  map[string]string `json:"attributes,omitempty"`
}

// ProcessScanners implements ports.ScannerRunner by running scanner plugins
// as local commands (CLI/CI) or containers (`docker run --network none`,
// non-root and resource-bounded: see Sandbox).
type ProcessScanners struct {
	specs map[string]PluginSpec
	refs  []ports.ScannerRef
	// ContainerRuntime is the CLI used for image-based scanners (default "docker").
	ContainerRuntime string
}

var _ ports.ScannerRunner = (*ProcessScanners)(nil)

// NewProcessScanners builds a runner for Scanner plugin specs.
func NewProcessScanners(specs []PluginSpec) (*ProcessScanners, error) {
	p := &ProcessScanners{specs: map[string]PluginSpec{}, ContainerRuntime: "docker"}
	for _, s := range specs {
		if len(s.Command) == 0 && s.Image == "" {
			return nil, fmt.Errorf("scanner %s: command or image required", s.Name)
		}
		if err := checkSandbox(s); err != nil {
			return nil, err
		}
		p.specs[s.Name] = s
		p.refs = append(p.refs, ports.ScannerRef{Name: s.Name, Kinds: s.Kinds, Reads: s.reads()})
	}
	return p, nil
}

// Scanners implements ports.ScannerRunner.
func (p *ProcessScanners) Scanners() []ports.ScannerRef { return p.refs }

// Scan implements ports.ScannerRunner.
func (p *ProcessScanners) Scan(ctx context.Context, name string, t ports.ScanTarget) ([]domain.Finding, error) {
	s, ok := p.specs[name]
	if !ok {
		return nil, fmt.Errorf("unknown scanner %q", name)
	}
	if s.unavailable != "" {
		return nil, fmt.Errorf("scanner %s: %s", name, s.unavailable)
	}
	timeout := scanTimeout(s)
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	target := t.Ref
	isURL := strings.Contains(t.Ref, "://")
	if !isURL {
		var err error
		if target, err = filepath.Abs(t.Ref); err != nil {
			return nil, err
		}
	}
	cfg, _ := json.Marshal(t.Config)
	var cmd *exec.Cmd
	reportedRoot := target
	if s.Image != "" && len(s.Command) == 0 && isURL {
		// Endpoint scanners (red teaming) need the network but no filesystem.
		cmd = exec.CommandContext(ctx, p.ContainerRuntime, containerArgs(s, "", target, cfg)...) // #nosec G204 -- plugin spec is operator config
	} else if s.Image != "" && len(s.Command) == 0 {
		// Sandboxed: no network, read-only target, non-root, bounded.
		mount := target
		inside := "/target"
		if fi, err := os.Stat(target); err == nil && !fi.IsDir() {
			mount = filepath.Dir(target)
			inside = "/target/" + filepath.Base(target)
		}
		cmd = exec.CommandContext(ctx, p.ContainerRuntime, containerArgs(s, mount, inside, cfg)...) // #nosec G204 -- plugin spec is operator config
		reportedRoot = "/target"
		target = mount
	} else {
		if _, err := interpreterCheck(ctx, s, false); err != nil {
			return nil, fmt.Errorf("scanner %s: %w", name, err)
		}
		cmd = exec.CommandContext(ctx, s.Command[0], s.Command[1:]...) // #nosec G204 -- plugin spec is operator config
		cmd.Env = append(os.Environ(), "CIGUA_TARGET="+target, "CIGUA_CONFIG="+string(cfg))
		for k, v := range s.Env {
			cmd.Env = append(cmd.Env, k+"="+v)
		}
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, fmt.Errorf("scanner %s timed out after %v", name, timeout)
		}
		return nil, fmt.Errorf("scanner %s: %w: %s", name, err, strings.TrimSpace(lastLine(stderr.String())))
	}
	if isURL {
		return ParseScannerOutput(stdout.Bytes(), name, "", "")
	}
	return ParseScannerOutput(stdout.Bytes(), name, reportedRoot, target)
}

// ParseScannerOutput converts JSON-lines scanner output into domain findings.
// Locations under reportedRoot are rewritten relative to the user's target.
func ParseScannerOutput(out []byte, scanner, reportedRoot, localRoot string) ([]domain.Finding, error) {
	root := strings.TrimSuffix(reportedRoot, "/")
	return readFindings(out, scanner, nil, func(loc string, line int) domain.Resource {
		isURL := strings.Contains(loc, "://")
		if !isURL && reportedRoot != localRoot && underRoot(loc, root) {
			if rest := strings.TrimPrefix(loc, root); dotDot(rest) {
				// Joined as text: filepath.Join would clean the ".." away.
				loc = strings.TrimSuffix(localRoot, string(filepath.Separator)) + "/" + strings.TrimPrefix(rest, "/")
			} else {
				loc = filepath.Join(localRoot, rest)
			}
		}
		if !isURL {
			loc = ReportedPath(loc)
		}
		return resourceFor(loc, line)
	})
}

// underRoot says whether loc is root, given without a trailing slash, or a
// path under it: root is matched as whole path elements, so "/target" holds
// "/target/x" and not "/targetx/x", which is another folder of the container.
func underRoot(loc, root string) bool {
	return loc == root || strings.HasPrefix(loc, root+"/")
}

// ReportedPath is how a finding names the absolute path p: relative to the
// working directory when p is inside it, and as it is otherwise. A path that
// is not absolute is returned as it is, and so is one with a ".." element:
// making it relative would clean the ".." away without following a link
// before it, where the system climbs from the link's target, and name
// another file (the skill judge holds back a secret finding's file by it).
func ReportedPath(p string) string {
	wd, err := os.Getwd()
	if err != nil || !filepath.IsAbs(p) || dotDot(p) {
		return p
	}
	if rel, err := filepath.Rel(wd, p); err == nil && !strings.HasPrefix(rel, "..") {
		return rel
	}
	return p
}

// dotDot says whether p, with either slash, has a ".." element.
func dotDot(p string) bool {
	return slices.Contains(strings.FieldsFunc(p, func(r rune) bool { return r == '/' || r == '\\' }), "..")
}

// readFindings reads JSON-lines scanner output. A line for which skip
// reports true is not a finding (the scanner's own messages in a pod log,
// where stdout and stderr are one stream); every other line must be one.
// resource names what a finding's location and line point at.
func readFindings(out []byte, scanner string, skip func([]byte) bool, resource func(loc string, line int) domain.Resource) ([]domain.Finding, error) {
	var fs []domain.Finding
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 1024*1024), maxScannerOutput)
	for n := 1; sc.Scan(); n++ {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 || skip != nil && skip(line) {
			continue
		}
		var sf ScannerFinding
		if err := json.Unmarshal(line, &sf); err != nil {
			return nil, fmt.Errorf("scanner %s: output line %d is not a finding: %w", scanner, n, err)
		}
		if sf.DetectionID == "" {
			return nil, fmt.Errorf("scanner %s: output line %d has no detection_id", scanner, n)
		}
		f := domain.Finding{
			DetectionID: domain.DetectionID(sf.DetectionID),
			Message:     sf.Message,
			Evidence:    sf.Evidence,
			Source:      scanner,
			Resource:    resource(sf.Location, sf.Line),
			Attributes:  sf.Attributes,
		}
		if sf.Severity != "" {
			if s, err := domain.ParseSeverity(sf.Severity); err == nil {
				f.Severity = s
			}
		}
		fs = append(fs, f)
	}
	return fs, sc.Err()
}

// maxScannerOutput bounds what one scanner run may write (16 MiB).
const maxScannerOutput = 16 << 20

// scanTimeout is how long scanner s may run: its timeoutSeconds, or five
// minutes.
func scanTimeout(s PluginSpec) time.Duration {
	if s.TimeoutSeconds > 0 {
		return time.Duration(s.TimeoutSeconds) * time.Second
	}
	return 5 * time.Minute
}

func lastLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndexByte(s, '\n'); i >= 0 {
		return s[i+1:]
	}
	return s
}

func resourceFor(loc string, line int) domain.Resource {
	if strings.Contains(loc, "://") {
		return domain.Resource{Kind: "endpoint", Name: loc, Location: loc}
	}
	return domain.Resource{Kind: "file", Name: filepath.Base(loc), Location: filepath.ToSlash(loc), Line: line}
}
