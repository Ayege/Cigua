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
	"strings"
	"time"

	"github.com/thureon/thureon/core/domain"
	"github.com/thureon/thureon/core/ports"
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
// as local commands (CLI/CI) or containers (`docker run --network none`).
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
		p.specs[s.Name] = s
		p.refs = append(p.refs, ports.ScannerRef{Name: s.Name, Kinds: s.Kinds})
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
	timeout := time.Duration(s.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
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
		args := []string{"run", "--rm", "--read-only", "--tmpfs", "/tmp", "--security-opt", "no-new-privileges", "--cap-drop", "ALL",
			"-e", "THUREON_TARGET=" + target, "-e", "THUREON_CONFIG=" + string(cfg)}
		for k, v := range s.Env {
			args = append(args, "-e", k+"="+v)
		}
		cmd = exec.CommandContext(ctx, p.ContainerRuntime, append(args, s.Image)...) // #nosec G204 -- plugin spec is operator config
	} else if s.Image != "" && len(s.Command) == 0 {
		// Sandboxed: no network, read-only target, no new privileges.
		mount := target
		inside := "/target"
		if fi, err := os.Stat(target); err == nil && !fi.IsDir() {
			mount = filepath.Dir(target)
			inside = "/target/" + filepath.Base(target)
		}
		args := []string{"run", "--rm", "--network", "none", "--read-only", "--security-opt", "no-new-privileges",
			"--cap-drop", "ALL", "-v", mount + ":/target:ro", "-e", "THUREON_TARGET=" + inside, "-e", "THUREON_CONFIG=" + string(cfg)}
		for k, v := range s.Env {
			args = append(args, "-e", k+"="+v)
		}
		args = append(args, s.Image)
		cmd = exec.CommandContext(ctx, p.ContainerRuntime, args...) // #nosec G204 -- plugin spec is operator config
		reportedRoot = "/target"
		target = mount
	} else {
		cmd = exec.CommandContext(ctx, s.Command[0], s.Command[1:]...) // #nosec G204 -- plugin spec is operator config
		cmd.Env = append(os.Environ(), "THUREON_TARGET="+target, "THUREON_CONFIG="+string(cfg))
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
	var fs []domain.Finding
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 1024*1024), 16*1024*1024)
	for n := 1; sc.Scan(); n++ {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var sf ScannerFinding
		if err := json.Unmarshal(line, &sf); err != nil {
			return nil, fmt.Errorf("scanner %s: output line %d is not a finding: %w", scanner, n, err)
		}
		if sf.DetectionID == "" {
			return nil, fmt.Errorf("scanner %s: output line %d has no detection_id", scanner, n)
		}
		loc := sf.Location
		isURL := strings.Contains(loc, "://")
		if !isURL && reportedRoot != localRoot && strings.HasPrefix(loc, reportedRoot) {
			loc = filepath.Join(localRoot, strings.TrimPrefix(loc, reportedRoot))
		}
		if wd, err := os.Getwd(); err == nil && !isURL {
			if rel, err := filepath.Rel(wd, loc); err == nil && !strings.HasPrefix(rel, "..") {
				loc = rel
			}
		}
		f := domain.Finding{
			DetectionID: domain.DetectionID(sf.DetectionID),
			Message:     sf.Message,
			Evidence:    sf.Evidence,
			Source:      scanner,
			Resource:    resourceFor(loc, sf.Line),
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
