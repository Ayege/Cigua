package rules

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

var (
	npmPinned    = regexp.MustCompile(`^(@[^/@]+/)?[^@/]+@\d`)
	pyPinned     = regexp.MustCompile(`(==|@)\d`)
	dockerDigest = regexp.MustCompile(`@sha256:[a-f0-9]{64}`)
)

// scanMCPConfig checks MCP client configuration in JSON (Claude, Cursor, VS
// Code, Gemini, Windsurf, Zed, or any file with the same structure).
func scanMCPConfig(path string, b []byte) []Finding {
	doc, err := app.DecodeJSONC(b)
	if err != nil {
		return []Finding{{DetectionID: "CG-SC-004", Message: "MCP config is not valid JSON: " + err.Error(), Location: path, Severity: "low"}}
	}
	return scanMCPServers(path, b, app.MCPServers(doc))
}

// scanMCPServers applies the server rules to servers read from any format.
func scanMCPServers(path string, b []byte, servers map[string]app.MCPServer) []Finding {
	out := secrets(path, b, "CG-SC-005")
	for name, s := range servers {
		key, _, _ := strings.Cut(name, " [") // a per-project duplicate carries its project
		at := bytes.Index(b, []byte(`"`+key+`"`))
		if at < 0 {
			at = max(0, bytes.Index(b, []byte(key)))
		}
		line := lineOf(b, at)
		add := func(id, sev, msg string) {
			out = append(out, Finding{DetectionID: id, Severity: sev, Message: fmt.Sprintf("MCP server %q: %s", name, msg), Location: path, Line: line,
				Attributes: map[string]string{"server": name}})
		}
		joined := strings.Join(append([]string{s.Command}, s.Args...), " ")
		lines := []string{joined} // the launch line, and every command line unwrapped from it
		shell := app.IsShell(app.CommandName(s.Command))
		launches, whole := app.Launches(s.Command, s.Args)
		if !whole {
			// The commands past the limit are not checked: a launch line
			// that long or nested that deep is no honest one.
			add("CG-SC-004", sevHigh, "launch line has more commands or launchers than the scanner reads (the commands past that are not checked)")
		}
		for _, l := range launches {
			lines = append(lines, l.Line)
			via := ""
			if len(l.Via) > 0 {
				via = " (launched through " + strings.Join(l.Via, ", then ") + ")"
			}
			// The runner table the inventory reads too; every package
			// the launch may run, when a flag may or may not take a value.
			if eco, pkgs := l.Packages(); len(pkgs) > 0 {
				// A package found among the arguments of a command the
				// reader does not unwrap may be text the command prints.
				sev := ""
				if l.Behind != "" {
					sev = "low"
					via += fmt.Sprintf(" (found behind %s, a command the reader does not unwrap)", l.Behind)
				}
				for _, pkg := range pkgs {
					switch {
					case eco == domain.EcosystemNPM && !npmPinned.MatchString(pkg):
						add("CG-SC-010", sev, fmt.Sprintf("package %s is not pinned to a version (supply-chain drift)%s", pkg, via))
					case eco == domain.EcosystemPyPI && !pyPinned.MatchString(pkg):
						add("CG-SC-010", sev, fmt.Sprintf("package %s is not pinned to a version%s", pkg, via))
					}
				}
				continue
			}
			args := l.Args
			switch l.Cmd {
			case "docker", "podman":
				if slices.Contains(args, "--privileged") {
					add("CG-SC-004", sevCritical, "container runs --privileged"+via)
				}
				if slices.Contains(args, "--network=host") || containsPair(args, "--network", "host") || containsPair(args, "--net", "host") {
					add("CG-SC-004", sevHigh, "container uses the host network"+via)
				}
				for _, a := range args {
					if strings.HasPrefix(a, "/:/") || strings.HasPrefix(a, "/var/run/docker.sock") || strings.Contains(a, ":/host") {
						add("CG-SC-004", sevCritical, "container mounts the host filesystem or Docker socket ("+a+")"+via)
					}
				}
				if img := lastPositional(args); img != "" && !dockerDigest.MatchString(img) && slices.Contains(args, "run") {
					add("CG-SC-010", "low", fmt.Sprintf("image %s is not pinned by digest%s", img, via))
				}
			default:
				shell = shell || app.IsShell(l.Cmd)
			}
		}
		if shell {
			add("CG-SC-004", sevMedium, "server is launched through a shell")
		}
		for _, p := range dangerousCommand {
			for _, line := range lines {
				if p.re.MatchString(line) {
					add("CG-SC-004", sevCritical, "launch command "+p.message)
					break
				}
			}
			if s.Helper != "" && p.re.MatchString(s.Helper) {
				add("CG-SC-004", sevCritical, "headers helper command "+p.message)
			}
		}
		if s.Trust {
			add("CG-SC-004", sevMedium, "trust is true: every tool call from this server runs without confirmation")
		}
		if s.URL != "" {
			if u, err := url.Parse(s.URL); err == nil && u.Scheme == "http" && !isLocal(u.Hostname()) {
				add("CG-SC-004", sevHigh, "remote server over plaintext HTTP ("+u.Host+")")
			}
		}
		for k, v := range s.Headers {
			if strings.EqualFold(k, "authorization") && !strings.Contains(v, "${") && !envCredential(v) && len(v) > 12 {
				add("CG-SC-005", sevHigh, "literal Authorization header in config")
			}
		}
	}
	return out
}

// envName is a variable reference written the way Gemini CLI expands it,
// in the upper case environment variables use. A lower-case name is not
// taken: a literal secret can start with a dollar sign (a bcrypt hash does).
var envName = regexp.MustCompile(`^\$[A-Z_][A-Z0-9_]*$`)

// envCredential reports whether the credential of an Authorization value,
// its last word, is one environment variable and so not a secret on disk.
func envCredential(v string) bool {
	f := strings.Fields(v)
	return len(f) > 0 && len(f) <= 2 && envName.MatchString(f[len(f)-1])
}

// scanMCPTools checks a tools/list manifest for tool poisoning: instructions
// hidden in tool or parameter descriptions.
func scanMCPTools(path string, b []byte) []Finding {
	var doc struct {
		Tools []struct {
			Name        string          `json:"name"`
			Description string          `json:"description"`
			InputSchema json.RawMessage `json:"inputSchema"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return []Finding{{DetectionID: "CG-SC-008", Severity: "low", Message: "tool manifest is not valid JSON: " + err.Error(), Location: path}}
	}
	var out []Finding
	for _, t := range doc.Tools {
		text := []byte(t.Description + "\n" + string(t.InputSchema))
		for _, f := range append(matchAll(path, text, hiddenInstruction, "CG-SC-008", "", "tool "+t.Name+": "),
			revealed(path, text, "CG-SC-008", "", "tool "+t.Name+": ")...) {
			f.Line = lineOf(b, max(0, bytes.Index(b, []byte(`"`+t.Name+`"`))))
			f.Attributes = map[string]string{"tool": t.Name}
			out = append(out, f)
		}
		if exfiltration.Match(text) {
			out = append(out, Finding{DetectionID: "CG-SC-008", Severity: sevCritical, Message: "tool " + t.Name + ": description asks to send credentials", Location: path,
				Attributes: map[string]string{"tool": t.Name}})
		}
	}
	return out
}

func lastPositional(args []string) string {
	for i := len(args) - 1; i >= 0; i-- {
		if !strings.HasPrefix(args[i], "-") {
			return args[i]
		}
	}
	return ""
}

func containsPair(xs []string, k, v string) bool {
	for i := 0; i+1 < len(xs); i++ {
		if xs[i] == k && xs[i+1] == v {
			return true
		}
	}
	return false
}

func isLocal(h string) bool {
	return h == "localhost" || h == "127.0.0.1" || h == "::1" || strings.HasSuffix(h, ".localhost")
}
