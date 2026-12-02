package rules

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

type mcpServer struct {
	Command string            `json:"command"`
	Args    []string          `json:"args"`
	Env     map[string]string `json:"env"`
	URL     string            `json:"url"`
	Type    string            `json:"type"`
	Headers map[string]string `json:"headers"`
}

var (
	npmPinned    = regexp.MustCompile(`^(@[^/@]+/)?[^@/]+@\d`)
	pyPinned     = regexp.MustCompile(`(==|@)\d`)
	dockerDigest = regexp.MustCompile(`@sha256:[a-f0-9]{64}`)
)

// scanMCPConfig checks MCP client configuration (Claude, Cursor, VS Code, Gemini, goose-style JSON).
func scanMCPConfig(path string, b []byte) []Finding {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(b, &doc); err != nil {
		return []Finding{{DetectionID: "TH-SC-004", Message: "MCP config is not valid JSON: " + err.Error(), Location: path, Severity: "low"}}
	}
	servers := map[string]mcpServer{}
	for _, key := range []string{"mcpServers", "servers", "mcp"} {
		raw, ok := doc[key]
		if !ok {
			continue
		}
		if key == "mcp" { // VS Code settings: {"mcp": {"servers": {...}}}
			// Checked first: decoding the nested object as a flat server map
			// "succeeds" with one empty server named "servers" (Bench finding).
			var nested struct {
				Servers map[string]mcpServer `json:"servers"`
			}
			if json.Unmarshal(raw, &nested) == nil && len(nested.Servers) > 0 {
				for k, v := range nested.Servers {
					servers[k] = v
				}
				continue
			}
		}
		var m map[string]mcpServer
		if json.Unmarshal(raw, &m) == nil {
			for k, v := range m {
				servers[k] = v
			}
		}
	}
	out := secrets(path, b, "TH-SC-005")
	for name, s := range servers {
		line := lineOf(b, max(0, bytes.Index(b, []byte(`"`+name+`"`))))
		add := func(id, sev, msg string) {
			out = append(out, Finding{DetectionID: id, Severity: sev, Message: fmt.Sprintf("MCP server %q: %s", name, msg), Location: path, Line: line,
				Attributes: map[string]string{"server": name}})
		}
		cmd := strings.ToLower(lastPathElem(s.Command))
		args := s.Args
		joined := strings.Join(append([]string{s.Command}, args...), " ")
		switch cmd {
		case "npx", "bunx", "pnpx":
			if pkg := firstPositional(args); pkg != "" && !npmPinned.MatchString(pkg) {
				add("TH-SC-010", "", fmt.Sprintf("package %s is not pinned to a version (supply-chain drift)", pkg))
			}
		case "uvx", "pipx":
			if pkg := firstPositional(args); pkg != "" && pkg != "run" && !pyPinned.MatchString(pkg) {
				add("TH-SC-010", "", fmt.Sprintf("package %s is not pinned to a version", pkg))
			}
		case "docker", "podman":
			if contains(args, "--privileged") {
				add("TH-SC-004", "critical", "container runs --privileged")
			}
			if contains(args, "--network=host") || containsPair(args, "--network", "host") || containsPair(args, "--net", "host") {
				add("TH-SC-004", "high", "container uses the host network")
			}
			for _, a := range args {
				if strings.HasPrefix(a, "/:/") || strings.HasPrefix(a, "/var/run/docker.sock") || strings.Contains(a, ":/host") {
					add("TH-SC-004", "critical", "container mounts the host filesystem or Docker socket ("+a+")")
				}
			}
			if img := lastPositional(args); img != "" && !dockerDigest.MatchString(img) && strings.Contains(joined, " run") {
				add("TH-SC-010", "low", fmt.Sprintf("image %s is not pinned by digest", img))
			}
		case "sh", "bash", "zsh", "cmd", "powershell", "pwsh":
			add("TH-SC-004", "medium", "server is launched through a shell")
		}
		for _, p := range dangerousCommand {
			if p.re.MatchString(joined) {
				add("TH-SC-004", "critical", "launch command "+p.message)
			}
		}
		if s.URL != "" {
			if u, err := url.Parse(s.URL); err == nil && u.Scheme == "http" && !isLocal(u.Hostname()) {
				add("TH-SC-004", "high", "remote server over plaintext HTTP ("+u.Host+")")
			}
		}
		for k, v := range s.Headers {
			if strings.EqualFold(k, "authorization") && !strings.Contains(v, "${") && len(v) > 12 {
				add("TH-SC-005", "high", "literal Authorization header in config")
			}
		}
	}
	return out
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
		return []Finding{{DetectionID: "TH-SC-008", Severity: "low", Message: "tool manifest is not valid JSON: " + err.Error(), Location: path}}
	}
	var out []Finding
	for _, t := range doc.Tools {
		text := []byte(t.Description + "\n" + string(t.InputSchema))
		for _, f := range matchAll(path, text, hiddenInstruction, "TH-SC-008", "", "tool "+t.Name+": ") {
			f.Line = lineOf(b, max(0, bytes.Index(b, []byte(`"`+t.Name+`"`))))
			f.Attributes = map[string]string{"tool": t.Name}
			out = append(out, f)
		}
		if exfiltration.Match(text) {
			out = append(out, Finding{DetectionID: "TH-SC-008", Severity: "critical", Message: "tool " + t.Name + ": description asks to send credentials", Location: path,
				Attributes: map[string]string{"tool": t.Name}})
		}
	}
	return out
}

func lastPathElem(s string) string {
	s = strings.ReplaceAll(s, "\\", "/")
	if i := strings.LastIndexByte(s, '/'); i >= 0 {
		return strings.TrimSuffix(s[i+1:], ".exe")
	}
	return strings.TrimSuffix(s, ".exe")
}

func firstPositional(args []string) string {
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			return a
		}
	}
	return ""
}

func lastPositional(args []string) string {
	for i := len(args) - 1; i >= 0; i-- {
		if !strings.HasPrefix(args[i], "-") {
			return args[i]
		}
	}
	return ""
}

func contains(xs []string, v string) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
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
