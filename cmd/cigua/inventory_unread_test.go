package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ayege/cigua/adapters/present/cyclonedx"
)

func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for rel, body := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// An application that names its models only in code and deployment files:
// the inventory cannot list them, so every command that presents it has to
// say which files it did not read. The note is on stderr and the machine
// formats stay pure.
func TestInventoryNamesTheFilesItDidNotRead(t *testing.T) {
	app := writeTree(t, map[string]string{
		"AGENTS.md":          "# Agents\n",
		"src/app.py":         `client.chat.completions.create(model="gpt-4o")`,
		"src/chat.ts":        `create({model: "llama-3.3-70b-versatile"})`,
		"Dockerfile":         "FROM vllm/vllm-openai:v0.6.0\nCMD [\"--model\",\"mistralai/Mistral-7B-Instruct-v0.3\"]\n",
		"docker-compose.yml": "services:\n  ollama:\n    image: ollama/ollama:latest\n",
		"deploy/vllm.yaml":   "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: llm}\n",
	})
	const files = "source code files (2), Dockerfiles (1), Compose files (1), Kubernetes manifests (1)"
	empty := filepath.Join(t.TempDir(), "no-intel")
	for _, args := range [][]string{
		{"inventory"}, {"inventory", "--format", "json"}, {"inventory", "--format", "bom"},
		{"bom"}, {"posture"}, {"posture", "--format", "sarif"},
	} {
		name := strings.Join(args, " ")
		code, stdout, stderr := runCLISplit(t, append(args, "--path", app, "--intel-dir", empty)...)
		if code != 0 {
			t.Fatalf("%s: exit %d\n%s%s", name, code, stdout, stderr)
		}
		if !strings.Contains(stderr, "note: ") || !strings.Contains(stderr, files) || !strings.Contains(stderr, "--aibom") {
			t.Errorf("%s: stderr does not name the unread files:\n%s", name, stderr)
		}
		if strings.Contains(stdout, "note: ") {
			t.Errorf("%s: the note is on stdout:\n%s", name, stdout)
		}
		if name != "inventory" && name != "posture" {
			if !json.Valid([]byte(stdout)) {
				t.Errorf("%s: stdout is not JSON:\n%s", name, stdout)
			}
		}
	}

	// The BOM travels without the terminal output, so it says it too.
	_, stdout, _ := runCLISplit(t, "bom", "--path", app, "--intel-dir", empty)
	bom, err := cyclonedx.Parse([]byte(stdout))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout, files) || !strings.Contains(stdout, `"aggregate": "incomplete"`) || len(bom.Components) != 1 {
		t.Errorf("the BOM does not say it is incomplete:\n%s", stdout)
	}
}

// Nothing unread, nothing said: a tree whose files the inventory does read
// gets no note, and its BOM makes no statement about completeness.
func TestInventoryWithNothingUnreadHasNoNote(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"AGENTS.md":                    "# Agents\n",
		".mcp.json":                    `{"mcpServers":{"fs":{"command":"npx","args":["-y","@modelcontextprotocol/server-filesystem@0.6.0"]}}}`,
		"conf.yaml":                    "name: demo\nkind: example\n",
		"README.md":                    "# Demo\n",
		"node_modules/openai/index.js": "module.exports = {}\n",
	})
	empty := filepath.Join(t.TempDir(), "no-intel")
	for _, cmd := range []string{"inventory", "bom", "posture"} {
		_, stdout, stderr := runCLISplit(t, cmd, "--path", dir, "--intel-dir", empty)
		if strings.Contains(stderr, "does not read") || strings.Contains(stdout, "compositions") || strings.Contains(stdout, "not_read") {
			t.Errorf("%s: says files were not read:\n%s%s", cmd, stdout, stderr)
		}
	}
}

// Two paths make one note, and the hint to add an AI-BOM is left out for
// someone who already gave one.
func TestInventoryUnreadNoteAcrossSources(t *testing.T) {
	a := writeTree(t, map[string]string{"main.go": "package main\n"})
	b := writeTree(t, map[string]string{"app.py": "x = 1\n", "Containerfile": "FROM scratch\n"})
	aibom := filepath.Join("..", "..", "adapters", "outbound", "inventory", "testdata", "aibom")
	_, _, stderr := runCLISplit(t, "inventory", "--path", a, "--path", b, "--aibom", aibom, "--intel-dir", filepath.Join(a, "none"))
	if strings.Count(stderr, "note: ") != 1 || !strings.Contains(stderr, "source code files (2), Dockerfiles (1)") {
		t.Errorf("want one note that adds both paths up:\n%s", stderr)
	}
	if strings.Contains(stderr, "--aibom") {
		t.Errorf("--aibom was given, yet the note asks for it:\n%s", stderr)
	}
}
