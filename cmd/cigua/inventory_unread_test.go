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

// An application that names its models only in code and deployment files: the
// inventory lists them, and every command that presents it says which files
// name models it left out. The note is on stderr and the machine formats stay
// pure.
func TestInventoryNamesTheFilesItDidNotList(t *testing.T) {
	app := writeTree(t, map[string]string{
		"AGENTS.md":          "# Agents\n",
		"src/app.py":         `client.chat.completions.create(model="gpt-4o")`,
		"src/chat.ts":        `create({model: "llama-3.3-70b-versatile"})`,
		"Dockerfile":         "FROM vllm/vllm-openai:v0.6.0\nCMD [\"--model\",\"mistralai/Mistral-7B-Instruct-v0.3\"]\n",
		"docker-compose.yml": "services:\n  ollama:\n    image: ollama/ollama:latest\n",
		"deploy/vllm.yaml":   "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: llm}\n",
		"src/big.py":         strings.Repeat(" ", 5<<20+1),
		"tests/test_app.py":  `model = "gpt-4o"`,
	})
	const files = "source code files too large or not readable (1), tests that name a model (1)"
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
	if !strings.Contains(stdout, files) || !strings.Contains(stdout, `"aggregate": "unknown"`) || len(bom.Components) != 6 {
		t.Errorf("the BOM does not say what was not read:\n%s", stdout)
	}
	for _, name := range []string{"gpt-4o", "llama-3.3-70b-versatile", "vllm/vllm-openai:v0.6.0", "mistralai/Mistral-7B-Instruct-v0.3", "ollama/ollama:latest"} {
		if !strings.Contains(stdout, `"`+name+`"`) {
			t.Errorf("the BOM lacks %s:\n%s", name, stdout)
		}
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
		if strings.Contains(stderr, "are not listed") || strings.Contains(stdout, "compositions") || strings.Contains(stdout, "not_read") {
			t.Errorf("%s: says files were not read:\n%s%s", cmd, stdout, stderr)
		}
	}
}

// Two paths make one note. With an AI-BOM the list does hold models named in
// code, so the note must not say that it does not, nor ask for what was given;
// when that file could not be read, both are true again.
func TestInventoryUnreadNoteAcrossSources(t *testing.T) {
	const test = `model := "gpt-4o"`
	a := writeTree(t, map[string]string{"main_test.go": test})
	b := writeTree(t, map[string]string{"tests/app.py": test, "big.yaml": strings.Repeat(" ", 5<<20+1)})
	aibom := filepath.Join("..", "..", "adapters", "outbound", "inventory", "testdata", "aibom")
	_, _, stderr := runCLISplit(t, "inventory", "--path", a, "--path", b, "--aibom", aibom, "--intel-dir", filepath.Join(a, "none"))
	if strings.Count(stderr, "note: ") != 1 || !strings.Contains(stderr, "tests that name a model (2)") || !strings.Contains(stderr, "configuration files too large or not readable (1)") {
		t.Errorf("want one note that adds both paths up:\n%s", stderr)
	}
	if strings.Contains(stderr, "are not listed") || strings.Contains(stderr, "adds its output") || !strings.Contains(stderr, "the list has those in the --aibom file") {
		t.Errorf("--aibom was read, yet the note says its models are not listed or asks for it:\n%s", stderr)
	}
	_, _, stderr = runCLISplit(t, "inventory", "--path", a, "--aibom", aibom, "--aibom", filepath.Join(a, "missing.json"), "--intel-dir", filepath.Join(a, "none"))
	if !strings.Contains(stderr, "warning: source aibom") || strings.Contains(stderr, "are not listed") {
		t.Errorf("one of two --aibom files was read, yet the note says its models are not listed:\n%s", stderr)
	}
	_, _, stderr = runCLISplit(t, "inventory", "--path", a, "--aibom", filepath.Join(a, "missing.json"), "--intel-dir", filepath.Join(a, "none"))
	if !strings.Contains(stderr, "warning: source aibom") || !strings.Contains(stderr, "are not listed") {
		t.Errorf("the --aibom file could not be read, so the note must say that the models are not listed:\n%s", stderr)
	}
}

// A source that fails leaves the list short. The terminal shows a warning, and
// the BOM, which leaves without it, has to say so: by the source's name, as
// the error can hold a local path.
func TestBOMSaysThatASourceFailed(t *testing.T) {
	root := writeTree(t, map[string]string{"a/test_app.py": `model = "o3"`, "closed/one.py": "x = 1\n", "z/AGENTS.md": "# Agents\n", "z/test_two.py": `model = "o3"`})
	closed := filepath.Join(root, "closed")
	if err := os.Chmod(closed, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(closed, 0o700) }) // #nosec G302 -- a directory, so t.TempDir can remove it
	if _, err := os.ReadDir(closed); err == nil {
		t.Skip("this user can read a directory with mode 000")
	}
	intel := filepath.Join(root, "none")
	code, stdout, stderr := runCLISplit(t, "bom", "--path", root, "--intel-dir", intel)
	if code != 0 || !strings.Contains(stderr, "warning: source filesystem: 1 directories could not be read") {
		t.Errorf("exit %d, want a warning about the closed directory:\n%s", code, stderr)
	}
	for _, want := range []string{"tests that name a model (2); source filesystem failed", `"aggregate": "unknown"`, "AGENTS.md"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("the BOM lacks %q:\n%s", want, stdout)
		}
	}
	if strings.Contains(stdout, root) {
		t.Errorf("the BOM holds a local path:\n%s", stdout)
	}

	code, stdout, stderr = runCLISplit(t, "bom", "--path", filepath.Join(root, "mistyped"), "--intel-dir", intel)
	if code == 0 || stdout != "" || !strings.Contains(stderr, "mistyped") {
		t.Errorf("a path that does not exist gives no BOM and an error: exit %d, %q, %s", code, stdout, stderr)
	}
}
