package main

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/ayege/cigua/hack/internal/genfile"
)

const root = "../.."

// The committed clients are what the generator writes from the committed
// spec: `make sdk` was run after the last change to either.
func TestGeneratedFilesAreCurrent(t *testing.T) {
	files, err := generate(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range genfile.Stale(root, files) {
		t.Errorf("%s is stale: run `make sdk`", name)
	}
}

func TestOutputIsDeterministicAndMarkedGenerated(t *testing.T) {
	first, err := generate(root)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		again, err := generate(root)
		if err != nil {
			t.Fatal(err)
		}
		for name := range first {
			if !bytes.Equal(first[name], again[name]) {
				t.Fatalf("%s differs between two runs", name)
			}
		}
	}
	for name, content := range first {
		line, _, _ := strings.Cut(string(content), "\n")
		if !strings.HasSuffix(line, " "+header) || len(line) > len(header)+3 {
			t.Errorf("%s starts with %q, want the generated-code header", name, line)
		}
	}
}

// Every operation and schema of the spec reaches every client.
func TestEveryOperationIsInEveryClient(t *testing.T) {
	raw, err := os.ReadFile(root + "/" + specFile)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	files, err := generate(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(spec.Ops) < 20 || len(spec.Schemas) < 20 {
		t.Fatalf("the spec has %d operations and %d schemas", len(spec.Ops), len(spec.Schemas))
	}
	for _, op := range spec.Ops {
		for name, want := range map[string]string{
			goFile: "func (c *Client) " + goName(op.ID) + "(",
			tsFile: "\n  " + op.ID + "(",
			pyFile: "\n    def " + snake(op.ID) + "(self",
		} {
			if !bytes.Contains(files[name], []byte(want)) {
				t.Errorf("%s has no %q for %s %s", name, want, op.Method, op.Path)
			}
		}
	}
	// The verdict operations, and only they, carry the action check.
	var verdicts []string
	for _, op := range spec.Ops {
		if op.Verdict {
			verdicts = append(verdicts, op.ID)
		}
	}
	if got := strings.Join(verdicts, ","); got != "scan,scanMessage,toolCall" {
		t.Errorf("verdict operations = %s", got)
	}
	for name, want := range map[string]string{tsFile: "verdict: { action: ActionValues }", pyFile: `verdict={"action": ACTION_VALUES}`, goFile: "checkVerdict() error"} {
		if n := bytes.Count(files[name], []byte(want)); (name == goFile && n != 2) || (name != goFile && n != len(verdicts)) {
			t.Errorf("%s has %d of %q", name, n, want)
		}
	}
}

func TestNames(t *testing.T) {
	for in, want := range map[string]string{"request_id": "RequestID", "reviewedAt": "ReviewedAt", "false-positive": "FalsePositive",
		"TOOL_CALL": "ToolCall", "latency_ms": "LatencyMS", "id": "ID", "Value": "Value", "scanMessage": "ScanMessage", "ttl": "TTL"} {
		if got := goName(in); got != want {
			t.Errorf("goName(%q) = %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{"scanMessage": "scan_message", "listApprovals": "list_approvals", "ApprovalStatus": "approval_status", "health": "health"} {
		if got := snake(in); got != want {
			t.Errorf("snake(%q) = %q, want %q", in, got, want)
		}
	}
}

// What the generator cannot write is an error, not a silent gap in a client.
func TestParseRefusesWhatItCannotGenerate(t *testing.T) {
	const base = `
components:
  securitySchemes:
    approver: {type: apiKey, in: header, name: X-Cigua-Approver}
  schemas:
    Action: {type: string, enum: [allow, block]}
    Thing:
      type: object
      properties:
        name: {type: string}
paths:
  /things:
    get:
      operationId: listThings
      responses:
        "200":
          description: ok
          content:
            application/json:
              schema: {$ref: "#/components/schemas/Thing"}
`
	if _, err := parse([]byte(base)); err != nil {
		t.Fatalf("the base document: %v", err)
	}
	for name, edit := range map[string][2]string{
		"an inline object":             {"name: {type: string}", "name: {type: object, properties: {a: {type: string}}}"},
		"an unknown reference":         {"name: {type: string}", `name: {$ref: "#/components/schemas/Nope"}`},
		"an unknown type":              {"name: {type: string}", "name: {type: tuple}"},
		"a reserved schema name":       {"    Thing:", "    Record:"},
		"no 2xx reply":                 {`"200":`, `"404":`},
		"no operationId":               {"operationId: listThings", "summary: x"},
		"an undeclared path parameter": {"/things:", "/things/{id}:"},
		"a verdict without action":     {"    Thing:\n", "    Thing:\n      x-cigua-verdict: true\n"},
		"no approver header":           {"type: apiKey", "type: http"},
	} {
		doc := strings.Replace(base, edit[0], edit[1], 1)
		if doc == base {
			t.Fatalf("%s: the edit did not apply", name)
		}
		if _, err := parse([]byte(doc)); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}
