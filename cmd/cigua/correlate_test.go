package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The records in examples/incident-graph are made up.
func correlateArgs(extra ...string) []string {
	d := filepath.Join("..", "..", "examples", "incident-graph")
	return append([]string{"correlate", "--findings", filepath.Join(d, "findings.ocsf.jsonl"), "--decisions", filepath.Join(d, "decisions.jsonl"),
		"--approvals", filepath.Join(d, "approvals.json"), "--inventory", filepath.Join(d, "inventory.json")}, extra...)
}

func TestCorrelateExample(t *testing.T) {
	code, out, errOut := runCLISplit(t, correlateArgs()...)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	for _, want := range []string{"Untrusted content, then a held call to refund", "A held call waits for a decision", "abc (named by the client)",
		"Possibly related asset: support-agent", "2 more records share the session id", "Not evaluated"} {
		if !strings.Contains(out, want) {
			t.Errorf("table lacks %q:\n%s", want, out)
		}
	}
	if !strings.Contains(errOut, "2 incidents from 4 findings, 6 decisions, 1 approvals and 3 assets") {
		t.Errorf("summary: %s", errOut)
	}
	// No argument value of the approval reaches any output.
	for _, format := range []string{"table", "json", "ocsf"} {
		code, out, _ := runCLISplit(t, correlateArgs("--format", format)...)
		if code != 0 || strings.Contains(out, "ACC-0042") {
			t.Errorf("%s: exit %d, or it holds an argument value", format, code)
		}
	}
}

func TestCorrelateFormatsAndGraph(t *testing.T) {
	_, out, _ := runCLISplit(t, correlateArgs("--format", "json")...)
	var doc struct {
		Incidents []struct {
			ID, Priority string
			Members      []struct{ Entity string }
		}
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil || len(doc.Incidents) != 2 || len(doc.Incidents[0].Members) != 4 {
		t.Fatalf("json: %v\n%s", err, out)
	}
	file := filepath.Join(t.TempDir(), "incidents.ocsf")
	if code, _, errOut := runCLISplit(t, correlateArgs("--format", "ocsf", "-o", file)...); code != 0 {
		t.Fatal(errOut)
	}
	b, _ := os.ReadFile(file)
	lines := bytes.Split(bytes.TrimSpace(b), []byte("\n"))
	if len(lines) != 2 || !bytes.Contains(lines[0], []byte(`"class_uid":2005`)) || !bytes.Contains(lines[0], []byte(`"attack_graph"`)) {
		t.Fatalf("ocsf: %s", b)
	}
	// From an asset to its findings and incidents, as a list.
	code, out, _ := runCLISplit(t, correlateArgs("--graph", "incident:"+doc.Incidents[0].ID, "--depth", "1")...)
	if code != 0 || !strings.Contains(out, "may relate to asset support-agent (suggested") || !strings.Contains(out, "was held as approval refund on billing (recorded; joined on approval id ap-7c1)") {
		t.Errorf("graph list (exit %d):\n%s", code, out)
	}
	if !strings.Contains(out, "took an argument that matched inspected content tool result (untrusted) (recorded; joined on argument account. Argument account matched a value first seen in a tool result of tool read_ticket on tickets, call id call_18, request r-101.)") {
		t.Errorf("the source of the held argument is not named:\n%s", out)
	}
}

func TestCorrelateRefusals(t *testing.T) {
	bad := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(bad, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		args []string
		code int
		want string
	}{
		"nothing":        {[]string{"correlate"}, 2, "nothing to correlate"},
		"format":         {correlateArgs("--format", "xml"), 2, "xml"},
		"depth":          {correlateArgs("--graph", "asset:x", "--depth", "9"), 2, "--depth"},
		"entity":         {correlateArgs("--graph", "thing"), 2, "kind:value"},
		"unknown entity": {correlateArgs("--graph", "asset:none"), 1, "no entity asset:none"},
		"positional":     {correlateArgs("extra"), 2, "usage"},
		"missing file":   {[]string{"correlate", "--findings", "no-such-file"}, 2, "no-such-file"},
		"directory":      {[]string{"correlate", "--inventory", t.TempDir()}, 2, "not a regular file"},
		"bad findings":   {[]string{"correlate", "--findings", bad}, 2, "line 1"},
		"bad decisions":  {[]string{"correlate", "--decisions", bad}, 2, "line 1"},
		"bad approvals":  {[]string{"correlate", "--approvals", bad}, 2, "approvals"},
		"bad inventory":  {[]string{"correlate", "--inventory", bad}, 2, "inventory"},
		"bad output":     {correlateArgs("-o", filepath.Join(t.TempDir(), "no", "dir", "x")), 2, "no such file"},
	} {
		code, _, errOut := runCLISplit(t, tc.args...)
		if code != tc.code || !strings.Contains(errOut, tc.want) {
			t.Errorf("%s: exit %d, stderr %q", name, code, errOut)
		}
	}
}
