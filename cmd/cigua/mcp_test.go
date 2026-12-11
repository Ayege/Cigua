package main

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/ayege/cigua/adapters/inbound/cli"
	"github.com/ayege/cigua/catalog"
)

func TestMCPServer(t *testing.T) {
	ctx := context.Background()
	env := &cli.Env{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}, Version: "test", Catalog: catalog.Default(), Getenv: func(string) string { return "" }}
	srv := newMCPServer(env, mcpOpts{})
	ct, st := mcp.NewInMemoryTransports()
	ss, err := srv.Connect(ctx, st, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ss.Close() }()
	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "1"}, nil)
	cs, err := client.Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cs.Close() }()

	tools, err := cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, tl := range tools.Tools {
		names[tl.Name] = true
	}
	for _, want := range []string{"cigua_scan_path", "cigua_inspect_text", "cigua_check_tool_call", "cigua_catalog"} {
		if !names[want] {
			t.Errorf("tool %s not listed", want)
		}
	}
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "cigua_catalog", Arguments: map[string]any{"id": "CG-PI-001"}})
	if err != nil || res.IsError {
		t.Fatalf("catalog call: %v %+v", err, res)
	}
	b, _ := json.Marshal(res.StructuredContent)
	if !bytes.Contains(b, []byte("LLM01:2025")) || !bytes.Contains(b, []byte(`"owasp_llm_2026":["LLM01:2026"]`)) {
		t.Fatalf("catalog result missing OWASP mapping: %s", b)
	}
	// B444: an unknown direction is refused with the list, before any guard
	// is built.
	res, err = cs.CallTool(ctx, &mcp.CallToolParams{Name: "cigua_inspect_text", Arguments: map[string]any{"text": "hi", "direction": "sideways"}})
	if err != nil || !res.IsError {
		t.Fatalf("an unknown direction is a tool error: %v %+v", err, res)
	}
	if b, _ := json.Marshal(res.Content); !bytes.Contains(b, []byte("PROMPT, RESPONSE, TOOL_CALL, TOOL_RESULT")) {
		t.Fatalf("the error names the directions: %s", b)
	}
}
