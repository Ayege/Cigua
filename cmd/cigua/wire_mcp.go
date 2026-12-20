package main

import (
	"context"
	"fmt"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/ayege/cigua/adapters/inbound/cli"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/internal/wiring"
)

func init() { registry = append(registry, mcpCommands) }

func mcpCommands() []cli.Command {
	return []cli.Command{{Name: "mcp", Summary: "serve Cigua as an MCP server (stdio) for AI coding assistants", Run: runMCP}}
}

type mcpOpts struct{ config, plugins, profile string }

type scanPathIn struct {
	Path string `json:"path" jsonschema:"file or directory to scan (MCP configs, Agent Skills, AGENTS.md, prompts, model files)"`
}

type finding struct {
	Severity  string `json:"severity"`
	Detection string `json:"detection_id"`
	Location  string `json:"location"`
	Message   string `json:"message"`
}

type scanPathOut struct {
	Passed   bool      `json:"passed"`
	Findings []finding `json:"findings"`
	Reasons  []string  `json:"reasons"`
	// Waived are the findings a rule of the profile took out of the gate.
	Waived []string `json:"waived,omitempty"`
}

type inspectIn struct {
	Text      string `json:"text" jsonschema:"text to inspect"`
	Direction string `json:"direction,omitempty" jsonschema:"PROMPT, RESPONSE, TOOL_CALL or TOOL_RESULT (default PROMPT)"`
}

type inspectOut struct {
	Action     string   `json:"action"`
	Detections []string `json:"detections"`
	Reasons    []string `json:"reasons"`
}

type toolCallIn struct {
	Agent     string         `json:"agent" jsonschema:"caller identity (SPIFFE id)"`
	Server    string         `json:"server" jsonschema:"MCP server or tool provider"`
	Tool      string         `json:"tool"`
	Arguments map[string]any `json:"arguments,omitempty"`
}

type catalogIn struct {
	ID string `json:"id,omitempty" jsonschema:"detection id, e.g. CG-PI-001 (empty lists all)"`
}

type catalogOut struct {
	Entries []map[string]any `json:"entries"`
}

// newMCPServer builds the server; split out for tests.
func newMCPServer(env *cli.Env, o mcpOpts) *mcp.Server {
	s := mcp.NewServer(&mcp.Implementation{Name: "cigua", Version: env.Version}, nil)
	var guardCache *wiring.Guard
	getGuard := func(ctx context.Context) (*wiring.Guard, error) {
		if guardCache != nil {
			return guardCache, nil
		}
		g, err := wiring.BuildGuard(ctx, wiring.GuardOptions{ConfigDir: o.config, PluginsFile: o.plugins, DefaultProfile: o.profile})
		if err == nil {
			guardCache = g
		}
		return g, err
	}

	mcp.AddTool(s, &mcp.Tool{Name: "cigua_scan_path",
		Description: "Scan a path for AI supply-chain risks (poisoned MCP configs, malicious Agent Skills, unsafe pickles, secrets) and apply the CI gate."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in scanPathIn) (*mcp.CallToolResult, scanPathOut, error) {
			prof, err := cli.LoadProfile("")
			if err != nil {
				return nil, scanPathOut{}, err
			}
			uc, _, err := scanEngine(env, o.plugins, policyFlags{})
			if err != nil {
				return nil, scanPathOut{}, err
			}
			res, err := scanAll(ctx, uc, prof, []string{in.Path})
			if err != nil {
				return nil, scanPathOut{}, err
			}
			out := scanPathOut{Passed: res.passed, Reasons: res.reasons, Waived: res.waived, Findings: []finding{}}
			for _, f := range visible(res.findings) {
				out.Findings = append(out.Findings, finding{f.Severity.String(), string(f.DetectionID), loc(f), f.Message})
			}
			return nil, out, nil
		})

	mcp.AddTool(s, &mcp.Tool{Name: "cigua_inspect_text",
		Description: "Inspect text with Cigua detectors (prompt injection, DLP, toxicity, malicious code/URLs...) and return the policy action."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in inspectIn) (*mcp.CallToolResult, inspectOut, error) {
			dir := domain.DirectionPrompt
			if in.Direction != "" {
				d, err := domain.ParseDirection(strings.ToUpper(in.Direction))
				if err != nil {
					return nil, inspectOut{}, err
				}
				dir = d
			}
			g, err := getGuard(ctx)
			if err != nil {
				return nil, inspectOut{}, err
			}
			prof := g.Engine.Route("").Profile
			v, err := g.Inspect.Inspect(ctx, prof, domain.Content{Direction: dir, Protocol: domain.ProtocolMCP, Body: []byte(in.Text)})
			if err != nil {
				return nil, inspectOut{}, err
			}
			out := inspectOut{Action: v.Action.String(), Reasons: v.Reasons, Detections: []string{}}
			for _, f := range v.Findings {
				out.Detections = append(out.Detections, string(f.DetectionID))
			}
			return nil, out, nil
		})

	mcp.AddTool(s, &mcp.Tool{Name: "cigua_check_tool_call",
		Description: "Check whether an agent identity may call a tool with these arguments under the configured AgentPolicy."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in toolCallIn) (*mcp.CallToolResult, inspectOut, error) {
			g, err := getGuard(ctx)
			if err != nil {
				return nil, inspectOut{}, err
			}
			pol, ok := g.Engine.AgentPolicy(in.Agent)
			if !ok {
				return nil, inspectOut{Action: "block", Reasons: []string{"no AgentPolicy covers " + in.Agent}, Detections: []string{}}, nil
			}
			v, err := g.ToolCalls.Decide(ctx, g.Engine.Route("").Profile, pol, domain.ToolCall{Agent: in.Agent, Server: in.Server, Tool: in.Tool, Arguments: in.Arguments, Protocol: domain.ProtocolMCP})
			if err != nil {
				return nil, inspectOut{}, err
			}
			out := inspectOut{Action: v.Action.String(), Reasons: v.Reasons, Detections: []string{}}
			for _, f := range v.Findings {
				out.Detections = append(out.Detections, string(f.DetectionID))
			}
			return nil, out, nil
		})

	mcp.AddTool(s, &mcp.Tool{Name: "cigua_catalog",
		Description: "Look up Cigua detection ids with OWASP LLM Top 10 (2025 and 2026), OWASP Agentic Top 10 and MITRE ATLAS mappings."},
		func(_ context.Context, _ *mcp.CallToolRequest, in catalogIn) (*mcp.CallToolResult, catalogOut, error) {
			out := catalogOut{Entries: []map[string]any{}}
			for _, e := range env.Catalog.All() {
				if in.ID != "" && string(e.ID) != in.ID {
					continue
				}
				out.Entries = append(out.Entries, map[string]any{"id": e.ID, "title": e.Title, "severity": e.DefaultSeverity.String(),
					"owasp_llm": e.OWASPLLM, "owasp_llm_2026": e.OWASPLLM2026, "owasp_agentic": e.OWASPAgentic, "atlas": e.ATLASIDs(), "atlas_version": e.ATLASVersion})
			}
			return nil, out, nil
		})
	return s
}

func loc(f domain.Finding) string {
	if f.Resource.Line > 0 {
		return fmt.Sprintf("%s:%d", f.Resource.Location, f.Resource.Line)
	}
	return f.Resource.Location
}

func runMCP(ctx context.Context, env *cli.Env, args []string) int {
	fs := cli.Flags(env, "mcp")
	var o mcpOpts
	fs.StringVar(&o.config, "config", "", "`DIR` of SecurityProfile/AgentPolicy YAML")
	fs.StringVar(&o.plugins, "plugins", "", "plugins `FILE` (scanners and detectors)")
	fs.StringVar(&o.profile, "profile", "", "profile `NAME`")
	if _, err := cli.Parse(fs, args); err != nil {
		return 2
	}
	if err := newMCPServer(env, o).Run(ctx, &mcp.StdioTransport{}); err != nil && ctx.Err() == nil {
		fmt.Fprintln(env.Err, "mcp:", err)
		return 1
	}
	return 0
}
