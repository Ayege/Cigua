# ADR-0004: Agentic AI Foundation (AAIF) projects and the toolchain baseline

- Status: Accepted
- Date: 2026-12-01

## Context

Agent security is defined by open agent protocols. Most are now hosted by the
Linux Foundation's Agentic AI Foundation (AAIF), which had 10 projects as of
October 2026: Model Context Protocol (MCP), goose, AGENTS.md, Agent2Agent (A2A),
Agent Router, agentgateway, Agent Skills, Open Responses, OpenEnv and
OpenSandbox. AAIF is not CNCF, so ADR-0001 alone does not cover them.

Separately, every current release of Thureon's core dependencies (Envoy
go-control-plane, OPA, gRPC tooling, MCP Go SDK, Prometheus client) requires
Go ≥ 1.25–1.26, and Go 1.24 is end-of-life.

## Decision

1. Add allowlist **tier L**: AAIF-hosted projects may be used in core after
   being listed in this ADR. Approved Go modules: `github.com/modelcontextprotocol/`
   (MCP SDKs) and `github.com/a2aproject/` (A2A SDKs).
2. How each AAIF project is used:

| AAIF project | Use in Thureon | Module |
|---|---|---|
| Model Context Protocol | MCP traffic inspection in the guard; MCP config/server scanning; a Thureon MCP server for AI coding assistants (Go SDK) | M2, M3, M4, M8 |
| Agent2Agent (A2A) | A2A message inspection and peer authorization (`AgentPolicy.allowedPeers`) | M3 |
| Agent Skills | Skill scanning (SKILL.md bundles) and the `SkillTrust` lifecycle | M4 |
| AGENTS.md | Scan AGENTS.md for injection-prone or secret-bearing instructions; inventory | M4, M6 |
| Open Responses | Guard and red-team adapters parse the Open Responses API next to chat completions | M2, M5 |
| Agent Router, agentgateway | Supported gateways: the guard is a standard Envoy `ext_proc` server, so both work without code changes; deployment examples ship for each | M1 |
| goose | Reference agent for the local guard (`thureon guard --local`) and agentic red-team targets | M5, M8 |
| OpenSandbox | Optional sandbox backend for running scanner plugins | M4 |
| OpenEnv | Optional environments for agentic red-team campaigns (TargetAdapter) | M5 |

3. "Highly graded" open source: OpenSSF Scorecard ≥ 7.0 becomes part of the
   Tier C plugin admission bar (recorded per plugin in `plugins/index.yaml`).
   OWASP flagship projects (Coraza + CRS) and OpenSSF projects (Sigstore,
   model-signing, Scorecard, SLSA) are preferred where they fit.
4. Toolchain baseline: `go 1.26.0` minimum with `toolchain go1.27.4` in
   go.mod. Go downloads the toolchain automatically (`GOTOOLCHAIN=auto`).

## Consequences

- Protocol support follows AAIF specs, so Thureon tracks their release cadence.
- Contributors need Go ≥ 1.21 installed to bootstrap the auto toolchain.
- golangci-lint must move to v2 (v1 cannot analyze Go 1.26 code).

## Alternatives considered

- **Treat AAIF like CNCF Sandbox (forbidden)**: would exclude the protocols
  agent security exists to protect.
- **Stay on Go 1.24**: would pin years-old Envoy/OPA releases with known CVEs.
