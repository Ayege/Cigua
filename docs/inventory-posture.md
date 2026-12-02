# Inventory and posture: AI-SPM (M6)

## Discovery sources

| Source | What it finds | Command |
|---|---|---|
| Kubernetes | Model servers (vLLM, TGI, Ollama, Triton, SGLang, llama.cpp, KServe), LLM gateways, MCP servers, agents (image patterns or `thureon.dev/*` labels); exposure, auth, privileged, literal secrets, cluster-admin, SPIFFE id, AgentPolicy coverage, modelcar signing enforcement | `thureon inventory --cluster` |
| Filesystem | Models (with digests, signatures), datasets, MCP servers in client configs, Agent Skills (trust state), AGENTS.md, prompts | `thureon inventory --path DIR` |
| Traffic (zero-code) | LLM provider calls per service from OBI / OTel spans (GenAI semconv when present), gateway bypass | `thureon inventory --otlp spans.jsonl --gateway-host HOST` |
| Cloud | SageMaker, Bedrock (agents, custom models, knowledge bases), S3 training data, Azure OpenAI, Vertex AI via Cloud Custodian output (ADR-0007) | `thureon inventory --custodian DIR` |

## Posture rules (Rego `thureon.posture`)

TH-POS-001 public endpoint without auth · 002 MCP over plain HTTP · 003
plaintext secrets · 004 privileged workload · 005 unsigned model (signed or
admission-enforced passes) · 006 cluster-admin · 007 untrusted skill · 008
public dataset · 009 unpinned image · 010 agent without AgentPolicy · 011 LLM
calls bypassing the gateway · 012 known-vulnerable AI package or MCP server ·
013 known-malicious AI package or MCP server.

## Threat intel (TH-POS-012 / 013)

Thureon checks the packages your agents and assistants actually run against
current advisories from [OSV.dev](https://osv.dev) (GitHub advisories, PyPA,
npm, CVE and the OpenSSF malicious-packages feed), without waiting for a
Thureon release ([ADR-0011](adr/0011-threat-intel-feed.md)).

```sh
thureon intel sync --path .          # refresh the local cache (watchlist + packages found here)
thureon posture --path . --fail-on high
thureon intel list --malicious       # what the cache knows
```

- **What is checked:** every package an MCP server config launches (`npx`,
  `bunx`, `pnpm dlx`, `uvx`, `uv tool run`, `pipx run`; Claude, Cursor and
  VS Code formats), and the AI packages in
  [`catalog/ai-packages.yaml`](../catalog/ai-packages.yaml) found in
  requirements, pyproject, `uv.lock`, `poetry.lock`, `package.json` and
  `package-lock.json`. General dependencies are left to osv-scanner, Trivy
  or Grype.
- **Offline:** the cache (`$THUREON_INTEL_DIR`, default
  `~/.cache/thureon/intel` or the OS equivalent) is read by `inventory`,
  `posture` and `bom`. A re-sync downloads only new or changed records.
  `--osv-url` points at a mirror.
- **Pin your versions.** Vulnerabilities and reports on specific
  compromised releases need the installed version. An unpinned package is
  flagged only when it is malicious in every version.
- **Privacy:** only package names, ecosystems and versions are sent to OSV.
- **Continuous:** `.github/workflows/intel.yml` syncs daily and opens an
  issue listing new advisories and Bench datasets with new upstream samples.
  In your own pipelines, set `intel: "true"` on the `actions/scan` action.

## Outputs

- `AIAsset` resources and `wgpolicyk8s.io/v1alpha2` PolicyReports
  (`thureon-ai-posture` per namespace, ClusterPolicyReport for cloud/files),
  maintained by the operator's inventory loop (`--inventory-interval`).
- CycloneDX 1.7 AI-BOM (`thureon bom`), validated against the official schema.
- Falco runtime rules for AI workloads (`deploy/falco/thureon-ai-rules.yaml`):
  shells in model servers, pickle-exploit process trees, credential reads,
  runtime model tampering, agents launching network tools.

```sh
hack/e2e/phase7-posture.sh   # kind: AIAssets + PolicyReports + AI-BOM + Falco validation
```
