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
calls bypassing the gateway.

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
