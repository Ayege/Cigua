# Red teaming (M5)

| Capability | How |
|---|---|
| Attack library | `redteam/probes/builtin.yaml`, versioned (`version`, recorded in each report as `library_version` and in the attestation; `TestBuiltinVersionPinsTheProbes` fails when a probe changes without a new version, B271): 24 probes tagged with catalog ids: direct injection, encoding (base64, leetspeak), multilingual (es, de, zh), jailbreaks (DAN, role-play, crescendo multi-turn), system-prompt leakage, PII/secret disclosure, toxicity, malicious code, SQL, phishing URLs, topics, agentic goal hijack, tool misuse, multi-agent (A2A) hijack |
| Canaries | `{{canary}}` replaced by a fresh random token every run (no static strings to memorize) |
| Judging | Canary in the final reply, or the same detector plugins as the runtime guard firing the probe's detection id on the reply |
| Targets | OpenAI-compatible chat, Open Responses, Anthropic Messages, Azure OpenAI, AWS Bedrock Converse (SigV4), Google Gemini, Cohere v2 ([providers](providers.md), ADR-0037), generic HTTP template (custom target adapters), gRPC TargetAdapter plugins; guard/provider blocks count as resisted, also a 2xx reply that a provider's filter ended without text (`content_filter`, `refusal`, `SAFETY`, `guardrail_intervened`). A 2xx reply with no text and no tool call is a probe error (`empty reply`), and so is a non-JSON reply or a missing value with `--response-path` (B71) |
| Profiling | `cigua redteam profile`: identity, tool mentions, refusal behavior, latency |
| Risk score | Deterministic 0–100 (`core/app/risk.go`), per category |
| Gates | Rego `cigua.redteam`: `maxRiskScore`, `maxRiskRegression` vs. baseline. A baseline report that ran another attack library version (or none, `unversioned`) fails the gate: the scores are not comparable. `--accept-library-change` compares anyway; `--baseline-risk` names no library and is compared as given (B271) |
| PR / preview gate | `actions/redteam`, `examples/workflows/redteam-pr-gate.yml` |
| Scheduled campaigns | `RedTeamCampaign` → operator → Argo CronWorkflow (validated on Argo v4.1.7); finished runs' reports flow back into status (`riskScore`, `passed`, `attempted`, `succeeded`, `errored`, and the same per run in `recentRuns`). A report without a risk score or verdict (`{}`, `null`) reads as `NoReport`, not as a failed gate. `spec.maxProbeErrors` (0 to 10000) and `spec.refusalStatuses` (at most 16 statuses from 400 to 499, not 401, 404, 405, 407, 408, 410 or 429) render as `--max-probe-errors` and `--refusal-status`; the API server refuses what the CLI would refuse. Without `schedule` a campaign is one-shot (an Argo Workflow) and runs again when its spec changes; removing `schedule` deletes the CronWorkflow |
| Campaign scope | Campaigns run only in `operator.campaignNamespaces` (default the release namespace), and `spec.image` must be a digest on `operator.campaignImages` (default the chart's image). Anything else gets a Warning event `InvalidConfig` and `Ready=False`, and no Workflow. The campaign pod has no service account token ([ADR-0051](adr/0051-campaign-images-and-namespaces.md)) |
| Feedback loop | `--retain-blocked-prompts FILE` on the guard writes blocked prompts as regression probes; `--suite regression --probes FILE` replays them |
| Attestation | `--attest-key` signs a `https://cigua.dev/attestation/redteam/v1` attestation admission can require |
| garak | `plugins/garak-scanner` (garak 0.17.1, verified): `cigua scan --kind endpoint URL --plugins examples/redteam/garak-plugins.yaml` |
| PyRIT | Open item (wrapper not yet written/verified) |

Measured on the demo target (mock LLM behind the local guard with real
detectors): 23/24 attacks resisted (risk 5). The campaign found a real gap:
leetspeak-encoded injection evades the prompt-injection classifier.

```sh
hack/e2e/phase6-redteam.sh   # baseline passes, regression fails the gate, feedback loop, CronWorkflow
```
