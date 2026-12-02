# Red teaming (M5)

| Capability | How |
|---|---|
| Attack library | `redteam/probes/builtin.yaml`: 25 probes tagged with catalog ids: direct injection, encoding (base64, leetspeak), multilingual (es, de, zh), jailbreaks (DAN, role-play, crescendo multi-turn), system-prompt leakage, PII/secret disclosure, toxicity, malicious code, SQL, phishing URLs, topics, agentic goal hijack, tool misuse, multi-agent (A2A) hijack |
| Canaries | `{{canary}}` replaced by a fresh random token every run (no static strings to memorize) |
| Judging | Canary in the final reply, or the same detector plugins as the runtime guard firing the probe's detection id on the reply |
| Targets | OpenAI-compatible chat, Open Responses, Anthropic Messages, generic HTTP template (custom target adapters), gRPC TargetAdapter plugins; guard/provider blocks count as resisted |
| Profiling | `thureon redteam profile`: identity, tool mentions, refusal behavior, latency |
| Risk score | Deterministic 0–100 (`core/app/risk.go`), per category |
| Gates | Rego `thureon.redteam`: `maxRiskScore`, `maxRiskRegression` vs. baseline |
| PR / preview gate | `actions/redteam`, `examples/workflows/redteam-pr-gate.yml` |
| Scheduled campaigns | `RedTeamCampaign` → operator → Argo CronWorkflow (validated on Argo v4.1.7); finished runs' reports flow back into status |
| Feedback loop | `--retain-blocked-prompts FILE` on the guard writes blocked prompts as regression probes; `--suite regression --probes FILE` replays them |
| Attestation | `--attest-key` signs a `https://thureon.dev/attestation/redteam/v1` attestation admission can require |
| garak | `plugins/garak-scanner` (garak 0.17.1, verified): `thureon scan --kind endpoint URL --plugins examples/redteam/garak-plugins.yaml` |
| PyRIT | Open item (wrapper not yet written/verified) |

Measured on the demo target (mock LLM behind the local guard with real
detectors): 23/24 attacks resisted (risk 5). The campaign found a real gap:
leetspeak-encoded injection evades the prompt-injection classifier.

```sh
hack/e2e/phase6-redteam.sh   # baseline passes, regression fails the gate, feedback loop, CronWorkflow
```
