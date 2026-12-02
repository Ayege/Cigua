# plugins

Reference plugins, each built as its own signed, digest-pinned image.

| Plugin | Kind | Notes |
|---|---|---|
| `toy-detector/` | Detector (Go) | Regex toy for the conformance kit; not a real detector |
| `toy-detector-py/` | Detector (Python SDK) | Same behavior, shows the SDK |
| `agent-config-scanner/` | Scanner (Go) | MCP configs, MCP tool poisoning, Agent Skills, AGENTS.md, prompts, secrets |
| `pickle-scanner/` | Scanner (Python stdlib) | Pickle opcode walker (never loads); PyTorch zip; import inventory for custom rules |
| `upstream-scanners/` | Scanner wrappers | ModelScan and picklescan, with Dockerfiles |
| `coraza-detector/` | Detector (Go, own module) | OWASP Coraza + CRS: SQL injection, command/code injection |
| `garak-scanner/` | Scanner (endpoint) | NVIDIA garak red-team probes against a live endpoint |
| `ml-detectors/` | Detector (Python SDK) | Presidio DLP + HF classifiers: injection, toxicity, topics, grounding, URLs |

`index.yaml` lists approved plugins (checked by `hack/maturity-gate`). Every plugin must pass the Tier C bar in ADR-0001 and `thureon plugin verify`.

## Rules for plugin authors

- `Detect` must be safe for concurrent calls: the guard calls a detector on
  the original text and on its normalized copy in parallel
  ([ADR-0010](../docs/adr/0010-normalization-pre-pass.md)).
- Every plugin is measured by [Thureon Bench](../docs/bench.md); a release
  must not regress its committed scorecard (`thureon bench gate`).
- Pin upstream tools in a `requirements.txt` or `go.mod` next to the plugin,
  not inline in the Dockerfile, so Dependabot proposes upgrades (new probes
  and signatures) and the Bench gate checks each one.
