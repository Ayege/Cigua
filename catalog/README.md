# catalog

`detections.yaml` is the detection taxonomy: id, title, category, default severity, OCSF class, OWASP LLM Top 10 2025, OWASP Agentic Top 10, MITRE ATLAS. Every verdict, red-team probe, scan rule, posture rule and report refers to these ids. `catalog.go` embeds and validates it; `thureon catalog` prints it.

`ai-packages.yaml` is the AI package watchlist for threat intel
(TH-POS-012/013, [ADR-0011](../docs/adr/0011-threat-intel-feed.md)): add one
line to track a new framework or MCP SDK.

Id prefixes: `TH-PI` prompt injection, `TH-DLP` sensitive data, `TH-URL`, `TH-TOX`, `TH-CODE`, `TH-SQL`, `TH-GND` grounding, `TH-TOP` topics, `TH-SPL` system-prompt leakage, `TH-AG` agent security, `TH-SC` supply chain, `TH-POS` posture, `TH-EXF` data exfiltration.

`targets.yaml` holds the quality bar per detection category (ADR-0017,
ADR-0018): `thureon coverage` and verdicts label a detector `covered` only when
its Bench scorecard meets it. `controls.yaml` maps detections to compliance
frameworks (Phase 20, [compliance.md](../docs/compliance.md)).

`TH-EXF-001`, `TH-CODE-001`..`004`, `TH-AG-006` and `TH-SPL-001` are
implemented by the guard's built-in detectors (`core/app/exfil.go`,
`pkgguard.go`, `codesafety.go`, `promptleak.go`); see
[runtime-guard.md](../docs/runtime-guard.md#built-in-detectors).
