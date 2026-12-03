# catalog

`detections.yaml` is the detection taxonomy: id, title, category, default severity, OCSF class, OWASP LLM Top 10 2025, OWASP Agentic Top 10, MITRE ATLAS. Every verdict, red-team probe, scan rule, posture rule and report refers to these ids. `catalog.go` embeds and validates it; `cigua catalog` prints it.

`ai-packages.yaml` is the AI package watchlist for threat intel
(CG-POS-012/013, [ADR-0011](../docs/adr/0011-threat-intel-feed.md)): add one
line to track a new framework or MCP SDK.

Id prefixes: `CG-PI` prompt injection, `CG-DLP` sensitive data, `CG-URL`, `CG-TOX`, `CG-CODE`, `CG-SQL`, `CG-GND` grounding, `CG-TOP` topics, `CG-SPL` system-prompt leakage, `CG-AG` agent security, `CG-SC` supply chain, `CG-POS` posture, `CG-EXF` data exfiltration.

`targets.yaml` holds the quality bar per detection category (ADR-0017,
ADR-0018): `cigua coverage` and verdicts label a detector `covered` only when
its Bench scorecard meets it. `controls.yaml` maps detections to compliance
frameworks (Phase 20, [compliance.md](../docs/compliance.md)).

`CG-EXF-001`, `CG-CODE-001`..`004`, `CG-AG-006` and `CG-SPL-001` are
implemented by the guard's built-in detectors (`core/app/exfil.go`,
`pkgguard.go`, `codesafety.go`, `promptleak.go`); see
[runtime-guard.md](../docs/runtime-guard.md#built-in-detectors).

`views.yaml` holds the saved views every surface renders (ADR-0028),
including `shadow-disagreements` and `bench-regressions` for the detector
lifecycle (ADR-0035).

`providers.yaml` lists the LLM providers Cigua knows (ADR-0037): each one's
guard wire format, the path patterns that select it (first match wins), its
auth scheme, red-team API and default base URL. The guard's format detection
and `cigua redteam --api` read it; `docs/providers.md` must name every id
(`TestProvidersDocumented`). Prices are deliberately not listed.
