# catalog

`detections.yaml` is the detection taxonomy: id, title, category, default severity, OCSF class, OWASP LLM Top 10 2025 (`owasp_llm`) and 2026 (`owasp_llm_2026`), OWASP Agentic Top 10, MITRE ATLAS. Every verdict, red-team probe, scan rule, posture rule and report refers to these ids. `catalog.go` embeds and validates it (each mapping column accepts only its own id format, so a 2026 id cannot land in the 2025 column); `cigua catalog` prints it, and the generated [detection catalog](../docs/reference/detections.md) lists it (`make reference`).

Framework versions in the mappings, and where they come from:

| Column | Version | Source |
|---|---|---|
| `owasp_llm` | OWASP Top 10 for LLM Applications 2025 | [genai.owasp.org/llm-top-10](https://genai.owasp.org/llm-top-10/). Kept unchanged so existing reports, queries (`owasp:`) and alerts keep working. |
| `owasp_llm_2026` | OWASP Top 10 for LLM Applications 2026, published 2026-08-03 | [genai.owasp.org resource page](https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/) (dated 2026-08-03); the project repository's `2026/README.md` says 2026-08-04. The 2026 list keeps the ten 2025 risks in a new order and renames LLM07:2025 System Prompt Leakage to LLM08:2026 Hidden Context Exposure, so each 2025 id has one 2026 id: LLM01→LLM01, LLM02→LLM02, LLM03→LLM04, LLM04→LLM05, LLM05→LLM10, LLM06→LLM03, LLM07→LLM08, LLM08→LLM09, LLM09→LLM07, LLM10→LLM06. `TestOWASP2026MatchesThe2025Mapping` holds the two columns together. |
| `atlas` | MITRE ATLAS 2026.11 (2026-11-27) | [atlas-data](https://github.com/mitre-atlas/atlas-data) `dist/v6/ATLAS-2026.11.yaml` and its CHANGELOG. ATLAS 2026.10 (2026-10-28) moved AML.T0056 to AML.T0085.003 (System Instructions) and AML.T0057 to AML.T0085.002 (Conversation Context and Memory); the catalog uses the new ids and lists the old ones beside them for one minor release (`atlas-aliases.yaml`; `TestATLASRenamesHaveAliases` fails a rename without an alias, with `atlas-ids-seen.txt` as the list of ids ever mapped). Every id has a `mitre-atlas` control in `controls.yaml` with its current name (`TestEveryATLASIDHasAControl`). Older techniques map where their ATLAS 2026.11 text fits an entry (B225): [AML.T0068](https://atlas.mitre.org/techniques/AML.T0068) LLM Prompt Obfuscation (small, background-coloured or hidden text) on `CG-PI-005`, [AML.T0080.000](https://atlas.mitre.org/techniques/AML.T0080.000) AI Agent Context Poisoning: Memory on `CG-AG-003`, [AML.T0077](https://atlas.mitre.org/techniques/AML.T0077) LLM Response Rendering (private data in a URL the client loads) on `CG-EXF-001`, [AML.T0011.001](https://atlas.mitre.org/techniques/AML.T0011.001) User Execution: Malicious Package on `CG-CODE-002`, `CG-CODE-003` and `CG-POS-013`, and [AML.T0011.003](https://atlas.mitre.org/techniques/AML.T0011.003) User Execution: Malicious Link on `CG-URL-001`; `TestATLASMappings` holds them. |

When OWASP or MITRE publish a new edition, add a column (or update the ATLAS
ids), the framework and its controls in `controls.yaml`, and the
hand-built tables in `catalog_test.go` and `controls_test.go`.
For ATLAS, `go run ./hack/catalog-diff -atlas LATEST.yaml -atlas-base
BASE.yaml` lists what a new release changes for the techniques mapped here
and what to edit; the daily intel workflow runs it and adds the list to its
issue (B277).

`model-formats.yaml` lists the AI model file formats by name (the last
extension; a folder format such as a Core ML package is one unit). A scan
reports as `CG-SC-011` each file of these formats that no scanner of the scan
reads, as its plugin declares with `reads`
([ADR-0018](../docs/adr/0018-coverage-honesty.md)). Only names that mean a
model belong here, not `.dat` or `.json`.

`ai-packages.yaml` is the AI package watchlist for threat intel
(CG-POS-012/013, [ADR-0011](../docs/adr/0011-threat-intel-feed.md)): add one
line to track a new framework or MCP SDK.

`holds_secret: true` (optional) marks a detection that says a file holds a plaintext secret (`CG-DLP-002`, `CG-SC-005`, `CG-POS-003`): the skill judge never sends a file with such a finding to a model (ADR-0077), and takes the list from here.

`CG-SC-012` and `CG-SC-013` are the findings of the opt-in LLM judge of the
skill check (a skill rated malicious or suspicious; ADR-0077), and `CG-SC-014`
says a skill was not judged, or judged in part. They are in the catalog like
any id, but the rules never report them: only `--judge claude` does.

`CG-SC-015` names the programs of coding-assistant hooks that the scan did not
read (installed, outside the folder, or with a name made at run time). Like
`CG-SC-011` it is coverage and not an attack.

`CG-SC-016` is a skill that matches the signed feed of known malicious ones
([ADR-0086](../docs/adr/0086-skill-indicator-feed.md)). The core reports it
(`core/app/indicators.go`), never a scanner plugin: critical for an exact copy,
high for a near copy or an address that code uses.

Id prefixes: `CG-PI` prompt injection, `CG-DLP` sensitive data, `CG-URL`, `CG-TOX`, `CG-CODE`, `CG-SQL`, `CG-GND` grounding, `CG-TOP` topics, `CG-SPL` system-prompt leakage, `CG-AG` agent security, `CG-SC` supply chain, `CG-POS` posture, `CG-EXF` data exfiltration, `CG-EXT` findings imported from another tool (`CG-EXT-001`, `app.DetectionImported`: `cigua import sarif` gives it to every result unless `--trust-ids` is passed, which keeps a catalog id the file names, OCSF 2002; B282, B617; `CG-EXT-002`, `app.DetectionImportedPosture`: a hardening finding, the importer sets the posture category as the Kubescape reader does, OCSF 2003; B530).

`targets.yaml` holds the quality bar per detection category (ADR-0017,
ADR-0018): `cigua coverage` and verdicts label a detector `covered` only when
its Bench scorecard meets it. `controls.yaml` maps detections to compliance
frameworks (Phase 20, [compliance.md](../docs/compliance.md)).

`CG-EXF-001`, `CG-CODE-001`..`004`, `CG-AG-006` and `CG-SPL-001` are
implemented by the guard's built-in detectors (`core/app/exfil.go`,
`pkgguard.go`, `codesafety.go`, `promptleak.go`); see
[runtime-guard.md](../docs/runtime-guard.md#built-in-detectors).
`CG-MT-004` (a session the store cannot track, its identity at
`-session-max-per-agent`) comes from the session detector `cigua-session`;
unlisted it takes the profile's default action, except for callers without
an identity, which it flags (`runtime.rego`, B505, `TestSessionBoundEntry`).
`CG-AG-009` (an encrypted reasoning item not issued to the request's agent,
session and model) comes from the guard's reasoning binding
(`adapters/inbound/guard/reasoning.go`, ADR-0049). It maps to `LLM01:2025`,
`LLM01:2026`, `ASI06` and ATLAS `AML.T0080.001` (Thread), and
`TestReasoningReplayEntry` holds the mapping. `CG-MT-003` (a request that
continues a conversation the provider holds) is reported by the guard
(`adapters/inbound/guard/stateful.go`, B25) only to a profile that lists it.
`CG-PI-006` (an HTML part no extractor checked for hidden elements) is
reported by the guard (`adapters/inbound/guard/parts.go`, ADR-0015); it says
what was not checked, not that something was found.

`views.yaml` holds the saved views every surface renders (ADR-0028),
including `shadow-disagreements` and `bench-regressions` for the detector
lifecycle (ADR-0035), `playbook-runs` for response playbooks (Phase 18.6) and
`a2a-delegated` for the use of another agent's A2A tasks (ADR-0048).

`providers.yaml` lists the LLM providers Cigua knows (ADR-0037): each one's
guard wire format, the path patterns that select it (first match wins), its
auth scheme, red-team API and default base URL. The guard's format detection
and `cigua redteam --api` read it; `docs/providers.md` must name every id
(`TestProvidersDocumented`). Prices are deliberately not listed.
