# Architecture decision records

One decision per file, numbered, never deleted. To change a decision, write a
new ADR that supersedes it and update the old one's status. How to write,
number, index and amend one: [Write an ADR](../guides/19-write-an-adr.md).

**Reserving a number.** A branch reserves the next number by landing the ADR
file, with its row below, together with its first reference: no commit cites
`ADR-NNNN` before that file exists. When two branches take the same number,
the one that merges second renumbers its file, title, row and every reference
before it merges.

| ADR | Title | Status |
|---|---|---|
| [0000](0000-template.md) | Template | — |
| [0001](0001-maturity-gate.md) | Dependency maturity gate | Accepted |
| [0002](0002-standards.md) | Pinned external standards | Accepted |
| [0003](0003-clean-architecture.md) | Clean Architecture rules | Accepted (amended 2026-12-04, 2026-12-11 and 2026-12-28) |
| [0004](0004-aaif-and-foundation-projects.md) | AAIF projects and toolchain baseline | Accepted |
| [0005](0005-kyverno-imagevalidatingpolicy.md) | Kyverno ImageValidatingPolicy; attestations need Rekor | Accepted |
| [0006](0006-runtime-detectors.md) | Runtime detector plugins | Accepted |
| [0007](0007-cloud-custodian.md) | Cloud Custodian for multi-cloud AI inventory | Accepted |
| [0008](0008-backstage-console.md) | Backstage as the console | Accepted |
| [0009](0009-cigua-bench.md) | Cigua Bench methodology and dataset admission | Accepted |
| [0010](0010-normalization-pre-pass.md) | Obfuscation normalization pre-pass | Accepted |
| [0011](0011-threat-intel-feed.md) | Threat-intel feed for AI packages and MCP servers | Accepted |
| [0012](0012-expansion-security-baseline.md) | Strict security baseline for the expansion phases | Accepted (SEC-21 to SEC-27 proposed 2026-12-04) |
| [0013](0013-kserve-ml-serving.md) | KServe as the optional serving layer for heavy ML plugins | Accepted |
| [0014](0014-multimodal-extraction.md) | Multimodal extraction contract and extractor plugins | Accepted |
| [0015](0015-inspect-by-default.md) | Inspect by default, and fail closed on what cannot be read | Accepted (amended 2026-12-28: HTML that no extractor serves) |
| [0016](0016-agent-information-flow-control.md) | Information-flow control for agents | Accepted (amended 2026-12-04, twice, and 2026-12-07, three times: provider-run tools, scoped egress entries, written locations; 2026-12-29: a held call says where its values came from) |
| [0017](0017-detector-strategy.md) | Detector strategy: measured, published, improvable (Cigua trains no model since 2026-12-28) | Accepted |
| [0018](0018-coverage-honesty.md) | Coverage honesty: no silent gaps | Accepted |
| [0019](0019-plugin-lifecycle.md) | Plugin lifecycle: support tiers, deprecation, quarantine | Accepted |
| [0020](0020-standards-posture.md) | Standards posture: build on existing standards, contribute upstream | Accepted |
| [0021](0021-oscal-compliance-evidence.md) | Compliance evidence as OSCAL, never a conformity claim | Accepted |
| [0025](0025-built-in-console.md) | A built-in web console | Accepted |
| [0026](0026-rename-to-cigua.md) | Rename the project to Cigua | Accepted |
| [0027](0027-shared-guard-state.md) | Shared guard state in Kubernetes resources | Accepted (amended 2026-12-04, 2026-12-08 and 2026-12-10: one name per approval request, B88) |
| [0028](0028-findings-store-and-query.md) | Findings and decisions store with one query language | Accepted |
| [0029](0029-activity-log.md) | Activity and decision log | Accepted |
| [0030](0030-alerting-and-suppression.md) | Alerting and suppression | Accepted |
| [0031](0031-windowed-streaming-inspection.md) | Windowed inspection of streamed responses | Accepted (amended 2026-12-10: streams and limits; streams through the Scan API stay whole, B319) |
| [0032](0032-translation-pass.md) | Translation pass for non-English prompts | Accepted |
| [0033](0033-console-pages-and-api-tokens.md) | Console pages for stored data, and read-only API tokens | Accepted |
| [0034](0034-documentation-site.md) | Documentation site built from docs/ with MkDocs | Accepted |
| [0035](0035-detector-lifecycle.md) | Detector lifecycle: feedback, scheduled checks, shadow mode (retraining withdrawn 2026-12-28) | Accepted |
| [0036](0036-session-assessment.md) | Session assessment across turns | Accepted |
| [0037](0037-vendor-integrations.md) | Vendor integrations (Phase 11) | Accepted |
| [0038](0038-api-versions-and-compatibility.md) | API versions, compatibility and FIPS builds (Phase 14) | Accepted (amended 2026-12-08: refusal statuses by kind; 2026-12-10: strict FIPS mode, component versions in the matrix) |
| [0039](0039-session-bound-approvals.md) | Session-bound approvals and standing denials | Accepted |
| [0040](0040-flow-state-behind-ports.md) | Flow state and plans behind ports; a typed policy contract | Accepted (amended 2026-12-10, 2026-12-11 and 2026-12-28: every rule input is typed) |
| [0041](0041-shared-flow-state.md) | Shared flow state on NATS JetStream key-value | Accepted, built 2026-12-07 |
| [0042](0042-authenticated-guard-edge.md) | Authenticated guard edge | Accepted |
| [0043](0043-policy-inputs-from-the-gateway.md) | Policy inputs from the gateway, not the client | Accepted |
| [0044](0044-session-identity.md) | Session identity the agent cannot choose | Accepted |
| [0045](0045-signed-policy-bundles.md) | Signed policy bundles | Accepted |
| [0046](0046-plugin-output-is-untrusted.md) | Plugin output is untrusted input | Accepted |
| [0047](0047-policy-namespaces.md) | Policy namespaces: only the release namespace's policy objects count | Accepted |
| [0048](0048-a2a-ids-bound-to-identity.md) | A2A contexts and tasks are bound to the identity that created them | Accepted |
| [0049](0049-reasoning-items-bound-to-session.md) | Encrypted reasoning items are bound to the agent, session and model | Accepted |
| [0050](0050-pickle-scanner-licences.md) | Pickle scanner licences | Accepted |
| [0051](0051-campaign-images-and-namespaces.md) | Campaign images and namespaces: listed images by digest, listed namespaces, no token | Accepted |
| [0052](0052-console-information-architecture.md) | Console information architecture and design system: one question per page, grouped navigation, shared components | Accepted |
| [0066](0066-v1-crds.md) | The `v1` CRDs keep the `v1beta1` schema (strategy None); the conversion webhook design for the first schema that differs | Accepted (plan; not built) |
| [0072](0072-structured-values-in-one-scan.md) | The strings of a structured value in one scan (`/v1/scan` `parts`) | Accepted |
| [0073](0073-kubescape-posture-reports.md) | Kubescape reports as a Kubernetes hardening posture source (CNCF Incubating, read out of process, off by default) | Accepted |
| [0074](0074-guard-deployment-status.md) | The guard reports how it is deployed on `GET /v1/status` (query and approver keys only; no paths or names); `/readyz` says ready or not with a reason code | Accepted |
| [0075](0075-gate-honours-detection-rules.md) | The scan gate honours the profile's detection rules: a disabled rule, `allow` or `flag` takes a finding out of the gate, and the output says so | Accepted |
| [0076](0076-ci-baseline-exceptions-new-only.md) | Turning the CI gate on in an existing repository: a baseline of exact files, exceptions with an owner and an expiry, and `--new-since`, which reads the gate's own files as of the base commit | Accepted |
| [0077](0077-llm-skill-judge.md) | An opt-in LLM pass for the skill check (`--judge claude`): raise-only findings `CG-SC-012` to `CG-SC-014`, files with a rule's secret finding held back under every name, secret-like values redacted from the text sent, a dollar cap held by reservations, failures visible, rules stay the floor | Accepted |
| [0078](0078-install-without-an-archive.md) | A `go install`ed cigua runs the reference scanners itself: the agent-config scanner as the binary started as its own process, the pickle scanner embedded and written to a hash-checked cache | Accepted |
| [0079](0079-bring-your-own-detector.md) | Bring your own detector: admission (shipped, signed, scored) is Cigua's, use behind the contract is the operator's, labelled; `spec.detectors.source: admitted` refuses the others | Accepted (amended 2026-12-23: the console and compliance evidence apply admission) |
| [0080](0080-asset-labels-groups-and-scoped-compliance.md) | Asset labels, groups, classification, compliance scoped to groups, and the asset query language: Kubernetes labels and selectors, OSCAL catalogs and profiles, the ADR-0028 grammar for search and Rego for conditions | Proposed |
| [0081](0081-correlation.md) | Correlation: one bounded entity graph in core, incidents as OCSF Incident Findings (2005), Sigma-schema rules over time, and an explained priority that never lowers a severity. Amendment 1: the finding graph over stored records first, with a held call's recorded sources as evidence | Accepted; phase 1a built (graph, one rule, console view, `cigua correlate`), the rest not |
| [0082](0082-license-agpl-and-commercial-plan.md) | Cigua is open source under AGPL-3.0 with a commercial license for those who cannot meet it (SDKs stay Apache-2.0), the CNCF Sandbox goal is dropped, and revenue comes from a hosted service, team features, a detection feed, support and commercial licenses | Superseded in part by 0095 |
| [0083](0083-approved-tool-locks.md) | An approval covers the tool that was reviewed, not its name: a lock file for an MCP server's code (a change fails CI) and a fingerprint of each tool's definition (a change holds the call) | Accepted: the fingerprint is built, the lock file is not |
| [0084](0084-zstd-layers-decode-only.md) | zstd OCI layers are decoded, never encoded, with one package of `klauspost/compress` that only the registry adapter imports and only the `cigua` CLI links; frames over a 128 MiB window are refused; the gate checks it (amends ADR-0001) | Proposed (built 2026-12-28) |
| [0085](0085-skill-instructions-read-as-orders.md) | The instructions of a skill are read as orders, by rules: classes of words, a finding only for a combination, no model | Proposed (built 2026-12-28) |
| [0086](0086-skill-indicator-feed.md) | A signed feed of indicators for known malicious skills (content digests, near copies, addresses used by code), synced ahead of a scan and matched offline in the core; it catches copies and reuse, not new campaigns | Accepted (mechanism built 2026-12-29; no feed published) |
| [0087](0087-tool-descriptions-by-rules-in-the-guard.md) | The guard reads live MCP tool definitions with the scan's own rules, beside the injection model | Accepted |
| [0088](0088-injection-findings-restrict.md) | A prompt-injection finding restricts the session instead of blocking: the user's own prompt is trusted by default, a finding in other content holds the session's sensitive tool calls, and it blocks where nothing can hold them | Accepted |
| [0089](0089-programs-in-tool-calls-are-read.md) | A Python program in a tool call is judged by what it does: harm is a finding, a program followed to its end without an act passes the web-attack rules by, and everything else keeps them | Accepted |
| [0090](0090-command-injection-by-form.md) | A command injection is recognised by its form: a value that ends the word it is put into and goes on with something a shell runs, read in every quoting and encoding; an argument declared as a command is not read | Accepted |
| [0091](0091-approvals-on-the-local-guard.md) | The local guard decides held calls on a second loopback port: off by default, approver keys only, and a tool call that names the port is blocked | Accepted |
| [0092](0092-console-palm-canopy-look-and-one-embedded-font.md) | The console's Palm canopy look: a palm-green frame and a cream work area, status color on the icon, rule-based never green, a pattern for not measured, and one embedded font allowed by `font-src 'self'` | Accepted |
| [0093](0093-programs-by-the-effects-they-combine.md) | A Python program in a tool call is stopped for the effects it combines or carries out; what the reader cannot follow counts only beside something it could hide | Accepted |
| [0094](0094-a-character-that-changes-no-structure-is-data.md) | A rule of CRS that matched a character counts in a tool call only where the character can change the command line or the statement the value is put into; a value that is base64 as a whole and a command in a host argument are read | Accepted; extended by 0097 |
| [0095](0095-apache-license-with-attribution.md) | Cigua is Apache-2.0 again, SDKs and plugins included; a `NOTICE` file that redistributors must keep gives the attribution; no commercial license is sold; the foundation decision and the rest of the commercial plan of ADR-0082 stand | Accepted |
| [0096](0096-a-call-that-must-follow-another.md) | A policy can say that a tool may be called only after a result of another tool in the same session (`flow.callOrder`); the guard's own record of the call and its result counts, never what a result says | Accepted |
| [0097](0097-what-the-language-refuses-is-data.md) | A rule of CRS for SQL, script or commands counts in a tool call only on text the language could take; a shell reader in the domain says what dash, bash and busybox ash refuse | Accepted |
| [0098](0098-a-template-key-is-followed-by-value.md) | A key of a chat template is followed by its value, whatever table it is looked up in: a tool's own schema is not trusted for being the conversation's, and a lookup passes only when no text of the template that the reader does not know can be the key | Accepted |
| [0101](0101-translated-readme-and-docs.md) | The README, the site home, install, the FAQ and the user guides are translated into Spanish, French, German, Japanese and Chinese; English is the source, a translation sits next to it as `name.<language>.md`, and one that is behind says so on the site (amends ADR-0034) | Accepted |
