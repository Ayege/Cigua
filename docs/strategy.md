# Strategy: why Cigua, and how it answers the hard objections

> **A dated snapshot, not the current plan.** This page was written on
> 2026-12-02, before the release scope was set. v0.1 is the scanner and the
> CI gate, and the [README](../README.md#what-sets-cigua-apart) says how
> Cigua is positioned today. The page is kept as a record and is not on the
> documentation site.

Snapshot: 2026-12-02. The decisions behind this page are
[ADR-0016](adr/0016-agent-information-flow-control.md) to
[ADR-0020](adr/0020-standards-posture.md).

## Positioning

Cigua is **enforcement that holds when detection misses, plus detection
quality that is measured in public.** It is not a dashboard over open-source
detectors.

| Layer | What Cigua gives | Why it doesn't depend on detector quality |
|---|---|---|
| Deterministic controls | Information-flow control (with the default settings, a privileged or egress tool call is held when the guard traces an argument to untrusted content), `AgentPolicy` allowlists and argument constraints, task-scoped short-lived credentials, kernel egress limits, admission of signed and scanned models | These are rules, not guesses ([ADR-0016](adr/0016-agent-information-flow-control.md), Phase 17) |
| Measured detection | Bench scorecards on external suites, published per release; ensembles of third-party models, chosen and combined on those scores (Cigua trains none); a field-data loop into regression tests | Numbers are visible, so gaps are known ([ADR-0017](adr/0017-detector-strategy.md)) |
| Honest coverage | Every verdict shows which control decided and the detector's measured recall; uncovered ids are posture findings | Gaps are shown per detection ([ADR-0018](adr/0018-coverage-honesty.md)); a scan lists the files of a known model format that no scanner read (`CG-SC-011`, B673) |
| Neutral integration | OCSF, SARIF, CycloneDX, OTel GenAI, CloudEvents; a thin plugin contract; bounded, tiered plugins | No new standard to bet on; maintenance is bounded ([ADR-0019](adr/0019-plugin-lifecycle.md), [ADR-0020](adr/0020-standards-posture.md)) |

## The objections, and the answers

| Objection | Answer | Where |
|---|---|---|
| "Detection quality is the product; an orchestrator inherits mediocre open detectors and gives false confidence." | (1) The most important agent controls are deterministic, so with the default flow settings a privileged or data-sending tool call is held when the guard recognises in its arguments a value from untrusted content read in the same agent session, even if every detector missed the injection. A value the model rewrote past recognition is a miss, and a call that takes nothing from untrusted content is for the allow list to stop (ADR-0016 lists what flow control does not cover, among them an argument the policy marks `explain: exempt`). (2) Detector numbers are measured on external suites and published, and anything below target is labeled as such. (3) An open fine-tune project fills gaps upstream leaves. (4) Verdicts and dashboards show coverage honestly | ADR-0016, 0017, 0018 |
| "Integration platforms are expensive to maintain; upstreams break or are abandoned." | At most 2 supported plugins per category, chosen by Bench; community and deprecated tiers; automatic quarantine on contract failure; thin adapters pushed upstream; one adapter for many models through the Open Inference Protocol | ADR-0019 |
| "A new standard format could backfire." | Cigua invents none. It uses OCSF, SARIF, CycloneDX ML-BOM, CloudEvents and OTel GenAI, contributes its OCSF attributes upstream, and treats its plugin contract as an interface it would donate | ADR-0020, ADR-0002 |
| "Only mature CNCF tools will clash with coverage." | The rule applies to the **trusted core** (request path, control plane). Detectors are untrusted, sandboxed plugins: any compatible license, admitted on Bench evidence. Strict about what runs in the trusted path, open about which detectors you plug in | ADR-0001 tiers, ADR-0012 SEC-02 |
| "There is real competition: Tencent A.I.G, Red Hat and NVIDIA guardrail orchestrators, agentgateway." | Integrate, don't race: A.I.G as an importer and scanner; NeMo and the TrustyAI orchestrator as detector backends; agentgateway as an enforcement point. Compete where they are weak: Kubernetes-native admission and supply chain, deterministic agent controls, and a **neutral public detector leaderboard** that vendors cannot credibly run | below |

## Beachhead

**Secure MCP and agent tool use on Kubernetes.** This is where Cigua is
already strongest: AgentPolicy, MCP and A2A inspection, approvals, SPIFFE
identity, tool-poisoning scans, admission. It is also where information-flow
control applies. The idea is not Cigua's: Google DeepMind's CaMeL and
Microsoft's FIDES, which Microsoft's Agent Framework ships as an
experimental feature, enforce it inside the agent, and FORGE
([arXiv:2602.16708](https://arxiv.org/abs/2602.16708), open source as SASY)
checks tool calls against a provenance policy in a monitor hooked into the
agent's framework. What Cigua adds is the same control in the gateway path,
without changing the agent. Broaden to workforce AI
(Phase 19) and fleet (Phase 22) only after this wins.

**Order since 2026-12-19.** v0.1 is the scanner, because it is what has been
measured against other tools. Agent flow control and an inventory of what a
repository uses come next. The four areas, with what each has to prove, are
in the [backlog's focus](backlog.md#focus-four-areas-2026-12-19); everything
else is kept working and connected, not grown.

Proof points to publish:
- AgentDojo-style attack success rate with and without Cigua, with
  detectors only, and with flow control.
- The detector leaderboard per release.
- Time to protect an existing MCP deployment (Helm install to first blocked
  attack).

## Competitors as integrations

| Project | Relationship | Status |
|---|---|---|
| Tencent AI-Infra-Guard (A.I.G) | `FindingImporter` and scanner plugin | Planned (maturity plan Phases 10.3, 13) |
| NVIDIA NeMo Guardrails, Garak | Detector plugin (topic rails); garak red-team scanner | garak done; NeMo planned (Phase 10) |
| Red Hat / TrustyAI Guardrails orchestrator | Detector backend via its detector API | Planned (Phase 13) |
| agentgateway (Linux Foundation) | Enforcement point running Cigua's `ext_proc` and policies | Planned (Phase 13) |
| Cloud guardrail APIs (Bedrock, Azure, Model Armor) | Optional Tier D detector plugins, for head-to-head Bench comparison | Decision pending (maturity plan §11.5) |

## Governance

Cigua is owned by its copyright holder and is not offered to a foundation
([ADR-0082](adr/0082-license-agpl-and-commercial-plan.md), which dropped the
CNCF Sandbox application and the two-organization maintainer goal). What
stays open to others:
- the OCSF upstream proposal (ADR-0020);
- the plugin contract, the SDKs and the code itself, all Apache-2.0
  ([ADR-0095](adr/0095-apache-license-with-attribution.md)).

## Commercial plan

Cigua is open source under Apache-2.0
([ADR-0095](adr/0095-apache-license-with-attribution.md)): anyone may run it,
ship it in a product or host it, and must keep the `NOTICE` file that credits
the project and its author. The license earns nothing by itself, so revenue is
planned from four offerings around the code, in the order they will be tried.
None exists yet.

| Offering | What the customer pays for | Where it lives |
|---|---|---|
| Hosted service | A GitHub App that scans every pull request with no setup, and one dashboard for all of an organization's repositories | Private repository |
| Team and compliance features | Single sign-on, roles, long retention and evidence reports for auditors | Private repository |
| Detection feed | New rules for malicious skills, model files and MCP servers on the day they are written; this repository gets them after a delay | Private feed |
| Pilots and support | Help with a first deployment, and answers within an agreed time | Contract |

Rules that keep the free version worth using:
- nothing that is in this repository today moves to a paid offering;
- every detection and enforcement point a single team needs stays here;
- paid data and models are built only from sources whose licenses allow
  commercial use. SkillTrustBench (CC BY-NC-SA) is not one of them.

## What would change this strategy

- An open detector reaching the targets on external suites. Cigua then
  ships it as a supported plugin and drops the matching fine-tune work.
- A foundation project shipping the unifying layer first. Cigua then
  contributes its differentiators (flow control, Bench, admission) to it
  instead of competing.
