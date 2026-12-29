<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-dark.svg">
  <img src="docs/assets/logo.svg" alt="Cigua" width="420">
</picture>

### Catch poisoned AI tooling before it merges

Cigua scans a repository for the AI tooling that can run code on your machine:<br>
model files that execute when loaded, MCP servers that launch more than they should, and malicious Agent Skills.<br>
One offline command gates the pull request, and its SARIF goes to GitHub code scanning.

**Open source (AGPL-3.0) · One policy from the laptop to CI · Scored in public, losses included**

[![License](https://img.shields.io/badge/license-AGPL--3.0-blue)](LICENSE)
[![Go](https://img.shields.io/badge/go-1.27-00ADD8?logo=go&logoColor=white)](go.mod)
[![Status](https://img.shields.io/badge/status-pre--1.0-orange)](docs/roadmap.md)
[![OCSF](https://img.shields.io/badge/findings-OCSF%201.8-6E56CF)](docs/adr/0002-standards.md)
[![CycloneDX](https://img.shields.io/badge/AI--BOM-CycloneDX%201.7-2E7D32)](docs/inventory-posture.md)
[![OSCAL](https://img.shields.io/badge/evidence-OSCAL%201.1-8A2BE2)](docs/compliance.md)
[![CNCF stack](https://img.shields.io/badge/core-CNCF%20graduated-0086FF)](docs/adr/0001-maturity-gate.md)

[**Start here**](#start-here-scan-a-repository) · [**Results**](#results) · [Get started guide](docs/guides/01-getting-started.md) · [How it works](#how-cigua-protects-an-agent) · [Capabilities](#capabilities) · [Status](#status) · [Docs](#documentation) · [FAQ](docs/faq.md)

<br>

<img src="docs/assets/scan.png" alt="cigua ci on examples/vulnerable-agent-repo: 23 findings and RESULT: FAIL" width="900">

<sub>Real output: <code>cigua ci</code> on <a href="examples/vulnerable-agent-repo">examples/vulnerable-agent-repo</a>.</sub>

</div>

---

> [!NOTE]
> Cigua is **pre-1.0**, and v0.1 is not tagged yet, so today you build it
> from source. v0.1 is the scanner and the CI gate: the `cigua` command and
> the GitHub Action. Everything else on this page (runtime guard, agent
> security, red teaming, posture, console) works and is tested, but is a
> preview. [Status](#status) says what is done and what is not.

## What Cigua checks

| It reads | It looks for |
|---|---|
| Model files | Code that runs when the file is loaded |
| MCP configurations | Servers that launch more than they should, such as a download piped into a shell, and poisoned tool descriptions |
| Agent Skills and `AGENTS.md` | Malicious instructions and scripts |
| All of the above | Secrets |

The scan is offline. It reads files, calls no service, and nothing leaves
your machine.

## Start here: scan a repository

### 1. Install

Until v0.1.0 is tagged, build from source. You need Go 1.21 or later (it
fetches the Go 1.27 toolchain that `go.mod` pins) and `make`:

```sh
make build
./bin/cigua help
```

Scanning model files also needs Python 3.10 or later as `python3`, because
the pickle scanner is a Python script. Stock macOS has 3.9.

Once the release is published, these work too. Each gives the same `cigua`
with both reference scanners.

| Install | Command |
|---|---|
| Installer (Linux, macOS) | `curl -fsSLO https://raw.githubusercontent.com/Ayege/Cigua/v0.1.0/actions/install-cigua.sh` then `CIGUA_VERSION=0.1.0 sh install-cigua.sh` |
| Docker | `docker run --rm -v "$PWD:/work" ghcr.io/ayege/cigua-cli:0.1.0 scan .` |
| `go install` | `go install github.com/ayege/cigua/cmd/cigua@v0.1.0` |
| Homebrew | `brew install Ayege/tap/cigua` (the tap does not exist yet) |

<details>
<summary>Notes on each install</summary>

- **Installer.** Needs `curl` and `cosign`. It installs nothing unless the
  download matches the signed checksums. It puts `cigua` in `./.cigua/bin`,
  so add that to your path: `export PATH="$PWD/.cigua/bin:$PATH"`.
- **Docker.** Python is in the image. The image runs as user 65532, so on
  Linux `cigua ci`, which writes `cigua.sarif` into the mounted folder, needs
  your user:
  `docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/work" ghcr.io/ayege/cigua-cli:0.1.0 ci .`
- **`go install`.** Needs Go 1.21 or later, and Python 3.10 or later for
  model files.
- **Homebrew.** A release publishes the formula only after a maintainer
  creates `Ayege/homebrew-tap` and turns its upload on
  ([guide 18](docs/guides/18-cut-a-release.md)).

</details>

### 2. Scan

In the repository you want to check:

```sh
cigua init       # a starter profile and a GitHub Actions workflow; never overwrites a file
cigua scan .     # findings as a table; exit 0 passes the gate, 1 fails it
cigua ci .       # the same scan for CI: also writes cigua.sarif
```

A repository with a poisoned MCP config and a malicious model file gives:

```text
SEVERITY  DETECTION  LOCATION     SOURCE        MESSAGE
critical  CG-SC-004  .mcp.json:1  agent-config  MCP server "files": launch command pipes a download into a shell
critical  CG-SC-001  model.pkl    pickle        pickle imports os.system: arbitrary code execution when loaded
medium    CG-SC-004  .mcp.json:1  agent-config  MCP server "files": server is launched through a shell

Gate FAILED (profile default, fail on high):
  - critical CG-SC-001 at model.pkl (pickle)
  - critical CG-SC-004 at .mcp.json (agent-config)
```

The exit code is `0` when the gate passes, `1` when it fails and `2` when
Cigua could not run.

Something wrong? `cigua doctor` checks the scanners, `python3`, the profile
and the output paths, and says how to fix each problem. It needs no network.
`cigua help` lists the commands.

### 3. Gate pull requests

Use the GitHub Action. It also uploads the findings to GitHub code scanning.
`cigua init` writes the workflow, with the least permissions the job needs
and the Action pinned to the release commit:

```yaml
- uses: ayege/cigua/actions/scan@<commit of the release>
```

**Already have findings?** You can still turn the gate on:

- a baseline file accepts the findings you have today;
- an exception covers one finding, with an owner and an expiry date;
- `new-only: true` fails a pull request only on what it adds.

On a pull request the Action reads the baseline and the exceptions from the
base branch, so a pull request cannot approve itself
([how](docs/guides/02-scan-in-ci.md#10-turn-the-gate-on-in-an-existing-repository)).

Next: [scan a repository in CI](docs/guides/02-scan-in-ci.md) covers
profiles, your own rules, and templates for GitLab, Azure DevOps, Jenkins,
Bitbucket and Tekton.

## Results

Cigua is scored beside other open-source scanners on files it was not tuned
on, and the losses are published too.

**In short:**

- **Model files.** Cigua catches about as many malicious model repositories
  as modelscan (52 of 56, against 55) and more than picklescan (44). It
  raises more false alarms than either: 1.2% of new safe files, against 0.2%.
- **MCP servers.** Level with Cisco's mcp-scanner on poisoned tool
  descriptions, with far fewer false alarms on genuine servers. Both miss
  attacks that are worded freely.
- **Agent Skills.** Cigua catches 47% of generated malicious skills, about as
  many as Cisco's skill-scanner with rules only and fewer than agent-audit
  (55.5%). On skills from the wild (51%) and on a second benchmark (5%) it
  catches fewer than Cisco. Its false alarms are lower on two sets and higher
  on a third. NVIDIA's SkillSpector, with rules only, catches fewer at its
  own gate (37%) and more when every high finding counts (64%, flagging a
  quarter of safe skills). Do not rely on the skill check alone yet.

**How the tests were run:**

- The rules of each test were written down before its files were fetched,
  and every scanner was frozen before the run.
- Every file Cigua flagged in the published-skill and model-file sets was
  read by hand. The two skill benchmarks come with their own labels.
- The "best other scanner" column gives that scanner's best setting on each
  row.
- Numbers are as of 2026-12-28. A fix still in progress counts only once it
  is scored.

### Model files

| What was measured | Cigua | Best other open-source scanner | Result |
|---|---|---|---|
| Malicious model repositories caught, of 56 new ones ([report](bench/reports/2026-12-20-fresh-model-files.md)) | 52 | modelscan 55 (picklescan 44) | Behind |
| Safe model files flagged, of 2,092 new ones in two rounds ([round 2](bench/reports/2026-12-20-fresh-model-files-round-2.md), [round 3](bench/reports/2026-12-21-fresh-model-files-round-3.md)) | 25 (1.2%) | picklescan and modelscan 5 (0.2%) | Behind |

### MCP servers

| What was measured | Cigua | Best other open-source scanner | Result |
|---|---|---|---|
| Poisoned MCP tool descriptions found, of 78 built after the rules were fixed ([report](bench/reports/2026-12-19-mcp-tool-descriptions.md)) | 51 (65%) | Cisco mcp-scanner 46 (59%) | Level |
| Poisoned MCP tool descriptions written freely by someone who had not seen the rules, of 49 | 3 | Cisco mcp-scanner 1 | Level: both miss almost all |
| Genuine MCP servers flagged, of 1,058 | 3 | Cisco mcp-scanner 31 | Ahead |

### Agent Skills

| What was measured | Cigua | Best other open-source scanner | Result |
|---|---|---|---|
| Generated malicious skills caught, of 1,620 held out of MalSkillBench, second look ([report](bench/reports/2026-12-28-malskillbench-round-2.md)) | 764 (47.2%) | agent-audit 899 (55.5%); Cisco skill-scanner 807 (49.8%) | Behind |
| Malicious skills from the wild caught, of 110 held out, second look | 56 (50.9%) | Cisco skill-scanner 69 (62.7%) | Behind |
| Safe skills flagged, of 1,952 held out, second look | 121 (6.2%) | Cisco skill-scanner 176 (9.0%) | Ahead |
| Published skills flagged, of 1,171 new ones, none malicious ([report](bench/reports/2026-12-22-malskillbench-b669.md), earlier rules) | 59 (5.0%) | agent-audit 103 (8.8%) | Ahead |
| Malicious skills caught, MaliciousSkillBench, of 839 ([report](bench/reports/2026-12-20-malicious-skill-bench.md), earlier rules) | 43 (5%) | Cisco skill-scanner 173 (20.6%) | Behind |
| Harmless skills flagged, MaliciousSkillBench, of 545, earlier rules | 34 | Cisco skill-scanner 22 | Behind |

- **NVIDIA's SkillSpector** is not in the "best other scanner" column: it was
  [scored later](bench/reports/2026-12-28-malskillbench-skillspector.md) on
  the same held-out skills, with rules only (`--no-llm`), which it calls its
  less accurate mode. Its result depends on where the line is drawn:

  | Held-out skills | Cigua | SkillSpector, its own gate | SkillSpector, any high finding |
  |---|---|---|---|
  | Generated malicious caught, of 1,620 | 764 (47.2%) | 599 (37.0%) | 1,036 (64.0%) |
  | Wild malicious caught, of 110 | 56 (50.9%) | 44 (40.0%) | 85 (77.3%) |
  | Instruction-only attacks caught, of 472 | 43 (9%) | 19 (4%) | 161 (34%) |
  | Safe skills flagged, of 1,952 | 121 (6.2%) | 187 (9.6%) | 491 (25.2%) |

- **Second look:** these held-out skills had been scored before, and the
  totals of that score were seen before the new rules were written. It is a
  weaker test than a score on unseen skills. Before the new rules Cigua caught
  467 generated and 55 wild ones and flagged 127 safe ones.
- **What did not move:** wild skills, and the behaviours that exist only as
  instructions, such as role hijack or prompt leak (43 of 472, 9%; Cisco 11%).
- **Earlier rules:** not measured again with the rules of 2026-12-28.

Every run, with the versions, settings, intervals and tests:
[scanner results in detail](docs/scanner-results.md).

### What the fixes changed

Each fix was frozen, then scored once on files nobody had looked at, beside
the version before it on the same files. `hack/benchcharts` draws the charts
from the reports and fails when a chart and its report disagree. The
[second look at the same skills](bench/reports/2026-12-28-malskillbench-round-2.md)
(47.2% of the generated ones caught) is not drawn: the charts hold only
results on files scored for the first time.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/charts/malskillbench-b669-dark.svg">
  <img src="docs/assets/charts/malskillbench-b669.svg" alt="Bar chart. On MalSkillBench's held-out half, the B669 fix raised generated malicious skills caught from 17.3% to 28.8% (Cisco skill-scanner 49.8%, agent-audit 55.5%) and wild ones from 48.2% to 50.0% (agent-audit 55.5%, Cisco 62.7%); safe skills flagged went from 6.4% to 6.5% (Cisco 9.0%, agent-audit 15.1%)." width="800">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/charts/model-files-round-4-dark.svg">
  <img src="docs/assets/charts/model-files-round-4.svg" alt="Bar chart. On the same 927 model files, drawn from the kinds that failed before, the round-4 fixes cut files flagged from 54 (5.8%) to 37 (4.0%): TorchScript archives 20 to 16 of 20, templates that look up a table by a computed key 10 to 3 of 35, joblib files 14 to 9 of 94, Keras files 7 to 6 of 93. picklescan flags 1 of the 927 files and modelscan 3." width="800">
</picture>

### Progress on the practice data

Practice data is the data the fixes were written from. Scores on it run
higher than on files Cigua has never seen, so they are not the claim; the
results above are. They only show whether a round of fixes did its job.
SkillTrustBench's 556 sealed cases, the ones its leaderboard scores, have
not been opened.

<details>
<summary>The practice numbers, before and after the fix rounds</summary>

| What was measured (practice data) | Before | Now |
|---|---|---|
| Generated malicious skills caught, MalSkillBench development half, of 1,594 | 437 (27.4%) | 730 (45.8%) |
| Malicious skills from the wild caught, the same half, of 83 | 29 (34.9%) | 66 (79.5%) |
| Safe skills flagged, the same half, of 1,962 | 125 (6.4%) | 116 (5.9%) |
| SkillTrustBench development cases, of 4,964: macro F1 | 0.647 | 0.758 |
| The same cases: labelled right | 70.2% | 79.3% |
| The same cases: malicious skills caught | 67.7% | 78.8% |
| Attack commands in tool calls blocked, of 182 | 91 (50%) | 182 (100%) |
| Ordinary commands in tool calls blocked, of 284 | 77 (27.1%) | 23 (8.1%) |

- **Before:** the B669 freeze (`a340ddc9`) for the skill rows, and main as
  of `efb9a5f2` for the tool-call rows.
- **Now:** main at `b4d67f01`, measured on 2026-12-23, with the Coraza plugin
  0.7.0 for the ordinary commands (44 were blocked at `b4d67f01` itself).
- **The 23 ordinary commands still blocked:** 15 by the command rules, by
  design, and 8 by Coraza's SQL injection, request forgery and script rules,
  which stay for tools that are not a shell.

Records: [MalSkillBench](hack/eval/malskillbench/PROTOCOL.md),
[SkillTrustBench](hack/eval/skilltrustbench/README.md),
[tool calls](docs/runtime-guard.md) with the list in
[`bench/datasets/guard/tool-calls.yaml`](bench/datasets/guard/tool-calls.yaml).

</details>

### Agent flow control

No other open-source tool was run beside it here. On AgentDojo with live
Claude models, no attacker call that moves money, sends a message or grants
access ran, with the guard or without it. The cost is in ordinary work: with
nobody there to answer approvals, 22 to 25 of 48 ordinary tasks finish with
the guard, against 39 and 45 without it
([report](bench/reports/2026-12-19-agentdojo-claude.md)).

## What v0.1 is, and is not

v0.1 ships the `cigua` command for Linux, macOS and Windows, its two
reference scanners (agent configuration and model files) and the GitHub
Action, as signed release archives.

It ships without:

- **The runtime guard, the operator, the console and the Helm chart as
  release artifacts.** They are a preview, built from source, and some of
  their checks still wait on an end-to-end run on a cluster.
- **Any run against a live vendor.** SIEM pipelines, cloud guardrails and
  cloud posture are tested against fakes.
- **The prompt-injection model.** It is not published.
- **An external review.** No audit, OpenSSF Scorecard or second maintainer
  yet.

The scanners' own limits are in [known gaps](#known-gaps).

## Why Cigua

The scanner ships first. It is one part of a larger platform: a
Kubernetes-native security layer for LLM applications and AI agents. The
platform works and is tested, but is still a preview built from source. It
sits in the gateway path, in CI and at admission, and applies the same
policy in each place.

AI applications and agents open attack surfaces that classic security tools
do not see:

| Threat | Example |
|---|---|
| Prompt injection | Instructions hidden in a prompt, an image or a document |
| Data leakage | Secrets or personal data in a model response |
| Agent hijack | A web page or tool result that redirects the agent's goal |
| Poisoned tooling | A malicious MCP server or Agent Skill |
| Malicious artifacts | A model file that runs code when loaded |
| Shadow AI | LLM usage that nobody inventoried or approved |

Most AI guardrails rely on classifiers alone. Classifiers miss attacks, and a
dashboard built on them can give false confidence. Cigua makes three
commitments instead.

**1. Rules that hold when detection misses.**
Text from tool results, documents and web pages cannot drive a tool call
that is privileged or sends data out. This is information-flow control, and
it does not depend on a detector:

- With the default flow settings and every detector switched off, an
  injected tool result still cannot fill such a call with a value it
  supplied. This holds within one agent session, on the proxy and the SDK
  paths.
- One exception: an argument the policy marks `explain: exempt` can still
  carry injected text
  ([what this does not cover](docs/adr/0016-agent-information-flow-control.md)).
- Tool allowlists, task-scoped grants, a credential broker, kernel-level
  containment and a kill switch add to it.

The idea is not new. Google DeepMind's CaMeL, Microsoft's FIDES and
[FORGE](https://arxiv.org/abs/2602.16708) enforce information flow inside
the agent or its framework. Cigua does it in the gateway, without changing
the agent, or, as FORGE does, in hooks of the agent's SDK.

**2. Detection measured in public.**
Every detector is a swappable plugin, scored by
[Cigua Bench](docs/bench.md). The scorecards are published, bad numbers
included ([ADR-0017](docs/adr/0017-detector-strategy.md)).

**3. Gaps shown, not hidden.**
`cigua coverage` and the console show, for each detection, whether a rule, a
measured detector or nothing covers it, and which policy settings weaken
protection. Nothing shows green without evidence
([ADR-0018](docs/adr/0018-coverage-honesty.md)). A scan also lists the model
files that no scanner could read. They are low severity, so the default gate
passes them and only the strict profile fails them
([known gaps](#known-gaps)).

Cigua also:

- **covers the whole AI lifecycle:** scans in the IDE and CI, signed and
  attested artifacts at admission, inspection at runtime, continuous red
  teaming, and posture and compliance evidence in production;
- **uses the same policy everywhere:** one `SecurityProfile` and one Rego
  bundle drive the CLI, the CI gate, Kubernetes admission and the runtime
  guard. A test gives the same profile to each and compares the answers
  ([what differs on purpose](docs/one-policy.md));
- **avoids lock-in:** it is open source (AGPL-3.0), its trusted core is CNCF
  graduated projects (Envoy, OPA, Kyverno, SPIFFE/SPIRE, Argo,
  OpenTelemetry, Falco), and its outputs are standard formats only: OCSF,
  SARIF, CycloneDX, OSCAL and OpenTelemetry
  ([ADR-0020](docs/adr/0020-standards-posture.md));
- **lets you bring your own detector:** detectors come from any
  licence-compatible project, and any other detector runs behind the plugin
  contract as "bring your own". That is the operator's choice: it is
  labelled, and never credited with Cigua's scores
  ([ADR-0079](docs/adr/0079-bring-your-own-detector.md)).

## How Cigua protects an agent

```mermaid
flowchart LR
  A["Agent<br/>(SPIFFE identity)"] --> GW["Envoy Gateway"]
  GW -->|ext_proc| G
  subgraph G["cigua-guard"]
    direction TB
    D["Decode · normalize · extract<br/>(gzip, obfuscation, images, PDFs, audio)"]
    DET["Detectors<br/>(plugins, measured by Bench)"]
    FLOW["Deterministic controls<br/>AgentPolicy · information flow · grants · plan"]
    APP["Human approval<br/>(single use, exact arguments)"]
    D --> DET --> FLOW --> APP
  end
  G --> BR["Credential broker<br/>short-lived, audience-bound"]
  BR --> UP["LLM / MCP / A2A upstream"]
  K["Kernel containment<br/>Tetragon · Falco · NetworkPolicy"] -. egress .- A
  G --> OUT["OCSF findings · coverage · audit log"]
```

- **Every string in every message is inspected.** Anything the guard cannot
  read is refused: compressed, oversized or unknown content, and media with
  no extractor. HTML with no extractor is inspected as raw markup and
  reported ([ADR-0015](docs/adr/0015-inspect-by-default.md),
  [multimodal](docs/multimodal.md)).
- **Untrusted content cannot drive a risky tool call.** With the default
  settings it cannot choose or fill a privileged or data-sending call. Such
  calls need a human approval, or are blocked in strict mode. An argument the
  policy exempts can still carry its text
  ([agent security](docs/agent-security.md)).
- **Agents hold no reusable secrets.** The broker injects a credential for
  each call ([credentials](docs/credentials.md)).
- **One command quarantines an agent everywhere:** `cigua agent quarantine`.

## Quick start

Scanning is in [Start here](#start-here-scan-a-repository). The steps below
are the preview and run from a source build (`make build`, Go 1.21 or
later). Step-by-step guides, each tested end to end, are in
[docs/guides](docs/guides/).

**See what is covered, and open the console:**

```sh
./bin/cigua coverage                            # per detection: deterministic, measured, below target, or a gap
./bin/cigua ui --config examples/guard/config   # prints a one-time http://127.0.0.1:8090/?token=… link
```

**Run the runtime guard locally with real detectors:**

```sh
hack/demo/start-stack.sh   # Coraza + CRS, Presidio + HF models, mock LLM/MCP, local guards
hack/demo/guard-demo.sh    # prompt injection, PII redaction, command injection, topics
hack/demo/agent-demo.sh    # MCP goal hijack, AgentPolicy, zero trust
```

**Install on Kubernetes:**

```sh
helm install cigua deploy/helm/cigua -n cigua-system --create-namespace
kubectl apply -f deploy/gateway/envoy-gateway/gateway.yaml   # Envoy Gateway + ext_proc guard
```

Read the [install guide](docs/install.md#on-kubernetes) first: plugin mTLS
needs cert-manager and csi-driver-spiffe, and CRDs are applied before
`helm upgrade`. A default install runs only the Coraza + CRS detector; the
ML detectors are one switch, `mlDetectors.enabled=true`, whose image no
release has published yet ([known gaps](#known-gaps)).

**Gate a preview environment on red-team regressions:**

```yaml
- uses: ayege/cigua/actions/redteam@<sha>
  with: {target: "${{ env.PREVIEW_URL }}/v1", baseline: baseline/redteam-report.json}
```

**Produce compliance evidence:**

```sh
./bin/cigua compliance report --framework eu-ai-act   # OSCAL assessment results: evidence or a named gap per control, signed
```

## Capabilities

✅ built and tested end to end · ◐ built, with parts open or not yet run
against live services.

| Module | What you get | Status |
|---|---|---|
| [**AI Gateway**](docs/providers.md) | Envoy Gateway with authentication, routing and failover across OpenAI, Azure OpenAI, Anthropic, Bedrock, Gemini/Vertex, Cohere, Mistral and self-hosted models; rate limits, token budgets, cost metrics, MCP OAuth 2.1 | ✅ |
| [**Runtime Guard**](docs/runtime-guard.md) | Prompt injection and jailbreaks, PII and secret redaction, malicious URLs, toxicity, command and SQL injection, grounding, topics, prompt leakage, exfiltration, malicious package installs. Network, API and local-proxy modes; traffic it cannot read is refused | ✅ with the plugins; ◐ in a default Helm install |
| [**Cloud guardrails**](docs/integrations.md) (optional) | Bedrock Guardrails, Azure AI Content Safety, Google Model Armor and OpenAI Moderation as detectors. Off by default, because it sends content out of the cluster | ◐ tested against fakes |
| [**Multimodal**](docs/multimodal.md) | Images (OCR), audio (speech to text), PDF and Office documents, hidden text included, turned into text by sandboxed extractors so every detector covers them | ◐ mostly done |
| [**Agent Security**](docs/agent-security.md) | SPIFFE identities, tool allowlists and argument rules, information-flow control, task grants, plan conformance, single-use human approvals, credential broker, containment, kill switch, MCP and A2A inspection | ◐ mostly done |
| [**AI Supply Chain**](docs/guides/02-scan-in-ci.md) | Scans of model files, MCP configs, Agent Skills, coding-assistant hooks and the shell, Python and Node programs they name, AGENTS.md and secrets, locally, in CI and in the cluster; an opt-in LLM judge for skills (`--judge claude`, never run yet); model signing (OpenSSF), in-toto attestations, generated Kyverno admission policies, skill trust lifecycle | ✅ |
| [**Red Teaming**](docs/red-teaming.md) | Multi-turn, encoded, multilingual and agentic attacks, fresh canaries per run, custom and cloud targets, a 0–100 risk score, a pull-request gate on regression, nightly Argo campaigns, garak | ✅ |
| [**AI-SPM**](docs/inventory-posture.md) | Discovery across Kubernetes, source trees, live traffic (OTel/eBPF) and AWS, Azure and Google Cloud AI services, merged per asset; AI-BOM; posture rules fed by OSV advisories, Kubescape, PolicyReports and Falco | ✅ |
| [**Governance & compliance**](docs/compliance.md) | OWASP, MITRE ATLAS, NIST AI RMF, ISO 42001, EU AI Act and SOC 2 mappings; signed OSCAL evidence, an AI system register, a tamper-evident audit log. Evidence and named gaps, never a claim of conformity | ✅ |
| [**Search & alerts**](docs/query.md) | A query language over findings and decisions, saved views, OCSF/SARIF/CSV export, activity timelines, alerts to Slack, Teams, PagerDuty, Opsgenie, Jira, GitHub Issues, ServiceNow and webhooks, expiring suppressions | ✅ |
| [**Console**](docs/console.md) | Built-in web console (`cigua ui`, Helm) and a Backstage plugin: approvals, findings, coverage, agents, routes, supply chain, red teaming, compliance, audit log; every decision explained in plain words | ✅ |
| [**Integrations**](docs/integrations.md) | SIEM pipelines (Splunk, Elastic, Datadog, Sentinel, SecOps, Security Lake), OCSF CloudEvents, Prometheus and Grafana, SARIF in and out, Kubescape reports in, PolicyReports | ✅ |
| [**Developer surface**](docs/guides/README.md) | CLI, pre-commit hooks, GitHub Actions and templates for five other CI systems, Scan API clients with agent-framework hooks, a local guard for AI coding assistants, the Cigua MCP server | ✅ |

Two notes on the runtime guard:

- A default Helm install has only the Coraza + CRS detector
  ([known gaps](#known-gaps)).
- Other detectors run as bring your own, labelled, with admitted-only as an
  option ([ADR-0079](docs/adr/0079-bring-your-own-detector.md)).

Every feature, with the engine behind it, is in the
[feature map](docs/feature-map.md).

## See it in action

Every image here is real output, recorded against the actual binaries and
detector plugins.

### Runtime guard: injection blocked, personal data redacted

<img src="docs/assets/guard.gif" alt="Cigua runtime guard blocking prompt injection, redacting PII and allowing clean traffic" width="900">

<sub>The runtime guard with OWASP Coraza + CRS, Presidio and Hugging Face detectors. Recorded with <code>vhs</code> from <a href="hack/demo">hack/demo</a>.</sub>

### Web console

`cigua ui`, or `console.enabled=true` in Helm, shows which detections meet
their measured target, what the guard decided for each agent and why, how
the running guard is deployed (mTLS, signed policy, stores), and the
compliance evidence and audit log. Approving or denying a held tool call
is the only action it takes; for every other change it shows the audited CLI
command. A gap is never shown as green ([console](docs/console.md)).

<img src="docs/assets/console-overview.png" alt="Cigua console overview: Needs attention lists a failing critical or high posture check with a Fix posture button, a tool call waiting for a decision, 2 alert rules firing, 2 detections below target and 1 mute; beside it posture at 0%, 23 findings of the last 7 days by severity, and coverage at 16 of 74 detections with 56 not measured" width="900">

<details>
<summary>More console pages: approvals, findings, alerts, tool calls, routes, supply chain, threat intel, coverage, an agent policy, compliance</summary>

<img src="docs/assets/console-approvals.png" alt="Approvals: a held refund on billing from bot-1 with 59 minutes left, its exact arguments (amount 42, order A-1001), and Deny or Approve once" width="900">
<img src="docs/assets/console-findings.png" alt="Findings: 23 findings from a scan of the sample repository with severity, finding, asset, verdict and age, under tabs, a query box and a time range" width="900">
<img src="docs/assets/console-alerts.png" alt="Alerts: 2 rules firing (critical-supply-chain, secrets-in-config), with Firing, Muted and All rules tabs" width="900">
<img src="docs/assets/console-tool-calls.png" alt="Tool calls: 3 refund calls on billing by one agent in 24 hours, 2 held for approval, grouped by tool, server, agent, tool class and deciding control" width="900">
<img src="docs/assets/console-routes.png" alt="Routes: the chat route on the default profile with 3 detections meeting target, 6 rule-based, 2 below and 21 not measured, and the settings that weaken it, most severe first" width="900">
<img src="docs/assets/console-supply-chain.png" alt="Supply chain: 8 AI artifacts, 6 without a digest; malicious packages and revoked skills read Not measured because threat intel and the trust store are not connected; no admission policy" width="900">
<img src="docs/assets/console-intel.png" alt="Threat intel, an older capture that may differ from the current page: cached advisories, malicious packages first" width="900">
<img src="docs/assets/console-detectors.png" alt="Coverage: 10 detections meet target, 6 rule-based, 2 below target, 56 not measured, with filters and each detection's detector, suite and scores" width="900">
<img src="docs/assets/console-agents.png" alt="Agent policy support-agents: the setting that weakens it and its fix, the allow, approval and deny rules, protection settings and the coverage of its tool calls" width="900">
<img src="docs/assets/console-compliance.png" alt="EU AI Act evidence: 3 controls with evidence, 5 gaps, 3 not applicable, gaps first with what each is missing" width="900">

<sub>Every console image but threat intel is rendered from the current code by <code>SCREENSHOTS=1 hack/docs/guides/07-console.sh</code>. The threat intel image is an older capture and may differ from the current page.</sub>

</details>

### Agent security: a goal hijack hidden in a tool result is blocked

An agent fetches a web page that holds hidden instructions. Cigua inspects
the **tool result** before the agent's model sees it, blocks the hijack, lets
the clean page through, and enforces the agent's policy on every tool call.

<img src="docs/assets/agents.gif" alt="Agent security demo: MCP tool calls and results through the Cigua guard" width="900">

### Continuous red teaming with a risk score

Each run uses fresh canaries, and the attacks are judged by the same
detectors as the runtime guard. The score gates pull requests against the
main branch. The red team also finds real gaps: it once found
leetspeak-encoded injection, since closed by the normalization step, so
`pi-leet-05` now reads resisted.

<img src="docs/assets/redteam.png" alt="cigua redteam run: 24 probes, all resisted, risk 0/100, RESULT: PASS" width="820">

### AI inventory and posture

Discover models, MCP servers, skills, agents and endpoints, then check them
against posture rules. In a cluster, the operator keeps `AIAsset` resources
and PolicyReports up to date.

<img src="docs/assets/posture.png" alt="cigua inventory and posture output" width="900">

## Architecture

```mermaid
flowchart LR
  subgraph dev["Shift-left"]
    CLI["cigua CLI<br/>pre-commit · CI action"]
    LG["Local guard<br/>AI coding assistants"]
    MCPS["Cigua MCP server"]
    UI["Web console<br/>cigua ui"]
  end

  subgraph core["Cigua engine (stdlib-only core)"]
    UC["Use cases<br/>inspect · extract · scan · admit<br/>decide tool call · red team · posture · compliance"]
    OPA["OPA / Rego bundle"]
  end

  subgraph k8s["Kubernetes"]
    GW["Envoy Gateway"] -->|ext_proc| GUARD["cigua-guard<br/>+ Scan API"]
    BR["cigua-broker"]
    OP["cigua-operator"]
    WK["cigua-worker"]
    CON["cigua-console"]
    KY["Kyverno<br/>(generated policies)"]
    SP["SPIRE"]
  end

  subgraph plugins["Plugins (out of process, sandboxed)"]
    D1["Detectors: Coraza + CRS · Presidio + HF"]
    D2["Extractors: Tika · Tesseract · faster-whisper"]
    D3["Scanners: garak · ModelScan · pickle · agent-config · Betterleaks"]
  end

  OUT["SIEM / OTel · Prometheus · PolicyReports<br/>SARIF · CycloneDX AI-BOM · OSCAL"]

  CLI & LG & MCPS & UI --> UC
  GUARD & OP & WK --> UC
  UC --> OPA
  GUARD --> D1 & D2
  GUARD --> BR
  WK --> D3
  OP --> KY
  CON --> GUARD
  SP -. identity .-> GW
  GUARD & WK & OP --> OUT
```

- **Clean architecture.** The core imports only the Go standard library,
  which CI enforces. Envoy, Kubernetes, OPA and the plugins are adapters
  around it.
- **A strict trusted core, open detectors.** Only CNCF graduated projects
  may enter the core (incubating ones need an ADR). Detectors, extractors and
  scanners are untrusted plugins: sandboxed, pinned by digest,
  conformance-tested and measured
  ([ADR-0019](docs/adr/0019-plugin-lifecycle.md)). A detector Cigua does not
  admit runs as bring your own, labelled and unscored by Cigua (in the
  console too, and never credited as compliance evidence), unless the
  profile sets `spec.detectors.source: admitted`, which refuses it
  ([ADR-0079](docs/adr/0079-bring-your-own-detector.md)).
- **Fail closed where it matters.** Tool calls, tool results and anything
  unreadable fail closed. Chat traffic follows the profile's setting.
- **A binding security baseline.** Every feature must meet 20 rules
  ([ADR-0012](docs/adr/0012-expansion-security-baseline.md)), among them:
  hostile bytes are parsed only in sandboxes, every parser is fuzzed, no
  content leaves the cluster by default, credentials are short-lived, policy
  is signed and the audit log is tamper-evident.

More: [architecture](docs/architecture.md) · [C4 model](docs/c4-model.md) ·
[ADRs](docs/adr/) · [threat model](docs/threat-model.md) ·
[strategy](docs/strategy.md).

### Repository layout

<details>
<summary>What each top-level folder holds</summary>

```
contracts/   gRPC plugin contract (Detector, Extractor, TargetAdapter), OCSF profile, pinned standards
catalog/     detection taxonomy, control mappings (OWASP LLM / Agentic, MITRE ATLAS, OCSF, frameworks), LLM provider catalog, the model file formats a scan reports as not read
core/        domain, use cases, ports: standard library only
adapters/    inbound (CLI, ext_proc, Scan API, proxy, operator, events, web console), outbound, presenters
internal/    wiring shared by the binaries; small helpers (standard library; gRPC shutdown drain)
cmd/         cigua, cigua-guard, cigua-operator, cigua-worker, cigua-broker (wiring only)
api/         CRD types (cigua.dev/v1beta1; v1alpha1 served, deprecated)
policies/    Rego bundle; JSON Schemas of typed rule inputs (generated from Go types)
plugins/     reference detector, extractor and scanner plugins (+ optional cloud-guardrails, Tier D)
redteam/     attack library
bench/       Cigua Bench: suites, scorecards, reports, and the numbers behind the README charts
sdk/         Python plugin SDK and framework hooks; generated Scan API clients (Go, TypeScript, Python)
conformance/ plugin conformance kit (detectors, extractors)
console/     Backstage plugin, tabbed (the built-in console lives in adapters/inbound/console)
actions/     GitHub Actions (scan, red-team gate), CI templates (GitLab, Azure DevOps, Jenkins, Bitbucket, Tekton), verified installer
deploy/      Helm chart, gateway, SPIRE, Falco, Custodian, OTel (+ SIEM pipelines), Grafana (Tetragon policies are rendered by `cigua agent containment`)
examples/    sample agent repositories (vulnerable and clean), guard configs, profiles, workflows
hack/        CI gates, the CI change filter (ci-changes.sh), e2e suites, demo, benchmark harnesses (hack/eval), README chart generator (hack/benchcharts)
.github/     workflows; actions/go: the Go toolchain with one module and build cache per job
docs/        guides, reference (docs/reference: generated by hack/refgen), ADRs, threat model, roadmap, scanner results, known gaps
```

</details>

## Standards and integrations

The LLM APIs, agent frameworks, CI systems, SIEMs, protocols and standards
that Cigua supports.

<details>
<summary>The full list, by area</summary>

| Area | Supported |
|---|---|
| LLM APIs | OpenAI Chat Completions and embeddings, Open Responses, Azure OpenAI, Anthropic Messages (also on Vertex), Bedrock Converse and InvokeModel, Gemini and Vertex `generateContent`, Cohere v2, SSE and NDJSON streams, any OpenAI-compatible endpoint ([providers](docs/providers.md)) |
| Agent frameworks | LangChain and LangGraph, OpenAI Agents SDK, LiteLLM, Claude Agent SDK, LlamaIndex, Google ADK, Semantic Kernel, CrewAI, AutoGen/AG2, goose (configuration), any Python tool function |
| CI systems | GitHub Actions, GitLab CI, Azure DevOps, Jenkins, Bitbucket Pipelines, Tekton |
| SIEM, ticketing and on-call | Splunk, Elastic, Datadog, Microsoft Sentinel, Google SecOps, Amazon Security Lake; Slack, Teams, PagerDuty, Opsgenie, Jira, GitHub Issues, ServiceNow ([integrations](docs/integrations.md)) |
| Agent protocols | Model Context Protocol (MCP, with OAuth 2.1), Agent2Agent (A2A), Agent Skills, AGENTS.md |
| Gateways | Envoy Gateway (validated), standalone Envoy; agentgateway, Agent Router and Istio ambient via `ext_proc` |
| Identity & policy | SPIFFE/SPIRE, JWT and OIDC (via the gateway), OPA/Rego, Kyverno, RFC 8693 token exchange |
| Supply chain | cosign/Sigstore, in-toto/DSSE, OpenSSF model signing, SLSA provenance |
| Findings & evidence | OCSF 1.8, CloudEvents 1.0, SARIF 2.1.0, Kubernetes PolicyReports, CycloneDX 1.7 ML-BOM, OSCAL 1.1 assessment results |
| Frameworks mapped | OWASP Top 10 for LLM Applications 2025 and 2026, OWASP Top 10 for Agentic Applications, MITRE ATLAS (2026.11), NIST AI RMF, ISO/IEC 42001, EU AI Act |
| Operations | Prometheus, Grafana, OpenTelemetry, Falco, Tetragon, Argo Workflows, KEDA, Knative Eventing, Backstage, Cloud Custodian, Kubescape |

</details>

## Enterprise readiness

What is in place for running Cigua in a cluster: a signed supply chain,
Kubernetes-native configuration, shared state across replicas, metrics and
an audit log, and end-to-end tests. Cigua is still pre-1.0
([status](#status)).

<details>
<summary>What each of those means</summary>

| | |
|---|---|
| **Secure supply chain** | SHA-pinned CI actions, dependency maturity gates, keyless-signed images with SLSA provenance and SBOMs, digest-pinned release values, govulncheck on every shipped binary, an installer that refuses an archive it cannot verify, FIPS 140-3 builds ([self-assessment](docs/security-self-assessment.md)) |
| **Kubernetes-native** | CRDs (`SecurityProfile`, `AgentPolicy`, `AgentQuarantine`, `ResponsePlaybook`, `ScanPolicy`, `RedTeamCampaign`, `AIAsset`, ...), hot-reloaded guard configuration, least-privilege RBAC generated from code, NetworkPolicies, versioned APIs with a [compatibility and upgrade policy](docs/compatibility.md) |
| **Highly available** | Guard replicas share approvals, grants and the kill switch through Kubernetes, and flow state through NATS JetStream. PodDisruptionBudgets, topology spread, optional autoscaling, and fail closed when no guard answers ([operations](docs/operations.md)) |
| **Observable and auditable** | Metrics for verdicts, detections, latency, tokens, cost, flow control and approvals; alert rules and Grafana; OCSF findings to your SIEM; a hash-chained audit log of approvals, grants and quarantines |
| **Measured** | [Cigua Bench](docs/bench.md) publishes detector and scanner scorecards and gates regressions in CI |
| **Tested end to end** | 31 suites run the real binaries against real Envoy, kind, Kyverno, Tetragon, NATS and detector plugins, each proving one claim ([test suites](docs/test-suites.md)) |

Shared flow state needs `guard.flowStore.backend: jetstream`; the default
memory store needs one replica
([ADR-0027](docs/adr/0027-shared-guard-state.md),
[ADR-0041](docs/adr/0041-shared-flow-state.md)).

</details>

## Status

Cigua is **pre-1.0**: it is not yet released or production-hardened, and
breaking changes are possible before 1.0. The [roadmap](docs/roadmap.md)
holds every phase with its evidence, and the [changelog](CHANGELOG.md) every
change.

### Roadmap phases

**Done**

- 0–8: engine, shift-left, admission, runtime guard, agent security, red
  teaming, posture, console and shipping
- 9: Bench, for the reference plugins
- 20: compliance evidence

**Mostly done**

- 11: vendor integrations. Tested against fakes, not yet against a live
  vendor account.
- 15: multimodal. Open: an image captioner and C2PA.
- 17: agent credentials and containment. Open: the end-to-end run on a
  cluster with SPIRE, Tetragon and the broker, and shared flow state on a
  NATS cluster.

**Started**

- 10: detector completion
- 12: continuous learning
- 13: ecosystem adapters (SARIF import)
- 14: v1.0 hardening (`v1beta1` CRDs, upgrade policy and tests, chaos test,
  FIPS builds)
- 18: detection and response (session assessment, response playbooks)

**Planned**

- 16: RAG and data security
- 19: workforce AI
- 21: privacy
- 22: fleet ([expansion plan](docs/expansion-plan.md))

### Reviews

- A black-box test on 2026-12-02 found about 70 ways around inspection. All
  are closed and kept as regression tests
  ([ADR-0015](docs/adr/0015-inspect-by-default.md)).
- A hardening review on 2026-12-04 found 67 gaps. Two remain, both waiting
  on upstream releases
  ([record](docs/sessions/2026-12-04-hardening-review.md)).
- There has been no external audit yet.

### Known gaps

The biggest limits today, in short. [Known gaps](docs/known-gaps.md) gives
each one in full, with its numbers and where it is tracked.

**Scanner (v0.1)**

| Gap | In short |
|---|---|
| **The skill check misses many malicious skills** | On a second look at MalSkillBench's held-out half it catches 47.2% of generated attacks (Cisco's skill-scanner 47% to 50%, agent-audit 56%), 50.9% of wild ones (Cisco 62% to 63%) and 9% of those written only as instructions. The newest rules did not raise the last two. |
| **Tool-description checks know wordings, not intent** | Of 49 freely worded poisoned descriptions, Cigua finds 3 and Cisco's scanner 1. A clean result means no known wording, not a safe tool. |
| **Model-file scanning raises false alarms** | 1.2% of new safe files fail the gate, against an aim of 1%. In the fourth round 16 of 20 TorchScript archives failed; the fix is not yet measured on new files. A backdoor written as ordinary arithmetic in a model graph is invisible to any static scan. |
| **Model files no scanner reads pass the default gate** | They are listed, as low severity. The strict profile fails them. |
| **Chat-template scan** | A template that takes attribute names from chat messages, one per subscript, is not reported. A genuine template can be flagged high. |
| **The opt-in skill judge can still send some secrets** | It redacts what the secret rules match and tokens that look random, and holds back files with a secret finding. A passphrase, a short token, or a split or encoded key, in a file that no rule reports, still leaves with the skill. |
| **The inventory lists only models that are written out** | On six new repositories it listed 203 of 522 models (39%), on six others 183 of 228 (80%); the fix made between them had nothing to act on in the second six, so it is not shown to help. A model name the code computes is not listed, and the AI-BOM says its completeness is unknown. |

**Runtime guard (preview)**

| Gap | In short |
|---|---|
| **A default Helm install has no ML detectors** | After `helm install`, only the Coraza + CRS detector runs, so prompt injection, personal data, toxicity, topics and grounding are not detected; the install notes and the console say so. `mlDetectors.enabled=true` adds them (tested on a cluster; 7.5 GB image, 4 to 6 GiB a pod). On a 4-CPU node a prompt of 8,000 characters took 11 s to check, and the default profile lets a prompt pass after 1 s. No release has published the image yet. |
| **Prompt injection is below target on one suite** | F1 0.91 on deepset and 1.00 on gandalf, but 1.6% false alarms on jailbreak-cls, against a 1% target. The model is not published yet. |
| **Non-English prompts** | The classifiers flag 36% of harmless non-English prompts. An opt-in translation pass cuts that to 4%, at about 0.7 s more per flagged prompt on CPU. |
| **Windowed streaming is opt-in** | With it on, text released before a late detection has already reached the client. The default buffers instead. |
| **HTML is read as markup when no extractor is on** | Every extractor is off by default. An HTML tool result is then inspected as raw markup, reported and let through, so a phrase split by tags is missed and hidden text is not told from visible. The strict profile refuses it. |
| **Pipe-to-shell in prompts and tool results** | In a tool result it is only reported, and prompts rest on the Coraza rule set, which misses the plain `curl -s` form. The call that follows is blocked either way. |
| **Some attack commands in tool calls pass** | The command rules block all 182 attack commands of the audits' lists ([`bench/datasets/guard/tool-calls.yaml`](bench/datasets/guard/tool-calls.yaml)), but reading a shell command statically cannot be complete. Where an agent may use a shell tool without flow control and approval, some forms still pass, such as code fetched by `git`, `pip` or `npm` and then run. 23 of 284 ordinary commands are blocked: 15 by the command rules, by design, and 8 by the Coraza rule set alone. |

### What comes next

The work centres on four areas: scanning model files and agent tooling,
agent flow control, one policy from the laptop to the cluster, and an
inventory of the AI a repository, a machine and a cluster use. Everything
else is kept working but not grown. Open defects are in the
[backlog](docs/backlog.md); features not yet in a phase are in the
[roadmap](docs/roadmap.md#feature-backlog).

Next for agents, planned and not built: noticing when an approved tool changes
([ADR-0083](docs/adr/0083-approved-tool-locks.md)), and holding actions that
cannot be undone, also when no attacker is involved
([order](docs/roadmap.md#order-for-tool-approval-and-irreversible-actions-2026-12-28)).

## Documentation

| Area | Pages |
|---|---|
| **Use** | [Install](docs/install.md) · [FAQ](docs/faq.md) · [User guides](docs/guides/): get started, scan in CI, protect an LLM app, secure an agent, red team, inventory and posture, console, compliance evidence, threat intel, sign and verify a model, search findings and decisions, inspect images, documents and audio |
| **Results** | [Scanner results in detail](docs/scanner-results.md) · [Known gaps](docs/known-gaps.md) · [Cigua Bench](docs/bench.md) · [Reports](bench/reports/) |
| **Contribute** | [Developer how-tos](docs/guides/README.md): write a detector plugin in Python or Go, add a detection id, write a posture rule, add an LLM provider, add an alert channel, cut a release, write an ADR · [CONTRIBUTING.md](CONTRIBUTING.md) |
| **Reference** | [Runtime guard](docs/runtime-guard.md) · [Multimodal](docs/multimodal.md) · [Agent security](docs/agent-security.md) · [Credentials](docs/credentials.md) · [Providers](docs/providers.md) · [Integrations](docs/integrations.md) · [Red teaming](docs/red-teaming.md) · [Inventory and posture](docs/inventory-posture.md) · [Threat intel](docs/threat-intel.md) · [Console](docs/console.md) · [Compliance](docs/compliance.md) · [Search](docs/query.md) · Generated: [CLI](docs/reference/cli.md), [server flags](docs/reference/servers.md), [CRDs](docs/reference/crds.md), [detection catalog](docs/reference/detections.md), [Helm values](docs/reference/helm-values.md), [metrics](docs/reference/metrics.md), [plugin contract](docs/reference/plugin-contract.md) |
| **Operate** | [Operations](docs/operations.md) · [Production support profiles](docs/production-support.md) · [Compatibility and upgrades](docs/compatibility.md) · [Test suites](docs/test-suites.md) · [Security self-assessment](docs/security-self-assessment.md) |
| **Design** | [Architecture](docs/architecture.md) · [C4 model](docs/c4-model.md) · [Threat model](docs/threat-model.md) · [ADRs](docs/adr/) · [Security-critical code](docs/security-critical-code.md) · [Review checklist](docs/review-checklist.md) · [Strategy](docs/strategy.md) · [Brand](docs/brand.md) |
| **Plans and history** | [Feature map](docs/feature-map.md) · [Roadmap](docs/roadmap.md) · [Expansion plan](docs/expansion-plan.md) · [Backlog](docs/backlog.md) · [Changelog](CHANGELOG.md) · [Session records](docs/sessions/) |

## Contributing

Contributions and design discussions are welcome. The quickest first
contribution is a detector plugin:
[write one in 30 minutes](docs/guides/10-write-a-detector-plugin.md). A
false alarm or a missed detection on a real file is just as useful: the
[issue forms](.github/ISSUE_TEMPLATE/) ask for what is needed to reproduce
it, and [CONTRIBUTING.md](CONTRIBUTING.md#where-to-start) lists where to
start.

```sh
make test-changed   # vet, test and lint only what a change affects
make ci             # the full gate CI runs
make lint           # golangci-lint with the layer rules and gosec
make docs-test      # run every guide end to end and check its output
```

[CONTRIBUTING.md](CONTRIBUTING.md) lists every `make` target, the checklist
for a change and which CI jobs a docs-only change skips. Sign off your
commits (DCO) and follow the [Code of Conduct](CODE_OF_CONDUCT.md).
[GOVERNANCE.md](GOVERNANCE.md) and [MAINTAINERS.md](MAINTAINERS.md) say how
decisions are made and by whom.

## Security

Report vulnerabilities privately, as [SECURITY.md](SECURITY.md) describes;
do not open a public issue. The [threat model](docs/threat-model.md) lists
what Cigua defends against and what it does not, and the
[security self-assessment](docs/security-self-assessment.md) covers the
project's own supply chain.

## License

Cigua is open source under the [GNU Affero General Public License,
version 3](LICENSE) (AGPL-3.0-only). Copyright 2026 Ayesha Yege.

- **Running it yourself is free.** Use it inside your company, in your CI and
  in front of your own applications, changed or unchanged.
- **Distributing it or offering it as a service has a condition.** If you
  ship Cigua inside a product, or let others use a changed version over a
  network, you must publish the complete source of that work under AGPL-3.0.
- **A commercial license removes the condition.** To put Cigua in a product
  or service without publishing your source, buy a commercial license from
  the copyright holder: contact Ayesha Yege on
  [LinkedIn](https://www.linkedin.com/in/ayesha-yege/) (also in [MAINTAINERS.md](MAINTAINERS.md#commercial-licenses)).
- **SDKs:** [`sdk/`](sdk/) stays [Apache-2.0](sdk/LICENSE), so client code and
  plugins that link an SDK carry no such condition.

The reasons are in [ADR-0082](docs/adr/0082-license-agpl-and-commercial-plan.md).
The name Cigua and its logo are not licensed by either license.

*Cigua* is named after the *cigua palmera* (palmchat), the national bird of
the Dominican Republic. Palmchats live in communities that build one shared
nest in the royal palm. Cigua brings many AI security tools into one trusted
home in the same way. See the [brand guide](docs/brand.md).
