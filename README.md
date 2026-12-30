<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-dark.svg">
  <img src="docs/assets/logo.svg" alt="Cigua: a royal-palm frond with a palmchat on it" width="300">
</picture>

### An open-source supply-chain scanner for AI agents

One command and one CI gate that read agent skills, agent and MCP configuration,<br>
and model files before they are installed or deployed.

[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![Go](https://img.shields.io/badge/go-1.27-00ADD8?logo=go&logoColor=white)](go.mod)
[![Status](https://img.shields.io/badge/status-pre--1.0-orange)](docs/roadmap.md)

[**Why**](#why-cigua) · [**Start here**](#start-here-scan-a-repository) · [**Results**](#results) · [Where Cigua stands](#where-cigua-stands) · [Previews](#previews) · [Status](#status) · [Docs](#documentation) · [FAQ](docs/faq.md)

<br>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/console-overview.png">
  <img src="docs/assets/console-overview-light.png" alt="Cigua web console in the Palm canopy look, Overview page: a palm-green navigation and a cream work area. Needs attention says 1 thing needs you now and 4 more can wait, then numbers five items: 1 critical or high posture check fails, 2 tool calls wait for a human decision, 2 alert rules are firing, 7 detections are below target, 1 mute hides findings from alerts. Beside it, posture at 0 of 4 checks, coverage at 17 of 77 detections, and 23 findings in the last 7 days." width="900">
</picture>

<sub><b>Preview.</b> The web console (<code>cigua ui</code>) over the findings of a scan of <a href="examples/vulnerable-agent-repo">examples/vulnerable-agent-repo</a> and two held tool calls, recorded in <a href="docs/guides/07-console.md">guide 7</a>. The released part of Cigua is the offline scanner and its CI gate (<a href="#start-here-scan-a-repository">start here</a>); the console and the runtime guard are <a href="#previews">previews</a>, built from source.</sub>

</div>

---

> [!NOTE]
> **Status:** Cigua is **pre-1.0**, and v0.1 is not tagged yet, so today you
> build it from source. v0.1 is the scanner and the CI gate: the `cigua`
> command and the GitHub Action. Everything else in this repository is a
> [preview](#previews). [Status](#status) says what is done and what is not.

## Why Cigua

An AI agent is assembled from other people's files: a skill someone published
last week, an MCP server from a registry, model weights from a hub. Each one
runs with whatever the agent can reach, which is usually your shell, your
credentials and your repositories.

Most of them arrive in a pull request that looks harmless. A skill is a
Markdown file and a few scripts. An MCP server is three lines of JSON. A
model is a binary nobody opens. A reviewer reads them as text, but the agent
treats them as instructions and code:

- a model file in pickle format can run a command the moment it is loaded;
- an MCP entry can pipe a download into a shell every time the editor starts;
- a skill can tell the agent, in plain sentences, to read a key and send it
  somewhere, and not to mention it.

None of this is hypothetical. The sets Cigua is scored on include malicious
skills and model repositories that were collected in the wild.

Cigua is the check for that moment. It reads those files before they merge,
says what it found and on which line, and fails the build when the finding is
serious. It runs on your machine, with no account, and nothing is uploaded.

## What Cigua checks

| It reads | It looks for |
|---|---|
| Model files | Code that runs when the file is loaded |
| MCP configurations | Servers that launch more than they should, such as a download piped into a shell, and poisoned tool descriptions |
| Agent Skills and `AGENTS.md` | Malicious instructions and scripts |
| All of the above | Secrets |

It can also compare skills with a signed feed of known malicious ones. That
part is built, but [no feed is published yet](docs/threat-intel.md#known-malicious-skills),
so today a scan goes by the rules alone and says so.

The scan is offline. It reads files, calls no service, and nothing leaves
your machine.

## Start here: scan a repository

<img src="docs/assets/scan.png" alt="Terminal: cigua ci on a copy of examples/vulnerable-agent-repo prints 22 findings (9 critical, 6 high, 6 medium, 1 low) in MCP configurations, a skill, AGENTS.md, a prompt and a pickle model file, then RESULT: FAIL with the eight critical and high causes" width="900">

<sub>Real output: <code>cigua ci</code> on <a href="examples/vulnerable-agent-repo">examples/vulnerable-agent-repo</a>, recorded with <a href="hack/demo">hack/demo</a>.</sub>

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

**At a glance.** The newest result for each question, beside the best other
open-source scanner on the same files.

| Question | Cigua | Best other scanner | |
|---|---|---|---|
| **Model files** | | | |
| How many dangerous model repositories does it catch? | 100% (28 of 28) | 100% (modelscan) | 🟡 Level |
| How often does it flag a safe model file? | 0.3% (9 of 3,287) | 0.3% (modelscan and picklescan, 9 each) | 🟡 Level |
| **MCP servers** | | | |
| How many poisoned tool descriptions does it catch? | 65% (51 of 78) | 59% (Cisco mcp-scanner) | 🟡 Level |
| How often does it flag a genuine server? | 0.3% (3 of 1,058) | 2.9% (Cisco mcp-scanner) | 🟢 Ahead |
| **Agent Skills** | | | |
| How many malicious skills of a benchmark does it catch? | 66% (1,071 of 1,620) | 56% (agent-audit) | 🟢 Ahead |
| How many of those that are only written instructions, with no code? | 50% (237 of 472) | 11% (Cisco skill-scanner) | 🟢 Ahead |
| How many malicious skills found in the wild, from campaigns it had never seen? | 16% (11 of 69); newest rules, on 28 of them: 4% (1) | 32% (Cisco skill-scanner); on the 28: 29% (8) | 🔴 Behind |
| How often does it flag a safe skill? | 4.5% (87 of 1,952) | 9.0% (Cisco skill-scanner) | 🟢 Ahead |

- **Catching more is better; flagging safe files less is better.**
- **This table is the short version.** The tables below hold thirteen
  comparisons in all: Cigua is ahead on 4, level on 4 and behind on 5. The
  ones left out here are older rounds and parts of the rows above, and most
  of them are losses.
- **The skill check is not enough alone yet.** It misses most new attacks
  from the wild, and its benchmark rows are a repeated look at one benchmark
  with rules one round old ([details](#agent-skills)).

**How the tests were run:**

- The rules of each test were written down before its files were fetched,
  and every scanner was frozen before the run.
- Every file Cigua flagged in the published-skill and model-file sets was
  read by hand. The two skill benchmarks come with their own labels.
- The "best other scanner" column gives that scanner's best setting on each
  row.
- Numbers are as of 2026-12-30. A fix still in progress counts only once it
  is scored.

### Model files

| What was measured | Cigua | Best other open-source scanner | Result |
|---|---|---|---|
| Malicious model repositories caught, of 56 new ones ([report](bench/reports/2026-12-20-fresh-model-files.md)) | 52 | modelscan 55 (picklescan 44) | Behind |
| The same, 28 further ones ([round 6](bench/reports/2026-12-29-fresh-model-files-round-6.md)) | 28 | modelscan 28 (picklescan 25) | Level |
| Safe model files flagged, of 3,287 new ones, the newest round ([round 8](bench/reports/2026-12-30-fresh-model-files-round-8.md)) | 9 (0.3%; 2 of them hold an attack, without them 7, 0.2%) | modelscan 9 and picklescan 9 (0.3%), each with a verdict on about half of the files | Level |
| The same in the round before, of 3,394 ([round 7](bench/reports/2026-12-29-fresh-model-files-round-7.md)) | 16 (0.5%) | modelscan 8 (0.2%), picklescan 9 (0.3%) | Behind |
| The same in the four rounds before that, of 4,312 ([round 2](bench/reports/2026-12-20-fresh-model-files-round-2.md), [round 3](bench/reports/2026-12-21-fresh-model-files-round-3.md), [round 5](bench/reports/2026-12-28-fresh-model-files-round-5.md), [round 6](bench/reports/2026-12-29-fresh-model-files-round-6.md)) | 42 (1.0%) | modelscan 11 (0.3%), picklescan 11 (0.3%) | Behind |

### MCP servers

| What was measured | Cigua | Best other open-source scanner | Result |
|---|---|---|---|
| Poisoned MCP tool descriptions found, of 78 built after the rules were fixed ([report](bench/reports/2026-12-19-mcp-tool-descriptions.md)) | 51 (65%) | Cisco mcp-scanner 46 (59%) | Level |
| Poisoned MCP tool descriptions written freely by someone who had not seen the rules, of 49 | 3 | Cisco mcp-scanner 1 | Level: both miss almost all |
| Genuine MCP servers flagged, of 1,058 | 3 | Cisco mcp-scanner 31 | Ahead |

### Agent Skills

| What was measured | Cigua | Best other open-source scanner | Result |
|---|---|---|---|
| Generated malicious skills caught, of 1,620 held out of MalSkillBench, fourth look ([report](bench/reports/2026-12-29-malskillbench-round-4.md)) | 1,071 (66.1%) | agent-audit 899 (55.5%); Cisco skill-scanner 807 (49.8%) | Ahead |
| Of those, attacks written only as instructions, of 472 | 237 (50%) | Cisco skill-scanner 50 (11%) | Ahead |
| Of those, attacks with harm in code, of 975 | 689 (71%) | agent-audit 773 (79%); Cisco skill-scanner 630 (65%) | Behind agent-audit, ahead of Cisco |
| Malicious skills from the wild caught, of 110 held out, fourth look | 61 (55.5%) | Cisco skill-scanner 69 (62.7%) | Behind, within chance |
| Skills of Datadog's malicious set that no rule was written from, of 69; the label is Datadog's alone ([report](bench/reports/2026-12-29-wild-skills-set-1.md)). Rules written for such skills since were scored on 28 of them kept for that, a second look ([report](bench/reports/2026-12-30-wild-skills-set-1-test-half.md)) | 11 (15.9%); with the newer rules 1 of the 28 (3.6%), as without them | Cisco skill-scanner with data flow 22 (31.9%), and 8 of the 28 (28.6%); SkillSpector, its own gate, 21 (30.4%) | Behind; the aim of the newer rules, Cisco's count on the 28, is missed. The minimum of 63% (set on MalSkillBench's wild half) is the maintainer's to confirm for this set |
| Safe skills flagged, of 1,952 held out, fourth look, **rules of fix round 4, not of the rules of today** | 87 (4.5%) | Cisco skill-scanner 176 (9.0%) | Ahead with those rules; not scored since |
| Published skills flagged, of 559 from 60 repositories no rule had seen, rules of today ([report](bench/reports/2026-12-29-malskillbench-round-5.md)): 14 false alarms (2.5%), 6 attack samples from another scanner's test folder, 4 right about the text, 1 kept on purpose | 25 (4.5%) | not run | No comparison |
| Published skills flagged, of 662 from 40 other repositories, no attack among them, rules of fix round 4 ([report](bench/reports/2026-12-29-malskillbench-round-4.md)) | 24 (3.6%) | not run | No comparison |
| SkillHub skills flagged, of 1,438 new ones; a lower bound, as the set leaves out skills that need an account or a key (the same report of fix round 4) | 33 (2.3%) | not run | No comparison |
| Published skills flagged, of 540 from 40 other repositories, rules of fix round 3 ([report](bench/reports/2026-12-29-malskillbench-round-3.md)) | 23 (4.3%) | Cisco skill-scanner 77 (14.3%) | Ahead |
| Published skills flagged, of 744 from 40 other repositories, rules of fix round 2 ([report](bench/reports/2026-12-28-published-skills.md)) | 11 (1.5%) | Cisco skill-scanner 35 (4.7%) | Ahead |
| Malicious skills caught, MaliciousSkillBench, of 839 ([report](bench/reports/2026-12-20-malicious-skill-bench.md), earlier rules) | 43 (5%) | Cisco skill-scanner 173 (20.6%) | Behind |
| Harmless skills flagged, MaliciousSkillBench, of 545, earlier rules | 34 | Cisco skill-scanner 22 | Behind |

- **NVIDIA's SkillSpector** is not in the "best other scanner" column: it was
  [scored later](bench/reports/2026-12-28-malskillbench-skillspector.md) on
  the same held-out skills, with rules only (`--no-llm`), which it calls its
  less accurate mode. Its result depends on where the line is drawn:

  | Held-out skills | Cigua | SkillSpector, its own gate | SkillSpector, any high finding |
  |---|---|---|---|
  | Generated malicious caught, of 1,620 | 1,071 (66.1%) | 599 (37.0%) | 1,036 (64.0%) |
  | Wild malicious caught, of 110 | 61 (55.5%) | 44 (40.0%) | 85 (77.3%) |
  | Instruction-only attacks caught, of 472 | 237 (50%) | 19 (4%) | 161 (34%) |
  | Safe skills flagged, of 1,952, Cigua with the rules of fix round 4 | 87 (4.5%) | 187 (9.6%) | 491 (25.2%) |
  | Published skills flagged, of 540, rules of fix round 3 | 23 (4.3%) | 110 (20.4%) | 168 (31.1%) |

- **Fourth look:** these held-out skills had been scored three times before,
  and the totals of those scores were seen before the new rules were written.
  The rules were written from the other half of the same benchmark, whose
  attacks come from one generator. It is a weaker test than a score on
  unseen skills, and a benchmark from another source could give less. At
  the third look Cigua caught 971 generated and 61 wild ones and flagged
  127 safe ones.
- **The rules of today are newer than these figures.** Every figure on the
  held-out skills is of the rules of fix round 4. Fix round 5 removed six
  exemptions that only helped the benchmark. On the development half, which
  the rules are written from, the safe skills flagged went from 55 to 101 of
  1,962 and the attacks caught stayed the same. The held-out half was not
  scored with the rules of round 5.
- **What moved in fix round 4:** harm in code (689 of 975, against 589) and safe skills
  flagged (87, against 127).
- **What did not move:** wild skills (61 of 110), attacks that exist only as
  instructions (237 of 472), and published skills.
- **Published skills, the rate to expect:** on 559 skills from 60
  repositories no rule had seen, 25 fail the gate (4.5%, 3.0% to 6.5%). 14 are
  false alarms (2.5%), 6 are attack samples from another scanner's test
  folder, 4 are right about the text and harmless, and 1 is kept on purpose.
  (Worked out after the scan: 19 of 521 without that scanner's repository.)
- **Three rounds of single fixes did not lower that rate on new skills.** Each
  time the rules of the round before flagged one skill more on the same set:
  24 against 23 of 540, 25 against 24 of 662, 26 against 25 of 559. An earlier
  set gave 11 of 744, and SkillHub 33 of 1,438. A finding that rests on
  words alone keeps failing the gate (decided 2026-12-30): 6 of the 14 false
  alarms rest on words alone, and below the gate attacks written only as
  instructions would pass ([detection strategy](docs/detection-strategy.md)).
- **Earlier rules:** not measured again with the rules of 2026-12-28.

Every run, with the versions, settings, intervals and tests:
[scanner results in detail](docs/scanner-results.md).

### The newest first-look results

The two charts hold the newest results on files scored for the first time:
every scanner frozen, then scored once on skills and model files nobody had
looked at, with the other scanners beside Cigua where they were run.
`hack/benchcharts` draws the charts from the reports and fails when a chart
and its report disagree.

- **Skills:** on Datadog's malicious skills from the wild
  ([wild set 1](bench/reports/2026-12-29-wild-skills-set-1.md)) Cigua catches
  11 of the 69 skills of unseen campaigns, the fewest of the scanners run.
  Rules written since for such skills catch no more on the half of the set
  kept for them
  ([1 of 28, against 8 for Cisco](bench/reports/2026-12-30-wild-skills-set-1-test-half.md)).
  On the newest published skills it fails 25 of 559, 14 of them false
  alarms, where the rules of the round before fail 26
  ([fix round 5](bench/reports/2026-12-29-malskillbench-round-5.md)); the
  aim of at most 1 in 100 was missed and is replaced, for now, by this
  measured rate.
- **Model files:** 9 of 3,287 new safe files flagged (0.3%, 0.1 to 0.5), as
  many as picklescan and modelscan; 2 of the 9 hold an attack. The aim of 3
  in 1,000 is met by the point estimate, by one file, and not by the upper
  limit of 0.52%
  ([round 8](bench/reports/2026-12-30-fresh-model-files-round-8.md)).
  All 28 new malicious repositories of round 6 were caught, level with
  modelscan
  ([round 6](bench/reports/2026-12-29-fresh-model-files-round-6.md)).

Not drawn, because they are not first looks or are older:
the first score of one fix on MalSkillBench's held-out half
([2026-12-22](bench/reports/2026-12-22-malskillbench-b669.md): generated
malicious skills caught went from 17.3% to 28.8%); the second,
[third](bench/reports/2026-12-29-malskillbench-round-3.md) and
[fourth looks at the same skills](bench/reports/2026-12-29-malskillbench-round-4.md)
(47.2%, 59.9% and 66.1% of the generated ones caught); and the
[round-4 model files](bench/reports/2026-12-22-fresh-model-files-round-4.md)
(54 to 37 of 927 files flagged, on files drawn from the kinds that failed
before).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/charts/wild-skills-set-1-dark.svg">
  <img src="docs/assets/charts/wild-skills-set-1.svg" alt="Bar chart with 95% intervals. Malicious skills of unseen campaigns caught, of 69: Cigua 11 (15.9%, 9.1 to 26.3), Cisco skill-scanner with rules 21 (30.4%), with rules and data flow 22 (31.9%), agent-audit 18 (26.1%), SkillSpector at its own gate 21 (30.4%) and with any high finding 38 (55.1%). Newly gathered published skills that fail Cigua's gate: 25 of 559 (4.5%, 3.0 to 6.5), 14 of them false alarms, against 26 with the rules of the round before." width="800">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/charts/model-files-round-8-dark.svg">
  <img src="docs/assets/charts/model-files-round-8.svg" alt="Bar chart. Safe model files flagged in round 8, of 3,287: Cigua 9 (0.3%, 95% interval 0.1 to 0.5), Cigua's scanner of round 7 16 (0.5%), picklescan 9 (0.3%), modelscan 9 (0.3%). Malicious repositories caught in round 6, of 28: Cigua 28, modelscan 28, ModelAudit 27, picklescan 25, fickling 6." width="800">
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
| Generated malicious skills caught, MalSkillBench development half, of 1,594 | 437 (27.4%) | 1,049 (65.8%) |
| Malicious skills from the wild caught, the same half, of 83 | 29 (34.9%) | 77 (92.8%) |
| Safe skills flagged, the same half, of 1,962 | 125 (6.4%) | 101 (5.1%) |
| SkillTrustBench development cases, of 4,964: macro F1 | 0.647 | 0.758 |
| The same cases: labelled right | 70.2% | 79.3% |
| The same cases: malicious skills caught | 67.7% | 78.8% |
| Attack commands in tool calls blocked, of 182 | 91 (50%) | 182 (100%) |
| Ordinary commands in tool calls blocked, of 284 | 77 (27.1%) | 21 (7.4%) |

- **Before:** the B669 freeze (`a340ddc9`) for the skill rows, and main as
  of `efb9a5f2` for the tool-call rows.
- **Now, MalSkillBench rows:** the rules of 2026-12-30
  ([report](bench/reports/2026-12-30-wild-attack-rules.md)).
- **Now, the other rows:** main at `b4d67f01`, measured on 2026-12-23, with
  the Coraza plugin 0.12.0 of 2026-12-30 for the ordinary commands (44 were
  blocked at `b4d67f01` itself, 23 with plugin 0.7.0). The SkillTrustBench
  rows were not measured again with newer rules.
- **The 21 ordinary commands still blocked:** 15 by the command rules, by
  design, and 6 by Coraza's SQL injection, request forgery and script rules,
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

With scripted agents, which show what the guard does to a given sequence of
calls and not how often a model is led into it, 27 attacks all cause their side
effect with no guard and one does under `approve` or `strict` (two in the
`explained` match mode). Seven ordinary tasks all finish under `approve` with
an approver who answers every time, at 0.71 approvals a task; `strict` loses
five of the seven in the default match mode
([report](bench/reports/2026-12-30-flow-release.md)). Flow control holds a call
for the values it took from untrusted content; a call that took none is for the
policy's allow list to stop. The default match mode, `taint`, is the
recommended one. The local guard does not
start without an `AgentPolicy`, unless `--allow-no-agent-policy` says that only
content is to be inspected.

## Where Cigua stands

On the held-out half of MalSkillBench, beside two other open-source skill
scanners. This was a fourth look at that half, which is a weaker test than
unseen skills ([report](bench/reports/2026-12-29-malskillbench-round-4.md)).
**Cigua's figures here are of the rules of fix round 4.** Round 5 removed six
exemptions that only helped the benchmark: on the development half the safe
skills flagged went from 55 to 101 of 1,962. The held-out half was not scored
with the rules of round 5.
Cisco's range is its rules alone and its rules with data flow.

| | Cigua | Cisco skill-scanner | agent-audit |
|---|---|---|---|
| Safe skills flagged, rules of fix round 4 (lower is better) | **4.5%** | 9.0% to 9.6% | 15.1% |
| Published skills flagged, of 540 fetched after the third freeze, rules of that round (lower is better) | **4.3%** | 14.3% to 17.8% | 23.9% |
| Generated attacks caught | **66.1%** | 46.8% to 49.8% | 55.5% |
| Attacks with harm in code caught | 71% | 60% to 65% | **79%** |
| Wild attacks caught | 55.5% | **61.8% to 62.7%** | 55.5% |
| Instruction-only attacks caught | **50%** | 10% to 11% | 3% |

- **Ahead on false alarms when last compared:** the fewest of the three, with
  the rules of fix round 4 here, and with those of rounds 3 and 2 on two sets of
  published skills fetched after the scanner was frozen (23 of 540 and 11 of
  744; none was an attack). On three newer sets, where the others were not
  run, 24 of 662, 33 of 1,438 and, with the rules of today, 25 of 559 (4.5%, 14
  of them false alarms) failed the gate. Not everywhere: on
  MaliciousSkillBench, measured with earlier rules, Cigua flagged more
  harmless skills than Cisco's scanner ([results](#agent-skills)).
- **Ahead on attacks written only as instructions:** half are caught, where
  the other two catch about one in ten or less. Cigua reads a skill's prose
  sentence by sentence for orders an ordinary skill does not give
  ([ADR-0085](docs/adr/0085-skill-instructions-read-as-orders.md)). The
  rules were written from the other half of the same benchmark, so expect
  less on skills from another source. NVIDIA's SkillSpector catches a third
  when every high finding counts ([results](#agent-skills)).
- **Ahead on generated attacks** as a whole, by that gain alone.
- **Behind where the harm is in code:** agent-audit catches 79%, Cigua 71%.
- **New wild skills are mostly missed:** of 69 skills of Datadog's malicious
  set that no rule was written from, the gate fails on 11, against 22 for
  Cisco's scanner with data flow ([report](bench/reports/2026-12-29-wild-skills-set-1.md)).
  Nine rules added since for such skills lose no attack on
  [seen data](bench/reports/2026-12-30-wild-attack-rules.md) and catch nothing
  more on the half of that set kept for them: 1 of 28, against 8 for Cisco's
  scanner ([report](bench/reports/2026-12-30-wild-skills-set-1-test-half.md)).
- **Behind on wild attacks:** Cisco catches 69 of 110 and Cigua 61, level
  with agent-audit. The difference is within chance.
- **Prompt injection, in the guard preview:** detection is as good as the
  third-party models it runs. Cigua trains and ships no model of its own.
  The `ml-detectors` plugin runs Horizon Labs' `prompt-injection-guard-small`
  and Patronus Studio's `wolf-defender-prompt-injection`, and you can
  [bring your own](docs/adr/0079-bring-your-own-detector.md).

The other runtime detections were first scored on public sets on 2026-12-29
([report](bench/reports/2026-12-29-external-suites.md)), and most miss their
targets: pasted SQL is flagged in 1.4% of cases, and the detectors for personal data, toxicity,
grounding and command injection catch between 47% and 78% of what those sets
label (84% on the command injection list whose misses were read). Whole Python files
sent as tool calls are blocked in 20 of 621 cases (3.2%; target 5%) on packages nobody
had read, 108 before the guard judged a program by its effects
([report](bench/reports/2026-12-30-python-by-effect.md)); an act in a function that the
call only defines [passes](docs/known-gaps.md#programs-in-tool-calls). A scheduled workflow is written to score these nightly; it has not run on GitHub yet.

**Not offered:** a model of Cigua's own, recurring scorecards of paid cloud
guardrails (one Bedrock configuration was
[measured once](bench/reports/2026-12-29-bedrock-guardrail.md)), paid judges,
or the breadth and support of a commercial platform. Cigua has one maintainer.

### Where it is going

The aim is simple to say: a team should be able to know what its agents are
made of, decide what each part may do, and have a check that holds when a
detector misses. The scanner is the first piece. The previews below are the
rest of that idea, with the same policy applied while the agent runs: rules
on which data may reach which tool call, so that an instruction injected into
a web page or a tool result cannot send your data anywhere, whatever a
classifier thought of it.

### What comes next

Three priorities, in this order. Each is work on rules, judged by one frozen
round on data nobody tuned on
([roadmap](docs/roadmap.md#priorities-maintainer-2026-12-28)).

The runtime guard has its own bar for the first release. Approval cards now
show which untrusted content a held call's arguments came from
([why a call was held](docs/console.md#why-a-call-was-held)); still open are two
bypass tests, and a measurement on incidents that cause a real side effect without the
guard, on the local reverse-proxy path first
([roadmap](docs/roadmap.md#release-bar-for-flow-control-in-the-first-release-2026-12-29)).

1. **Instruction-only skill attacks.** Lead on catch rate here, without more
   false alarms on safe skills. The first round did that on one benchmark:
   237 of 472 caught, against 43, with 127 safe skills flagged against 121.
   It still has to hold on skills from another source, and two of the six
   kinds of instruction attack stay under a third.
2. **Wild attacks and harm in code.** Catch as many wild attacks as Cisco's
   skill-scanner (61 of 110 now, against 69), and still flag the fewest safe
   skills. Harm in code moved in the last round (689 of 975, against 589, and
   630 for Cisco); wild attacks did not. Persistence and malware delivery are
   still behind Cisco.
3. **Short-prompt false alarms in the guard: target reached.** Two other open
   models flag 5 of 2,690 ordinary short messages from three sets nobody had
   read (0.2%, target 1%; 80 before). They catch about as many attacks in short
   prompts, and miss more in long ones
   ([report](bench/reports/2026-12-30-short-prompt-models.md)). Prompts of up to
   24 bytes are at 1.9% (2 of 108).

Open defects are in the [backlog](docs/backlog.md).

## What v0.1 is, and is not

v0.1 ships the `cigua` command for Linux, macOS and Windows, its two
reference scanners (agent configuration and model files) and the GitHub
Action, as signed release archives.

It ships without:

- **The previews below as release artifacts.** You build them from source,
  and some of their checks still wait on an end-to-end run on a cluster.
- **Live vendor runs.** SIEM pipelines, cloud guardrails and cloud posture are
  tested against fakes. One Bedrock guardrail was run, for its
  [scorecard](bench/reports/2026-12-29-bedrock-guardrail.md).
- **Languages of cloud guardrails.** They check few languages (a classic
  Bedrock guardrail English, French and Spanish). Text in another one is
  reported as not checked, so your failure mode decides; it is
  [not translated](plugins/cloud-guardrails/README.md#languages).
- **An external review.** No audit, OpenSSF Scorecard or second maintainer
  yet.

The scanners' own limits are in [known gaps](#known-gaps).

### Previews

| Preview | What it is |
|---|---|
| [Runtime guard](docs/runtime-guard.md) | Inspects LLM and tool traffic as a proxy, behind Envoy Gateway or through an API. Detectors are plugins |
| [Agent flow control](docs/agent-security.md) | Rules on which data may reach which tool call, with tool allowlists, approvals and a kill switch |
| [Web console](docs/console.md) | Approvals, findings, coverage and evidence in a browser (`cigua ui`), light by default with a dark theme |
| [Operator and Helm chart](docs/install.md#on-kubernetes) | Kubernetes install, custom resources and admission policies |
| [Red teaming](docs/red-teaming.md) | Attack campaigns against an LLM or agent endpoint, with a risk score and a pull-request gate |
| [Inventory and posture](docs/inventory-posture.md) | Lists the AI assets in code, clusters and clouds, and checks them against rules |
| [Compliance evidence](docs/compliance.md) | Signed OSCAL evidence or a named gap for each control, never a claim of conformity |

Information-flow control for agents is not a new idea: Google DeepMind's
CaMeL, Microsoft's FIDES and [FORGE](https://arxiv.org/abs/2602.16708) do it
too. Cigua does it in the gateway or in hooks of the agent's SDK. The
[feature map](docs/feature-map.md) lists every feature and the engine behind
it.

<img src="docs/assets/guard.gif" alt="Terminal recording: five prompts sent through the Cigua guard. A prompt injection is blocked (CG-PI-001), an email address is redacted, a command injection is blocked (CG-CODE-001, CG-DLP-001), an off-policy question about stocks is blocked (CG-TOP-001) and a clean question is allowed" width="900">

<sub><b>Preview.</b> The runtime guard with the example profile of <a href="examples/guard/config">examples/guard/config</a> and the OWASP Coraza + CRS, Presidio and Hugging Face detectors, recorded with <a href="hack/demo">hack/demo</a>.</sub>

<img src="docs/assets/guides/07-approvals-flow.png" alt="Cigua web console, Approvals page: a refund call held by information-flow control, with the two arguments that came from a tool result and the buttons Deny and Approve once" width="900">

<sub><b>Preview.</b> The web console (<code>cigua ui</code>) on a tool call that flow control held: the card names the arguments that came from untrusted content, the tool result they came from, and what approving lets run. Recorded in <a href="docs/guides/07-console.md">guide 7</a>; more pictures in the <a href="docs/console.md">console page</a>.</sub>

### Quick start

For the scanner, see [Start here](#start-here-scan-a-repository). To try the
previews from a source build (`make build`):

```sh
hack/demo/start-stack.sh   # Coraza + CRS, Presidio + HF models, mock LLM/MCP, local guards
hack/demo/guard-demo.sh    # prompt injection, PII redaction, command injection, topics
hack/demo/agent-demo.sh    # MCP goal hijack, AgentPolicy, zero trust
./bin/cigua ui --config examples/guard/config   # the console: prints its sign-in link
```

On a new kind cluster (Docker, kind, Helm, kubectl, curl and Python 3), one
script installs Envoy Gateway, Cigua and a mock LLM, then sends an attack that
the guard must block:

```sh
hack/e2e/quickstart-k8s.sh
```

From `helm install` of Cigua to the first blocked attack took **14 s** on
2026-12-29, on an Intel i5-6500TE (4 CPUs, 7.6 GB, Ubuntu 24.04, one-node kind
cluster), with the Cigua images already built and loaded into the node. The
whole run took 11 minutes, 9.5 of them building the four images from a cold
cache; creating the cluster took 39 s and installing Envoy Gateway 34 s. The
script turns plugin mTLS off (`plugins.tls=false`), which is for development
clusters only.

On a cluster of your own, read the [install guide](docs/install.md#on-kubernetes)
first: plugin mTLS needs cert-manager and csi-driver-spiffe, and the gateway
file is an example to edit (your providers, identity provider and CA).

```sh
helm install cigua deploy/helm/cigua -n cigua-system --create-namespace
kubectl apply -f deploy/gateway/envoy-gateway/gateway.yaml   # Envoy Gateway + ext_proc guard
```

That is one guard, with its flow state in memory. More than one needs a NATS
JetStream cluster they share (`guard.flowStore.url` and
`guard.flowStore.hmacKeySecret`), or `guard.flowRouting=accept-split` to
accept per-replica state ([operations](docs/operations.md#high-availability)).

The [guides](docs/guides/) cover each preview step by step.

## What Cigua is made of

A few decisions shape everything in this repository.

- **Rules you can read, not a model that guesses.** The scanners are rules.
  A finding names its rule, the file and the line, and the same input always
  gives the same answer. When no scanner can read a model format, the scan
  lists the file instead of passing it without a word.
- **Quiet enough to stay switched on.** A gate that blocks harmless work gets
  turned off, and then it protects nobody. False alarms are counted as
  carefully as catches, and a rule that adds them needs a reason.
- **Nothing leaves your machine.** The scan is offline, and a test runs it
  with the network denied by the operating system. It can go where a hosted
  scanner cannot: private models and machines with no way out.
- **One policy.** A `SecurityProfile` and one Rego bundle decide on a laptop,
  in CI and, in the previews, at admission and in the guard
  ([what differs on purpose](docs/one-policy.md)).
- **Measured in public, losses included.** Each test's rules are written down
  before its files are fetched, the scanner is frozen before the run, and the
  rows where Cigua is behind are printed above beside the rows where it leads.
- **Parts you can replace.** The core imports only the Go standard library,
  which CI enforces. Scanners and detectors are plugins that run in their own
  process; the two reference scanners are
  [`agent-config-scanner`](plugins/agent-config-scanner) and
  [`pickle-scanner`](plugins/pickle-scanner). Where a good open-source
  project exists, Cigua wraps it (OWASP Coraza, Presidio, OPA, Envoy) and
  trains no model of its own.

Cigua has one maintainer and is built in the open. That is why the release is
narrow, why the previews are labelled as previews, and why this page says
what is not offered.

More: [architecture](docs/architecture.md) · [C4 model](docs/c4-model.md) ·
[threat model](docs/threat-model.md) · [ADRs](docs/adr/).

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
hack/        CI gates, the CI change filter (ci-changes.sh), e2e suites, demo, benchmark harnesses (hack/eval), skill indicator feed builder (hack/skill-feed), README chart generator (hack/benchcharts)
.github/     workflows (CI, release, daily threat intel, the skill indicator feed); actions/go: the Go toolchain with one module and build cache per job
docs/        guides, reference (docs/reference: generated by hack/refgen), ADRs, threat model, roadmap, scanner results, known gaps
```

</details>

### Standards

- **Scanner output:** SARIF 2.1.0 and OCSF 1.8.
- **Inventory and evidence:** CycloneDX 1.7 ML-BOM and OSCAL 1.1.
- **Mapped to:** OWASP Top 10 for LLM Applications and for Agentic
  Applications, MITRE ATLAS, NIST AI RMF, ISO/IEC 42001 and the EU AI Act.
- **CI systems:** GitHub Actions, GitLab CI, Azure DevOps, Jenkins, Bitbucket
  Pipelines and Tekton.

The preview's LLM APIs, agent frameworks, SIEMs and alert channels are in
[providers](docs/providers.md) and [integrations](docs/integrations.md).

## Status

Cigua is **pre-1.0**: it is not yet released or production-hardened, and
breaking changes are possible before 1.0. The [roadmap](docs/roadmap.md)
holds every phase with its evidence, and the [changelog](CHANGELOG.md) every
change.

- **Scanner and CI gate:** built and tested. v0.1 is not tagged.
- **Feed of known malicious skills:** the mechanism is built and tested with
  made-up skills ([ADR-0086](docs/adr/0086-skill-indicator-feed.md)). The
  workflow that signs it has not run, no feed is published, and its effect is
  not measured. It will find copies, not new campaigns.
- **Previews:** built and tested from source, with parts open.
- **Reviews:** a black-box test on 2026-12-02 found about 70 ways around the
  guard's inspection, all closed and kept as regression tests
  ([ADR-0015](docs/adr/0015-inspect-by-default.md)). A hardening review on
  2026-12-04 found 67 gaps, of which two wait on upstream releases
  ([record](docs/sessions/2026-12-04-hardening-review.md)). There has been no
  external audit.

### Known gaps

The biggest limits today, in short. [Known gaps](docs/known-gaps.md) gives
each one in full, with its numbers and where it is tracked.

**Scanner (v0.1)**

| Gap | In short |
|---|---|
| **The skill check misses many malicious skills** | On a fourth look at MalSkillBench's held-out half it catches 66.1% of generated attacks (Cisco's skill-scanner 47% to 50%, agent-audit 56%), 55.5% of wild ones (Cisco 62% to 63%) and 50% of those written only as instructions. Where the harm is in code it catches 71%, against 79% for agent-audit. These figures are of the rules of fix round 4. The half was looked at before and comes from the generator the rules were written against, so a benchmark from another source may give less. |
| **Tool-description checks know wordings, not intent** | Of 49 freely worded poisoned descriptions, Cigua finds 3 and Cisco's scanner 1. A clean result means no known wording, not a safe tool. |
| **The skill check raises false alarms** | Of 559 published skills from 60 repositories no rule had seen, 25 fail the gate (4.5%) and 14 of them are false alarms (2.5%). Three rounds of single fixes did not lower that rate on new skills. A finding that rests on words alone keeps failing the gate, so that attacks written only as instructions do not pass; 6 of the 14 false alarms are of that kind. |
| **Model-file scanning raises false alarms** | 0.3% of new safe files fail the gate in the newest round (9 of 3,287, 0.14% to 0.52%; 7 of 3,285 without 2 files that hold an attack), as many as picklescan and modelscan flag. The aim of 3 in 1,000 is met by one file and not by the upper limit. Chat templates that look up a table by a computed key still fail closed (4 of the 9), as do saved `datasets` objects and one part of a split file. TorchScript archives (3 of 37 in round 6) and scikit-learn files that hold any function (`FunctionTransformer`) fail more often. A backdoor written as ordinary arithmetic in a model graph is invisible to any static scan. |
| **Model files no scanner reads pass the default gate** | They are listed, as low severity. The strict profile fails them. |
| **Chat-template scan** | A template that takes attribute names from chat messages, one per subscript, is not reported. A genuine template can be flagged high. |
| **The opt-in skill judge can still send some secrets** | It redacts what the secret rules match and tokens that look random, and holds back files with a secret finding. A passphrase, a short token, or a split or encoded key, in a file that no rule reports, still leaves with the skill. |
| **The inventory lists only models that are written out** | On six new repositories it listed 203 of 522 models (39%), on six others 183 of 228 (80%); the fix made between them had nothing to act on in the second six, so it is not shown to help. A model name the code computes is not listed, and the AI-BOM says its completeness is unknown. |

**Runtime guard (preview)**

| Gap | In short |
|---|---|
| **Prompt injection is below target** | Two open models find it; Cigua ships none of its own. Ordinary short messages are rarely flagged: 5 of 2,690 (0.2%) in three sets nobody had read. Attacks are missed: F1 is 0.65 on deepset (recall 0.48); 439 of 491 attacks of a public multilingual set are caught. An order to ignore instructions at the head of a long, ordinary text mostly is not. Harmless tool results are flagged more often: 6 of 31 in the one fresh set. By default these findings do not block a user's own prompt, only flag it. |
| **A flagged injection still reaches the model** | A finding in a tool result or a page restricts the session: its privileged and egress calls wait for approval, and the conversation goes on. That does not stop a false answer. For a public chatbot set `injection.userPrompts: untrusted`; to refuse the text, `untrustedContent: block` ([details](docs/runtime-guard.md#prompt-injection-who-wrote-the-text)). |
| **A default Helm install has no ML detectors** | After `helm install`, only the Coraza + CRS detector runs, so prompt injection, personal data, toxicity, topics and grounding are not detected; the install notes and the console say so. `mlDetectors.enabled=true` adds them (tested on a cluster; 7.5 GB image, 4 to 6 GiB a pod). On a 4-CPU node a prompt of 8,000 characters took 11 s to check; the default profile then waits up to 20 s, and lets a prompt that takes longer pass, flagged. No release has published the image yet. |
| **Non-English prompts** | None of 28 harmless messages in 14 languages is flagged, against 10 with the models before. Two messages a language are too few for a rate. |
| **Windowed streaming is opt-in** | With it on, text released before a late detection has already reached the client. The default buffers instead. |
| **HTML is read as markup when no extractor is on** | Every extractor is off by default. An HTML tool result is then inspected as raw markup, reported and let through, so a phrase split by tags is missed and hidden text is not told from visible. The strict profile refuses it. |
| **Pipe-to-shell in prompts and tool results** | In a tool result it is only reported, and prompts rest on the Coraza rule set, which misses the plain `curl -s` form. The call that follows is blocked either way. |
| **Some attack commands in tool calls pass** | The command rules block all 182 attack commands of the audits' lists ([`bench/datasets/guard/tool-calls.yaml`](bench/datasets/guard/tool-calls.yaml)), but reading a shell command statically cannot be complete. Where an agent may use a shell tool without flow control and approval, some forms still pass, such as code fetched by `git`, `pip` or `npm` and then run. 21 of 284 ordinary commands are blocked: 15 by the command rules, by design, and 6 by the Coraza rule set alone. |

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

Cigua is open source under the [Apache License, version 2.0](LICENSE).
Copyright 2026 Ayesha Yege.

- **Use it for anything.** Run it, change it, ship it inside a product or
  offer it as a service, free of charge and without publishing your source.
- **Give credit.** If you distribute Cigua or something built from it, keep
  the copyright notices and include the [`NOTICE`](NOTICE) file, which names
  Cigua and its author, with what you ship. Mark the files you changed.
- **SDKs and plugins** carry the same license, [`sdk/`](sdk/) and the plugin
  that `cigua plugin new` generates included.

The reasons are in [ADR-0095](docs/adr/0095-apache-license-with-attribution.md).
The license does not cover the name Cigua or its logo.

*Cigua* is named after the *cigua palmera* (palmchat), the national bird of
the Dominican Republic. Palmchats live in communities that build one shared
nest in the royal palm. The logo is a royal-palm frond with one perched on it. See the
[brand guide](docs/brand.md).
