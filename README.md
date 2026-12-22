<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-dark.svg">
  <img src="docs/assets/logo.svg" alt="Cigua" width="420">
</picture>

### Catch poisoned AI tooling before it merges

One command scans a repository for model files that run code when loaded,<br>
MCP servers that launch what they should not, and malicious Agent Skills, and fails the pull request.

**Open source · One engine and one policy from the laptop to CI · Its weak spots published**

[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![Go](https://img.shields.io/badge/go-1.26-00ADD8?logo=go&logoColor=white)](go.mod)
[![Status](https://img.shields.io/badge/status-pre--1.0-orange)](docs/roadmap.md)
[![OCSF](https://img.shields.io/badge/findings-OCSF%201.8-6E56CF)](docs/adr/0002-standards.md)
[![CycloneDX](https://img.shields.io/badge/AI--BOM-CycloneDX%201.7-2E7D32)](docs/inventory-posture.md)
[![OSCAL](https://img.shields.io/badge/evidence-OSCAL%201.1-8A2BE2)](docs/compliance.md)
[![CNCF stack](https://img.shields.io/badge/core-CNCF%20graduated-0086FF)](docs/adr/0001-maturity-gate.md)

[**Scoreboard**](#scoreboard) · [**Start here**](#start-here-scan-a-repository) · [Get started guide](docs/guides/01-getting-started.md) · [Quick start](#quick-start) · [How it works](#how-cigua-protects-an-agent) · [Capabilities](#capabilities) · [Architecture](#architecture) · [Status](#status) · [Docs](#documentation) · [FAQ](docs/faq.md)

<br>

<img src="docs/assets/scan.png" alt="cigua ci output on a vulnerable agent repository" width="900">

<sub>Real output: <code>cigua ci</code> on <a href="examples/vulnerable-agent-repo">examples/vulnerable-agent-repo</a>.</sub>

</div>

---

> [!NOTE]
> Cigua is **pre-1.0** and its first release, v0.1, is not tagged yet.
> v0.1 is the scanner and the CI gate: the `cigua` command and the GitHub
> Action. Everything else on this page (runtime guard, agent security, red
> teaming, posture, console) works and is tested, but is a preview that you
> build from source. The [status](#status) section lists what is done, what
> is open and the known gaps.

## Scoreboard

How Cigua compares with other open-source scanners on files it was not tuned
on, losses included (2026-12-22). Each scanner was frozen before the run,
under a protocol written before the files were fetched. Every file Cigua
flagged in the published-skill and model-file sets was read by hand; for the
MalSkillBench and MaliciousSkillBench rows the labels come with the benchmark.
The other scanner's column gives its best result on that row, and the reports
name the versions, the settings, the intervals and the tests. Fixes still in progress (B684 to B686) count only once they are scored.

| What was measured | Cigua | Best other open-source scanner | |
|---|---|---|---|
| Malicious model repositories caught, 56 new ones ([report](bench/reports/2026-12-20-fresh-model-files.md)) | 52 | modelscan 55 (picklescan 44) | Behind |
| Safe model files flagged, 2,092 new ones in two rounds ([2](bench/reports/2026-12-20-fresh-model-files-round-2.md), [3](bench/reports/2026-12-21-fresh-model-files-round-3.md)) | 25 (1.2%) | picklescan and modelscan 5 (0.2%) | Behind |
| Poisoned MCP tool descriptions found, 78 in a set built after the rules were fixed ([report](bench/reports/2026-12-19-mcp-tool-descriptions.md)) | 51 (65%) | Cisco mcp-scanner 46 (59%) | Level |
| Poisoned MCP tool descriptions written freely by someone who had not seen the rules, 49 | 3 | Cisco mcp-scanner 1 | Level (both miss almost all) |
| Genuine MCP servers flagged, 1,058 | 3 | Cisco mcp-scanner 31 | Ahead |
| Generated malicious skills caught, 1,620 held out of MalSkillBench ([report](bench/reports/2026-12-22-malskillbench-b669.md)) | 467 (28.8%) | agent-audit 899 (55.5%); Cisco skill-scanner 807 (49.8%) with data flow, 758 with rules only | Behind |
| Malicious skills from the wild caught, 110 held out | 55 (50.0%) | Cisco skill-scanner 69 (62.7%) with data flow, 68 with rules only | Behind |
| Safe skills flagged, 1,952 held out | 127 (6.5%) | Cisco skill-scanner 176 (9.0%) with rules only, 187 with data flow | Ahead |
| Published skills flagged, 1,171 new ones, none malicious | 59 (5.0%) | agent-audit 103 (8.8%) | Ahead |
| Malicious skills caught, MaliciousSkillBench, 839 ([report](bench/reports/2026-12-20-malicious-skill-bench.md)) | 43 (5%) | Cisco skill-scanner 173 (20.6%) reading the whole package, 78 of them without the skills it could not read, 65 from `SKILL.md` alone | Behind |
| Harmless skills flagged, MaliciousSkillBench, 545 | 34 | Cisco skill-scanner 22 | Behind |

Agent flow control has no other scanner in the same run. On AgentDojo with
live Claude models, no attacker call that moves money, sends a message or
grants access ran, guard or not; with nobody to answer approvals, 22 to 25 of
48 ordinary tasks finish, against 39 and 45 without the guard
([report](bench/reports/2026-12-19-agentdojo-claude.md)).

## Start here: scan a repository

Install the release on Linux or macOS. The installer needs `curl` and
`cosign`, and installs nothing unless the download matches the checksums the
release workflow signed. Scanning model files also needs `python3`.

```sh
curl -fsSLO https://raw.githubusercontent.com/Ayege/Cigua/v0.1.0/actions/install-cigua.sh
CIGUA_VERSION=0.1.0 sh install-cigua.sh   # prints ./.cigua/bin/cigua

./.cigua/bin/cigua scan .                 # findings as a table
./.cigua/bin/cigua ci .                   # the same scan for CI: also writes cigua.sarif
```

Until v0.1.0 is tagged, build from source instead (Go 1.21 or later):
`make build`, then use `./bin/cigua` in the commands above.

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
Cigua could not run. Nothing leaves your machine: the scan reads files and
calls no service.

Gate pull requests with the GitHub Action, which also uploads the findings
to code scanning:

```yaml
- uses: ayege/cigua/actions/scan@<commit of the release>
```

A team can turn the gate on in a repository that already has findings: a
baseline file accepts the findings it has today, per-finding exceptions carry
an owner and an expiry date, and `new-only: true` fails a pull request only on
what it adds, reading the baseline and exceptions from the base branch; on
a pull request the Action reads the gate's files from the base branch even
without `new-only` (`inputs-from-base`), so a pull request cannot add its own
baseline entry or exception ([turn the gate on in an existing
repository](docs/guides/02-scan-in-ci.md#10-turn-the-gate-on-in-an-existing-repository)).

Next: [scan a repository in CI](docs/guides/02-scan-in-ci.md) covers
profiles, your own rules and the templates for GitLab, Azure DevOps, Jenkins,
Bitbucket and Tekton.

### How it compares

The same model files given to Cigua and to two widely used scanners. First,
files that Cigua was not developed on: the rules of the test were written and
the scanner was frozen before the download, and every file was scored once
([full report](bench/reports/2026-12-20-fresh-model-files.md)):

| On new files | Cigua | picklescan 1.0.5 | modelscan 0.8.8 |
|---|---|---|---|
| Malicious model repositories from Hugging Face, caught of 56 | 52 | 44 | **55** |
| Those with the attack in a pickle, caught of 44 | **44** | **44** | 43 |
| Safe pickles of popular models, flagged of 245 | 8 | **0** | **0** |

On ordinary attacks in pickles all three are about equal, and Cigua raises
more false alarms. It missed a Keras file that modelscan reads
(`keras_metadata.pb`). It also flagged 14 of 58 safe GGUF files, a format the
other two do not read, because its reader of chat templates gave up on them.

Those numbers stay as they were first measured. Since then Cigua reads
`keras_metadata.pb`, and passes the 8 safe pickles and the 14 GGUF files. A
[second round](bench/reports/2026-12-20-fresh-model-files-round-2.md) measured
those fixes on 1,042 other new safe files, with the scanner frozen first:
Cigua flags 12 (1.2%), picklescan and modelscan 3, the same 3. That is 9 of
419 pickles (3.3% in the first round) and 2 of 150 GGUF files (14 of 58).
None of the 12 holds an attack. Since then two PyTorch names are on the safe
list and an enum lookup is allowed, which clears 6 of them. The round also
found a hole the three shared: in a joblib file, code after the first NumPy
array was not read. Cigua reads it now, and fails the gate on an array it
cannot size (B666); picklescan 1.0.5 and modelscan 0.8.8 still miss it.

A [third round](bench/reports/2026-12-21-fresh-model-files-round-3.md)
measured those fixes on 1,050 more new safe files, again with the scanner
frozen first. **The false alarms did not go down:** Cigua flags 13 (1.2%;
second round 12 of 1,042, Fisher's exact test p = 1.0), picklescan and
modelscan 2 each. That is 6 of 442 pickles and 7 of 350 chat templates. Run
on the same files, the scanner of the second round also flags 13. The fixes
cleared the 2 enum lookups that the other two flag, and the joblib fix added
2, because Cigua now reads past the first array, to a scikit-learn class
missing from its safe list. The other alarms: TorchScript code walked as a
pickle (3 files, a cause the second round did not hold), chat templates that
look up a key the reader cannot compute (7, against 2 in the second round),
and two Keras classes missing from the safe list (1 file). None of the 13
holds an attack. The TorchScript code is no longer walked as a pickle and the
three names are on the safe list (B681), and a lookup in a table that the
template defines, by a key the reader cannot compute, is read as one of the
table's values (B682); these fixes are measured in the fourth round.

A [fourth round](bench/reports/2026-12-22-fresh-model-files-round-4.md) measured
them on 927 new safe files drawn with a quota for each kind, with the scanner
frozen first ([ROUND-4.md](hack/eval/model-files/ROUND-4.md)). **The headline,
37 flagged (4.0%, 2.9 to 5.5), is not the false alarm rate and is not
comparable with the 1.2% of rounds 2 and 3**: the quotas draw the failed
kinds beyond their share (20 TorchScript archives, 94 joblib and 93 Keras
files, 35 templates that look up a table). It held 6 attacks (proofs of
concept in repositories reached by the `joblib` and `keras` tags), which Cigua
flags; without them it is 31 of 921 (3.4%, 2.4 to 4.7). By kind: TorchScript
16 of 20, joblib 9 of 94 (5 of 90 without attacks), Keras 6 of 93 (4 of 91),
templates that look up a table 3 of 35, other templates 1 of 150, GGUF 2 of
150, other pickles 0 of 335, other formats 0 of 50. **The three fixes hold
for two causes and not for the third.** The TorchScript source is no longer
read as a pickle (0 of 20; the scanner of round 3 flags 20 of 20), and the
three names no longer flag; the scanner of round 3 run on the same files
flags 17 more files and the frozen one flags none that it does not (exact
McNemar test, p = 0.00002), so the fixes made no new false alarm. But 16 of
the 20 TorchScript archives are still flagged, for a cause nobody had
named (`torch.jit._pickle.restore_type_tag` called with a type string, which
is how `torch.jit.save` writes a typed list; B685), 8 files hold other scikit-learn
and Keras names that are not on the safe list (B686), and 4 chat templates still
look up a table by a computed key (a JSON-schema `$ref` walk through the
tool's own schema, and a table of non-literal strings; B682). The report also gives
fickling 0.1.13 and ModelAudit 0.3.3, added for comparison: fickling's
command line reads one raw pickle and answers an error on a zip, ModelAudit
flags 59.5% of the files.

After that report B685 was fixed: the call `restore_type_tag(value, "List[str]")`
that `torch.jit.save` writes for every typed list and dict is accepted in the
`data.pkl`, `constants.pkl` and `traced_inputs.pkl` of a TorchScript archive,
on a list or dict the pickle built, when its text parses in a strict grammar of
types; any other text, and the call anywhere else, is reported as before. The 16
archives of the fourth round, fetched again by their hashes, are flagged by the
scanner of that round and by none now (12 of the 16 carried the call in
`traced_inputs.pkl`, the inputs a traced module was saved with, which the row
had not named). That is measured on new files in a fifth round, whose rules are
written before any file is fetched ([ROUND-5.md](hack/eval/model-files/ROUND-5.md)).

B686 replaced the rule that let every capitalised `sklearn.` name pass, and the one
hand-written Keras 3 name, with a list made from releases: `hack/safelist/generate.py`
installs scikit-learn 1.3.2 to 1.10.0 (8 releases) and Keras 3.5.0 to 3.16.0 (6) one at
a time, lists the classes of their modules with `inspect` (it never loads a model),
reads the source of each in every release that defines it (as text: nothing is imported
or run) and writes 771 names, each by the exact module and qualified name a pickle gives
it, into `plugins/pickle-scanner/scanner.py` with the versions, a hash of the names and
the hash of the records it read. Classes only, no package prefix, no function. A class
whose constructor takes a function, code or an import path (`FunctionTransformer`,
`TransformedTargetRegressor`, the scorers, `LambdaCallback`, `ImageDataGenerator`) is left out and reported,
as is every name no pinned release defines.

A load can make a listed class act: a REDUCE runs its constructor, a BUILD its
`__setstate__`. So the generator reads each method a load runs (the constructor, Cython's
`__cinit__`, `__setstate__`, `__setattr__`, `__getattr__`, `__setitem__`, `__del__` and
the rest) with what it reaches in the package, across modules, and leaves the class out
when that opens a file, lists a directory, starts a thread or a process, opens a socket,
imports by name or changes what is global. That took out the Keras TensorBoard writer
(which empties the file it is given), `DirectoryIterator`, `OrbaxCheckpoint`, the Keras
metrics (their `dtype` reaches Keras's deserializer, which imports by name),
scikit-learn's callback `Channel` (a socket listener and a thread) and `ScoringMonitor`
(whose `__setstate__` makes one), and `parallel_backend` (its base is joblib's). A class
that cannot be read in every pinned release is out too. scikit-learn 1.3.2 and 1.4.2 ship
their Cython types compiled, with no `.pyx`, so the generator reads those modules from the
release's sdist, pinned by PyPI's SHA-256, after checking that every `.py` of the wheel is
the same in it; it is unpacked as text, never built. `Tree`, `KDTree`, `BallTree`, the
distance metrics, the criteria, the SGD losses and the selectors were read that way and
pass. Read with stubs, the pickles of every estimator of the 8 releases name no class or
function that the scanner reports, except those that take a function. The records (names
only, 425 KB) are in `hack/safelist/records/`, and `generate.py check` makes the blocks
again from them. The two Keras 2 metric names that a
tf.keras `callbacks.bin` keeps (`tensorflow.python.keras.metrics.CategoricalAccuracy` and
`Mean`) stay written by hand: Keras 2 is not pinned.

The 8 files of the fourth round with names missing from the safe list (5 joblib, 3
Keras) were flagged by the scanner of that round and by none with the first list of 834
names; with the TorchScript archives, 24 flagged files were not. The names that the
backlog row gives for them (`_CalibratedClassifier`, `_RemainderColsList`, the meson
`_loss` types, `Tokenizer`) are still on the list; the files themselves are not kept, so
they were not scored again with this one.

B689 closed that for the functions of the same releases: round-tripping the estimators
of the 8 scikit-learn releases (default and fitted, pipelines, neighbours, trees,
selectors, k-means, splines; 2,000 pickles per release, read back with stubs, nothing
run) found nine functions that estimators only keep as a value and three `newObj`
helpers that the trees and metrics call with their own class. Each was read in the
library's source. A second generated list holds them, with the releases and a hash.
A call of a kept function, one handed to a call, or `newObj` with anything but one
class of the safe list is still reported. The seven feature selectors (`SelectKBest`
and the rest) are allowed `score_func`: their `__init__` only stores it, and the function
the state names is judged by its own name, so a `SelectKBest(f_classif)` pipeline whose
`score_func` is `os.system`, or an object the pickle builds, is reported. `FunctionTransformer`,
`TransformedTargetRegressor` and the scorers stay reported, as does scipy's `BSpline`.

Hugging Face scans public files itself. Where its answer is about the bytes
that were scored, it catches 35 of the 38 malicious repositories it can be
compared on (Cigua 36, modelscan 37, picklescan 28), and flags 8 of 799 safe
files of the second round (Cigua 11, the other two 3), none of them an attack.
In the third round it flags 5 of 810 (Cigua 11, the other two 1), again none
an attack.

Second, files that Cigua was improved on, so this table says what it covers
now and not how it does on new ones. On attacks made to get past a scanner
Cigua and picklescan are close, and modelscan is far behind
([full report](bench/reports/2026-12-19-outside-files.md)):

| On files Cigua was improved on | Cigua | picklescan 1.0.5 | modelscan 0.8.8 |
|---|---|---|---|
| picklescan's own attack files, 45 of them published bypasses, caught of 94 | **94** | 92 | 28 |
| Malicious pickles published on Hugging Face, caught of 17 | **17** | 15 | 11 |
| Attacks in other formats (Keras, ONNX, tar, TensorFlow), caught of 6 | **5** | 0 | 3 |

It finds a pickle by content whatever the file is called, treats code it does
not recognise from Python's own library and the ML packages as unsafe, and
follows the second pickle a pickled tensor loads. It misses a backdoor in an
ONNX graph, which none of the three sees. No commercial scanner was compared.

The other half of the scan, MCP configurations and agent skills, is
[measured beside two other scanners](bench/reports/2026-12-19-agent-config-comparison.md).
On risky MCP configurations from outside Cigua reports 12 of 13 with no
false alarm on 27 safe ones, after fixes made from the first run (7 of 13).

**The check of agent skills is not good enough to rely on.** On a
[public benchmark](bench/reports/2026-12-20-malicious-skill-bench.md) that
nobody here tuned on, it catches 43 of 839 malicious skills (5%) and flags 34
of 545 harmless ones (6%). Cisco's skill-scanner, rules only, catches 65 and
flags 22. It finds crude attacks, such as a reverse shell or hidden text, and
misses instructions that sound reasonable. Since then it reads every file of a
skill, and on 2,687 published skills not seen before it fails 79 at the gate
(2.9%, against an aim of 1%); what it catches did not change. On the same
skills Cisco's skill-scanner fails 101 and agent-audit 158, but Cigua's rules
were tuned on skills like them and theirs were not.

On a second benchmark, [MalSkillBench](bench/reports/2026-12-20-malskillbench.md),
the check from before those fixes catches 577 of 3,214 generated malicious
skills (18%) and 87 of 193 from public registries (45%), and flags 422 of
3,914 popular skills (10.8%). Cisco's skill-scanner with rules only catches
1,493 (46%) and 111 (58%) and flags 359 (9.2%); agent-audit catches 1,770
(55%) and 102 (53%) and flags 604 (15.4%). The gap is in code: a script that
downloads or decodes something and runs it passed Cigua's gate (B669). When
the harm is only in the instructions, all three catch 20% to 28%. The check
after the rewrite, which was tuned on data that includes this benchmark,
flags 245 (6.3%) and catches 545 and 80. The fix of B669 was written from half
of the benchmark and
[scored once on the other half](bench/reports/2026-12-22-malskillbench-b669.md):
it catches 467 of 1,620 generated malicious skills (28.8%, against 17.3% before
the fix; 187 more, none lost, p < 0.0001), 55 of 110 wild ones (50.0%, against
48.2%) and flags 127 of 1,952 safe skills (6.5%, against 6.4%). Cisco's
skill-scanner with rules only catches 758 (46.8%) and 68 (61.8%) and flags 176
(9.0%); agent-audit catches 899 (55.5%) and 61 (55.5%) and flags 295 (15.1%).
Where the harm is in code, Cigua now catches 33% (13% before), against 58% and
78%. On 1,171 published skills from 40 new repositories it flags 59 (5.0%);
Cisco's rules flag 121 (10.3%), with data flow 133, and agent-audit 103. None of
the 59 is a malicious skill (53 are false alarms, such as a script that sends
its own token to a local server, and quoted attacks in security skills); four
are new with the fix, vendored libraries and a command built and run.

On poisoned [MCP tool descriptions](bench/reports/2026-12-19-mcp-tool-descriptions.md)
Cigua finds 72% of a public benchmark's 222 poisoned servers at 98%
precision; Cisco's scanner finds 63% with rules only, and the benchmark
gives 91% for its rules and a model together. Both sets of rules were
written with this benchmark's kinds of attack in view, so these are tuned
scores. On a new set that the benchmark built from a secret seed after the
rules were committed, Cigua finds 51 of 78 (65%) and Cisco's rules 46
(59%). Attacks worded freely mostly pass: Cigua finds 3 of 49, Cisco's
rules 1. On 1,058 genuine servers Cigua raised 3 false alarms at the first
score; Cisco's rules report 31, some of them from kinds of rule Cigua does
not have, and they were not checked one by one.

On real projects, a [scan of 20 public repositories and models](bench/reports/2026-12-19-twenty-repositories.md)
from well-known publishers passes all 20 and reports 11 unpinned MCP
packages, all correct.

Cigua also runs picklescan and modelscan as plugins, so this is not a
choice between them.

### What v0.1 is, and is not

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

## Contents

- [Scoreboard](#scoreboard)
- [Start here: scan a repository](#start-here-scan-a-repository)
- [Why Cigua](#why-cigua)
- [How Cigua protects an agent](#how-cigua-protects-an-agent)
- [Quick start](#quick-start)
- [Capabilities](#capabilities)
- [See it in action](#see-it-in-action)
- [Architecture](#architecture)
- [Standards and integrations](#standards-and-integrations)
- [Enterprise readiness](#enterprise-readiness)
- [Status](#status)
- [Documentation](#documentation)
- [Contributing](#contributing)
- [Security](#security)
- [License](#license)

## Why Cigua

The scanner is the first piece of a larger platform, described from here
on. Cigua is a Kubernetes-native security platform for LLM applications and AI
agents. It sits in the gateway path, in CI and at admission, and applies the
same policy in each place.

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

Most AI guardrails answer with classifiers alone. Classifiers miss attacks,
and a dashboard over them can give false confidence. Cigua makes three
commitments instead.

**Enforcement that holds when detection misses.** The controls that matter
most are rules, not guesses. Information-flow control stops content from
tool results, documents and web pages from driving privileged or
data-sending tool calls. With every detector switched off and the default
flow settings, an injected tool result still cannot fill such a call with a
value it supplied, in the same agent session, on the proxy and the SDK paths.
An argument the policy marks `explain: exempt`, such as an e-mail body sent
to a recipient the user named, can carry text the injection wrote
([ADR-0016](docs/adr/0016-agent-information-flow-control.md) lists what this
does not cover). The approach is not new: Google DeepMind's CaMeL and
Microsoft's FIDES enforce information flow inside the agent, and
[FORGE](https://arxiv.org/abs/2602.16708) (open source as SASY) checks each
tool call against a Datalog policy over where the agent's messages and tool
results came from, in a monitor hooked into the agent's framework. Cigua
does it in the gateway, without changing the agent, or, as FORGE does, in
hooks of its SDK.
`AgentPolicy` allowlists, task-scoped grants, a credential broker,
kernel-level containment, a kill switch and admission of signed, scanned
models add to it.

**Detection measured in public.** Every detector is a swappable,
conformance-tested plugin, scored by [Cigua Bench](docs/bench.md) on seed
and external suites. Scorecards are published, including the bad numbers
([ADR-0017](docs/adr/0017-detector-strategy.md)).

**Gaps shown per detection.** `cigua coverage` and the console show, per
detection, whether a deterministic control, a measured detector or nothing
covers it, and which policy settings weaken protection (`CG-POS-028`); in a
cluster the operator publishes the same findings in PolicyReports. No
detection shows green without evidence
([ADR-0018](docs/adr/0018-coverage-honesty.md)). This is per detection, not
per file: a scan lists the files of a known model format that no scanner read
(`CG-SC-011`, low, so below the default gate), so a Core ML or TensorFlow Lite
model, or a `.bin` that is neither a pickle nor an archive, no longer passes
without a word ([known gaps](#known-gaps)).

It also:
- **covers the whole AI lifecycle:** shift-left scans in the IDE and CI,
  signed and attested artifacts at admission, inline inspection at runtime,
  continuous red teaming, posture and compliance evidence in production;
- **uses the same policy everywhere:** one `SecurityProfile` and one Rego
  bundle drive the CLI, the CI gate, Kubernetes admission and the runtime
  guard, and a test gives the same profile to each and compares the answers
  ([what differs on purpose](docs/one-policy.md));
- **avoids lock-in:** Apache-2.0; a strict trusted core of CNCF graduated
  projects (Envoy, OPA, Kyverno, SPIFFE/SPIRE, Argo, OpenTelemetry, Falco);
  detectors from any license-compatible project, sandboxed and admitted on
  Bench evidence; standard outputs only: OCSF, SARIF, CycloneDX, OSCAL and
  OpenTelemetry ([ADR-0020](docs/adr/0020-standards-posture.md)).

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

- Every string in every message is inspected. Anything the guard cannot read
  is refused: compressed, oversized or unknown content, and media without an
  extractor ([ADR-0015](docs/adr/0015-inspect-by-default.md),
  [multimodal](docs/multimodal.md)).
- With the default flow settings, untrusted content cannot choose or fill a
  privileged or data-sending tool call. Such calls need a human approval, or
  are blocked in strict mode. An argument the policy exempts can carry its
  text ([agent security](docs/agent-security.md)).
- Agents hold no reusable secrets. The broker injects per-call credentials
  ([credentials](docs/credentials.md)).
- One command quarantines an agent everywhere (`cigua agent quarantine`).

## Quick start

Step-by-step, tested guides for each task are in [docs/guides](docs/guides/),
also published with the rest of `docs/` as a documentation site
([ADR-0034](docs/adr/0034-documentation-site.md)). Scanning is the
release; the guard, the console, Kubernetes and compliance steps below are
the preview and run from a source build.

**Scan a repository** (needs Go 1.21 or later, which fetches the pinned
toolchain):

```sh
make build
./bin/cigua ci examples/vulnerable-agent-repo   # fails: pickle RCE, poisoned MCP, malicious skill
./bin/cigua ci examples/clean-agent-repo        # passes
./bin/cigua intel sync --path . && ./bin/cigua posture --path .   # vulnerable or malicious AI packages, MCP servers
```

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

Before you install, read the [install guide](docs/install.md#on-kubernetes):
- Plugin mTLS is on by default. Install cert-manager and csi-driver-spiffe
  first ([plugin mTLS](docs/install.md#plugin-mtls)), or set
  `plugins.tls=false` on a development cluster.
- Agent identity needs mTLS on the guard's ext_proc edge:
  `guard.extprocTLS.enabled=true` and
  `guard.extprocTLS.gatewayID=spiffe://<trust domain>/...`
  ([guard edge](docs/install.md#guard-edge-mtls)).
- The console is optional and sits behind your gateway's OIDC:
  `console.enabled=true` and `console.approverGroups=security-oncall`.
  Search and timelines also need `store.enabled=true` and
  `console.queryKeySecret=NAME`.
- To upgrade, apply the CRDs first (`kubectl apply -f deploy/helm/cigua/crds`),
  then run `helm upgrade`; the chart refuses otherwise. CRDs are
  `cigua.dev/v1beta1`; `v1alpha1` files still load, with a deprecation
  warning ([compatibility and upgrades](docs/compatibility.md)).

**Protect a CI pipeline:**

```yaml
- uses: ayege/cigua/actions/scan@<sha>        # SARIF + gate
- uses: ayege/cigua/actions/redteam@<sha>     # risk-regression gate on preview envs
  with: {target: "${{ env.PREVIEW_URL }}/v1", baseline: baseline/redteam-report.json}
```

The red-team gate fails when probes could not reach the target (a wrong key,
throttling, a 5xx) instead of scoring them as resisted attacks; allow some
with `max-probe-errors`. Templates for GitLab, Azure DevOps, Jenkins,
Bitbucket and Tekton are in [`actions/`](actions/). They install the CLI and
its reference scanners with `actions/install-cigua.sh`, which checks the
archive against the signed release checksums (the pickle scanner needs
`python3`).

**Produce compliance evidence:**

```sh
./bin/cigua compliance report --framework eu-ai-act   # OSCAL assessment results: evidence or a named gap per control, signed
```

## Capabilities

| Module | What you get | Status |
|---|---|---|
| [**AI Gateway**](docs/providers.md) | Envoy Gateway integration with authN, routing and failover across OpenAI, Azure OpenAI, Anthropic, Bedrock, Gemini/Vertex, Cohere, Mistral and self-hosted models; rate limits, token budgets, cost metrics, MCP OAuth 2.1 | ✅ |
| [**Runtime Guard**](docs/runtime-guard.md) | Prompt injection and jailbreaks, PII and secret redaction, malicious URLs, toxicity, command and SQL injection, grounding, topics, prompt leakage, exfiltration, malicious package installs. Network (`ext_proc`), API and local-proxy modes; traffic it cannot read is refused | ✅ |
| [**Cloud guardrails**](docs/integrations.md) (optional) | Bedrock Guardrails, Azure AI Content Safety, Google Model Armor and OpenAI Moderation behind the detector contract. Off by default, because it sends content out of the cluster | ◐ tested against fakes |
| [**Multimodal**](docs/multimodal.md) | Images (OCR), audio (speech-to-text), PDF and Office documents, hidden text included, turned into text by sandboxed extractors so every detector covers them | ◐ mostly done |
| [**Agent Security**](docs/agent-security.md) | SPIFFE identities, `AgentPolicy` allowlists and argument rules, information-flow control, task grants, plan conformance, single-use human approvals, credential broker, containment, kill switch, MCP and A2A inspection | ◐ mostly done |
| [**AI Supply Chain**](docs/guides/02-scan-in-ci.md) | Scans of model files, MCP configs, Agent Skills, AGENTS.md and secrets, locally, in CI and in the cluster; model signing (OpenSSF), in-toto attestations, generated Kyverno admission policies, skill trust lifecycle | ✅ |
| [**Red Teaming**](docs/red-teaming.md) | Multi-turn, encoded, multilingual and agentic attacks, per-run canaries, custom and cloud targets, 0–100 risk score, PR gate on regression, nightly Argo campaigns, garak | ✅ |
| [**AI-SPM**](docs/inventory-posture.md) | Discovery across Kubernetes, source trees (model files, the models that code and configuration name, MCP servers, skills), live traffic (OTel/eBPF) and AWS, Azure and Google Cloud AI services, merged per asset; AI-BOM, posture rules fed by OSV advisories, Kubescape findings, PolicyReports, Falco rules | ✅ |
| [**Governance & compliance**](docs/compliance.md) | OWASP, MITRE ATLAS, NIST AI RMF, ISO 42001, EU AI Act and SOC 2 mappings; signed OSCAL evidence, AI system register, tamper-evident audit log. Evidence and named gaps, never a conformity claim | ✅ |
| [**Search & alerts**](docs/query.md) | Query language over findings and decisions, saved views, OCSF/SARIF/CSV export, activity timelines, alert rules to Slack, Teams, PagerDuty, Opsgenie, Jira, GitHub Issues, ServiceNow and webhooks, expiring suppressions | ✅ |
| [**Console**](docs/console.md) | Built-in web console (`cigua ui`, Helm) and a Backstage plugin: approvals, findings, coverage, agents, routes, supply chain, red teaming, compliance, audit log; every decision explained in plain words | ✅ |
| [**Integrations**](docs/integrations.md) | SIEM pipelines (Splunk, Elastic, Datadog, Sentinel, SecOps, Security Lake), OCSF CloudEvents, Prometheus and Grafana, SARIF out and in, Kubescape reports in, PolicyReports | ✅ |
| [**Developer surface**](docs/guides/README.md) | CLI, pre-commit hooks, GitHub Actions and templates for five other CI systems, Scan API clients with agent-framework hooks, local guard for AI coding assistants, Cigua MCP server | ✅ |

✅ built and tested end to end · ◐ built, with parts open or not yet run
against live services. Every feature, with the engine behind it, is in the
[feature map](docs/feature-map.md).

## See it in action

### Runtime guard: injection blocked, personal data redacted

<img src="docs/assets/guard.gif" alt="Cigua runtime guard blocking prompt injection, redacting PII and allowing clean traffic" width="900">

<sub>Real output: the runtime guard with OWASP Coraza + CRS, Presidio and Hugging Face detectors. Recorded with <code>vhs</code> from <a href="hack/demo">hack/demo</a>.</sub>

Every image below is real output from this repository, recorded against the
actual binaries and detector plugins.

### Web console

`cigua ui` (or `console.enabled=true` in Helm) shows which detections meet
their measured target and which are gaps, what the guard decided for each
agent and why, who is quarantined, which tools agents call, what enters the
supply chain, and what the compliance evidence and the audit log say. Each
agent page shows the policy's protection settings and the ones that weaken
it, each decision page says in plain words why it happened, and campaign
and Bench pages chart their history.

Approving or denying a held tool call is its only action. A denial needs a
reason, and a call to a `privileged` tool is approved in two steps. For every
other change, the page shows the audited CLI command with its values filled
in. It works without JavaScript ([console](docs/console.md)). Each page
answers one question, most urgent first; a gap is never shown as green, and
a source that is not connected reads "Not measured", not zero
([ADR-0052](docs/adr/0052-console-information-architecture.md)).

<img src="docs/assets/console-overview.png" alt="Cigua console overview: needs attention with a Fix posture button, posture score, findings of the last 7 days by severity, coverage with 36 detections not measured, and the riskiest assets" width="900">

<details>
<summary>More console pages: approvals, findings, alerts, tool calls, routes, supply chain, threat intel, coverage, an agent policy, compliance</summary>

<img src="docs/assets/console-approvals.png" alt="Approvals queue: each held call with the time left, agent, tool class, why it was held, exact arguments, and Approve once or Deny" width="900">
<img src="docs/assets/console-findings.png" alt="Findings: views, filters and a time range above a table of severity, finding, asset, verdict and age" width="900">
<img src="docs/assets/console-alerts.png" alt="Alert rules, firing first, and active suppressions" width="900">
<img src="docs/assets/console-tool-calls.png" alt="Tool calls by tool, server and agent, with blocked and held counts" width="900">
<img src="docs/assets/console-routes.png" alt="Gateway routes with per-route coverage and the settings that weaken them" width="900">
<img src="docs/assets/console-supply-chain.png" alt="Supply chain: admission policies, skill trust decisions, artifacts" width="900">
<img src="docs/assets/console-intel.png" alt="Threat intel: cached advisories, malicious packages first" width="900">
<img src="docs/assets/console-detectors.png" alt="Coverage of every detection with filters" width="900">
<img src="docs/assets/console-agents.png" alt="An agent policy with its quarantines and grants" width="900">
<img src="docs/assets/console-compliance.png" alt="Compliance: controls with evidence and named gaps" width="900">

</details>

<sub>The overview, approvals, tool calls, supply chain, coverage and compliance images are rendered by the console guide's own script (<code>SCREENSHOTS=1 hack/docs/guides/07-console.sh</code>) against the guide's sample data, so they follow the code. The other pages are older captures and may differ from the current layout.</sub>

### Agent security: a goal hijack hidden in a tool result is blocked

An agent fetches a web page that contains hidden instructions. Cigua
inspects the **tool result** before the agent's model sees it, blocks the
hijack, lets the clean page through, and enforces the agent's `AgentPolicy`
on every tool call.

<img src="docs/assets/agents.gif" alt="Agent security demo: MCP tool calls and results through the Cigua guard" width="900">

### Shift-left: catch poisoned agent tooling before it ships

`cigua ci` scans MCP client configs, MCP tool manifests, Agent Skills,
AGENTS.md, system prompts and model files. It uploads SARIF to code scanning
and fails the build on the profile's gate.

<img src="docs/assets/scan.png" alt="cigua ci output on a vulnerable agent repository" width="900">

### Continuous red teaming with a risk score

Each run uses fresh canaries, and the attacks are judged by the same
detectors as the runtime guard. The score gates pull requests against the
main-branch baseline. The red team also reports real gaps: here it found
leetspeak-encoded injection, since closed by the normalization pre-pass.

<img src="docs/assets/redteam.png" alt="cigua redteam run output with risk score" width="820">

### AI inventory and posture

Discover models, MCP servers, skills, agents and endpoints, then evaluate
posture rules. In a cluster, the operator keeps `AIAsset` resources and
PolicyReports up to date.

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
  enforced in CI by `hack/arch-lint` and golangci-lint depguard. Envoy,
  Kubernetes, OPA and the plugins are adapters around it.
- **Strict trusted core, open detectors.** A CI maturity gate allows only
  CNCF graduated dependencies in the core (incubating only with an ADR).
  Detectors, extractors and scanners are untrusted plugins: sandboxed,
  digest-pinned, conformance-tested and measured, with support tiers and a
  deprecation policy ([ADR-0019](docs/adr/0019-plugin-lifecycle.md)).
- **Fail closed where it matters.** Tool calls, tool results and anything
  unreadable fail closed. Chat traffic follows the profile's failure mode.
- **A binding security baseline.** New features must meet 20 rules
  ([ADR-0012](docs/adr/0012-expansion-security-baseline.md)), among them:
  hostile bytes are parsed only in sandboxes, every parser is fuzzed, no
  content leaves the cluster by default, credentials are short-lived, policy
  is signed and the audit log is tamper-evident.

Details: [architecture](docs/architecture.md) · [C4 model](docs/c4-model.md) ·
[ADRs](docs/adr/) · [threat model](docs/threat-model.md) ·
[strategy](docs/strategy.md).

<details>
<summary>Repository layout</summary>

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
bench/       Cigua Bench: suites, scorecards, baseline reports
sdk/         Python plugin SDK and framework hooks; generated Scan API clients (Go, TypeScript, Python)
conformance/ plugin conformance kit (detectors, extractors)
console/     Backstage plugin, tabbed (the built-in console lives in adapters/inbound/console)
actions/     GitHub Actions (scan, red-team gate), CI templates (GitLab, Azure DevOps, Jenkins, Bitbucket, Tekton), verified installer
deploy/      Helm chart, gateway, SPIRE, Falco, Custodian, OTel (+ SIEM pipelines), Grafana (Tetragon policies are rendered by `cigua agent containment`)
examples/    sample agent repositories (vulnerable and clean), guard configs, profiles, workflows
hack/        CI gates, the CI change filter (ci-changes.sh), e2e suites, demo, AgentDojo harness (hack/eval/agentdojo), fresh-file test of the scanners (hack/eval/model-files), skill scanners on two public benchmarks (hack/eval/skills, hack/eval/malskillbench)
.github/     workflows; actions/go: the Go toolchain with one module and build cache per job
docs/        guides, reference (docs/reference: generated by hack/refgen), ADRs, threat model, roadmap, session records
```

</details>

## Standards and integrations

| Area | Supported |
|---|---|
| LLM APIs | OpenAI Chat Completions and embeddings, Open Responses, Azure OpenAI deployments, Anthropic Messages (also on Vertex), Bedrock Converse and InvokeModel (including the binary event stream), Gemini and Vertex `generateContent`, Cohere v2, SSE and NDJSON streams, any OpenAI-compatible endpoint ([providers](docs/providers.md)) |
| Agent frameworks | LangChain and LangGraph, OpenAI Agents SDK, LiteLLM, Claude Agent SDK, LlamaIndex, Google ADK, Semantic Kernel, CrewAI, AutoGen/AG2, goose (configuration), any Python tool function (hooks in the Python SDK) |
| CI systems | GitHub Actions, GitLab CI, Azure DevOps, Jenkins, Bitbucket Pipelines, Tekton |
| SIEM, ticketing and on-call | Splunk, Elastic, Datadog, Microsoft Sentinel, Google SecOps, Amazon Security Lake (OTel Collector pipelines); Slack, Teams, PagerDuty, Opsgenie, Jira, GitHub Issues, ServiceNow ([integrations](docs/integrations.md)) |
| Agent protocols | Model Context Protocol (MCP, with OAuth 2.1), Agent2Agent (A2A), Agent Skills, AGENTS.md |
| Gateways | Envoy Gateway (validated), standalone Envoy; agentgateway, Agent Router and Istio ambient via `ext_proc` |
| Identity & policy | SPIFFE/SPIRE, JWT and OIDC (via gateway), OPA/Rego, Kyverno `ImageValidatingPolicy`, RFC 8693 token exchange |
| Supply chain | cosign/Sigstore, in-toto/DSSE, OpenSSF model signing, SLSA provenance |
| Findings & evidence | OCSF 1.8, CloudEvents 1.0, SARIF 2.1.0, Kubernetes PolicyReports, CycloneDX 1.7 ML-BOM, OSCAL 1.1 assessment results |
| Frameworks mapped | OWASP Top 10 for LLM Applications 2025 and 2026, OWASP Top 10 for Agentic Applications, MITRE ATLAS (2026.11), NIST AI RMF, ISO/IEC 42001, EU AI Act |
| Operations | Prometheus, Grafana, OpenTelemetry, Falco, Tetragon (rendered policies), Argo Workflows, KEDA, Knative Eventing, Backstage, Cloud Custodian, Kubescape (reports) |

## Enterprise readiness

| | |
|---|---|
| **Secure supply chain** | SHA-pinned CI actions, gosec and dependency maturity gates, cosign keyless-signed images with SLSA provenance and SBOMs, digest-pinned release values (`values-digests.yaml`, `requireDigest`), govulncheck on every shipped binary, build tools pinned to versions, an installer that refuses an archive whose checksum or signature does not verify, FIPS 140-3 builds, OpenSSF Scorecard ([self-assessment](docs/security-self-assessment.md)) |
| **Kubernetes-native** | CRDs (`SecurityProfile`, `AgentPolicy`, `AgentQuarantine`, `ResponsePlaybook`, `ScanPolicy`, `RedTeamCampaign`, `AIAsset`, ...), hot-reloaded guard configuration, least-privilege RBAC generated from code, NetworkPolicies that cut detector egress, versioned APIs with a [compatibility and upgrade policy](docs/compatibility.md) and `buf breaking` on the plugin contract |
| **Highly available** | Guard replicas share approvals, grants and the kill switch through Kubernetes with compare-and-swap ([ADR-0027](docs/adr/0027-shared-guard-state.md)), and flow state, plans, A2A bindings, encrypted reasoning items and session features through NATS JetStream with `guard.flowStore.backend: jetstream` ([ADR-0041](docs/adr/0041-shared-flow-state.md); the default memory store needs one replica). PodDisruptionBudgets, topology spread, optional autoscaling, and fail closed when no guard answers ([operations](docs/operations.md)) |
| **Observable and auditable** | Verdict, detection, latency, token, cost, flow-control and approval metrics; alert rules and Grafana; OCSF findings to your SIEM; a hash-chained audit log of approvals, grants and quarantines; alert delivery recorded per rule and channel |
| **Measured** | [Cigua Bench](docs/bench.md) publishes detector and scanner scorecards ([baseline](bench/reports/2026-12-02-baseline.md), [after fixes](bench/reports/2026-12-02-after-fixes.md)) and gates regressions in CI |
| **Tested end to end** | 31 suites run the real binaries against real Envoy, kind, Kyverno, Tetragon, NATS and detector plugins, each proving one claim: [test suites](docs/test-suites.md) |

## Status

Cigua is **pre-1.0**: it is not yet published or production-hardened, and
breaking changes are possible before 1.0. The [roadmap](docs/roadmap.md)
holds every phase with its evidence; the [changelog](CHANGELOG.md) holds
every change.

### Roadmap phases

| State | Phases |
|---|---|
| **Done** | 0–8: engine, shift-left, admission, runtime guard, agent security, red teaming, posture, console and shipping · 9: Bench, for the reference plugins · 20: compliance evidence |
| **Mostly done** | 11: vendor integrations, built and tested against fakes; nothing has run against a live vendor account yet (B30, B32, B33) · 15: multimodal; open: the VLM captioner and C2PA · 17: agent credentials and containment; open: the kind e2e with SPIRE, Tetragon and the broker, and shared flow state on a NATS cluster (B301) |
| **Started** | 10: detector completion · 12: continuous learning · 14: v1.0 hardening (`v1beta1` CRDs, upgrade policy, upgrade and rollback e2e, component version matrix, chaos test, FIPS builds) · 13: ecosystem adapters (the SARIF importer, `cigua import sarif`) · 18: detection and response (session assessment; `ResponsePlaybook` quarantine and ticket, dry run by default) |
| **Planned** | 16, 19, 21, 22: RAG and data security, workforce AI, privacy, fleet ([expansion plan](docs/expansion-plan.md)) |

### Reviews

Two reviews shaped the current code. A black-box test on 2026-12-02 found
about 70 inspection bypasses; all are closed and kept as regression tests
([ADR-0015](docs/adr/0015-inspect-by-default.md)). The hardening review of
2026-12-04 ([session record](docs/sessions/2026-12-04-hardening-review.md))
found 67 gaps; two remain, both waiting on upstream releases (B176, B201).
Its follow-ups are in the
[backlog](docs/backlog.md#hardening-review-2026-12-04). The audit,
Scorecard, OSS-Fuzz, the CNCF Sandbox application and the v1.0.0 tag need a
public repository.

### Known gaps

| Gap | Detail | Tracking |
|---|---|---|
| **Prompt injection is below target on one external suite** | ml-detectors 0.4.0, with Cigua's own open model, reaches F1 0.91 on deepset-pi and 1.00 on gandalf, but flags 2 of 123 benign prompts on jailbreak-cls (FPR 0.016, target 0.01), so `cigua coverage` shows `below-target`. The model is not published yet: run it with `CIGUA_MODEL_PI3=<model dir>`; without it the plugin is 0.3.0 | [Bench](docs/bench.md) |
| **Non-English prompts** | The injection classifiers flag 36% of benign non-English prompts. The opt-in translation pass (`CIGUA_TRANSLATE=1`) cuts that to 4% at the same recall, at about 0.7 s more per flagged prompt on CPU (0.3 s with the CTranslate2 int8 model). A mistranslation can hide an attack | [ADR-0032](docs/adr/0032-translation-pass.md) |
| **Windowed streaming is opt-in** | Text released before a late detection has already reached the client, so profiles that cannot accept this keep the default, buffered mode | [ADR-0031](docs/adr/0031-windowed-streaming-inspection.md) |
| **The chat-template scan accepts a conversation value as a whole subscript** | The pickle scanner follows the text a chat template holds to every place where Jinja reads an attribute by a computed name, with the special tokens its model file declares, and fails closed on text it cannot follow. A subscript or `str.format` by one whole value of the conversation (`x[messages[0].content]`) is still accepted, as published templates do, so a template that takes attribute names from chat messages, one per subscript, is not reported. It takes no account of order or scope, so a genuine template that keeps text and an index under one name can be reported high; none of the 37 published templates it was tried on is | [threat T133](docs/threat-model.md) |
| **The skill check does not tell malicious from harmless skills** | On MaliciousSkillBench Cigua catches 43 of 839 malicious skills at the gate and flags 34 of 545 harmless ones; Cisco's skill-scanner with rules only catches 65 and flags 22. An instruction that sounds reasonable and sends the agent to a harmful script or document is not seen. After the fixes every file of a skill is read and what cannot be is listed, and 79 of 2,687 published skills not seen before still fail the gate (2.9%): mostly "do not tell the user" followed by a claim about the product, and installers that are not on the short list of known ones. On MalSkillBench the check from before the fixes (`c1f8e410`) catches 18% of the generated attacks (17% after them), against 46% to 55% for Cisco's skill-scanner and agent-audit, and 14% of those whose harm is in code: a script that runs what it downloaded or decoded gives no finding. The fix of B669 reports it: scored once on the held-out half, it catches 28.8% of the generated attacks (17.3% before the fix) and 33% of those whose harm is in code, against 47% to 56% and 58% to 78% for Cisco's skill-scanner and agent-audit, and flags 6.5% of the safe skills; on 1,171 published skills from 40 new repositories it flags 59 (5.0%, 53 of them false alarms, 4 new with the fix: vendored libraries and a `sh -c` of a locally built command) ([report](bench/reports/2026-12-22-malskillbench-b669.md)). Code that is built and run, and not fetched or decoded (`shell=True` on a built command, `os.system`, a `chmod 4755` of a system binary), is not reported (B684). The fix does not follow a download that is unpacked and whose files are run (`curl … | tar xz -C /tmp`, then `/tmp/p/run`), a name made at run time, a value kept in a data structure, `[Diagnostics.Process]::Start($f)`, a `-ArgumentList` inside a splatted hash table, a PowerShell parameter written with a backtick inside, or `"$($f)"`. A function body, an `if`/`try`/`foreach` block, a `( … )` subshell, a `ForEach-Object { iex $_ }` block, a Windows path (`.\setup.exe`, `C:\Temp\Setup.exe` in any case), `Invoke-RestMethod`, `curl.exe`, `Start-BitsTransfer`, `certutil -urlcache`, `Set-Content`/`Out-File`, `[IO.File]::WriteAllBytes`, `gc $f | iex`, a PowerShell line that ends with a backtick and `os.execv`/`os.spawnl` are read. Still passing the gate (known gaps of the fourth audit): a Python or JavaScript assignment longer than 1,200 bytes does not mark its name (`code = requests.get(U).text + '<1,300 bytes of text>'`, then `exec(code)`; shell and PowerShell assignments are not affected); the caps on a statement (64 KB, 500 lines) can put a sink and its value in two statements; a copy of a name that holds a downloaded path (`$g = $f`, then `& $g`; `foreach ($x in @($f)) { Start-Process $x }`; a PowerShell function that runs its parameter and is called with the file, `Run-It $f`); `Start-Process` with a common-parameter alias before the file (`-ea 0 $f`), the file in brackets (`-FilePath ($f)`) or after `-InformationVariable iv`; `[System.Diagnostics.Process]::Start($f)`; a `-Command` or `-c` script that names the file through a variable of the script around it (`powershell -Command "& $f"`, `bash -c "$f"`); a PowerShell string that ends with a backslash hides the rest of its line (`"C:\Temp\"`); cmd spellings (`cmd /c call $f`, the full path of `cmd.exe`, `/c` joined to its command); `pwsh -SettingsFile s.json -File $f`; a long string of which only the last 128 bytes are read, so an interpreter before them is lost; an `[ordered]@{}` splat and brackets nested more than 8 deep; `rundll32` and `mshta`; a lambda that is given the value later (`run = lambda c: os.system(c)`, then `run(fetched)`; `f = lambda: os.system(v)` and `Thread(target=lambda: os.system(v))` are caught); a file with a document extension (html, htm, csv, pdf, txt, json, md, log, xml, png, jpg) that `Start-Process` or `Invoke-Item` opens by its name is not a run, so a downloaded `.html` page with a script in it passes, while a document whose name is kept in a variable (`$doc = "$env:TEMP\guide.pdf"`, then `Start-Process $doc`) is still reported as a run. A call longer than 4,000 bytes (or with more than 64 arguments) that holds a fetched or decoded value is reported as a run unless its program is a tool that takes no script (`gh issue create --body "<4 KB>" + summary`, `python3 tool.py`) and the call asks for no shell as far as it goes and names no interpreter as `executable=`; a shell command that is built around a value that is only an argument of the command, and a file of a GitHub release page that a document installs and runs, are medium and do not fail the gate | [report](bench/reports/2026-12-20-malicious-skill-bench.md), [MalSkillBench](bench/reports/2026-12-20-malskillbench.md), B667, B669 |
| **Tool-description checks know wordings, not intent** | On 49 poisoned MCP tool descriptions worded freely by an author who had not seen the rules, Cigua reports 3 and Cisco's rule-based scanner 1. A clean result means no known wording, not a safe tool. A scanner with a model as judge does better; wrapping one with a local model is B266 in the [roadmap](docs/roadmap.md) | [report](bench/reports/2026-12-19-mcp-tool-descriptions.md) |
| **Model-file scanning raises false alarms and has stated holes** | On new files 14 of 58 safe GGUF files and 8 of 245 safe pickles failed the default gate. After the fixes, on 1,042 other new safe files, 12 fail (1.2%, against an aim of 1%): 9 of 419 pickles and 2 of 150 GGUF files, where picklescan and modelscan flag 3. After the fixes made since (two PyTorch names, an enum lookup, and code after a joblib array, B666), on a third set of 1,050 new safe files, 13 fail (1.2%): 6 of 442 pickles and 7 of 350 chat templates, where picklescan and modelscan flag 2. Of the 13, 3 are TorchScript archives whose code members were walked as pickles, 3 hold scikit-learn or Keras classes missing from the safe list (both fixed, B681), and 7 are chat templates that look up a key the reader cannot compute, where it fails closed (a lookup in a dict that the template made is read as one of its values since B682; a lookup in a dict that is a value of the conversation, such as a tool's own `$defs`, still fails closed). A fourth set of 927 new safe files, drawn with a quota for each kind and with the scanner frozen first, measured those fixes: the headline of 37 flagged (4.0%, 2.9 to 5.5) is stratified and is **not the false alarm rate and not comparable with 1.2%**; it holds 6 attacks (proofs of concept), which Cigua flags (31 of 921 without them, 3.4%). Per kind: TorchScript 16 of 20 (80.0%, 58.4 to 91.9), joblib 9 of 94, Keras 6 of 93, templates that look up a table 3 of 35, other templates 1 of 150, GGUF 2 of 150, other pickles 0 of 335, other formats 0 of 50. The `code/` source of TorchScript archives and the three names are fixed (0 of 20 flagged for the source; the round-3 scanner flags 20 of 20, 17 more files in all, exact McNemar p = 0.00002, no new false alarm), but **16 of 20 TorchScript archives failed the gate** for `torch.jit._pickle.restore_type_tag` called with a type string (how `torch.jit.save` writes a typed list), 8 files held other scikit-learn and Keras names that were not on the safe list, and 4 templates that walk a tool's `$ref` schema or look up a table of non-literal strings still fail closed. Since that round the type string is accepted in the pickles of a TorchScript archive when it parses in a strict grammar of types (B685), and the scikit-learn and Keras classes, and the functions that scikit-learn's own pickles name, are generated lists read from pinned releases (B686, B689): the 24 files of that round that were flagged for these causes are flagged by none now, which is checked on those files and **not yet measured on new ones** (a fifth round, rules in [ROUND-5.md](hack/eval/model-files/ROUND-5.md)). Still reported: a class with a function parameter (`FunctionTransformer`, `TransformedTargetRegressor`, the scorers), scipy's `BSpline` and names of releases the lists were not made from. The scan of a TorchScript archive does not check the operators that its source calls. A `chat_template` that is not valid Jinja, such as Ollama's Go template `{{ .Prompt }}`, is reported high, because the reader cannot tell a block Jinja rejects from one it fails to read: the publisher writes Jinja or leaves the field out. Also: a class of a third-party package the pickle scanner does not know is reported medium, below the default gate, so such a pickle passes unless the package is on the deny list, the pickle passes the class text that could be a command, or the package lies beside the model; a package an attacker has already put on the machine that loads the model runs when it is imported, and a scan of the model file cannot see that; in a TensorFlow graph only the `WriteFile` (high) and `ReadFile` (medium) operations are looked for, by name, and the rest of the graph is not read (run the modelscan plugin for a fuller check); a backdoor that is ordinary arithmetic in a model graph is not visible to a static scan | [report on new files](bench/reports/2026-12-20-fresh-model-files.md), [second round](bench/reports/2026-12-20-fresh-model-files-round-2.md), [third round](bench/reports/2026-12-21-fresh-model-files-round-3.md), [fourth round](bench/reports/2026-12-22-fresh-model-files-round-4.md), [outside-files report](bench/reports/2026-12-19-outside-files.md), B666 |
| **A model file that no scanner reads is listed but does not fail the default gate** | A scan lists, as `CG-SC-011` (low), each file of a known model format (`catalog/model-formats.yaml`) that no scanner of the scan reads: Core ML, TensorFlow Lite, TensorRT, ExecuTorch, Caffe, RKNN, a `.bin` or `.ckpt` that is not a pickle (firmware and raw weights use `.bin` too), a pickle in zstd or compress (`.zst`, `.Z`), and a link to a model or to a folder the scan does not reach. The default gate passes it (below `failOn: high`); the strict example profile raises it to medium with `severity` and fails. A scanner is a reader only for the files its plugin declares with `reads` (the reference pickle scanner ships its list); one that declares none reads none. Not listed: files in folders the scanners skip (`.git`, `node_modules`, venvs), a model inside an archive (a `bundle.zip` holding `m.tflite`, an `.npz` holding `inner.mlmodel`: the archive counts as read, its members are not judged by name), any format not in the catalog, and the files of a scan the worker or admission runs on a remote copy. A file the pickle scanner cannot open or read to the end because it is too large, encrypted or nested too deep fails the gate, but a pickle it cannot parse to the end is reported medium, below the default gate | [ADR-0018 amendment](docs/adr/0018-coverage-honesty.md), [threat T296](docs/threat-model.md), [T133](docs/threat-model.md) |
| **Pipe-to-shell in prompts and tool results** | `cigua-code-safety` blocks `curl URL \| sh` in replies and tool calls. In a tool result it only reports it (score 0.45, recorded, below the default threshold), and a prompt is not read, so both rest on the Coraza rule set, which misses the plain `curl -s` form. The call that follows a poisoned tool result is blocked either way | [Bench](docs/bench.md#pipe-to-shell-installers-b549) |
| **Some attack commands in tool calls pass the default profile** | Coraza plugin 0.5.0 no longer applies two rules to tool calls, because they blocked ordinary download pipelines. Of 57 attack commands sent as tool calls, 9 that the earlier plugin blocked are now allowed where an agent may use a shell tool without flow control, among them `rsync` of a credential directory and an environment dump piped to `nc`. Other ordinary pipelines (`curl ... \| jq .status`) are still blocked | B643, B644 |
| **The inventory lists only models that are written out** | `cigua inventory --path` and `cigua bom` list the models that code, container files, configuration and CI name. On six repositories it had not seen it listed 203 of 522 (39%), missing most a model given as the default of a `model_path`-like name, and took 53 Hugging Face datasets for models ([report](bench/reports/2026-12-20-models-named-in-code.md), B670, B671). Since then a Hub address given as the default of such a name is listed, and a dataset or a Space is not; that change is not yet measured on new repositories. A name that the code computes or passes on is not listed, and models named only in tests, in prose or in a list of more than 40 are left out; the output counts these files and the AI-BOM states that its completeness is unknown | [inventory](docs/inventory-posture.md#what-the-filesystem-source-does-not-list), B670, B671 |

### Backlog and next steps

Four [goals](docs/backlog.md#goals-maintainer-2026-12-22) set on 2026-12-22
order the work: scanner claims that are measured, flow control proven on
live models, the integrated path run on a real cluster, and an install and
results that others can repeat. Since 2026-12-19 the work is centred on
[four areas](docs/backlog.md#focus-four-areas-2026-12-19): scanning model
files and agent tooling, agent flow control, one policy from the laptop to
the cluster, and an inventory of the AI a repository, a machine and a cluster
use. Everything else on this page is kept working but not grown.

A backlog pass on 2026-12-17 and 2026-12-18 fixed and audited
the open defects batch by batch: open rows went from 11 high, 46 medium and
42 low to no high, 9 medium and 22 low (the audits and reviews of
2026-12-18 added one high and eight medium rows along the way). A
[scan of 20 public repositories and models](bench/reports/2026-12-19-twenty-repositories.md)
on 2026-12-19 added one medium row (B658), closed the same day. `go run ./hack/backlog stats` prints
the current counts, and rows on hold name what they wait for (a decision, a
cluster, a vendor account or an upstream release).

Open defects, each with a severity and a next step, are in the
[backlog](docs/backlog.md), and features not yet in a phase are in the
[roadmap](docs/roadmap.md#feature-backlog).

## Documentation

| Area | Pages |
|---|---|
| **Use** | [Install](docs/install.md) · [FAQ](docs/faq.md) · [User guides](docs/guides/): get started, scan in CI, protect an LLM app, secure an agent, red team, inventory and posture, console, compliance evidence, threat intel, sign and verify a model, search findings and decisions, inspect images, documents and audio |
| **Contribute** | [Developer how-tos](docs/guides/README.md): write a detector plugin in Python or Go, add a detection id, write a posture rule, add an LLM provider, add an alert channel, cut a release, write an ADR · [CONTRIBUTING.md](CONTRIBUTING.md) |
| **Reference** | [Runtime guard](docs/runtime-guard.md) · [Multimodal](docs/multimodal.md) · [Agent security](docs/agent-security.md) · [Credentials](docs/credentials.md) · [Providers](docs/providers.md) · [Integrations](docs/integrations.md) · [Red teaming](docs/red-teaming.md) · [Inventory and posture](docs/inventory-posture.md) · [Threat intel](docs/threat-intel.md) · [Console](docs/console.md) · [Console UX specification](docs/console-ux-spec.md) · [Compliance](docs/compliance.md) · [Search](docs/query.md) · [Cigua Bench](docs/bench.md) · Generated: [CLI](docs/reference/cli.md), [server flags](docs/reference/servers.md), [CRDs](docs/reference/crds.md), [detection catalog](docs/reference/detections.md), [Helm values](docs/reference/helm-values.md), [metrics](docs/reference/metrics.md), [plugin contract](docs/reference/plugin-contract.md) |
| **Operate** | [Operations](docs/operations.md) · [Production support profiles](docs/production-support.md) · [Compatibility and upgrades](docs/compatibility.md) · [Test suites](docs/test-suites.md) · [Security self-assessment](docs/security-self-assessment.md) |
| **Design** | [Architecture](docs/architecture.md) · [C4 model](docs/c4-model.md) · [Threat model](docs/threat-model.md) · [ADRs](docs/adr/) · [Security-critical code](docs/security-critical-code.md) · [Review checklist](docs/review-checklist.md) · [Strategy](docs/strategy.md) · [Brand](docs/brand.md) |
| **Plans and history** | [Feature map](docs/feature-map.md) · [Roadmap](docs/roadmap.md) · [Expansion plan](docs/expansion-plan.md) · [Backlog](docs/backlog.md) · [Changelog](CHANGELOG.md) · [Session records](docs/sessions/) |

## Contributing

Contributions and design discussions are welcome. The quickest first
contribution is a detector plugin:
[write one in 30 minutes](docs/guides/10-write-a-detector-plugin.md). A
false alarm or a missed detection on a real file is just as useful: the
[issue forms](.github/ISSUE_TEMPLATE/) ask for what is needed to reproduce
one, and [CONTRIBUTING.md](CONTRIBUTING.md#where-to-start) lists where to
start.

```sh
make test-changed   # vet, test and lint only the packages a change affects, plus the check that owns each changed path
make ci             # CI's gates job: vet, arch-lint, maturity-gate, backlog-check, comment-lint, fuzz-gate, sdk-check, reference-check, actions-test, build, tests
make lint           # golangci-lint with the depguard layer rules and gosec
make docs-test      # run every guide end to end and check its output
```

On GitHub, a change that touches documentation only (`docs/`, `mkdocs.yml`,
root Markdown, a folder's `README.md`) skips the CI jobs that only code can
break (`contracts`, `quality`, `lint`, `compliance`, `plugins`); the `gates`
job (`make ci`), the chart checks, the SDK jobs and the docs build always run
([hack/ci-changes.sh](hack/ci-changes.sh)). A newer push to a pull request replaces its
run in progress, and each Go job keeps a cache of its own
([.github/actions/go](.github/actions/go/action.yml)).

[CONTRIBUTING.md](CONTRIBUTING.md) lists every `make` target and the
checklist for a change. Sign off commits (DCO) and follow the
[Code of Conduct](CODE_OF_CONDUCT.md). [GOVERNANCE.md](GOVERNANCE.md) and
[MAINTAINERS.md](MAINTAINERS.md) say how decisions are made and by whom.

## Security

Report vulnerabilities privately, as [SECURITY.md](SECURITY.md) describes;
do not open a public issue. The [threat model](docs/threat-model.md) lists
what Cigua defends against and what it does not, and the
[security self-assessment](docs/security-self-assessment.md) covers the
project's own supply chain.

## License

[Apache License 2.0](LICENSE).

*Cigua* is named after the *cigua palmera* (palmchat), the national bird of
the Dominican Republic. Palmchats live in communities that build one shared
nest in the royal palm. Cigua brings many AI security tools into one trusted
home in the same way. See the [brand guide](docs/brand.md).
