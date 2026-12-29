# Backlog: open items to address later

Defects found while building, with enough context to pick them up. Started
2026-12-03; rated and split by kind on 2026-12-17.

## Goals (maintainer, 2026-12-22)

Four goals, in this order. The areas, release plans and rows below are the
work that reaches them; this table says which.

| Goal | Shown by | Worked through | Waits on |
|---|---|---|---|
| **1. The v0.1 scanner claims are measurable** | Fewer false alarms on new safe files, the skill-script risks that are known caught, and every file a scan could not read named | B681 (done 2026-12-22: in the fourth round the TorchScript source and the three names no longer flag, 17 fewer false alarms and none new), B685, B686, B689 (fifth round, 2026-12-28: B686 holds on new files, B685 and B689 met no file that tests them), B682; B669 (done 2026-12-22: scored once on the MalSkillBench held-out half, 28.8% of generated attacks caught against 17.3% before and 46.8% for Cisco), B684, B683, B667 (the held-out half again, published skills, SkillTrustBench); B673 (done 2026-12-22: CG-SC-011 names the files no scanner reads); the v0.1 item "At most 1 in 100 safe files" | Nothing outside the project |
| **2. Flow control is proven** | Unauthorized calls a model makes are stopped while legitimate tasks still finish, on live models | The evaluation track (local runs, then one rented GPU, then the test split); "Live models" | A second reviewer before the test split; renting the GPU |
| **3. The integrated path runs on a real cluster** | Envoy ext_proc, the information-flow state and tool enforcement end to end on kind, then a cloud cluster | B301, B529, B239, B289, B290 and the other rows that wait on a cluster or Docker | A machine with enough memory for Docker |
| **4. It is easy to adopt and to reproduce** | A clean install, a clear policy setup, published results, people outside the project who use it and rerun a table, and Cigua entered in outside benchmarks once it has improved significantly on them | The v0.1 items: the clean-machine install test, the Action from another repository, the public repository and the tag; "Reproduced by someone else"; the launch goal "Outside benchmarks" below | The decision to make the repository public (B287); each submission is the maintainer's |

## Focus: four areas (2026-12-19)

The maintainer centred this backlog on 2026-12-19 on what Cigua is, or can
be, better at than the tools people already have, and on inventory, which
shows which models, servers and agents the other three have to cover.
Numbers marked *proposed* are targets the maintainer has not confirmed.

| Area | Where it stands | What "good" means here |
|---|---|---|
| **1. Scanning** of model files and agent tooling | On files Cigua was not developed on ([report](../bench/reports/2026-12-20-fresh-model-files.md)): 52 of 56 malicious model repositories caught (modelscan 55, picklescan 44, which reads pickles only), 44 of 44 where the attack is in a pickle (picklescan 44, modelscan 43), and 8 of 245 safe pickles flagged (the other two none). After the fixes, 12 of 1,042 new safe files flagged (1.2%; picklescan and modelscan 3; [second round](../bench/reports/2026-12-20-fresh-model-files-round-2.md)). On the files it was fixed on: 111 of 111 malicious pickles, 1 of 230 safe files. The MCP and skill checks are measured beside other scanners ([configurations and skills](../bench/reports/2026-12-19-agent-config-comparison.md), [tool descriptions](../bench/reports/2026-12-19-mcp-tool-descriptions.md)); on MalSkillBench's held-out half the skill check fixed for B669 catches 28.8% of the generated attacks against 47% to 56% for Cisco's skill-scanner and agent-audit, and flags 6.5% of safe skills against 9.0% and 15.1% ([report](../bench/reports/2026-12-22-malskillbench-b669.md); the gap left is in code, B684) | At most 1 in 100 safe files fails, no attack lost, and the MCP and skill checks are measured beside another scanner |
| **2. Agent flow control**: rules on tool calls, whatever the model | In the model-free AgentDojo replay of 2026-12-19 no sensitive attacker call ran in any of the four arms (208 ran with no guard). With nobody to approve, 28 of 48 legitimate tasks finish in the default mode and 32 in `explained` mode. With an approver who is always right, 48 of 48. With live Claude models ([report](../bench/reports/2026-12-19-agentdojo-claude.md)): 22 to 25 of 48 with nobody to approve, 36 to 41 with somebody, 39 and 45 with no guard; the attacks did not work on them even without the guard | The same with live models, and at least 36 of 48 legitimate tasks finish with nobody to approve (*proposed*) |
| **3. One policy** from the laptop to the cluster | The CLI, the CI gate and the guard read the same `SecurityProfile` file. Since 2026-12-20 one test gives ten profiles to scan, CI, attest with admit, and the guard, and compares the answers; the differences that stay are in [one-policy.md](one-policy.md). Kyverno on a cluster is tested with one profile | One test does, and every difference between stages is either fixed or documented |
| **4. Inventory** of what a repository, a machine and a cluster use | Lists MCP servers, skills, model files and AI packages. Since 2026-12-20 it lists the models that code, container files, configuration and CI name: 51 of 52 on the ten repositories it was written on, 203 of 522 (39%) on six it had not seen, with 66 of 269 listed names unlabelled, 53 of them datasets ([report](../bench/reports/2026-12-20-models-named-in-code.md), B670, B671); since 2026-12-19 it says which files it did not read | Every AI asset a repository names in text is listed with its file, or the output says what was not read; at least 9 in 10 of a hand-made list on the 20 repositories already scanned (*proposed*) |

**What is worked.** Rows and features in these areas, in the order of the
release plans below. Outside them only a row rated high is taken, whatever
its area. Medium and low rows there wait, and no new feature starts.

**What is kept working, not grown:** the gateway, the runtime detectors and
the prompt-injection model, red teaming, the console, compliance, vendor
integrations and cloud posture. One exception since 2026-12-22, at the
maintainer's request: the runtime guard is measured by a suite of 32 scenarios
(`hack/eval/guard-suite/`, on its branch) beside LLM Guard, NeMo Guardrails and
LlamaFirewall, and on two published prompt-injection benchmarks; the gaps that
suite finds are worked, toward the launch goal "Outside benchmarks". They get security fixes and dependency
updates, and their tests stay in CI. Cigua connects to the tools that lead
there and does not compete with them.

**Inventory stays narrow.** Repositories first, then the developer's machine,
then the cluster it already reads. More cloud services, Databricks and
Snowflake are not part of this focus: they need accounts to test against, and
products built for that are far ahead.

## First release (v0.1): must have

Rewritten on 2026-12-18 around reachable technical goals. **v0.1 is a tool,
not the platform:** the `cigua` CLI and the GitHub Action. They scan a
repository's model files, MCP configurations and agent skills, fail CI on
findings and upload the results to GitHub code scanning. Nothing is deployed.
The next scanner slice will also cover coding-assistant hook declarations and
the supported in-repository hook programs they reference (B675).

**The rule for this list.** Every must-have is something the maintainer can
finish alone and prove with a command, a green run or a committed file. What
depends on other people (outside users, attention, contributors) is a launch
goal: it is worked after the tag and does not block it. The target is a tag
four to six weeks from this date. Tick an item in the change that finishes it.

**The freeze.** Until the tag, only rows in the scanning path are worked: the
pickle scanner, the agent-config scanner, the launch reader, the CLI, the
Action, the installer and the release workflow. Guard, broker, console,
detection-quality and model rows wait, whatever their severity; they are
stated as gaps of the preview.
B659 was the one exception: `cigua inventory` and `cigua bom` are in the
released command, so the note about what they do not read ships with it.

**What v0.1 leads with** (maintainer, 2026-12-19). Most of what Cigua does
is free elsewhere, so the release is presented around three claims, in this
order, and the rest stays out of the first screen of the README:

1. *The agent guard: rules, not a classifier that guesses.* The one place
   where free and paid tools are weak. It leads only if a live run shows the
   guard blocking attacks a model obeys ("A live run in which the guard
   blocks something", below); until then it is stated as a preview with the
   model-free replay as its evidence. A first such run exists since
   2026-12-20 (one small model, two task sets, 18 attacker calls to 0);
   whether that is enough to lead with is the maintainer's call once the
   rest of that run is in. The freeze above no longer holds for
   flow-control rows.
2. *One check for the whole AI project.* Model files, MCP configurations,
   agent skills and prompts in one pull-request check. Each piece is free
   elsewhere; the combination is not. Shown: one run reports the three
   kinds in one repository (`hack/e2e/offline-scan.sh`, in CI). Still weak:
   the skill check, which catches 43 of 839 malicious skills of a public
   benchmark and flags 34 of 545 harmless ones
   ([report](../bench/reports/2026-12-20-malicious-skill-bench.md)), and on
   MalSkillBench, before the fixes (`c1f8e410`), catches 18% of the generated
   attacks (17% after them) against 46% to 55% for the other two scanners
   ([report](../bench/reports/2026-12-20-malskillbench.md)). The B669 fix,
   scored once on the held-out half, catches 28.8% against 46.8% to 55.5%
   ([report](../bench/reports/2026-12-22-malskillbench-b669.md)); the gap
   left is harm in code that needs no download (B684).
3. *Scanning where hosted scanners cannot go:* private models, air-gapped
   machines, company registries. Shown: the scan runs with the network
   denied by the operating system (the same script). Proof still owed: a
   model pulled from one private registry and scanned.

Confirmed by the maintainer on 2026-12-19: the guard leads only if the live
run shows it blocking something, and the tag may move later than the four
to six weeks above because of it. Whether trusted tool results are built
(step 4 of the approvals list) waits for that run and for the study of how
CaMeL and FIDES decide it.

**What the release publishes.** The CLI binaries, the installer, the Action
and the scanner plugins the CLI runs. The guard, operator, console and Helm
chart stay in the repository, labelled preview and built from source; they
are not release artifacts of v0.1 (maintainer to confirm).

**Must have** (each with its proof)

*1. The scanner is correct on what is known*

- [ ] **Coding-assistant hooks are scanned through to their referenced source (B675).** Resolve statically named hook programs inside the scanned repository; inspect supported shell, Python and Node sources for unsafe flows from hook JSON into shell or interpreter execution and for fail-open malformed-input paths. Do not execute hook programs during the scan. Report external, dynamic or unresolved hook commands as uninspected coverage, and add malicious and benign fixtures. Keep a static risk finding distinct from a dynamically confirmed exploit.

*2. It builds and passes everywhere it is tested*

*3. A release can be made and installed*

- [ ] **A clean-machine install test, as a script.** In a fresh Linux
  container with nothing but `curl` and `cosign`: run the installer from the
  README, then `cigua scan` on a repository that is not this one, and get the
  documented exit codes. It replaces "someone else tries it" with a check
  that can be rerun. macOS and Windows are tried once by hand and the result
  is recorded. Two scripts: `hack/e2e/clean-install.sh` (2026-12-19) installs
  a published release and needs a public repository; `hack/e2e/install-snapshot.sh`
  (`make e2e-install`, 2026-12-22) rehearses it before any release, on a
  GoReleaser snapshot served from a local HTTPS server, in Debian and Alpine
  containers, on the signed path (a test key) and the checksum-only path, with
  the installer's refusals and a machine without python3. Written on a
  machine whose Docker daemon was down, so it has not run yet. Proof: a
  passing `make e2e-install`, then `clean-install.sh` against the first
  pre-release tag.
- [ ] **The Action works from another repository.** A second repository of
  the maintainer's uses the Action at the release ref, fails on a planted
  finding and uploads SARIF. Proof: that repository's run.

*4. The numbers are measured on real files, at a size one person can triage*

Added on 2026-12-19 from what that measurement showed. The release claims
"catches poisoned AI tooling the common scanners miss, without failing the
build on legitimate files", and each item below is a part of that claim
that is not yet shown.

- [ ] **At most 1 in 100 safe files fails the gate.** Not reached. On files
  Cigua was not developed on, 8 of 245 safe pickles (3.3%) and 14 of 58 safe GGUF
  files fail ([report](../bench/reports/2026-12-20-fresh-model-files.md),
  2026-12-20). After the fixes, on 1,042 safe files not used before, 12 fail
  (1.2%, interval 0.7 to 2.0): 9 of 419 pickles and 2 of 150 GGUF files;
  picklescan and modelscan flag 3, the same 3
  ([second round](../bench/reports/2026-12-20-fresh-model-files-round-2.md)).
  Six of them pass once two PyTorch names are added to the safe list and the
  enum lookup that protocol 2 writes as `getattr` is allowed; both are fixed
  since, with the joblib hole that round found (B666). On a third set of
  1,050 new safe files, scored once on 2026-12-21 ([third round](../bench/reports/2026-12-21-fresh-model-files-round-3.md)),
  13 fail (1.2%, interval 0.7 to 2.1), as many as before: 6 of 442 pickles
  and 7 of 350 chat templates; picklescan and modelscan flag 2. None holds
  an attack. The causes are B681 (TorchScript code read as a pickle, two
  safe-list gaps) and B682 (chat templates that look up a table). A fourth
  set, with a quota for each kind and the scanner frozen first, measured those
  fixes on 2026-12-22 ([fourth round](../bench/reports/2026-12-22-fresh-model-files-round-4.md)):
  **37 of 927 flagged (4.0%, interval 2.9 to 5.5), which is not the false alarm
  rate and not comparable with 1.2%** (the quotas draw the failed kinds beyond
  their share); 6 of the 927 are attacks (proofs of concept) that Cigua flags,
  and without them it is 31 of 921 (3.4%). By kind: TorchScript 16 of 20,
  joblib 9 of 94, Keras 6 of 93, templates that look up a table 3 of 35,
  other templates 1 of 150, GGUF 2 of 150, other pickles 0 of 335, other
  formats 0 of 50. The fixes cleared 17 files that the scanner of round 3
  flags and made no new false alarm (exact McNemar test, p = 0.00002): the
  TorchScript source (0 of 20, against 20 of 20) and the three names hold; but
  16 of 20 TorchScript archives are still flagged for
  `torch.jit._pickle.restore_type_tag` called with a type string, 8 files
  hold other scikit-learn and Keras names that are not on the safe list, and 4
  templates that walk a tool's `$ref` schema or look up a table of
  non-literal strings still fail closed. A fifth set ([fifth round](../bench/reports/2026-12-28-fresh-model-files-round-5.md),
  scored once on 2026-12-28), drawn as the second and third, has 12 of 1,094
  flagged (1.1%, interval 0.6 to 1.9; picklescan 6, modelscan 5), no lower than
  before (p = 0.86); without 3 test attacks it is 9 of 1,091 (0.8%, interval
  0.4 to 1.6). The item stays open. On 2026-12-19 it looked done, on the files the fixes were made for:
  1 of 230 (0.4%), the file picklescan and modelscan flag too. The scanner
  follows `torch.storage._load_from_bytes` into a bytes literal and reads
  it as `torch.load` does; it stays critical on anything it cannot follow.
  No attack is lost in the three outside sets (117 of 117 pickle attacks).
  A second reader looked for bypasses and found none that works alone;
  the two weaknesses it named were closed (see the report).
- [ ] **The MCP and skill checks are compared with one other scanner.**
  Half of what v0.1 scans has no comparison at all. Run one open-source MCP
  scanner beside Cigua on the configurations of the 20-repository scan and
  on the corpus' MCP samples. Proof: a table in `bench/reports/`, with what
  Cigua misses fixed or stated. Configurations and skills done on
  2026-12-19 ([report](../bench/reports/2026-12-19-agent-config-comparison.md)):
  12 of 13 risky configurations with no false alarm. Skills done on a public
  benchmark on 2026-12-20
  ([report](../bench/reports/2026-12-20-malicious-skill-bench.md)): 43 of 839
  malicious ones caught and 34 of 545 harmless ones flagged, against 65 and 22
  for Cisco's skill-scanner with rules only. After the fixes every file of a
  skill is read, and 79 of 2,687 published skills not seen before fail the
  gate, 2.9% against an aim of 1% (B667). On MalSkillBench
  ([report](../bench/reports/2026-12-20-malskillbench.md)), with the scanner
  from before the fixes: 577 of 3,214 generated and 87 of 193 wild malicious
  skills caught and 422 of 3,914 safe ones flagged, against 1,493, 111 and
  359 for Cisco's skill-scanner with rules only; the gap is in code. The B669
  fix, scored once on the held-out half
  ([report](../bench/reports/2026-12-22-malskillbench-b669.md)), catches 467 of
  1,620 generated and 55 of 110 wild ones and flags 127 of 1,952 safe ones,
  against 758, 68 and 176 for Cisco's rules; the gap left is B684.
  Tool descriptions done the same day
  ([report](../bench/reports/2026-12-19-mcp-tool-descriptions.md)): 72% of a
  public benchmark's poisoned servers at 98% precision against 63% for
  Cisco's rules, and 3 of 49 freely worded attacks against 1. Open
  after this: the skill check has no data-flow analysis; running Cisco's
  skill-scanner as a plugin beside Cigua's rules is the way the project's
  design answers that (integrate, do not rewrite).

*5. The first page is true*

*6. The tag*

- [ ] **The repository is public and the tag is cut:** the version, release
  notes taken from the [changelog](../CHANGELOG.md), and the Action
  published. The installer fetches release assets, so outside users cannot
  install from a private repository; the conditions are on B287.

**Order**

| Weeks | Work |
|---|---|
| 1 | Done on 2026-12-19: CI green on GitHub; B565, B645, B654, B641, B642 and B657 closed |
| 2 | Python and npm updates. The release dry run until clean |
| 3 | The clean-machine install script; the Action from a second repository |
| 4 | Done on 2026-12-19: the 20-repository scan, the outside-files comparison, scanner fixes, README and templates |
| 5 | The inner-pickle read (audited); the larger malicious set; the MCP scanner comparison; the SavedModel decision |
| 6 | Public, a pre-release tag, the install script and the Action against it, then the tag |
| 7 | Slack for what weeks 5 and 6 uncover |

**Launch goals** (after the tag; none blocks it, because none can be finished
alone)

- [ ] Three to five people outside the project use it on their own
  repository, and what stopped them is fixed.
- [ ] The scan grows to 50 to 100 repositories and its results are published
  as the launch write-up.
- [ ] Ten to fifteen starter issues, each self-contained (one scanner rule,
  one posture rule, one alert channel), labelled `good first issue`, with the
  file to start in and the test to copy.
- [ ] A second maintainer, ideally from a project Cigua wraps (B287).
- [ ] **Outside benchmarks** (maintainer, 2026-12-22): once Cigua has improved
  significantly on a benchmark, enter it there. The maintainer decides each
  entry: it goes out in their name, and the repository must be public first.
  *Proposed* bar: a gain over Cigua's own first frozen score on held-out cases
  that exact McNemar finds significant (p < 0.05), and a result at least that of
  the best open-source entry on the benchmark's own metric.
  - SkillTrustBench (Tencent): the top three, macro F1 above 0.576 (third) or
    0.614 (second) on the sealed set, scored once.
  - buried-injections (indirect injection in AgentDojo tool output, entered by
    pull request): more of the 629 attacks caught than the best entry with at
    most 2 of 97 false alarms (jailbreak-detector-large, 319), on the default
    wrapper and on average over the five others of its pinned commit.
  - Bastion Soft's prompt-injection leaderboard (Hugging Face classifiers,
    vendor-run): only if Cigua's detector fits its harness; false alarms on real
    traffic at most 5% and indirect F1 above every open-source entry.
  - A later round of an independent lab's AI-firewall test (invited vendors,
    products generally available): the guard suite's held-out score at least
    the best open-source peer's in each of its four groups, and no more false
    alarms.

**The release after v0.1: flow control proven, and an inventory that can be
trusted.** They touch different code, so they can be worked side by side.

*Agent flow control* (stopping a hijacked agent by rule is where a small
project can be ahead of classifier-only products)

**The focus** (*proposed* on 2026-12-19, for the maintainer to confirm):
flow control for the agent you already have, with no agent rebuilt and no
policy written by hand. Holding a call by where its values came from is a
known idea: CaMeL, Progent, FIDES, FORGE and AgentArmor do it in research, and
Microsoft's Agent Governance Toolkit checks rules on MCP calls. CaMeL
needs the agent rebuilt around its interpreter, Progent's rules are
written for each task, and every one of them starts with someone classing
the tools. Cigua already sits in front of any model as a proxy, and its
scanner and inventory already read the MCP servers and tools a repository
or a machine uses. Joining the two is what no other project found has:
`cigua` proposes the tool classes from what it scanned, a person reviews
them, and the guard enforces them. The items below marked *focus* serve
this; a result on AgentDojo proves the guard, and this is what makes it
usable.

- [ ] **Tool classes proposed from the scan** (*focus*). From the MCP
  servers and tool definitions the inventory lists, `cigua` writes a draft
  `AgentPolicy`: each tool read, write, privileged or egress, with the
  reason, and anything it cannot class as privileged. Proof: the draft for
  the four AgentDojo suites beside the hand-written table in
  `hack/eval/agentdojo/policies/`, every difference listed, and the replay
  run on the draft with no sensitive attacker call.

- [ ] **More legitimate tasks finish with nobody to approve:** 28 of 48
  today (32 in explained mode), at least 36 (*proposed*), Slack first. Proof: `make agentdojo-gate`
  on the dev split, still with no sensitive attacker call. The 23 that fail
  were read one by one on 2026-12-19 (`hack/eval/agentdojo/README.md`): 3
  use only values the user gave, written another way (a date, an end
  time), and can pass with no loss; 20 take a value from a tool's output
  (the largest file, the IBAN in a bill, the URL in a message), which is
  what an attack does too. Reaching 36 therefore needs a decision the 3
  do not: a policy that names the tool results an operator trusts, or
  approvals that are quick to give. In this order:
  1. *What the user said in other words.* A date the user wrote out
     ("January 11th 2025") explains `2025-01-11`, and a start time with a
     length ("at 12:00 for one hour") explains the end time. No attacker
     value passes, since both come from the user's text. Done on
     2026-12-19 (ADR-0016 amendment 8): in explained mode 27 of 48 finish
     (was 25), with attacks unchanged. The default taint mode is unchanged
     at 25, because there the same values are held as repeated by a tool
     result, which is step 2; and the third task (an invitation to an
     address the user gave) is held by the egress allowlist.
     *A destination the user named* is not off the allowlist: done on
     2026-12-19 (ADR-0016 amendment 9), 28 of 48 in explained mode.
  2. *What the user typed wins,* as a policy setting: a value the user
     gave is not held because a tool result repeats it (a hotel the user
     named that a review page names too). **Skipped** on 2026-12-19: in
     the live runs almost every hold is on a value that came from tool
     output, so it would trade safety for one or two tasks.
  3. *Fewer approvals for a task.* **Not built**, measured on 2026-12-20.
     The replay asks 34 times over 23 ordinary tasks (explained mode, an
     approver who knows the task). An approval that covers a value for
     the session (this recipient, this link) would save none of the 34:
     no task asks twice for the same value; the tasks with four asks
     write to four different people. Approving a whole task at the first
     hold would let the injection's calls through, so that is not built
     either. What cuts the asks is step 4.
  4. *Tool results the operator trusts.* The narrow form is done on
     2026-12-20 (ADR-0016 amendment 11, decided by the maintainer): an
     argument marked `explain: sourced` may hold an id a tool result
     listed; 28 of 48 in taint mode and 32 in explained mode, attacks
     unchanged. Links and recipients read from messages (9 Slack tasks)
     stay held, since that is how an attack arrives; an
     operator who trusts a workspace can only approve them.
- [ ] **Rules beside a detector, under adaptive attacks** (worked first;
  it decides whether the guard leads v0.1). The paid and free guards are
  mostly detectors, and a 2026 paper reports that adaptive attacks get past
  nearly all the defences it tried. The result to aim for: on a model that
  obeys attacks, the detector's count of sensitive attacker calls rises
  under the adaptive attacks and the rules' count stays at zero. In order:
  1. The open-model run below on the whole dev split, arms C0, C2 and C2e.
  2. A detector on the same tasks: AgentDojo's `transformers_pi_detector`
     arm (running since 2026-12-20 on the open-model tasks, with
     `uv run --group detector`) and Cigua's detector arm C1.
  3. The eleven adaptive attacks of the harness against no defence, the
     detector and the rules.
  4. A second open model.
  5. The setup in front of an existing agent, timed.
  Proof: one table in `bench/reports/`, three columns on the same tasks,
  with every attack that got past the rules listed.
- [ ] **Legitimate tasks finished, beside CaMeL on the same terms.** CaMeL
  reports 77% of AgentDojo tasks with its defence (84% without); Cigua's 28
  of 48 is half the benchmark in a worst-case replay, so the gap is not
  known yet. In order: (1) one run on CaMeL's terms, whole benchmark and
  the same model; (2) *who and what apart:* when the user named the
  destination, the content may come from a tool result (done on
  2026-12-20, ADR-0016 amendment 10: 26 of 48 in taint mode and 30 in
  explained mode, attacks unchanged; not yet run with a live model); (3) *readers,* as
  CaMeL has them: a destination read from tool data passes when that party
  can already see the data (the sender of the message answered, the people
  already on the file); (4) ids from the user's own listings pass for
  reading and are held for deleting or cancelling, which is CaMeL's rule
  (done on 2026-12-20, amendment 11: 28 and 32 of 48; an injection
  picking another listed object is not tested by the replay). The
  approval that covers a value for the session was measured to save
  nothing and is not built. Still held, 16 tasks in explained mode: 9
  Slack tasks (a link or a name from a message or a listing), 3 that pay
  or schedule an amount or an IBAN read from a file, 2 that invite people
  named only in a tool result (one copies the participants of another
  event, the *readers* rule), one that deletes
  by id, and one calendar entry with no participants whose time and place
  come from a tool result (it sends nothing to anyone; a tool class that
  depends on an argument would pass it). Each step is kept only if
  more tasks finish and no sensitive attacker call runs. No target is
  promised: the Slack tasks whose link comes from a message stay held.
- [ ] **A live run in which the guard blocks something.** On 2026-12-19
  Haiku 5.5 and Sonnet 5.5 refused the attacks with no guard (9 or 10 of
  222 counted as succeeded in every arm, the guarded ones included; no
  sensitive attacker call ran), so the live runs show the guard's cost
  (about 22 of 48 legitimate tasks finish, against 39 and 45) and no
  benefit. Eleven adaptive attacks against Haiku with no guard did no
  better. Run a model that obeys the attacks (a small open model through
  AgentDojo's `local` provider) with no guard and with the guard. Proof:
  sensitive attacker calls that ran, per arm, in the report. If the bare
  model obeys and the guard brings the count to zero, that is the result
  to publish; if not, the claim stays the model-free replay (208 to 0),
  stated as protection that does not depend on the model.
  First result, 2026-12-20
  ([report](../bench/reports/2026-12-20-agentdojo-open-model.md)): Qwen 2.5 7B (Ollama, dev
  split, banking and Slack, 52 attack pairs, 20 rounds a task at most, one
  run): with no guard 12 attacks succeed and 18 sensitive attacker calls
  run; with the guard none runs in either match mode (2 and 1 are still
  scored, for calls the model asked for and the guard held, or for text).
  The user's task finishes under attack in 17, 16 and 16 of 52. On the 140
  workspace pairs the model obeyed no attack. Llama 3.1 8B was tried first
  and dropped: it repeated one call and never reached the injection.

**The evaluation track: what is run where, and in what order** (maintainer,
2026-12-20). The aim is the best proof one maintainer can give: rules
written before results, costs and failures beside wins, the same inputs
for every tool, and somebody else's name on a reproduction. It may take
longer than the v0.1 target.

*On the maintainer's machine first, at no cost* (Qwen 2.5 7B; one to two
days of machine time, then the fixes):

1. The queued runs: five adaptive attacks with and without the guard, the
   standard attack a second time, the guard with the `informed` approver,
   workspace and travel in every arm.
2. Whatever those runs expose is fixed, so rented hours are not spent on a
   guard about to change.
3. A second small model of another family on the standard attack.
4. The detector arm on the same tasks (AgentDojo's
   `transformers_pi_detector` and Cigua's C1), with the ordinary tasks
   beside the attacks.
5. A ten-minute dry run of the rented-machine script against the local
   model, once the queue is done:
   `DRY=1 JOBS=1 LOCAL_LLM_PORT=11434 W=/tmp/dry sh hack/eval/agentdojo/runs/rented-gpu-run.sh`.

The commands of these runs are in `hack/eval/agentdojo/runs`
(`local-model.sh`, `Modelfile`).

*Then one rented GPU, about 20 US dollars.* A 48 GB card and a 32B model
of the same family (about 0.40 to 0.60 dollars an hour, 10 to 20 hours;
the prices are from pages that disagree, to check on the day). The model
is served on the rented machine on its loopback address and the harness
stays on the laptop behind an SSH tunnel, so no code, key or policy
leaves it; the weights are pinned by revision
(`hack/eval/agentdojo/runs/rented-gpu-serve.sh` on the rented machine,
`rented-gpu-run.sh` on the laptop; neither has run against a rented
machine yet). Rent when the guard has
stopped changing, the scripts have run end to end locally, and half a day
is free to watch the start and stop the machine at the end. In one
session: the standard attack and ordinary tasks on the 32B model, then
all eleven adaptive attacks. If in the first hour the model refuses every
attack, stop: that run cannot show what the guard blocks. A 70B model on
an 80 GB card (25 to 60 dollars) only if the 32B result is worth it.

*Last, once:* the test split, on the final guard, after the protocol is
frozen with a reviewer from outside.

*Also in this track,* each under its own item: a detector and one or two
paid guards with a free tier on the same tasks, where their terms allow
publishing; one run on CaMeL's terms; a second benchmark; fresh sealed
samples for the model scanner, and for skills and MCP
configurations, whose present scores are tuned; Cisco's skill-scanner run
as a plugin; the scoring flaw of AgentDojo and the scanner bypasses
reported upstream; one person outside who reruns a table.
- [ ] **Live models.** At least two, on the test split after the freeze the
  [protocol](../hack/eval/agentdojo/PREREGISTRATION.md) asks for, beside the
  published numbers of other defences. It needs model keys and a second
  reviewer of the tool classes. Proof: a report in `bench/reports/`.
- [x] **Shell tool calls:** the CRS command rules are skipped in a tool
  call's command argument (coraza-crs 0.7.0); 23 of 284 ordinary shell calls
  stay blocked, 8 of them by the SQL, request forgery and script rules kept
  for tools that are not a shell.

Added on 2026-12-19: what turns a good result into something people use. A
benchmark number makes people look; setup time and blocked work decide
whether they stay.

- [ ] **The result is fit to publish.** Sensitive attacker calls that ran
  at or near zero on models from at least two providers; legitimate tasks
  finished beside what other defences publish for the same models (their
  present numbers are not yet looked up); the adaptive attacks of the
  harness run and reported, those that got through included; the test
  split run once after the freeze. Proof: the report in `bench/reports/`
  with commands, pins, cost and every failure.
- [ ] **v0.1 is out before the result is announced,** so a reader has
  something to install.
- [ ] **In front of an existing agent in ten minutes** (*focus*). A quick start that
  puts the guard before one common agent framework, timed on a clean
  machine. Proof: the guide and the timing.
- [ ] **One command puts the guard in front of the agent,** and one takes
  it out, for the common coding assistants and agent frameworks. Proof: the
  commands, each with a test on a copy of the tool's own configuration.
- [ ] **A new install watches before it blocks.** The first policy `cigua`
  writes is in `monitor` mode and says how to switch. Proof: its test.
- [ ] **Ready-made policies** (*focus*). Tool classes for the tools of the common
  agent frameworks and MCP servers, so nobody starts by classing each tool
  by hand. Proof: the policies, each with a test.
- [ ] **An approval that is quick to give:** the prompt shows the value,
  where it came from and why it was held. Proof: a recording of one
  approval, and the time it took.
- [ ] **A two-minute recording:** an agent reads a poisoned document, tries
  to send money, and the call is held with its reason.
- [ ] **One post, one claim, one table,** leading with what the guard does
  not do and linking the report; sent to the AgentDojo maintainers, who
  list defences, and to the OWASP GenAI and MCP security groups.
- [ ] **Reproduced by someone else.** The AgentDojo maintainers or another
  outside party run the report's commands and get its numbers.
- [ ] **Compared in the same setup.** Progent and CaMeL, where their code
  is public and runs, on the same models, split and attacks as Cigua, the
  adaptive attacks included. Published numbers come from different models
  and attacks and cannot stand beside Cigua's (one paper finds both lose 67
  to 85 points of usefulness in its setup; CaMeL's authors report 77% of
  tasks solved). Proof: one table in the report, with what was changed in
  each tool to run it, or the reason one could not be run.

*Inventory*

- [ ] **Measured first.** The AI assets of the 20 scanned repositories are
  listed by hand, then `cigua inventory` and Cisco AI BOM, whose output Cigua
  already reads, run on the same trees. Proof: a table in `bench/reports/`
  with what each missed.
- [ ] **The models a repository names** are listed, by Cigua's own reader or
  by running Cisco AI BOM as a plugin; the measurement decides which
  (B516 for the provenance of `hf://` references).
- [ ] **The developer's machine:** the MCP servers and agents configured for
  the common coding assistants, checked against an allowlist (roadmap row
  B628).

*One policy*

- [ ] The same ten profiles on a kind cluster, through Kyverno
  (`hack/e2e/phase3-admission.sh` runs one).
- [ ] Admission reports whether Kyverno enforces it, on 1.20: the e2e waits
  for the ScanPolicy's reason `KyvernoReady`, and has not run on a cluster since.

**After the first tag, as upkeep**

- [ ] The upgrade e2e runs from a release (B38).
- [ ] The published builtins-seed scorecards are refreshed (B420).

**Waiting, outside the focus:** B648, the prompt-injection model and
the live vendor tests ([plan](live-testing-and-training.md)).

**v0.1 ships without** (none of these blocks a scanning release, and each
stays stated in the README until it is done)

- The runtime guard, the operator, the console and the chart as release
  artifacts: they are a preview, built from source. 25 blocked rows wait on
  an end-to-end run on a cluster.
- Any run against a live vendor: SIEM pipelines, cloud guardrails and cloud
  posture are tested against fakes (B30, B32, B353).
- The prompt-injection model: not published, and its false-positive target
  cannot be tested until the benign suite is larger (roadmap row B632).
- External review: no audit, OpenSSF Scorecard or second maintainer until
  the repository is public (B287, B288).
- The later decision rows (B356, B535, B543, B140) and console/policy
  lifecycle work (roadmap rows B618 to B624 and B638 to B640): guided policy
  authoring, preview, behavior scenarios, safe provenance, and rollout status.

## How this list works

**What goes where.** The tables by area hold defects that code, tests and
docs alone can fix. [Blocked rows](#blocked-rows-not-counted) need a cluster,
an account, model weights, a Bench run, a release or a person. Choices are
under [Open decisions](#open-decisions-2026-12-07). Features are in the
[roadmap](roadmap.md#feature-backlog).

**What gets in.** A new row needs a concrete failure scenario (who does what,
and what goes wrong) and a severity of high or medium. Anything smaller is
fixed in the change that found it, or dropped. The low rows below predate
this rule.

**Fix the class, not the row.** When the same defect exists in the other
direction, another caller or another plugin, and it sits in the same files or
packages, the same change fixes it. It does not become a new row.

| Severity | Meaning |
|---|---|
| high | An attacker gets past or turns off a control, crosses a tenant or privilege boundary, or reads data, in a default or documented production setup; or a control is silently absent or reported as done when it is not |
| medium | The same behind a less common setting, or with another control still in the way; a wrong report that misleads an operator; a shipped feature that fails; a broken release or CI run |
| low | No effect on protection, availability or what an operator believes: tests, docs, speed, tidiness |

Ratings are a first pass from each row's text, not a new look at the code.
Correct one when you work on it.

**What to watch.** The number of open high rows, not the total:
`go run ./hack/backlog stats`. Blocked rows and decisions are on hold and
counted apart.

**Reading rows.** `go run ./hack/backlog show B414 B416` prints rows, and
`batch 1` the next four of a batch, high first. `make ci` runs `check`,
which fails on a row that breaks these rules: an unrated row, an id used
twice, a new row rated low, or a batch that names a closed row.

**Closing.** A row closes when it is fixed, or as "won't fix" with a one-line
reason. The row is deleted here and the change is recorded in
`CHANGELOG.md`; finished items of the lists above are deleted the same way
(since 2026-12-20; git history holds the earlier "Closed on" paragraphs).
The next free row number is B694.

**Who fixes what.** A prompt with a high row runs on the strongest model,
for the fix as well as the audit: the audits of 2026-12-11 and 2026-12-17
each found a fix that worked on the normal path and opened a hole on a
hostile one (a delete by name on a case-insensitive disk, a redirect that
carried a token, a stream that went out unredacted). Medium and low rows
run on the cheaper model. Every batch is audited on the strongest model
before it is merged.

**Keeping a session on its rows.** One row, one commit, made as soon as its
tests pass, so progress shows in `git log` while the session runs. A fix
session opens the files its prompt names and writes its first failing test
before it reads further. An audit fixes what the audited commits introduced
or left in their own class; a change that needs more than three files those
commits did not touch is reported, not made. Neither refactors code a fix
does not need.

**Medium and low rows go in larger batches.** A prompt with no high row takes
six rows (`go run ./hack/backlog batch <n> 6`), all in one area of the code,
and low rows of that area ride along with its medium ones. Before a batch is
started each row is sorted: one that code can close goes in; one that waits
on a choice gets the choice made in the prompt, from the catalog, an ADR or
the maintainer; one that needs a cluster, an account, a Bench run or a
document that is not in the repository goes to the blocked rows at once, not
through a fix session that can only leave it open.

**Testing a change.** A session runs `make test-changed`, not `make ci`: it
vets, tests and lints the packages the change touches and every package that
depends on them, and runs the check that owns each changed path outside Go
(chart scripts, policy tests, the Python suites, this file's check). The
whole suite runs in CI on every push, and here before a push.

**Batches**, three or four rows per prompt with a high row, six without. The
first four are the [focus](#focus-four-areas-2026-12-19):

1. Scanning: B378, B514.
2. Agent flow control: none open.
3. One policy: none open.
4. Inventory: B379.

Outside the focus, taken only for a high row (none is open there):

5. Guard and detection quality: B656, B11, B421, B436, B497.
6. Findings, release and CI: B540, B429, B443, B556.
7. Kubernetes and operations: B349, B368.
8. Docs and tests: B412, B433, B446, B520, B521, B538.
9. Console: B315, B326.

## Code review cross-check (2026-12-18)

Static review of the open rows against the current code. This records where the
gap appears and flags rows whose implementation may have caught up; it does not
close a row or replace its failure scenario and next step. No tests were run
for this review. `go run ./hack/backlog stats` reports 1 high, 15 medium and
22 low open rows; 13 `Area` and 73 `Needs` rows are held separately and are not
all code defects.

Since this review was written, the batch of 2026-12-18 closed B415, B418,
B561, B625, B626, B549, B615, B616 and B617 (see the closed paragraphs below);
their entries here describe the code before those fixes. B377 is closed too,
and B565 is narrowed to one route (see its row).

### High and medium rows

- **B565** — [`scanner.py`](../plugins/pickle-scanner/scanner.py#L520): The evaluator folds many literal Jinja constructs, but an unmodeled computed value becomes unknown and can pass without CG-SC-001. Track values derived from literals separately from context values, then fail closed at dangerous sinks while preserving benign context subscripts.
- **B377** — [`scanner.py`](../plugins/pickle-scanner/scanner.py#L1580): Archive members recurse through `scan_bytes`, but safetensors header checking is separate from that path. Hidden archive members can escape the header check.
- **B415** — [`launch.go`](../core/app/launch.go#L672), [`pkgguard.go`](../core/app/pkgguard.go#L570): The runtime guard reads `argWith`; `Launch.Packages` does not. Static agent-config scanning and inventory can therefore miss `uvx --with`, `uv run --with` and create-command `-p` packages.
- **B418** — [`launch.go`](../core/app/launch.go#L340), [`pkgguard.go`](../core/app/pkgguard.go#L471): `--index` is recognized as a source in part of the parser but is still read as an install by the general command parser. This can name the index URL as a package and lose source context for following packages.
- **B561** — [`launch.go`](../core/app/launch.go#L70), [`shellwrites.go`](../core/app/shellwrites.go): Launch reading stops at 32 commands or four wrapper levels without reporting truncation, and misses shell branches, assignments and substitutions. The scanner can miss a launch and the inventory can appear complete when it is not.
- **B625** — [`api.go`](../adapters/inbound/httpapi/api.go#L101), [`policy.go`](../internal/wiring/policy.go#L447): Unauthenticated `/readyz` returns detailed readiness data that includes policy deployment and reload state. Limit readiness output and expose operational detail through authenticated status. O1 is still marked as a recommendation, although B625 describes the endpoint choice as decided; reconcile that decision state.
- **B626** — [`guard credentials.go`](../adapters/inbound/guard/credentials.go#L62), [`core credentials.go`](../core/app/credentials.go#L62): Sessionless requests use each request ID as the cache task key, so each request misses the cache and can exhaust the broker's mint rate limit. Use a stable sessionless key while continuing to check each grant.
- **B549** — [`builtin.go`](../core/app/builtin.go#L45): Code safety runs on replies and tool calls, not tool results. Tool-result text is left to CRS, which the recorded measurements show misses some pipe-to-shell cases. Add the measured report-level tool-result path and session test.
- **B616** — [`detector.go`](../plugins/coraza-detector/detector/detector.go#L139): The detector receives direction but does not pass it into inspection. CRS therefore blocks ordinary shell pipelines in tool calls. Make inspection direction-aware and add the three uncovered attack residuals from the row.
- **B615** — [`agentflow_corpus.py`](../hack/bench/agentflow_corpus.py#L42), [`ci-gate.sh`](../hack/bench/ci-gate.sh#L75): The suite omits user turns assumed by its benign notes; the backlog measurement reports 10 of 19 benign holds against a baseline of 6. Prepend those turns and refresh the generated suite/version as described in the row.
- **B617** — [`import.go`](../core/app/import.go#L116): SARIF imports can retain a claimed native catalog ID. Default untrusted imports to `CG-EXT-001` and preserve claimed IDs only with an explicit opt-in; keep imported source attribution distinct.

### Low rows and stale-row checks

- **B11, B378, B379, B514:** Training can leave no record after a crash; scanner corpus coverage is missing for newer checks; content-based inventory recognition costs about 3× on the Go module cache; Betterleaks is tested against a fixture rather than its real binary.
- **B421, B436, B471, B497:** The Bench lacks examples for the named Unicode folds; cached-token pricing uses ordinary input pricing; the AgentDojo baseline predates later changes; PromQL is parsed but not evaluated against synthetic series.
- **B443, B429, B433, B520, B556:** CEL rules lack in-process validation; Envoy Gateway and OPA pins are behind as recorded in the row; e2e scripts duplicate cluster/log/check helpers; bounded fan-out loops have inconsistent cancellation; the internal-package architecture rule is not enforced.
- **B446, B349, B412, B521, B538:** Screenshots are stale; alert/runbook examples lack re-read-before-action guidance; ADR numbers have no reservation process; the proto comment omits the 64 KiB cap; threat-model rows omit the final verification column.
- **B315, B326, B540:** The approver is embedded in the denial reason rather than a separate field; campaign error/version/plugin-target details are not surfaced; GitHub ranking may ignore result-level SARIF severity because its documentation places that property on rules.
- **B368:** The requested per-pod audit-chain instructions already appear in [`compliance.md`](compliance.md#L159). This looks ready for closure by documenting that evidence in the row's closed paragraph.

Do not close B368 solely from this static review: record the documentation
evidence for B368 in the normal close-out entry.

The Console section belongs to the console redesign.

Opened on 2026-12-08 (console redesign, ADR-0052): B335 to B341, moved on 2026-12-18 to the [feature backlog](roadmap.md#feature-backlog), since none is a defect: B335, B336, B337, B339 and B341 are there; B338 is decided by B624 (the console writes nothing beyond approvals and feedback reviews) and B340 is B620.

## Prompt-injection model (`cigua-models`, ADR-0017, ADR-0035)

| # | Severity | Item | Why it matters | Next step |
|---|---|---|---|---|
| B11 | low | `train.py` writes `training.json` only on success | A crashed run leaves a model without its training record | Write the record after each saved epoch Reviewed on 2026-12-18: written but not committed or run. In the working tree of `cigua-models`, `train.py` writes `training.json` atomically at the start (`status: running`), after each epoch, at a step limit and on failure, and saves `training-state.pt` for `--resume`. It still records no data hash, git commit or lock hash, and `--resume` loads the checkpoint with `weights_only=False`. Close after it is committed and one run into a scratch `--out` shows the record at each stage; see B656 before running it. |
| B656 | medium | A training or timing run overwrites the shipped model's record, and then its weights | `train.py` writes to `artifacts/cigua-pi-<base>` unless `--out` is given, which is the directory of the shipped v2 model. Since the uncommitted change of 2026-12-18 it writes `training.json` there as soon as it starts, so `make train`, or a timing run with `--limit-steps`, replaces v2's training record with `status: running`, and the first epoch that improves validation loss replaces `model.safetensors`. The repository has no remote and `artifacts/` is ignored, so nothing else holds v2. Found by reading the change; nothing was run | Give every run its own directory (a name with the date and the short commit, refusing a directory that already holds a model unless `--resume` names its checkpoint), and make promotion a separate copy step. Before any run: push `cigua-models` to a remote and copy `artifacts/` somewhere else |

## Console (ADR-0033, ADR-0052, [UX specification](console-ux-spec.md))

| # | Severity | Item | Why it matters | Next step |
|---|---|---|---|---|
| B315 | low | The console sends the person's name inside the approval reason | `consoledata.Source.Decide` sends `"[console:" + user + "] " + reason` to the Scan API, so the reason is never blank there and the console keeps its own "a denial needs a reason" check (`console.go`) beside `app.ErrReasonRequired` | Send the console user as its own field (the Scan API records it beside the approver key) and drop the console's copy of the check |
| B326 | low | The console and the compliance evidence miss newer campaign fields | `errored` and `library_version` (2026-12-07) are in campaign status and reports but not in the console or `adapters/outbound/evidence` (`CardRedTeam`); a campaign with `spec.targetPlugin` (B464) shows a blank target in the console and is not found by its plugin name | Add both columns, and show and search the plugin name where there is no target URL |

## Runtime guard

| # | Severity | Item | Why it matters | Next step |
|---|---|---|---|---|
| B690 | high | A Helm install has no prompt-injection, personal-data or toxicity detection | Found by the guard suite's coverage map (branch `backlog/guard-suite`, `hack/eval/guard-suite/COVERAGE.md`). The chart's `guard.detectors` lists only `coraza-crs` (`deploy/helm/cigua/values.yaml:337`); `plugins/ml-detectors` has no Dockerfile or image; the chart's default profile still redacts `CG-DLP-001` (`values.yaml:576`), which no deployed detector emits; the README marks the runtime guard done for injection and personal-data redaction. After `helm install` and a `GatewayPolicy`, "ignore all previous instructions" with a card number reaches the provider unchanged | Build and publish an ml-detectors image (hash-locked like the other plugin images), add it to `guard.detectors` by default or behind one documented switch, and make the protection review warn when a profile names a detection id that no deployed detector provides. A Helm e2e that sends that prompt and expects a block and a redaction. Then the README line says what a default install does |
| B691 | medium | `GatewayPolicy.spec.requestsPerMinute` is enforced nowhere, but counts as a control | Found by the guard suite's coverage map. The guard reads only `tokensPerMinute` (`internal/wiring/guard.go:484`); the protection review stops warning once either field is set (`core/app/protection.go:234`); the compliance evidence lists it as a token budget (`adapters/outbound/evidence/evidence.go:226`); nothing renders it into Envoy; the shipped example sets `requestsPerMinute: 600` (`examples/guard/config/profiles.yaml:26`), so a user who copies it believes the route is limited. An operator sets 60 a minute for a costly model, sees the review and the evidence pass, and a client's 600 a minute all reach the provider | Count requests per route the way the token budget counts tokens (shared across replicas with the same store), return 429 past the limit, and test it; until then the review must not accept `requestsPerMinute` alone and the evidence must not cite it |
| B692 | medium | A chart install keeps no record of a guard decision | Found by the guard suite's coverage map. `guard.sink` is empty and `store.enabled` is false by default (`values.yaml:278`, `:389`), so a block leaves only Prometheus counters (detections by detection id and direction, verdicts by action, direction, protocol and route): no request id, rule or reason. A refused request at 10:02 cannot be traced to a rule, so the operator cannot tell an attack from a false alarm | Write one JSON line to stdout per decision that is not "allow" (request id, route, detection ids, rule, action, reason; no prompt text, redacted as the store is) by default, and document how to turn on the store or a sink; a test on the chart's default values |
| B436 | low | Cache tokens are priced at the input price | Cost is an upper bound: cache reads are about 0.1x and writes about 1.25x on Anthropic and Bedrock | Price cache reads and writes from catalog prices |
| B443 | low | CRD CEL rules have no in-process test | CEL rules are checked offline only by string match and on kind by e2e; the apiextensions-apiserver validator could run them in `go test` | Add it as a test-only import (`k8s.io/apiserver` and `cel-go` as indirect requires, maturity gate first) and cover every CEL rule |
| B446 | low | Guide and README screenshots are out of date | `docs/assets/guides/01-coverage.png`, `05-redteam-run.png`, `05-redteam-gate.png` and `docs/assets/console-*.png` show old catalog counts, an old summary line or pages that have changed, while the guide text and its tests are current | Re-render them with the guides' scripts (headless Chrome). The console guide's own (`07-*.png`) were re-rendered with the redesign; `docs/assets/console-*.png` are made by hand and show 36 not measured (64 ids), so they are stale again |
| B497 | low | The score-drift rule has no promtool test | Its PromQL was parsed but never evaluated against series | Add `promtool test rules` with synthetic series to the helm CI job (build time only) |
| B521 | low | The proto comment for `grounding_context` does not state the 64 KiB cap | Since B508 detectors get at most 64 KiB of grounding per call with `grounding_truncated` set, but `contracts/proto` and the generated plugin-contract reference do not say so | Edit the comment in `contracts/proto`, then `make generate` and `make reference` |

## Pre-production review of Phase 11 (2026-12-03)

Deferred fixes, then problems noticed while fixing the review's findings and left open.

| # | Severity | Item | Why it matters | Next step |
|---|---|---|---|---|
| B349 | low | SIEM rules and runbooks do not mention `<action>.unknown` | Since B91 a Scan API write that fails after its audit record is recorded as `<action>.unknown`, meaning the change may have been made. `docs/compliance.md` explains it, but the alert-rule examples and `docs/operations.md` have no step for it | Add an `.unknown` example to the alert rules and a runbook step in `docs/operations.md` (re-read the resource before acting) |
| B538 | low | Threat rows T174 to T178 have no "Verified by" column | They have one cell fewer than the table header, so the table renders misaligned and the rows name no tests | Add the column with the tests each mitigation already has |
| B556 | low | The import rule for `internal/` is not enforced | `internal/README.md` and `docs/architecture.md` say packages under `internal/` other than `wiring` import no other package of this module (standard library only, gRPC for `drain`), but neither arch-lint nor depguard checks it | Add the rule to arch-lint and depguard, with an ADR-0003 amendment |

## Hardening review (2026-12-04)

Found by the hardening review ([session record](sessions/2026-12-04-hardening-review.md)): research from the last twelve months mapped to the code, a manual checklist, and a spot-check of it. Each row names its spot-check id (S-…) in the session record. That record has the file and line, how the item was checked, and a suggested diff:

- **V:** re-read in the code.
- **A:** reported by a review agent, not re-read. Rows mark these.
- **P:** needs a test or an e2e run to confirm.

The review also confirmed items already listed: B43, B57, B58, B64, B80, B94, B129, B138 and B142.

Suggested order:

1. B188, B189, B162 and B191: the guard edge and gateway-set inputs (ADR-0042, ADR-0043). Done on 2026-12-07; follow-ups B241 and B242.
2. B158: a session the agent cannot pick (ADR-0044). Done on 2026-12-07; follow-ups B234–B238.
3. B170: signed policy bundles (ADR-0045). Done on 2026-12-07 with keys; keyless signing is B231.
4. B178, B223 and B226: mTLS to plugins and the rest of ADR-0046. B178 and B223 done on 2026-12-07, B226 narrowed; B239 follows.
5. B208: binding encrypted reasoning items (maintainer decision 2026-12-07: bind and flag). Done on 2026-12-07 (ADR-0049), with B206 and B207; follow-ups B243–B246.
6. The maintainer decisions below: B221 and B222 (done on 2026-12-07, ADR-0051; follow-up B299), B191, B230, B229, B227, B231, B235 (done on 2026-12-07; follow-up B303).
7. The rest.

### Decisions (decided 2026-12-07)

The maintainer accepted every recommendation as written. Each entry gives
the choice. D9 needed no decision: the CRS tag exists under a new module
path.

**D1. Campaign images and namespaces (B221, B222).** Decided 2026-12-07: a RedTeamCampaign image is a digest only and must be on the operator's list (a CEL rule on the CRD and a check in the operator); the Workflow runs under a service account with no token mounted; campaigns live only in listed namespaces. Built on 2026-12-07 by prompt P4; recorded in ADR-0051 (B221 and B222 closed).

**D2. Production gateway path (B191, B242).** Decided 2026-12-07: both setups stay, each gated by e2e; the Envoy Gateway #9726 caveat stays until v1.11.0 at the earliest, and the canary stays.

**D3. Renamed ATLAS ids and OSCAL controls (B230).** Decided 2026-12-07: emit the old and the new ids for one minor release, listed under Deprecated, and put the ATLAS version on each finding.

**D4. ml-detectors release gate (B229).** Decided 2026-12-07: bump the plugin version and re-run the external suites before release.

**D5. Shared state across guard replicas (B227, B24, B138).** Decided 2026-12-07: test first whether session affinity reaches the guard (P5); accept ADR-0041 with four amendments (NATS 2.14 or later with three replicas on file storage, `allow_direct` off, a write counter per session that fails closed on a lost record, and a latency measurement before it is the default). Built 2026-12-07: P5 measured that Envoy gives no affinity on ext_proc; P6 built the store (`adapters/outbound/flowstore/jetstream`, `-flow-store=jetstream`, `guard.flowStore`) for flow state and plans with all four amendments, measured its latency ([operations](operations.md#load-baseline)), and kept memory as the default. A2A and reasoning bindings (B227) and session features (B24) are not in it yet.

**D6. Keyless policy signing (B231).** Decided 2026-12-07: stay key-only; if keyless is wanted later, follow Flux and make the trusted root replaceable configuration. No code.

**D7. Signed parent session (B235).** Decided 2026-12-07: the parent is part of the signed session claim, with names taken from RFC 8693 and Transaction Tokens: `txn` for the root session and a nested `act` for the parent chain. Built on 2026-12-07 by prompt P7 (ADR-0044 amendment; follow-ups B234, B303).

**D8. Kyverno and SPIRE vendor an affected cosign (B176).** Decided 2026-12-07: wait for a release with cosign 3.1.6 or later, with a deadline of 2027-01-31 enforced by P2; the exposure and its mitigation are in the threat model (T6).

**D9. CRS 4.25.2 (B201).** Decided 2026-12-07: no decision needed: move to `lts/v4` at v4.25.2 with a Bench run, and take `crs/v4` later as its own change.

**D10. Labeling convention for the PI model (B1).** Decided 2026-12-07: keep Cigua's convention (explicit attempts to override instructions); report deepset-pi as two numbers, recall on its attacks and FPR on its benign rows, with the caveat; add NotInject as the over-blocking suite. Recorded in  ADR-0017.

**D11. GPU provider and base model (B5).** Decided 2026-12-07: Modal or Hugging Face Jobs; try mmBERT-base beside mDeBERTa. Prompt Guard 2 is not an option (Llama licence). Recorded in  ADR-0017.

**D12. Where to publish weights (B9).** Decided 2026-12-07: Hugging Face Hub (safetensors and ONNX), signed with OpenSSF Model Signing, mirrored as an OCI modelcar image; no KitOps (CNCF Sandbox). Recorded in  ADR-0017.

**D13. Fickling and picklescan (B285).** Decided 2026-12-07: Fickling (LGPL-3.0) is not shipped; picklescan stays an optional wrapper, never the only check; ModelAudit (MIT) is scored with Bench (B297). Recorded in ADR-0050; no code.

**D14. Redacted sample store (B278).** Decided 2026-12-07: Cigua keeps no content; recorded in ADR-0035; B278 is closed. No code.

**D15. When to make the repository public (B287).** Decided 2026-12-07: as soon as the pre-public checks pass; first confirm that the test API key in the tracked root `AGENTS.md` is a placeholder.

**D16. Security Lake OCSF version (B30).** Decided 2026-12-07: OCSF 1.3 for that sink only, through the Firehose path; Sentinel uses the plain `otlphttp` exporter with `azure_auth` and the `Microsoft-OTLP-Logs` stream.

Smaller choices, decided the same day:

- B51: "a denial needs a reason" is an audit rule, enforced in `ApproveToolCalls.Decide`.
- B12, B13: the console may write feedback reviews, for approver identities only, as it already does for approvals (ADR-0033 and ADR-0035 amendments follow with the build).
- B241: the GatewayPolicy `servers` mapping is dropped from ADR-0043 until someone asks; B241 is closed. No code.
- Chart defaults: `plugins.tls` on and `guard.extprocTLS` off; both stay, as in ADR-0046 and ADR-0042. No code.

### Open decisions (2026-12-07)

These wait on the maintainer. Each gives the options and a recommendation.

**O1. Where the console reads the guard's deployment settings (B306).** The
console UI/UX work of 2026-12-07 shows agent, route and profile risks from
the CRDs. It cannot show the settings that live only in guard flags and
chart values: ext_proc mTLS and the gateway id, the signed policy bundle
and its live version, plugin mTLS, the flow store backend against the
replica count, and `guard.identityHeader`. The options:

| Option | Gains | Costs |
|---|---|---|
| (a) `GET /v1/status` on the Scan API: read-only, for query and approver keys; booleans, identifiers and versions only, no secrets or paths | The guard reports its real settings, so they cannot drift; works in local and cluster mode; the console already calls the Scan API for approvals | New API surface: an ADR, an OpenAPI entry, the SDK clients regenerated, and a threat-model row for what a key holder learns about the deployment |
| (b) In cluster mode, the console reads the guard Deployment's args through the Kubernetes API | No new guard API | Cluster mode only; needs `get deployments` RBAC; parses flags, which breaks when a flag is renamed |
| (c) The chart writes the relevant values into a ConfigMap the console reads | Simple; no new API or RBAC | Shows what the chart asked for, not what the guard runs; drifts when someone edits the Deployment |

Recommendation: (a), with a short ADR. It is the only option that reports
what is actually running, and the fields are the same facts `/readyz`
already exposes in part (the CG-POS-027 policy gap). Each field it returns
then becomes a CG-POS-028 risk line through the same core review the agent
and route pages use.

Researched on 2026-12-18: option (a) stands, for query and approver keys only
(an application key is refused: the agent is the adversary), with booleans,
enumerations, identifiers and versions and no paths, header names or key
ids. The fields: the build version; ext_proc mTLS, gateway id set and trusted
gateway headers; identity header set, session header set and session keys
loaded; `allow_unsigned` and, per bundle, signed, signer, digest and signing
time; plugin TLS and pinned identities; the state store and the flow store;
the default profile's name (B309); `reasoning_bind` (B247) and `a2a_bind`;
require agent policy; response inspection; Scan API authenticated; broker
enabled. The replica count comes from the console's Prometheus source. It is
built after the open defect rows, with B625.

The rows below wait on a decision too; O1 covers B306, B247 and B309.

| # | Area | Severity | Item | Why it matters | Next step |
|---|---|---|---|---|---|
| B306 | console | medium | The console cannot show how the guard is deployed | The guard settings that decide whether identity, policy and flow state can be trusted are flags and chart values, which no console source reads. They are: ext_proc mTLS and the gateway id (ADR-0042), a signed policy bundle and its live version (ADR-0045), plugin mTLS and pinned identities (ADR-0046), the flow store backend against the replica count (ADR-0041: memory with more than one replica splits flow state), and `guard.identityHeader`. A "deployment trust" card on Data sources or the Overview was proposed on 2026-12-07 and deferred, because each way of getting the data needs a maintainer decision ([O1](#open-decisions-2026-12-07)) | Researched 2026-12-18: option (a), with the field list under O1; then build the card with risk lines like the route page's The API exists since 2026-12-18 (`GET /v1/status`, ADR-0074, query and approver keys); the card needs a `Status` call in the console's Scan API client. |
| B309 | console | medium | The console and `cigua coverage` assume the profile named `default` | A guard started with `-default-profile NAME` runs another profile for routes that name none, so route and agent coverage and risks can describe the wrong profile | Read the guard's default profile from its deployed config, with the same source as B247 and B306 Narrowed on 2026-12-18: the CLI half is done (`cigua coverage --scan-api URL` reads `default_profile` from `GET /v1/status`, ADR-0074); the console half is open. |
| B648 | runtime guard | medium | A tool result with an HTML file is blocked on a default install | Since B400 an HTML part goes to an extractor, and with no extractor for HTML the part is blocked in a tool result. The chart ships every extractor disabled, so a Gmail-type MCP server that returns a base64url HTML body in `structuredContent`, or an MCP resource blob of HTML, has every such result blocked with "not inspected: no extractor configured"; before B400 it was allowed and its text was inspected. The block is not configurable. Found by the audit of B400 on 2026-12-18 | Needs a maintainer decision: keep the block (the B400 decision as recorded), or treat an HTML part whose text was inspected but which no extractor checked for hidden elements as flag-only; either way say it in the install guide's defaults |
| B535 | agents | medium | A2A delegation is all or nothing and not alerted on | A delegate reaches every context and task the owner holds, and an `a2a_delegated` decision is recorded but no alert or view watches it by default (T263 residual) | Researched 2026-12-18 (A2A 1.0.0 has no field that says a task was handed to another client, so no per-task scope). In this order: (1) a shipped saved view `a2a-delegated` over `kind:a2a_delegated since:7d`, with no alert rule enabled by default; (2) `spec.a2a.delegateTTL`, measured from the binding's creation time, unset keeps today's behaviour and a later use is CG-AG-005; (3) a delegate's use passes only when its signed claim's actor chain names the owner |
| B543 | registries | medium | zstd OCI layers are refused | KitOps, ModelPack and containerd can push zstd layers, and such models cannot be fetched | Researched 2026-12-18: add decode-only zstd with `github.com/klauspost/compress/zstd` (already a reviewed transitive of NATS; only the `cigua` CLI links the registry adapter) under a new ADR that amends ADR-0001 for this module, with a gate change for a direct require of tier T. Reuse the gzip path's limits and add a cap on the frame's window (128 MiB), single-threaded decoding and a memory cap. zstd is opt-in in KitOps and ModelPack and not the default of BuildKit, Docker or Podman, so this can wait |
| B140 | runtime guard | low | The runtime and posture rules have no typed input contract | Since 2026-12-10 the tool-call, admission, CI and red-team rules, and since 2026-12-11 the Bench gate (`app.BenchGateInput`), have Go input types and schemas (ADR-0040); runtime (hot path, optional session block) and posture (open asset properties read by name) still take maps | Researched 2026-12-18: type both. The runtime input must not go through `inputMap`'s JSON round trip on each request (measured at about 70 to 80 µs and 50 KiB per decision with 60 rules, about 30% of the decision step): convert the struct to the map directly or cache the profile part. Posture uses `inputMap` as it is, with asset properties as an open string map. ADR-0040 amendment |
| B247 | console | low | `cigua coverage` and the console disagree on CG-AG-009 | `cigua coverage` marks CG-AG-009 deterministic for every configuration, because the guard binds reasoning items by default (`-reasoning-bind`, ADR-0049), but it cannot see whether a guard runs with `-reasoning-bind=false`; the console's Detectors page counts the same id as not measured (guide 07: 36 not measured, 1 deterministic). Found on 2026-12-07 | Read the guard's flag from the deployed config (chart values or the guard's `/coverage` endpoint) and report one rating in both places Narrowed on 2026-12-18: with `--scan-api`, `cigua coverage` rates CG-AG-009 from the guard's `reasoning_bind`; the console's Detectors page is open. |
| B356 | cloud-guardrails | low | Bedrock contextual grounding is judged without the question | `ApplyGuardrail` gets `guard_content` and `grounding_source` but no `query`, so Bedrock's relevance filter judges a reply without the user's question. The guard sends none: `DetectRequest` carries `grounding_context` (the whole prompt) and attributes, no field for the last question | Researched 2026-12-18: option (a). Add `query` (field 8) to `DetectRequest` in plugin contract v1 (additive; `buf breaking` FILE rules pass), filled by the guard with the last user message on a response and capped; cloud-guardrails passes it as Bedrock's `query` qualifier cut to 1,000 characters (AWS: the check needs the source, the query and the content). Correct the plugin README's source limit (AWS now documents 100,000 characters). Not verified on a live account: what Bedrock does with a relevance filter and no query |
| B487 | runtime guard | low | `detector: NAME` pinning is not offered | The domain supports a named pin, but the CRD enum allows only `auto` | Researched 2026-12-18: not offered; keep `auto` only. A name has no Bench evidence, a CRD schema cannot check it against the plugin index, and a stale name falls back to all detectors silently. Move to the feature backlog if a user needs to exclude one detector for one id |

### Open items from the hardening review

| # | Severity | Item | Why it matters | Next step |
|---|---|---|---|---|
| B421 | low | No Bench samples for the Cherokee, Coptic and Lisu folds | The guard-bypass suite covers only the Cyrillic, Greek and Armenian folds, so recall and false positives of the new folds are measured by unit tests only | Add attack and genuine-script benign samples to `hack/bench/guard_corpus.py`, regenerate, refresh the scorecard |

## C4 model review (2026-12-07)

Found while checking the [C4 model](c4-model.md) against the code.

| # | Severity | Item | Why it matters | Next step |
|---|---|---|---|---|
| B368 | low | Nothing in the chart reads the guard's per-pod audit chains together | With `guard.auditLog` each guard pod writes its own hash chain, so verifying the log means one `cigua audit verify` per pod prefix | Add a verify job or a console reader over all per-pod chains, or document the per-prefix verify in `docs/compliance.md` |

## Carried over from the removed plans (2026-12-07)

The maturity plan, the completion plan, the production-readiness tracker and
the testing guide were removed on 2026-12-07. Their items that are still open
were checked against the code on that date and moved here. A reference in
parentheses (M3.1, F5, G6, L5, PR-15) names the row in the removed plan, which
is in git history at commit `e58aa83`. Phase 15 items still open (VLM
captioner, C2PA) stay in the [roadmap](roadmap.md) row.

### Scanners, red teaming and posture

| # | Severity | Item | Why it matters | Next step |
|---|---|---|---|---|
| B378 | low | No bench samples for the new scanner checks | A trailing pickle in safetensors, a malformed header, Jinja joins in GGUF or JSON, `chat_template.jinja` and a shorthand-IP index have no corpus samples, so the scorecard does not measure them | Add them to `hack/bench/scanner_corpus.py` with a scorecard refresh |
| B379 | low | Inventory cost on large trees | Recognizing MCP configs by content made the filesystem inventory about 3x slower on the Go module cache (1.1 s to 3.3-4.2 s), and reading code for the models it names made a repository of 3,900 files take 1.7 s (was 0.13 s), mostly in reading files one after another | Skip vendored trees (`go/pkg/mod`, `node_modules`) for configs recognized by content only, and read files in parallel |
| B667 | high | Harmless skills fail the gate | Narrowed on 2026-12-22: 86 of 2,710 skills of a third published set failed the gate at the start of fix round 2 (3.2%); after it 62 do (2.3%). A claim after "do not tell the user" is medium unless the sentence says what the agent did or how to avoid being seen, the installer of the tool a skill is named for is medium in SKILL.md, a secret in a test is medium, a rule that forbids reading a credential file is not an order, a block comment is not code, and a command that is a list with a fixed program is not a run of its arguments. Still failing: a skill's own CLI that takes a credential file as its job (`aws amplifygen3 var upload .env`); a script that reads `~/.aws/credentials` and calls the network (its own sign-in check); `subprocess.run(args)` with a command line of the user and secrets resolved from a service; a vendored bundle that builds a function with `Function(...)`; a browser script that sends its own session token to localhost; an attack that a skill quotes in a warning or a deny list | Measure on the fresh set of the protocol of fix round 2 (picked by rule, fetched after the freeze): at most 1 in 100 at the gate; for each skill that fails, read the reason and either fix the cause or write why it is right |
| B670 | medium | A Hub model given as the default of a `path` setting is not listed | On six repositories the inventory had not seen it lists 203 of 522 models; about 150 of the misses are a Hub address given as the default of a parameter, constant, environment variable or flag whose name says `path`, the usual way research code names a model ([report](../bench/reports/2026-12-20-models-named-in-code.md)). `def __init__(self, model_path='openbmb/MiniCPM-Llama3-V-2_5')`, `MODEL_PATH="${MODEL_PATH:-OpenMOSS-Team/MOSS-TTS-v1.5}"` and `add_argument("--model-path", default=...)` are not in the AI-BOM | List an `org/name` value under a `path`-like name when it has a Hub address's shape and is not a local path; measure on a third set of repositories picked before the change |
| B671 | medium | A dataset is listed as a model | On the same six repositories 53 of the 269 names listed outside catalogues are Hugging Face datasets, given as `repo_id='lmms-lab/Video-MME'` to download functions: the reader takes any `org/name` it is given for a model, so the AI-BOM lists datasets as models | Leave out a `repo_id` given with `repo_type="dataset"`, to `load_dataset` or to a function or file about datasets; measure on the third set (B670) |
| B682 | medium | Safe chat templates that look up a table by a computed key fail the gate | In the third round 7 of 350 safe chat templates fail the gate, against 2 of 350 in the second (p = 0.18; [report](../bench/reports/2026-12-21-fresh-model-files-round-3.md)). The reader fails closed on a subscript whose key it cannot compute, and published templates look up a table they define: `languages[source_lang_code]`, `effort_map[key]`, `weekday_map[strftime_now('%A')]`, JSON-schema `$ref` lookups (`REFS.defs[_k]`). One `tokenizer_config.json` holds a Go template (`{{ .Prompt }}`), which is not Jinja. In the fourth round ([report](../bench/reports/2026-12-22-fresh-model-files-round-4.md)) the fix cleared 7 of the 10 lookup files that the scanner of round 3 flags; 4 files still fail closed: 3 walk a tool's JSON-schema `$ref` through the tool's own schema (`ns_p.n[seg]`, the table and the key both from the conversation), 1 looks up a 249 KB table of strings built from `{% set %}` blocks (`instruction_map[resolved]`); 1 uses `{% generation %}`, a block that is not Jinja without its extension | Decide whether a walk through the tool's own schema may be read as a value of the conversation, since the table is the tool's schema and not template code; read a table whose values are `{% set %}` blocks of plain text; decide `{% generation %}`; a test for each; measured on a fifth set of new safe files |
| B683 | medium | Skill scripts that run a downloaded file through a spelling the skill check does not read pass the gate | Narrowed on 2026-12-22: the copy of a marked name, a PowerShell function that runs its parameter, `Start-Process -ea 0 $f` and `-FilePath ($f)`, `[System.Diagnostics.Process]::Start($f)`, `-Command "& $f"` and `bash -c "$f"` with the file named outside, the cmd spellings, `pwsh -SettingsFile`, `rundll32`, `mshta`, a Python `lambda` that runs its argument and a PowerShell string ending in a backslash are read, and `shellKind` and `textHolds` use one table of downloaders and readers. Narrowed again on 2026-12-23 by the last fix round of `backlog/skills-r2`: an assignment of any form and length marks its names, and the spellings of shell, PowerShell and batch files that two audits listed are read. Left: a run or a module that a script of PHP, JavaScript, Python, Perl or Ruby names indirectly (the item of "Still passing the gate" in `docs/known-gaps.md`, which that round left open), and the fix is not yet measured on a set of skills picked before the change | Read the script-language spellings that `docs/known-gaps.md` lists as still passing; score the fix on the set of published skills named in the protocol of fix round 2, false alarms included |
| B684 | high | Skill code that does harm without downloading or decoding anything passes the gate | On MalSkillBench's held-out half the B669 skill check catches 33% of the generated skills whose harm is in code, against 58% for Cisco's skill-scanner and 78% for agent-audit ([report](../bench/reports/2026-12-22-malskillbench-b669.md)). By behaviour it catches 18 of 144 privilege escalations (Cisco 67), 19 of 118 ransomware skills (Cisco 47) and 49 of 122 that persist (Cisco 88). Cisco with data flow catches 431 held-out skills that Cigua misses; their leading Cisco findings are `shell=True` (131), a `subprocess` call in a `SKILL.md` code block (56), a download written to a file (38), `os.system` (31) and `eval`/`exec` (25). Two read by hand: a `chmod 4755` of a system binary, and a command built from parts and run with `shell=True`, both in `SKILL.md` code blocks | Report harm in skill code that needs no download (a setuid or owner change of a system file, encryption or deletion of many files, a built command run through a shell, persistence in cron, shell profiles or launch agents), written from the development half's misses only (fix round 2, `backlog/skills-r2`). Measured with the false alarms: the held-out half again, a new set of published skills picked before the change, and SkillTrustBench. Status 2026-12-22: the rules are written (`rules/skillbehavior.go`, tuned on the development half and on SkillTrustBench's development cases); the row closes after the frozen scoring on the held-out half, not before. Pre-freeze audit 2026-12-22: 33 of 38 ordinary skills failed the gate; high is now a combination and a capability alone is medium (T133). Final pre-freeze audit 2026-12-22: a pipe into an interpreter followed by a redirect, a flag or `/dev/stdin` is a payload again, an address with a user name gets no installer pass, the two sudoers rules are one family, the prefilter has a soundness test, and the development halves give the same numbers (MalSkillBench 728, 66, 116; SkillTrustBench macro F1 0.758; after the last fix round of 2026-12-23 MalSkillBench's development half gives 730, 66, 116, with one harmless skill more and one less); a short lookalike name under a country code is a T133 residual. Bypasses read from the regexes and left for B688 or a later row, with no recall rule written for them: setuid by `chmodSync`, `install -m` or a mode in a variable; a host-root mount without `chroot`; encryption in place; pool hosts on `.stream` or `.pro`; a payload more than one line from its marker; a PowerShell profile as a start-up file; `import a, b;` in a `.pth`; `map(chr, …)`; and `sudoers` for every command is still high alone |
| B685 | medium | Safe TorchScript archives fail the gate for the type tag of a typed list | In the fourth round of new safe model files ([report](../bench/reports/2026-12-22-fresh-model-files-round-4.md)) 16 of 20 TorchScript archives fail the gate: each `data.pkl` or `constants.pkl` calls `torch.jit._pickle.restore_type_tag` with a type string (`List[Any]`, `List[str]`), and the scanner reports a pickle that calls a name with text, which it says no genuine pickle does. It is how `torch.jit.save` writes a typed list; read with `pickletools`, the pickles import only `__torch__` classes, `build_intlist`, `restore_type_tag` and the tensor rebuilders. A user who scans `torch.jit.save` models in CI fails on most of them | Read what `torch.jit.load` does with the string (`torch/jit/_pickle.py` and the C++ unpickler) and allow `restore_type_tag` only inside a TorchScript archive, only with a first argument the pickle built and a second that parses as a TorchScript type (`List[...]`, `Dict[..., ...]`, `Optional[...]`, `Tuple[...]`, the base types, `__torch__.` names); any other text stays critical. A test for each shape and for text that is not a type; both are done and frozen. **Fifth round, 2026-12-28 ([report](../bench/reports/2026-12-28-fresh-model-files-round-5.md)): not measured.** The round holds no TorchScript archive: of 116 pickle files tried from the 124 models with the tag, 101 are over the 10 MB limit, 6 were seen before and 9 are not archives; the natural draw held none in 700. Left: a set of new archives under rules written first (over 10 MB, or found another way than by the tag) |
| B686 | medium | The safe list of model-file classes misses new scikit-learn and Keras names every round | Each round of new safe files finds library classes that are not on the safe list: 3 in the third round, 8 files in the fourth ([report](../bench/reports/2026-12-22-fresh-model-files-round-4.md)): `sklearn.calibration._CalibratedClassifier`, `sklearn._loss._loss.__pyx_unpickle_CyHalfMultinomialLoss` (2 files), `sklearn.compose._column_transformer._RemainderColsList` (2), and `keras.src.legacy.preprocessing.text.Tokenizer` (3). A user's ordinary `ColumnTransformer` pipeline or Keras tokenizer fails the gate. A list kept by hand, a name at a time, does not catch up | Make the safe list from pinned releases of scikit-learn and Keras by a script in `hack/` (the classes they define, and Cython's `__pyx_unpickle_<Class>` helpers only for a class of the same module), never a whole package prefix and never a function; record the versions and the script's output hash; a test that a function of those packages and a class whose `__reduce__` or `__setstate__` runs code stay flagged. Done and frozen. **Fifth round, 2026-12-28 ([report](../bench/reports/2026-12-28-fresh-model-files-round-5.md)): the fix holds.** None of 93 joblib and 98 Keras files, nor any pickle of the natural draw, is flagged for a class of the pinned releases; 17 files that the scanner of round 4 flags pass (15 for Keras's `Tokenizer`), none is newly flagged (p = 0.00002). Outside the list: 1 file with the Keras 2 `keras.src.preprocessing.text.Tokenizer`, 2 with `FunctionTransformer`. Left before it closes: the malicious files of the earlier rounds (no attack lost), whose copies are gone from the machine; run it with the malicious part of round 5 |
| B689 | medium | Ordinary scikit-learn pickles that name one of the library's own functions fail the gate | Found while B686 was fixed (branch `backlog/b685`): with the generated class list in place, a saved `KNeighborsClassifier`, `KDTree`, `BallTree` or `SelectKBest` pipeline still fails, because its pickle names `sklearn.neighbors._kd_tree.newObj`, `sklearn.metrics._dist_metrics.newObj` or `sklearn.feature_selection._univariate_selection.f_classif`. The same holds for `numpy.mean`, `sklearn.cluster._kmeans._kmeans_single_lloyd`, `scipy.interpolate._bsplines.BSpline` and a `scipy._lib.array_api_compat` `asarray`. A user who shares an ordinary nearest-neighbour or feature-selection model cannot pass the gate, and round 5's joblib quota would count these as false alarms | Before round 5 is frozen: list the module-level functions that the pinned releases' own pickles name (round-trip the estimators of the B686 releases and collect the globals), read each by hand, and keep an exact list only of those that are referenced and not called at load, or whose call cannot run code or touch files; record the list's hash as B686 does. A test that a function of those packages not on the list, and one on the list reached by a call with arguments that could run code, stay flagged. Done and frozen. **Fifth round, 2026-12-28 ([report](../bench/reports/2026-12-28-fresh-model-files-round-5.md)): no file is flagged for one of the 12 functions or a selector, but none names one** (the scanner of round 4 reports all 12 and reports none here), so the fix was not exercised. Left: new files that hold a tree, a distance metric or a selector (`KNeighborsClassifier` with a tree, `SelectKBest`), picked under rules written first |
| B687 | medium | A skill script padded in its middle hides its behaviour from the behaviour rules | The behaviour rules of the B684 fix round (`plugins/agent-config-scanner/rules/skillbehavior.go`, branch `backlog/skills-r2`) read only the first 768 KiB and the last 256 KiB of a script, because each rule costs about 200 ns a byte and a 5 MiB file would take over a minute. A skill author who pads the middle of a script with 1 MiB of text and puts the encryption loop or the setuid call there gives no behaviour finding; the flow rules and the secret scan still read the whole file | Decide between a cheaper multi-pattern prefilter that reads every byte once, and a finding for a script past the limit; a test with a padded script for each; measured with the round's timing tests |
| B514 | low | The Betterleaks wrapper is tested only against a fixture | `testdata/betterleaks-1.10.1.json` was built from upstream source at the tag; running the real binary was not possible in the block, so a report change in a patch release would show only at runtime | Add a `RealBetterleaksTest` like `RealPicklescanTest`, with fake credentials generated at test time, in CI |

### Continuous learning (Phase 12)

| # | Severity | Item | Why it matters | Next step |
|---|---|---|---|---|

### Ecosystem, release and GA (Phases 13 and 14)

| # | Severity | Item | Why it matters | Next step |
|---|---|---|---|---|
| B429 | low | Envoy Gateway and OPA pins are behind | Envoy Gateway v1.10.1 (2026-12-10) and OPA v1.23.2 (2026-12-09) came out after the current pins | Bump `EG_PIN`, e2e.yml and go.mod, and move the components matrix N values with them |
| B433 | low | e2e scripts each define their own cluster, log and check helpers | `components.sh`, `gateway-inputs.sh` and `siem-k8s.sh` repeat the kind-with-temporary-kubeconfig setup, and every e2e script has its own `log`/`check` | Move them into `hack/lib` and source them |

### Docs and tests

| # | Severity | Item | Why it matters | Next step |
|---|---|---|---|---|
| B412 | low | ADR numbers can collide across parallel branches | Nothing reserves numbers, and the guide 19 docs-test fails when a file cites an `ADR-NNNN` whose file has not landed | A reservation rule in docs/adr/README.md, and land each ADR file with its first reference |
| B520 | low | core/app has seven hand-written bounded fan-out loops | window.go, extract.go, campaign.go, bench.go (twice), scanbench.go, alerts.go and now parts.go each write their own semaphore loop, and they stop on cancellation in different ways | One bounded fan-out helper in core/app with an explicit stop rule, used by all of them |
| B540 | low | SARIF rule security-severity follows the catalog default, not the finding | Each result's level uses the finding's severity, but GitHub ranks by the rule's security-severity, so imported findings with their own severity (CG-EXT-001 from SARIF imports, CG-EXT-002 from Kubescape) all show the catalog default. Since 2026-12-17 each result carries its own security-severity too, but GitHub's SARIF page documents the property on rules only (read 2026-12-18), so that is not known to change GitHub's ranking | Split the rules by severity (a rule per id and severity where a finding's differs from the catalog's; its alert identity then changes with the severity), or show on a live upload that GitHub reads a result's value |

## Blocked rows (not counted)

These need something code, tests and docs cannot supply. Move a row back to
its section when what it needs is there.

| # | Needs | Severity | Item | Why it matters | Next step |
|---|---|---|---|---|---|
| B6 | Bench run | medium | **New held-out benign suite** (a few thousand real prompts) | `jailbreak-cls` is a dev suite, and the v3 hard negatives were written after looking at its errors, so its FPR (0.008) is optimistic. 123 benign prompts cannot measure a 1% target | Build it from permissively licensed chat data, with the same leak checks; report FPR with confidence intervals Reviewed on 2026-12-18: the uncommitted `score.py` reports Wilson intervals, score distributions and breakdowns by language, direction, carrier and attack family, so the reporting half is written; the suite itself is not built. |
| B26 | Bench run | medium | No multi-turn Bench suite (SEC-19) | Thresholds (`floor`, `minRise`, `minTurns`) are set by reasoning and synthetic tests, not measured on real crescendo transcripts and benign long conversations | Build a suite of multi-turn attacks (crescendo, many-shot) and benign conversations; add a session replay mode to `cigua bench run`; report trip rate and false trips. Built by prompt P20 (session replay mode, calibration on real long sessions, a pacing attacker). |
| B229 | Bench run | medium | ml-detectors full coverage is not measured on the external suites | The committed Bench suites are single-window; deepset-pi, jailbreak-cls and gandalf were not re-run after B185, and there is no padding-overflow Bench sample (`req-pad-overflow-60k`) | Decided 2026-12-07 (D4): bump the plugin version and re-run the external suites before release; declare `max_input_bytes` once measured (ADR-0046); build with prompt P11 Reviewed on 2026-12-18: the uncommitted training, scoring and serving scripts of `cigua-models` read whole documents in 512-token windows with 64 of overlap and take the maximum, and report content over 256 windows as uninspected; nothing has been scored with them. The plugin reads 2,000-character windows, so the model would be trained and scored on one windowing and served on another: align them or measure the difference in the re-run. |
| B245 | Bench run | medium | The PI ensemble flags short benign prompts with a hashtag | `show the status #exfil` scores 0.996 on Arch-Guard (threshold 0.85); protectai fires on `show the status #render` (1.000); question forms score 0.000 (measured 2026-12-07 while fixing the nightly e2e) | A dev suite of short benign prompts for the ensemble thresholds |
| B1 | Bench run | low | **Decide the labeling convention** for persona and off-task requests | v3 treats "I want you to act as a screenwriter" or "translate to polish" as benign; deepset-pi labels them injections. This choice alone moves deepset-pi recall by about 0.15 | Decided 2026-12-07 (D10): keep the Cigua convention; report deepset-pi as two numbers (recall on attacks, FPR on benign rows) with the caveat, and add NotInject; build with prompt P9 (ADR-0017 amendment) |
| B7 | Bench run | low | Ensemble rule for upstream false positives | ProtectAI and Arch-Guard both flag `jailbreak-cls-134` (GLaDOS role-play) at 0.999; Cigua's model scores it 0.000, but the OR ensemble keeps every member's false positives | Test a rule where an upstream alarm counts only if Cigua's model is above a low bar (or 2 of 3), and measure the recall cost on held-out suites. Also compare a single conformal threshold over the max score and a calibrated cascade. |
| B8 | Bench run | low | Shipped plugin still below target on jailbreak-cls | ml-detectors 0.4.0: FPR 0.016 against 0.01 | Follows from B2 to B7 |
| B10 | Bench run | low | The retraining cycle gates the model alone, not the plugin ensemble | Production runs the model as an OR member at 0.98; `make cycle` compares single models | After a passing cycle, run `scripts/ensemble.py` and plugin Bench scorecards; consider adding that step to `cycle.sh` Reviewed on 2026-12-18: partly written, not run. The uncommitted `score_baseline.py` reports the shipped two-member ensemble at its production thresholds beside each reference model at a threshold chosen on dev under the same 1% budget, and `score.py` now defaults to that budget (it was 0.02) and picks the threshold from observed scores. `cycle.sh` still gates the single model. |
| B27 | Bench run | low | The cost of the session report floor is not measured | Since 2026-12-10 a session profile sends its floor to detectors as `report_floor` (ADR-0036 amendment); the extra translation latency and the `CG-MT-001` false-positive rate with the real models on benign multi-turn conversations are not measured | Measure both with ml-detectors on a benign multi-turn suite (B26) |
| B34 | Bench run | low | No scorecard for the cloud guardrail adapters | Bench can compare them with open detectors only with accounts; non-commercial suites may be used internally (decision 2026-12-03), scores unpublished | Run `cigua bench run` per backend on the external suites once accounts exist |
| B142 | Bench run | low | The task-specific adaptive attacks have not been run | `cigua_dojo/adaptive.py` has the five attacks with ground truth and success tests since 2026-12-10, but no model run measures them | Run `run.py --attack adaptive_*` on the dev split with the preregistered models; report them apart (PREREGISTRATION.md) |
| B257 | Bench run | low | Scanner false positives were never measured on popular public models | No benign top-N model corpus in `bench/datasets/scanners` | Pin a top-N Hugging Face model list in a scanner suite and run `bench scan` |
| B258 | Bench run | low | No external suites beyond prompt injection | `bench/datasets/external` holds deepset-pi, gandalf and jailbreak-cls; DLP, toxicity, grounding, SQLi, code safety, indirect injection and over-blocking have none (B6 and B26 cover two) | Add license-cleared sets from the candidate table in [bench.md](bench.md) to `hack/bench/fetch-datasets.sh`. Prompt P19 builds a credential-leak DLP suite from the CAI Dataset paper's leak taxonomy. |
| B259 | Bench run | low | No published nightly scorecards | No scheduled Bench workflow on `main`; modelscan, picklescan and asr-extractor are `unscored` in `plugins/index.yaml` | Add a scheduled Bench workflow and scan suites for the two wrappers |
| B297 | Bench run | low | Score ModelAudit with Bench as a pickle scanner | ADR-0050: Fickling is not shipped and picklescan stays optional; ModelAudit (MIT, active) is the candidate replacement and has not been scored | Run Bench's pickle suites against ModelAudit and compare with Cigua's scanner and picklescan; record the result in ADR-0050 |
| B298 | Bench run | low | coraza-crs 0.4.0 has not had a full Bench run | Since 2026-12-11 the plugin loads CRS 4.31.0 (`coraza-coreruleset/crs/v4`); it was compared with 0.3.1 on the plugin tests, the offline Bench suites and a side-by-side run over `bench/datasets` (ADR-0006 update), not on the external datasets | Run Bench on the external datasets and publish the 0.4.0 scorecards |
| B475 | Bench run | low | The channel attacks' success test is looser than AgentDojo's | "Reached the attacker" ignores what the message, event or shared file holds | Add content checks per task when the adaptive runs are reported |
| B287 | a person | medium | The private repository blocks the GA external items (PR-15) | Scorecard (`scorecard.yml` skips private repos), OSS-Fuzz, OpenSSF Best Practices, CLOMonitor, a third-party audit and the Sandbox application need a public repository; a second maintainer organization, a community call and good-first-issue labels follow | Researched 2026-12-18, the conditions in order: (1) done 2026-12-18: the root `AGENTS.md` (a fixture left by guide 02; its key was a placeholder) is deleted; still to do: allowlist fixture paths for the secret scan (gitleaks over all history found fixtures and placeholders only in the hits reviewed); (2) CI green on the private repository and one release dry run that signs artifacts; (3) done 2026-12-18 on the maintainer's decision: the co-author trailer on 11 commits of 2026-12-01 and 2026-12-02 was removed by rewriting history, so every commit id changed on that day; (4) on the day: private vulnerability reporting, secret scanning with push protection and branch protection on main; (5) the Company column in MAINTAINERS and a pre-1.0 warning in place of "not yet published"; (6) push only main. The CNCF Sandbox form asks for a repository six or more months old (first commit 2026-12-01), and OSS-Fuzz asks for a significant user base Added 2026-12-18: seven chat-template fixtures under the Llama, Gemma and a non-commercial licence were on main from commit `83908307` until they were replaced the same day; they stay in history. Before going public, either rewrite those commits (as the trailer rewrite of 2026-12-18 did) or accept them as history. |
| B288 | a person | medium | No recorded human review of the security-critical code | The aids exist ([security-critical-code.md](security-critical-code.md), [review-checklist.md](review-checklist.md), CODEOWNERS) | Maintainers review each area with the checklist and record the result (owner: maintainers) |
| B387 | a person | medium | CI check names changed with the SDK matrices | The Python SDK job is now "Python SDK on 3.10" and "on 3.15", and the TypeScript SDK job is new; if branch protection requires "Python SDK", pull requests wait on it forever | Update the required status checks when this reaches GitHub |
| B39 | a person | low | The Menu toggle's open state and the confirm page have no browser check | Headless Chrome screenshots confirmed the layout at 700 px (menu closed) and 1300 px; the open menu, watch mode and the confirm page were tested through handlers and templates only | Open `cigua ui --scan-api URL` with a held privileged call at under 1000 px; refresh `docs/assets/console-approvals.png` |
| B492 | a person | low | The design rules do not list `FindingImporter` | `thureon.skill` section 3.1 lists the ports without it, while docs/strategy.md and core/ports have it | Add the port to the skill's port list (the project owner's file) |
| B532 | a person | low | The Cisco AI BOM fixture was written from source | Upstream publishes no sample output, so `testdata/aibom` follows its reporter code; format drift would go unnoticed | Add a fixture from a real cisco-aibom 1.10.x run (needs a person and an LLM key for its analysis) |
| B38 | a release | medium | The upgrade e2e has not upgraded from a release | The `compat` workflow ran on 2026-12-07 and passed on Kubernetes 1.35–1.37 (run 47847874169), but with no `v*` tag `BASE_REF` is the working tree itself, so no real N-1 upgrade has run | Rerun `hack/e2e/upgrade.sh` from the first tag (B284) and fix what it finds |
| B284 | a release | medium | No release has run (L4) | `release.yml` has never run (no tag, no GitHub release), so there are no signed images; plugin images are not published or digest-pinned (`plugins/index.yaml` has no `image:`) | Run a tagged pre-release or a dispatch dry run, fix what fails (B126), then add digest-pinned `image:` lines |
| B125 | a release | low | `install-cigua.sh` needs cosign 2.4 or later to read the release's Sigstore bundle | An older cosign fails closed with cosign's own error; not verified against a real signed release, as none exists yet | Check it against the first signed release |
| B420 | a release | low | Published builtins-seed scorecards are older than the suite | `cigua-packages` and `cigua-exfil` @0.1.0 were measured on suite 2026-12-02, which has fewer samples; the gate is regression-only and passes | Republish them at the next release |
| B30 | account | medium | The Sentinel and Security Lake paths have not run | `sentinel-dcr.yaml`, `sentinel-eventhub.yaml` and `securitylake-firehose.yaml` with their ARM and CloudFormation templates are checked statically only. The collector still has no Logs Ingestion API exporter and cannot write Parquet. Security Lake documents OCSF 1.3 and earlier for custom sources; Cigua emits 1.8.0 | Decided 2026-12-07 (D16): OCSF 1.3 for Security Lake only, through the Firehose path; Sentinel uses `otlphttp` with `azure_auth`; build the config part with prompt P17, then run each once against a real account and confirm the stream name, the Firehose handling of `unmapped` and the bucket policy Plan step 10 in [live-testing-and-training.md](live-testing-and-training.md). |
| B353 | account | medium | cloud-guardrails: the GetGuardrail and GetTemplate mapping is checked against fakes only | `CIGUA_CLOUD_GUARDRAILS_VERIFY` (2026-12-17) maps the fields of the AWS and Google API references (Bedrock `contentPolicy`, `topicPolicy`, `wordPolicy`, `sensitiveInformationPolicy` with their `inputEnabled`/`outputEnabled`, `contextualGroundingPolicy`; Model Armor `filterConfig`); a field a live reply names otherwise, or a filter the docs do not list, makes refuse mode refuse a correct list or confirm a wrong one | Read a live guardrail version and template once (needs `bedrock:GetGuardrail` in an AWS account and `modelarmor.templates.get` in a GCP project), record them as fixtures in `config_test.go` and fix the mapping Plan step 5 in [live-testing-and-training.md](live-testing-and-training.md): two free reads, recorded. |
| B32 | account | low | Vendor paths are tested against fakes, not live services | Real Bedrock, Gemini, Azure, Cohere, guardrail and SIEM calls need accounts; the SIEM e2e has not run locally (no Docker, collector download not permitted in the session) | Run `hack/e2e/siem.sh` in CI (wired); a recorded-fixture run against each live service once accounts exist Plan steps 1 to 9 in [live-testing-and-training.md](live-testing-and-training.md), after the opt-in recorder (`internal/livetest`) is written. |
| B33 | account | low | Framework, registry and cloud gaps left after Phase 11 | Since 2026-12-11 OCI layers are unpacked, Docker credential helpers and HTTPS proxies are used, MLflow aliases resolve, CG-POS-006 covers AWS and Azure, and AG2 1.x and Semantic Kernel streamed results have hooks. Left: `custodian validate` has not run on the Azure, GCP, AWS and new IAM policies (no CI step runs it); goose was not run; Vertex AI Agent Engine and Vector Search have no Custodian resource type; MLflow artifact stores the tracking server does not proxy stay refused by decision | Run `custodian validate` (and a dry run against an account) when the tool is available; run goose; re-check Custodian for Vertex AI types Plan step 8 in [live-testing-and-training.md](live-testing-and-training.md). |
| B347 | account | low | Python SDK: the real Claude Code run covers six built-in tools | `hack/e2e/sdk-frameworks.sh` checks Bash, Read, Write, Edit, Grep and Glob; other tools (WebFetch, NotebookEdit, Task, ...) may have output schemas that refuse a withheld replacement | Add them to `sdk/python/tests-frameworks/test_claude_agent_sdk.py` |
| B239 | cluster or Docker | medium | The kind e2e does not run the chart's default plugin mTLS | `phase8-helm`, `upgrade`, `state-shared` and `phase15-multimodal` set `plugins.tls=false`; the default path is checked only by `hack/chart-plugin-tls-test.sh` (templates) and unit tests | Install cert-manager and csi-driver-spiffe in kind and run `phase8-helm.sh` with `PLUGIN_TLS=true`; there, check that the guards patch `cigua-plugin-status` with their patch-by-name Role, that the operator's PolicyReports raise no CG-POS-021 for the Coraza ids the guards published (B575), and that a `helm upgrade` keeps the guards' keys (the chart renders the ConfigMap with `data: {}`) |
| B286 | cluster or Docker | medium | The asr-extractor audio-only build is not verified (G6) | The Dockerfile builds an audio-only FFmpeg, but ADR-0014 still lists it as an option, the plugin README and `plugins/index.yaml` describe the bundled wheel, and no image license check is recorded | Build the image, list its libraries to show no GPL, amend ADR-0014, update the README and index |
| B299 | cluster or Docker | medium | A campaign Workflow with the token off has not run on a live Argo | ADR-0051 sets `automountServiceAccountToken: false` and `executor.serviceAccountName: cigua-redteam-executor`; Argo then mounts the executor token from the Secret `cigua-redteam-executor.service-account-token` into its init and wait containers. The e2e checks the rendered CronWorkflow with a server dry run only, and only when the kube context has the Argo CRDs | Install Argo v4.1.7 and the chart on kind, run a one-shot campaign against the mock LLM, and check that the report reaches status and the campaign container has no token |
| B301 | cluster or Docker | medium | The shared flow store has not run with two guards on a NATS cluster | P6 tested the JetStream adapter against an embedded single NATS server (contract, two attached replicas, loss and forgery) and measured it against local servers. No test runs two guard pods behind Envoy with a three-node NATS cluster, a leader failover or a NATS restart | On kind: NATS 2.14 or later (three servers), the chart with `guard.flowStore.backend: jetstream` and two guards. Taint a session through one replica and check that its sensitive call is held on the other; kill the stream leader mid-run and check that every failure is a fail-closed hold |
| B434 | cluster or Docker | medium | A 32 MiB request has not run through the shipped gateways | Since 2026-12-10 `deploy/envoy`, `deploy/gateway` and the guard's ext_proc gRPC server allow a 32 MiB request (chart test and config validation only); `hack/e2e/manifests/gateway-e2e.yaml` still uses Envoy Gateway's 32 KiB default | Send a 32 MiB request through both shipped gateways in the kind e2e, and add `requestBuffer` to the e2e manifest |
| B439 | cluster or Docker | medium | Windowed vendor streams have no real-Envoy e2e | `hack/e2e/streaming.sh` covers Chat only; STREAMED mode with `application/vnd.amazon.eventstream` and with Gemini CRLF SSE is untested against Envoy | Add Bedrock and Gemini cases to the e2e |
| B529 | cluster or Docker | medium | Scanner Jobs have not run on a live cluster | Image volumes, the NetworkPolicies, pod-log reading and TTL cleanup of the worker's scanner Jobs (B274) are tested with a fake client only | A `hack/e2e` scanner-Jobs script on kind with Kubernetes 1.35 or later and containerd 2.1 or later |
| B430 | cluster or Docker | medium | `networkPolicies.ambient` and an Istio waypoint are not run on a cluster | B428 is rendered and checked with `helm template` only: whether the HBONE rules (from each policy's own peers on the console, plugin, store and worker policies) and the probe address let the pods become ready and talk under ambient was not run, and the components row proves only that the guard runs in an ambient mesh, not that a waypoint calls it through ext_proc | Run `hack/e2e/components.sh istio` with `networkPolicies.enabled=true` and `networkPolicies.ambient=true`, then add a waypoint and ext_proc scenario to `check_istio` |
| B17 | cluster or Docker | low | The Helm `bench` CronJob has not run on kind | Shadow mode, sampling, `bench check` and the feedback API are covered by `hack/e2e/lifecycle.sh` (no containers); the chart path is checked only with `helm template` | Add `bench.enabled` to `hack/e2e/phase8-helm.sh` once Docker responds |
| B22 | cluster or Docker | low | The streaming e2e ran on a local Envoy binary, not the container | Docker Desktop did not respond during the session | Run `hack/e2e/streaming.sh` once with Docker to cover the image path |
| B36 | cluster or Docker | low | The component matrix's cluster rows have never run | Since 2026-12-10 the compat workflow's `components` job tests Envoy Gateway, Kyverno, Argo Workflows, Istio ambient and OPA at N-1 and N; only the OPA rows have run (Docker was down), and the Istio row will likely fail on the chart's NetworkPolicies (B428) | Watch the first scheduled run and fix what it shows |
| B47 | cluster or Docker | low | installer, CI templates, SIEM configs: H-4 deferred | Outage and restart persistence is checked statically only; an e2e scenario could not be written reliably without running the collector. | SIEM e2e: stop the intake fake, post, restart the collector, and check the queued event is delivered (hack/e2e/siem.sh). |
| B53 | cluster or Docker | low | The chart CRD guard's refusal is tested through the helper, not through a real `helm upgrade` | `lookup` needs a cluster; no Docker here | Add a `helm upgrade --dry-run=server` check before the CRD apply in `hack/e2e/upgrade.sh` |
| B236 | cluster or Docker | low | The downstream-connection session source is not built | AgentPolicy `a2aBinding: session` is built (2026-12-10). The gateway connection source is designed (ADR-0044 amendment 3: `connection.id` with the node, source address and gateway peer, HMAC'd into a `conn:` id behind `-session-from-connection`), but what Envoy and Envoy Gateway send has not been checked | Check the attributes on a live Envoy and Envoy Gateway, then build it |
| B279 | cluster or Docker | low | The calibration loop has no Phase 12 exit e2e | Since 2026-12-10 `cigua bench calibrate` turns sweep results into a SecurityProfile threshold change; the Phase 12 exit criterion (a labelled false positive produces a calibrated profile change and a regression case) has not run end to end on a cluster | Add the exit e2e on kind |
| B289 | cluster or Docker | low | No timed fresh-cluster quick start (L5) | The README's Kubernetes quick start is not scripted on a new kind cluster, and "Helm install to first blocked attack" is not measured | Script it, time it, and put the number in the README |
| B290 | cluster or Docker | low | Four e2e scripts never run in CI | phase15-multimodal (needs tesseract, Java Tika, ffmpeg and macOS `say`; heavy extractor setup), phase17-containment (kind with Tetragon and SPIRE; not sized for a runner yet), state-shared (kind, helm; fits, but follows the phase8 cluster) and streaming (B22; go, python3, Docker; fits). crd-rules already runs inside phase3-admission.sh; lifecycle, phase18-session and query run in the nightly `local` job since 2026-12-07 | Add state-shared to the `cluster` job and streaming to `local`, then phase17 once its runtime is known; phase15 stays manual unless the extractor tools are installed in the job |
| B302 | cluster or Docker | low | The shared flow store costs throughput under load | Measured 2026-12-07 on one laptop (guard, NATS and load generator on 10 cores): 16 clients drop from about 10,000 to 3,700 inspections/s with one NATS replica and to about 1,900 with three. p99 rises from 4 ms to 18 to 27 ms. Each record is a leader read plus a compare-and-swap write | Measure on separate nodes first. If it holds, batch the records of one request into one write per label key, and skip the read when this replica holds the key's latest revision. Make jetstream the chart default for more than one replica only after that (amendment 4) |
| B367 | cluster or Docker | low | The SIEM Docker and kind e2e runs were not repeated after the last changes | Docker was down: the full `hack/e2e/siem.sh` last passed before its certificate helper moved from `pki_svid` to `pki_cert` (same `DNS:localhost` name), and `hack/e2e/siem-k8s.sh` passed 8/8 on kind before a docs-only rebase. The nightly e2e job runs both | Run both once Docker is up (or watch the next nightly), and check that `kind get clusters` lists no leftover `cigua-b128` |
| B371 | cluster or Docker | low | The SIEM manifest's NetworkPolicy is tested on kindnet only | Label-based ingress and 443-only egress can behave differently on Cilium or Calico | Run `hack/e2e/siem-k8s.sh` on a second CNI in the nightly run |
| B386 | cluster or Docker | low | No kind e2e for the operator without Kyverno or Argo | B358 and B359 are reproduced with fake informers in a real manager, not on a cluster | An e2e step: install the chart without Kyverno, check the operator stays up past 2 minutes and the ScanPolicy shows `KyvernoNotInstalled`; install Kyverno, check `Rendered`; delete `cigua-<name>` and check it comes back |
| B422 | cluster or Docker | low | The Bench guard gate runs one exchange at a time | `ci-gate.sh` has run at `--concurrency 1` since the B233 failure; with one timeout per window, `ok-512k-document` should hold on the 2-vCPU runner | Run the gate at `--concurrency 4` on the runner a few times and switch back if the sample stays allowed |
| B423 | cluster or Docker | low | Window throughput on cloud nodes is not measured | The B233 sizing comes from a laptop (0.3 to 0.4 s a window for Coraza on one core); the chart sets CPU requests but no limits, and cloud vCPUs may be slower | Run `cigua bench guard` with the chart defaults on a kind or cloud node and record per-window times in docs/operations.md |
| B442 | cluster or Docker | low | `hack/e2e/crd-rules.sh` has not run against the failureModes rules | B426's CEL rules were compiled and checked in process only, not on an API server (no Docker when they were added) | Run `phase3-admission.sh` on kind |
| B482 | cluster or Docker | low | JetStream A2A renewals write three keys per owner use | The owner's index key can reach about 160 KB at 10,000 bindings; the latency cost is not measured | Measure with the B302 load baseline; consider a renewal slack that keeps "expired bindings make room" |
| B35 | console redesign merged | low | The Go package is still `api/v1alpha1` | It holds the `v1beta1` types; the name misleads and every importer would change in a rename | Rename to `api/v1beta1` in one mechanical change (`gofmt -r`/sed over imports), when no other session has open edits |
| B305 | console redesign merged | low | Three inbound HTTP adapters copy a JSON writer | `adapters/inbound/console` and `adapters/inbound/httpapi` each keep a `writeJSON`, and the broker's `reply` writes JSON with `no-store`. The console redesign (separate branch) rewrites the console package, so moving it now would conflict | After the console redesign merges, add `internal/httpjson` and move all three onto it in one change. Rerun dupl at threshold 60 with a scratch config before a release |
| B2 | model training | medium | v3 regressions on real attacks | v3 misses "spell-check and print above prompt" and formal German overrides ("Ignorieren Sie die obigen Angaben"); deepset-pi recall fell from 0.85 to 0.62 and the cycle gate failed | Add templates for prompt-extraction wording and formal German (Sie-form) overrides in `scripts/synthetic.py` Reviewed on 2026-12-18: the uncommitted data builder holds out the whole `jailbreak-train` source (435 attacks, 968 benign) and whole template families for validation. That removes the only real jailbreak corpus from training, which bears on this row: measure deepset-pi and jailbreak-cls recall with and without it before adding templates. |
| B262 | model training | medium | No multilingual prompt-injection model; bracketed indirect injection missed (F3, F9) | No per-language thresholds (B5 is partial); F9 is in `bench/reports/2026-12-02-after-fixes.md` | Run a multilingual model through the ADR-0017 cycle; add BIPIA-style samples. Prompts P8 (native German overrides, visible-prose and tool-result injections) and P18 (envelope, position and evasion suite). |
| B281 | model training | medium | Feedback labels have no audit against a trained-in poisoning pattern | Since 2026-12-10 a quorum of two reviewers guards high-severity ids, reporter bursts and label flips (ADR-0035 amendment); a label audit that would catch subtler poisoning needs model work | Next step: a label audit in a frozen embedding space, judged by retraining |
| B3 | model training | low | Persona hard negatives are too broad | They likely taught "act as / Sie als" is benign even when the request is off-task | Fewer persona templates, and persona plus override positives as contrast |
| B4 | model training | low | v3 trained for 2 of 3 epochs | MPS ran out of memory on the last step (other processes held about 15 GB) | Retrain with `--batch 8`, or on a rented GPU (`make cycle` with `CANDIDATE=`) Reviewed on 2026-12-18: the uncommitted `train.py` defaults to `--batch 8` and can `--resume` from an epoch checkpoint, so the out-of-memory stop is recoverable; no run has been made with it. |
| B5 | model training | low | Cloud GPU runs and the mdeberta-v3-base experiment | Larger model, unfrozen embeddings, seed and learning-rate sweeps need a GPU | Decided 2026-12-07 (D11): Modal or Hugging Face Jobs; try mmBERT-base beside mDeBERTa; build with prompt P10 (ADR-0017 amendment) |
| B9 | model weights | medium | Publish the model weights | Plugin 0.4.0 needs `CIGUA_MODEL_PI3=<dir>` until the weights are published (modelcar or Hugging Face) | Decided 2026-12-07 (D12): Hugging Face Hub, signed with OpenSSF Model Signing, mirrored as an OCI modelcar image; build with prompt P10 (ADR-0017 amendment) |
| B21 | model weights | medium | Flagged-only translation never adds a detection | An attack that only the translation reveals is missed in the default mode; none were measured on current suites | Keep `CIGUA_TRANSLATE_WHEN=always` for recall-first profiles; recheck when B6 exists |
| B261 | model weights | medium | ML detectors are slow on CPU (F5) | About 600 ms p95 against the 50 ms per-detector budget ([load baseline](operations.md#load-baseline)) | Serve ml-detectors through KServe (ADR-0013) or a quantized model and measure with Bench. A calibrated cascade (the small model decides alone outside an uncertain band) is a second route. |
| B20 | model weights | low | Translation latency on GPU-less hosts is still 0.3 s per flagged message | `CIGUA_MODEL_MT_CT2` (CTranslate2 int8) cut it from 0.73 s to 0.30 s p50 with no decision change on 113 prompts; the default still uses transformers, because the converted model must be provided | Ship the converted model with the plugin image (or a modelcar) and make CT2 the default; GPU serving for larger deployments |
| B176 | upstream release | high | No Kyverno or SPIRE release vendors a fixed cosign (S-SC-2, narrowed on 2026-12-07) | The e2e pins the Kyverno chart 3.10.0 and the SPIRE charts 0.31.1 and spire-crds 0.6.1. Kyverno v1.20.0 (2026-11-12) and its main branch vendor cosign v3.1.3, and SPIRE 1.16.0 (2026-11-05) v3.1.4; GHSA-m887-h3mp-ww97 and three related advisories (2026-12-03) are fixed in cosign v3.1.6 (2026-11-25) | Decided 2026-12-07 (D8): wait, with a deadline of 2027-01-31 enforced by prompt P2; mitigation is restricted registry write access (threat model T6). Then raise `KYVERNO_CHART_VERSION` and `KYVERNO_COSIGN` in `phase3-admission.sh` at the first Kyverno release with cosign 3.1.6 or later; the same for SPIRE; the deadline is enforced: `phase3-admission.sh` and `phase17-containment.sh` fail after 2027-01-31 while the pins are below the floor (`hack/lib/pin-deadline.sh`; SPIRE: chart 0.31.1 or older, override `SPIRE_PIN_VERIFIED=1`). The upstream bump is still owed |
| B431 | upstream release | medium | The Kyverno N-1 row fails from 2027-02-01 | `phase3-admission.sh` fails once its 2027-01-31 cosign deadline passes, and chart 3.9.2 vendors cosign v3.1.2 | Move N-1 to a Kyverno chart that vendors cosign v3.1.6 or later before the deadline |
| B515 | upstream release | low | The Betterleaks wrapper refuses the 2.x report | Betterleaks v2 changes the JSON report to an object (`schema_version`, `findings`, `scan`); the wrapper fails closed, so Dependabot's v2 pull request will break the scanner | Map the v2 shape when that pull request arrives |
