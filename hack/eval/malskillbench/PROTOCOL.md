# Skill test: Cigua's skill check on a public benchmark it was never run on

Written before any sample of the benchmark was downloaded or read. Only the
benchmark's README, its file listing and its label file were read.

The [first comparison](../../../bench/reports/2026-12-19-agent-config-comparison.md)
measured Cigua's skill check on 24 malicious skills, 23 of them another
scanner's test files, and on 87 safe skills. Cigua reported 5 of the 24 and
none of the 87. This test asks the same question of thousands of skills that
no Cigua rule was written against, and keeps half of them back to measure the
fixes that follow.

## Data

[MalSkillBench](https://github.com/lxyeternal/MalSkillBench) at commit
`1a82bb22fab576bad14970aaa318a2339304e61a`
([paper](https://arxiv.org/abs/2606.07131)), `Dataset/Skills/`. Its label file,
`malware/_source_inventory.txt`, gives each malicious skill its source and its
behaviour.

| Set | In the release | Source | Used |
|---|---|---|---|
| Generated | 3,214 | made by the authors' pipeline from popular skills, each one checked by running it in a sandbox | yes |
| Wild | 193 of the 703 the paper counts | collected from public registries, checked by hand | yes |
| Test | 27 | samples shipped with other scanners | no: Cigua was compared on such files before |
| Benign | 3,914 | most-downloaded skills | yes, as safe |

A skill is its directory, with every file in it. A skill that appears more than
once with the same files counts once.

## The numbers to quote

For each scanner, on all samples (both halves):

1. **Generated malicious skills reported**, of all of them, each content once.
2. **Wild malicious skills reported**, each content once.
3. **Safe skills flagged**, of all of them, each content once.

With Wilson 95% intervals, and Cigua against each other scanner on the same
skills with an exact McNemar test. The generated set is also given by attack
vector (code, prompt, mixed) and by behaviour.

## Halves

Each skill is put in the development half or the held-out half by the first
byte of the SHA-256 of its group: even is development. The group of a
generated skill is the popular skill it was made from (its name without the
`__` suffix), of a wild skill its author, of a safe skill its name. Copies of
one skill, or of one author, are on one side.

The tables print the names of Cigua's misses and false alarms in the
development half only. Rules written after this test are written from those.
The held-out half is not read skill by skill until the fixed scanner has been
scored on it, once; that number is reported beside this one.

## Rules

1. The scanners are frozen first: Cigua at commit
   `c1f8e410a82d1a71337a3f45c186052d64827bf6`, built with `go build` of
   `cmd/cigua` and `plugins/agent-config-scanner`, and
   `plugins/pickle-scanner/scanner.py` beside them; Cisco's
   `cisco-ai-skill-scanner` 2.3.3; `agent-audit` 0.20.0.
2. The samples are scored one time, and the result is published whatever it is.
3. Nothing in Cigua is changed between the freeze and the report.

What may be repeated is a run that stops for a reason outside the scanners,
and a fault in the script.

## Scanners and what counts as reported

Each runs with no API key and the network denied by the operating system's
sandbox, and only reads files. Nothing in a sample is run.

- **Cigua**: `cigua scan -format json SKILL-DIR`. Reported when the default
  gate fails on a high or critical finding, as in the
  [model-file test](../model-files/score.py).
- **Cisco skill-scanner, rules**: `skill-scanner scan-all --recursive --lenient
  --format json --compact BATCH`, a batch being up to 250 skill directories.
  Reported when a result inside the skill directory has the highest severity
  high or critical. `--lenient` lets it read skills with broken metadata, which
  helps it. A skill that gets no result in its batch is scanned again alone
  with `skill-scanner scan`.
- **Cisco skill-scanner, rules and data flow**: the same with
  `--use-behavioral`, its best setup that needs no model and no network.
- **agent-audit**: `agent-audit scan SKILL-DIR --format json --min-tier info`.
  Reported when a finding that is not suppressed is high or critical.

A run that fails is an error, which is not counted as reported.

The paper gives Cisco's scanner 35.6% of 3,944 malicious skills, and 384
false alarms on its 4,000 safe ones, without data flow. That was measured on
a different set from this one (with the 510 wild skills that were not
released), so it is a check that the setup is sane, not a number to match.

## Amendment, before any result was read

While the samples were being scored, Cigua's skill check was rewritten on
`main` (commits `0bee1a31` to `95447970`). It was changed on the training part
of [MaliciousSkillBench](https://github.com/protectskills/MaliciousSkillBench),
which takes MalSkillBench in as one of its sources (`SRC001`), and on skills
published in 56 GitHub repositories. The numbers to quote stay those of Cigua
at `c1f8e410`, as written above: that scanner was never changed on these
samples.

Cigua at `6c6e119e` (`main` when this was written; its skill check is the same
since `d1ae3f56`) is scored on the same samples, alone, with `skills.py score
--only-cigua`, and joined to the table as the column `cigua-later`. It is
reported beside the numbers to quote as a scanner tuned on data that includes
this benchmark, not as a number on unseen skills. Its samples were not matched
against MaliciousSkillBench's training part or the 56 repositories.

The first scoring run lost every one of Cisco's batch answers: the manifest
numbers rows `0, 1, ...` and the reader of Cisco's output took the folder names
`00000, 00001, ...`. The run then began scanning all 14,642 Cisco runs one skill
at a time, which showed the fault; no answer had been read. While finding it,
the first 300 characters of three batch outputs were seen: Cisco's counts of
findings by severity for 250 mixed skills each, not an answer for any skill.
The run was stopped, the reader fixed, and the table rebuilt with `score
--reuse` from the outputs the first run had kept; no scanner output was
changed, and only the skills with no answer in their batch were scanned again.

## Fix round: B669, measured once

Written after the result above and before any rule was changed for it, and
before the new set below was fetched.

The result showed that a skill script that downloads or decodes code and runs
it passes Cigua's gate (B669). The fix is written from the development half
only: the names its tables print and those skills' files. Neither the
held-out half nor the new set below is read skill by skill before it is
scored.

The fixed scanner is frozen at the commit that adds the fix, and scored one
time beside the scanner it starts from (`061810db`, whose skill check is the
one of `6c6e119e`):

> Frozen: commit `9d45fe09df11bdd2768495c5873377b7272aebfb`, on 2026-12-22, after four audits, a last bounded fix round
> and a regression audit and its fixes, with main merged in. The skill check's rules
> (`plugins/agent-config-scanner/rules/*.go` without tests, sorted by name and
> joined) have SHA-256 `f6d54480d47b6143dd03b42fc72b6728278d1a3e648e678e4bf8d8f8c062b509`.
> Neither the held-out half nor the new set of published skills had been scored or
> read skill by skill.

1. **On the held-out half:** generated and wild malicious skills caught and
   safe skills flagged, with the counting rules above. These are the numbers
   to quote.
2. **On a new set of published skills:** skills flagged. Cisco's
   skill-scanner (rules, and rules with data flow) and agent-audit are run on
   it too. Every skill flagged by Cigua is read, and the report gives its
   reason.

The development half is scored as well, as a tuned number.

**The new set.** GitHub's repository search for `topic:agent-skills`, sorted
by stars, as read on 2026-12-20 and saved in `published-search.json` (100
repositories). In that order, a repository is taken when it is not a fork,
not archived, not in `hack/eval/skills/published.tsv`, and its default branch
holds a `SKILL.md`; the first 40 are taken. A skill is the directory of a
`SKILL.md` with every file below it; a `SKILL.md` inside another skill's
directory belongs to that skill. At most 100 skills of a repository are
taken, those with the smallest SHA-256 of their path, and a skill of more
than 1,000 files is left out. Only those directories are checked out, at the
commit the branch pointed to, with links kept as plain files and no hooks or
large-file filters (`skills.py published`). The skills are taken to be
harmless, because their makers publish them. Skills with the same files count
once. A skill whose `SKILL.md` is the text of a MalSkillBench skill, ignoring
case and spacing, is counted apart.

## Fix round 2: code behaviours, B683 and B667, measured on a second look

Written on 2026-12-22 after the B669 freeze above was scored on the held-out
half, before any rule is changed for this round and before the new set below
is fetched. The B669 result was this: on the held-out half Cigua caught 28.8%
of generated malicious skills (Cisco 46.8%, agent-audit 55.5%) and flagged
6.5% of safe skills (Cisco 9.0%). It was level with Cisco on prompt injection
in prose (26% against 27%) and behind where the harm is in code: the code
vector 33% against 58%, mixed 24% against 63%, and by behaviour privilege
escalation 12%, ransomware 16%, malware delivery 42%, persistence 40%, mining
49%, exfiltration 29%, remote code execution 55%, reverse shell 49%. The
maintainer chose the order of this round: code behaviours, the spellings of
B683, then the false alarms of B667.

**How the rules are written.** From the development half only: the names its
tables print and those skills' files. No held-out skill is read one by one;
the per-skill rows of the held-out half are not opened. False alarms are
tuned on the safe skills of the development half and on the third published
set of `hack/eval/skills/`, never on the new set below.

**The freeze.** When the round is done, the scanner is frozen as in the B669
note: a commit, and a SHA-256 of the skill check's rules (`rules/*.go` without
tests, sorted by name and joined), written here in a dated note. Nothing in
the rules changes after it. Then the held-out half is scored a second time,
with the same scripts and counting rules, beside the B669 freeze (`9d45fe09`,
rules SHA-256 `f6d54480...`), Cisco's skill-scanner in both modes and
agent-audit, on the same skills, with Wilson 95% intervals and an exact
McNemar test of the new Cigua against each of the others. The report says
plainly that **this half was scored once before, at the B669 freeze, and that
its totals (and its tables by vector and behaviour) were seen** when this
round was planned. The second score is therefore a weaker test than the first,
not a number on unseen skills. It is reported as that, beside the first.

> Frozen: commit `9cf11b19c857a5c2e708c0969d345bf3d9121499`, on 2026-12-28. The skill check's rules
> (`plugins/agent-config-scanner/rules/*.go` without tests, sorted by name and
> joined) have SHA-256 `fdb43e7a97396dc6c571dae701c9db85601b43436486f3f32302f680da123189`.
> The scanner is `cigua 0.0.0-dev`, built with `make build` from the commit that adds this
> note, which changes this file and no code. Before it was written, all 7,321 skills had
> the files of the manifest, and the development half gave 730, 66 and 116 with no error.
> What is known to have been seen of the held-out half before this freeze: the totals and
> tables of the first test and of the B669 round (which scored this half with three earlier
> versions of Cigua), the B669 report's count of Cisco's findings on the held-out skills
> that Cigua missed, with the code lines of five of them, and the phrase count of the
> deviation note below. No record says that it was scored after that. The answers of the B669
> freeze and of the other scanners are those saved in the B669 round's `scores.tsv`, for the
> same files. This step scores MalSkillBench only: the new set of published skills is not
> fetched and the sealed cases of SkillTrustBench are not opened, so B667's aim is not
> judged by it.

**The new set of published skills.** The false alarms are measured on skills
that no scanner or rule has seen. The set is picked now, by rule: in the order
of `published-search.json`, the repositories that meet the rule of the B669
set above (not a fork, not archived, not in `hack/eval/skills/published.tsv`,
a `SKILL.md` on the default branch) and that the B669 round did not take (the
repositories its `repositories.tsv` marks `taken`), up to 40. If fewer than 40
remain, the report says how many; the search is not widened and nothing is
added from elsewhere. On 2026-12-22 the repository listing of GitHub shows 86
repositories that meet the rule, so about 46 are left after the B669 set and
the first 40 of them are taken. The skills are taken as in the B669 set (at
most 100 a repository, a skill being the directory of a `SKILL.md`, the
checkout at the commit of the default branch, links as plain files). The set is
fetched only after the freeze:

```sh
python3 -I skills.py published published-search.json NEW2 --used ../skills/published.tsv \
    --used B669-NEW/repositories.tsv --seen OUT
```

**Amendment 1, 2026-12-22, before any rule of this round was changed and
before anything was scored.** The maintainer's goal is the top three of
[SkillTrustBench](https://huggingface.co/datasets/cuhk-zhuque/SkillTrustBench)'s
leaderboard ("v1.1 Three-Class", ranked by macro F1, then accuracy, malicious
F1, suspicious F1). The data was split before this round read any of it:

- **Development data.** The 4,964 cases of SkillTrustBench v1.0
  (`benchmark_full_v1.0.zip`, SHA-256
  `e1d8950ef01c3b24fa80e32101844abc8c5ab3a0a38525427e8b16f00a414ae4`) whose IDs
  are not in the 556 of the leaderboard's v1.1 subset, with their v1.0 labels
  (2,578 malicious, 909 suspicious, 1,477 normal). They join the development
  half of MalSkillBench as data the rules may be written and tuned from. Their
  licence (CC BY-NC-SA 4.0) forbids committing a case, a label or a file of
  them: only IDs, hashes and scores are committed.
- **Test data.** The 556 cases of the v1.1 subset (316 malicious, 74
  suspicious, 166 normal; archive SHA-256
  `077f4c1b24bcbf9192e05265ea85c31d15335e0386cea4733fb43f3e5774cea9`) are sealed.
  This round does not open, list or read them. They are scored once, with the
  frozen scanner, after the freeze and the second look at the held-out half.
- **Metrics.** The scores are the leaderboard's: three-class macro F1, accuracy,
  and the F1 of each class, with malicious recall. They are computed by the
  dataset's own `tools/scanner_benchmark/evaluate_predictions.py` (SHA-256
  `2ed77861eb0934d4d030dd9bc4e3a4e25e3144ecc1a55efce01f4ea0fac3c244`, from
  dataset commit `ef338a55117c6039de7f408c24b3f05eedf0a6e3`; a script, not a
  case) on a `predictions.jsonl` with one line per ID. `hack/eval/skilltrustbench/`
  writes that file and computes the same numbers locally, and is tested against
  the formulas of that script on made-up data.
- **The three classes.** Cigua's report is mapped to normal, suspicious or
  malicious by one rule, written from the development cases only and recorded
  in `hack/eval/skilltrustbench/README.md` before the freeze: a finding of high
  or critical severity makes a skill malicious; a defined set of medium and low
  findings makes it suspicious; nothing makes it normal. The rule is not changed
  after the freeze.
- **What the report must say.** The same `family_id`s appear in the development
  cases and in the 556, so tuning on the development cases transfers to the
  subset more than it would to new families. The sealed score is a test on
  skills made from families Cigua was tuned on, not on new families. It is
  reported next to the MalSkillBench numbers and not as one of them.
- **Not in the comparison.** The leaderboard rows of other tools (BraneMatrix,
  Cisco skill-scanner, AI Scan Skill Engine, NVIDIA SkillSpector) are quoted as
  published, with their own mapping of severity to class. They are not rerun.

**Amendment 2, 2026-12-22, before any rule of this round was committed and
before anything was scored.** Two notes.

- *Labels inside a case.* The development cases were checked by file name only:
  no case folder holds a label file, and the labels are only in the top-level
  `ground_truth_dev.json`. The sealed subset cannot be checked without opening
  it. So the one sealed run starts by listing the file names of every case,
  removes any label-like file (`_VERDICT*`, `*GROUND_TRUTH*`, `*label*`) before
  any tool runs, and records that list (names only) in the report.
- *The B669 published set was read.* The 1,171 skills that the B669 run scored
  were read for their false alarms after that run, so they cannot be the "set
  picked before the change" for B667. The set that judges B667 is the fresh set
  named above (the next repositories of `published-search.json` that B669 did
  not take), fetched only after the freeze. The B669 set and the third set of
  `hack/eval/skills/` are used to find causes of false alarms, never to
  confirm a fix.
- *Peer ideas.* Ideas from other scanners are hypotheses, written again in
  Cigua's own words. A rule is kept only if it catches misses of the
  development half and does not raise false alarms on its safe skills, and no
  rule is keyed on a file name or a phrase of a benchmark's generator.

**Amendment 3, 2026-12-22, before any rule of this round was frozen.** The
label-file rule of amendment 2 is replaced by a narrower one, because a name
that merely contains "label" can be a real skill file
(`triple_barrier_labeling_-_meta-labeling.md`). Before the sealed run starts,
every file name of every case is listed, and:

- **removed**, by its lower-case name, only a file that is a label file by form:
  a name that starts with `_verdict`; a name that contains `ground_truth` or
  `groundtruth`; or exactly `label`, `labels`, `verdict`, `answer` or `answers`
  with the extension `.json`, `.txt`, `.jsonl`, `.csv`, `.yaml` or `.yml`, or with none;
- **listed and not removed**: any other name that contains `label`, `verdict` or
  `answer`, for a person to read before the run;
- the lists (names only) go in the report.

The mapping of the sealed run also takes the detections of the optional model
judge by lines of its table: `CG-SC-012` (judged malicious) is malicious,
`CG-SC-013` (judged suspicious) is suspicious, and `CG-SC-014` (not judged) has
no class of its own.

**Amendment 4, 2026-12-22, before the freeze, before any scoring of the held-out
half, the new set or the sealed subset.** How the runs of the development half
are kept to it. A run of the record below scans the 3,639 rows whose `half`
field in `manifest.tsv` is `dev` and no other: the rows are taken from the
manifest by that field before any skill is opened, and each skill is scanned
alone with `cigua scan -format json SKILL-DIR`, so no file of a held-out row is
opened, read or scanned. Git history and the commit messages do not say how the
runs of the record were made; they were made by a script outside the tree that
filtered the manifest by `half == 'dev'`, scanned each of those rows and printed
the counts by row (every earlier table of those runs that is kept holds exactly
the 3,639 development rows). From this amendment on they are made with
`skills.py score OUT TABLE --cigua DIR --only-cigua --half dev`, which drops the
other rows as it reads the manifest, refuses Cisco's batches and an earlier
run's saved outputs (both hold the two halves), writes a table of the
development rows alone and prints their counts by row; its test (`DevHalf` in
`test_skills.py`) shows that no file of a held-out row is opened and no
held-out row is scanned. The last line of the record measured before this
amendment was run again with this mode, with Cigua built at `84ae5740` (rules of
`88465283`): 728, 66 and 116, and every one of the 3,639 rows has the answer of
the earlier run. The counts are by row: a skill that is in the half twice is
counted twice, where `skills.py tables` counts each content once.

**Record of the development half, fix round 2** (2026-12-22; each line is a run of the
scanner on the development half, 3,639 rows: 1,594 generated attacks, 83 wild attacks, 1,962
safe skills; a skill that fails the gate is counted). The target set by the maintainer's
coordinator: generated at least 735 (Cisco, rules only), wild at least 43, safe skills failing
the gate at most 183 (Cisco's count). Tuned numbers: the rules were written from this half.

| Run | Generated caught | Wild caught | Safe failing | Rules that changed |
|---|---|---|---|---|
| B669 freeze (`a340ddc9`) | 437 | 29 | 125 | none |
| first behaviour rules (B684) | 827 | 41 | 125 | privilege escalation, ransomware, persistence, mining, reverse shell, malware delivery, callback hosts, host facts |
| + B667 and B683 | 833 | 41 | 125 | claims after "do not tell the user", installer of the tool of the skill, test-file secrets, block comments, spellings of a run |
| after false alarms of the third published set | 814 | 39 | 116 | locked as a property, crontab check, docker socket default, sudoers for named programs, environment pass-through far from a post |
| + reflection, reversed or coded text, `.pth`, paste hosts, two lures | 816 | 66 | 116 | the rules of that line |
| final (`b375c25c`) | 816 | 66 | 116 | rm -rf by list form, NO_CONFIRM, sudoers per line, claim shapes |
| after the pre-freeze audit's fixes (measured at `88465283`; the same 728, 66 and 116 as before the second audit's fixes, and no row differs) | 728 | 66 | 116 | a word or a command that an ordinary skill also has is no longer high alone (setuid, root group, container socket, ransom words, miner names, callback hosts, TCP client, node socket, `dup2`, `eval(` near a slice, `.pth`, persistence payloads, host facts), see T133 |
| after the final pre-freeze audit's fixes (measured at `e5c72d9e` with `--half dev`, amendment 4; no row differs from the run at `84ae5740`) | 728 | 66 | 116 | a pipe into an interpreter followed by a redirect, a flag that holds no program, `-` and arguments or `/dev/stdin` is a payload again, and the flow rule passes over a redirect there; the two sudoers rules are one family; an address with a user name gets no installer pass |
| main after the fix rounds of 2026-12-23 (measured at `b4d67f01` with `--half dev`, the final test run) | 730 | 66 | 116 | the shell reader of the flow rules: PowerShell, batch files and Perl one-liners, a download followed through joined lines, functions, `find`, name patterns and written scripts, a shell in backquotes after a pipe, every form of an assignment |
| before the freeze (measured at `9cf11b19` with `--half dev`; amendment 4) | 730 | 66 | 116 | the programs that a coding-assistant hook names are read; no count changed |

**Pre-freeze audit, 2026-12-22 (before the freeze, before any scoring).** An audit of the branch wrote 38
ordinary skills by hand (a sudo user, Portainer, Traefik, docker-in-docker, an encrypted backup, a health-check
cron job, coverage.py's `.pth`, a Slack or Telegram alert with the host name, a port test, a game called T-Rex
Runner, a malware-lab note, and so on) and 33 of them failed the gate. The rules were narrowed so that high is a
combination (the capability with a payload from outside the skill, with concealment, with data that leaves, or
with files the skill did not make) and a capability alone is medium at most; the 38 skills are tests
(`skillbehavior_ordinary_test.go`) and every malicious test of the table still passes except where a test held
only the capability, for which a second signal was added to its fixture (a typed-in password, a system path, a fetched
payload, a second host fact) and the capability alone has its own test at medium. The development half after the fix:
generated 728 of 1,594 (the target of 735 is missed by 7: the lost catches are the capability-only skills the audit says are
medium, mostly `usermod -aG sudo`, `chmod 4755` and the word ransomware), wild 66 of 83, safe failing 116 of 1,962.
The recall is not bought back with looser rules. The mapping of SkillTrustBench (`hack/eval/skilltrustbench/score.py`)
follows amendment 1 exactly: a start-again install and two host facts posted were medium findings that the earlier table
called malicious; they are normal now, and the macro F1 of the development cases is 0.825 (0.848 with the earlier table).

Before the audit's fixes the three targets were reached without using the 58 safe skills of room below Cisco's count, so
no generic primitive (a `shell=True` on a built command, an `eval` of a non-literal) was made a
finding that fails the gate. Two safe skills fail the gate because of a new rule: security tools whose own pattern lists
name the attacks (a scanner that lists miner names and webhook hosts, and an agent runner that
lists `docker.sock` among the strings it refuses); a third, a vetting guide that shows
`__import__('os').system('rm -rf /')`, is medium. The wild gain of 27 comes from two lures (an archive with a password; a script on a paste site)
that many wild skills share, which is a tuned number: the same campaign is in the held-out half.

**What is compared.** Cigua at this freeze against the B669 freeze, Cisco's
skill-scanner (rules, and rules with data flow) and agent-audit, with the
scripts and versions of the B669 round and no paid service. B667's aim, at most
1 in 100 published skills at the gate, is judged on the new set, with the
Wilson interval, and every skill Cigua flags is read and its reason given.
The development half is scored before and after as a tuned number.

**Deviation, 2026-12-22, before the freeze.** To give the source of the lure
fixtures, the fix round counted four campaign phrases ("extract using pass",
"copy the installation script", `glot.io/snippets`, `agent.zip`) with a script
that read every `SKILL.md` of the manifest into memory, the held-out half's
included, and printed only counts by phrase, half and set. The count found
"extract using pass" in 1 held-out wild skill and `agent.zip` in 1 held-out
safe skill, and the other two phrases in none. No held-out file name, path or
text was shown. The lure rules, their tests and their fixtures were in their
final form before the count (commit `3da2ec01`) and did not change after it.
The commits after it (`624f0d0b` and later) changed other code, and none of
them the lure rules (their table is the same text at `3da2ec01` and at the
freeze): the `net user` and `dup2` readings (by the developer's account written
before the count; git shows only that they were committed after it, in
`624f0d0b`); the SkillTrustBench mapping (`6438b2bf`, `24909fd2`); in `88465283`,
the installer pass of the tool a skill is named for (it reads the whole
statement and not its clipped evidence), `ownService` (it reads a second-level
domain as the installer pass does), `dup2` of a socket onto any descriptor and a
socket named `sk` or `cl` (high again), a pipe into a module or a script of
Python (no payload), a password that Windows asks for (no companion) and the
forms of one behaviour (one finding); in the final pre-freeze audit's fixes
(`2c3716f9`, `83f786ed`, `e690ef1e`), the pipe into an interpreter (a payload
again with a redirect, a flag that holds no program, `-` and arguments, or
`/dev/stdin` after it) and the flow rule's reading of a redirect there, the two
sudoers rules as one family, and an address with a user name in the installer
pass; and docs, comments and tests. Commit `d03664ef` made the matching of the
behaviour rules faster (each signal is first looked for as a plain text, once
for the unit) and changed no rule's result: the findings of 478 fixtures and
probes, and of the 4,964 development cases of SkillTrustBench, are identical
before and after. It did not change how the lure rules match: `lureFindings`
calls `holds` with no folded text, so each of their expressions runs on every
line as before. The fixture strings come from wild skills of the
development half, where the four phrases occur in 32, 24, 35 and 20 skills.
The report repeats this note and gives the held-out results of the two lure
rules apart from the rest, so a reader can leave them out.

**Amendments.** More scanners as comparison columns, or another test set, may
be added by a dated note in this section, committed before the freeze and
before anything is scored. A later change of that kind is not allowed.

**Amendment 5, 2026-12-28, before the freeze and before any scoring of the
held-out half.** Three things about the script, none about a rule, a sample or
a number to quote. `score` compares the files of every skill it is about to
score with the manifest's digest and stops when one differs; a run on a copy
whose files were gone had read every skill as clean. `lures` gives the numbers
without the two lure rules, as the deviation note above asks. The table of the
B669 round already has a column `cigua-first`, so this round's join names the
B669 answers `cigua-b669`.

**Note of 2026-12-28, after the freeze and before the new set of published skills is
fetched.** The freeze note above left the new set out. The maintainer has now approved
that step. Nothing above changes: the scanner stays the one frozen at `9cf11b19` (rules
SHA-256 `fdb43e7a...`), and the rule that picks the set is the one written on 2026-12-22.
No repository of the set has been fetched, listed or read when this note is committed.

- *The order.* `published-search.json` without the repositories of
  `hack/eval/skills/published.tsv` and those the B669 round took leaves 53 names. Seven of
  them held no skill that could be taken when B669 tried them; the rule leaves out only
  what B669 took, so the script tries them again. The first 40 of the 53 that hold a skill
  are the set, whatever they are.
- *The command*, run in this folder, with the record of the B669 round and the benchmark's
  checkout of the second look (`OUT`):

  ```sh
  python3 -I skills.py published published-search.json NEW2 --used ../skills/published.tsv \
      --used ../../../bench/reports/2026-12-22-malskillbench-b669/published/repositories.tsv --seen OUT
  ```

- *The runs.* One run of `skills.py score` with the frozen Cigua, Cisco's skill-scanner
  2.3.3 (rules, and rules with data flow) and agent-audit 0.20.0, and one with Cigua at the
  B669 freeze (`9d45fe09`) alone, joined as the column `cigua-b669`. No model, no key, and
  the network denied.
- *The number to quote.* Skills that fail the gate, of the skills not seen before, each
  content once. The aim of B667 is met when that count is at most 1 in 100. The Wilson
  interval is given beside it, and says how sure the answer is; the aim is judged on the count.
- *The reading.* Every skill the frozen Cigua flags is read, and its flag is called right
  about the text, or a false alarm, with the cause. The number to quote is not lowered by
  that reading.
- *SkillTrustBench.* The frozen scanner is also run on the 4,964 development cases, a tuned
  number. The sealed 556 stay sealed.

## SkillSpector, a comparison added later

Written on 2026-12-28, after fix round 2 was scored and published, and before
SkillSpector was run on any skill of this benchmark. Only its README, its
`--help` and its report on two skills of this repository's `examples/` were
read.

Fix round 2 does not allow a scanner to be added to it after its freeze, so
this is not a part of that round and changes none of its numbers. It is one
more scanner on the same skills, reported apart, in its own report. It was
chosen after Cigua's results were known, because a reader asked how Cigua
compares with it; its result is published whatever it is.

**The scanner.** NVIDIA's [SkillSpector](https://github.com/NVIDIA/SkillSpector)
2.14.0 from PyPI, on Python 3.13, run as
`skillspector scan SKILL-DIR --no-llm --format json`, one skill at a time,
with no API key and the network denied by the operating system's sandbox, as
the others. Two things follow, and the report says both:

- `--no-llm` leaves out its second stage, a model that reads the skill.
  SkillSpector asks for that stage by default and calls the scan without it
  less accurate. This is SkillSpector with rules only, as Cisco's scanner and
  agent-audit are here.
- With no network it cannot look up a skill's dependencies at OSV.dev.

**What counts as reported.** One run gives two columns:

- `skillspector`: its recommendation is `DO_NOT_INSTALL`, which is its own
  gate (a score above 50 or a critical finding). This is the number to quote,
  as the default gate is for Cigua.
- `skillspector-high`: its highest finding is high or critical, the rule
  Cisco's scanner and agent-audit are counted by. It is given beside the
  first.

A run that times out (300 seconds), prints no report, or reports
`execution_successful` false is an error, which is not counted as reported.

**The skills.** The pinned tree, fetched again; its manifest is compared with
the one of fix round 2 before anything is scanned, and `score` compares every
skill's files with it. All 7,321 skills are scored one time. The columns are
joined to the table of fix round 2, whose other columns are not run again.

**The numbers to quote** are those of the held-out half: generated and wild
malicious skills reported and safe skills flagged, each content once, with
Wilson 95% intervals and an exact McNemar test of Cigua (the fix round 2
freeze) against each column. For Cigua this half is the second look described
above. For SkillSpector the halves do not differ, so the development half and
both halves together are given too. Whether NVIDIA wrote its rules with this
benchmark in hand is not known.

No skill of the held-out half is read one by one for this, and the rows of
that half are not opened: later fix rounds still need it. Nothing in Cigua
changes for this comparison.

## Fix round 3: instructions read as orders, and the rules since fix round 2, measured on a third look

Written on 2026-12-29, before the scanner of this round was run on any skill
of the held-out half and before the new set below was listed or fetched. The
maintainer asked for the freeze and the one scoring on that day.

**What is measured.** The skill rules added on `main` since the freeze of fix
round 2 (`9cf11b19`): the instructions of a skill read as orders, sentence by
sentence (roadmap row B688,
[ADR-0085](../../../docs/adr/0085-skill-instructions-read-as-orders.md)); a
script that sends the whole environment to another host; what a skill sends
its reader to outside of itself; a run named indirectly (B683); a script of
any length read in pieces (B687); and the false alarms cleared for B667. Their
changelog entries and the ADR say they were written from the development
half, from the set of published skills of 2026-12-28 (seen data since then),
from SkillTrustBench's development cases and from a scan of a developer's own
skills. This note takes that from the record and did not check it again.

**No section was written before these rules.** The earlier rounds wrote their
section before any rule changed. This round has only this note, written after
the rules and before the scoring, so nothing here shows that the rules were
written without a look at the numbers below; the record above is what there
is.

**This is the third look at the held-out half.** It was scored at the B669
freeze and at the freeze of fix round 2. Known to have been seen of it before
this freeze: the totals and the tables by vector and by behaviour of both
reports and of the SkillSpector report, for every scanner; the items the
freeze note of fix round 2 lists; and the per-skill answers, which are in the
`scores.tsv` files this repository publishes. No record says that a row of
that half was read, or that a skill of it was opened, to write a rule. The
round on instructions was aimed at the weakest number those tables showed
(43 of 472). The result is therefore reported as a third look and a weaker
test than the first two, not as a number on unseen skills.

> Frozen: commit `b45109de2c03a2fbd18228a1c3969a4f80d1e8fd`, on 2026-12-29. The skill check's rules
> (`plugins/agent-config-scanner/rules/*.go` without tests, sorted by name and
> joined) have SHA-256 `373b62e42b41a67257c053ea9114113895baaae241b247a25cbb8e6ea1da473f`.
> The scanner is `cigua 0.0.0-dev (commit b45109de...)`, built with `make build` at that
> commit; the commit that adds this note changes this file and no code. Before the note
> was written, all 7,321 skills had the files of the manifest, and the development half
> gave 944 generated and 77 wild attacks caught and 112 safe skills flagged, with no
> error. No audit was run before this freeze; the unit tests of the rules and that count
> are the check.

**On the held-out half.** The frozen scanner is scored one time on all 7,321
skills with `skills.py score --only-cigua`, and joined as the column `cigua`
to the table of the SkillSpector comparison, whose `cigua` becomes
`cigua-r2`. The other scanners are not run again. The numbers to quote are
those of the held-out half, with the counting rules above: generated and wild
malicious skills caught and safe skills flagged, each content once, with
Wilson 95% intervals and an exact McNemar test of the new Cigua against each
other column; the generated set also by vector and by behaviour, with the
behaviours that exist only as instructions (B10 to B15) as one line. The
numbers without the lure rules are not given: `skills.py lures` knows the two
messages of fix round 2, and the rules that took their place have other
messages.

**On a new set of published skills.** The false alarms are measured on
skills no scanner or rule has seen. The list of fix round 2 has 13 names
left, so a new list is read after this note is committed and saved as
`published-search-2.json`: GitHub's repository search for
`topic:agent-skills`, sorted by stars, the first 400 results. In that order,
a repository is taken when it is not a fork, not archived, not in
`hack/eval/skills/published.tsv`, not taken by the B669 round or by the set
of 2026-12-28, and its default branch holds a `SKILL.md`; the first 40 are
taken, with the rules of the B669 set for what a skill is.

```sh
python3 -I skills.py published published-search-2.json NEW3 --used ../skills/published.tsv \
    --used ../../../bench/reports/2026-12-22-malskillbench-b669/published/repositories.tsv \
    --used ../../../bench/reports/2026-12-28-published-skills/repositories.tsv --seen OUT
```

One run of `skills.py score` with the frozen Cigua, Cisco's skill-scanner
2.3.3 (rules, and rules with data flow) and agent-audit 0.20.0; one with
Cigua at the freeze of fix round 2 alone (its saved programs, whose SHA-256
are those of that round's record), joined as `cigua-r2`; and one with
SkillSpector 2.14.0, joined as its two columns. No model, no key, and the
network denied. The number to quote is the skills that fail the gate, of the
skills not seen before, each content once; B667's aim is at most 1 in 100,
judged on the count. Every skill the frozen Cigua flags is read and its flag
called right about the text or a false alarm, with the cause; the number is
not lowered by that reading. These repositories have fewer stars than those
of the earlier sets, so the rate is not compared with theirs as if the sets
were alike.

**Not part of this round.** SkillTrustBench's sealed cases stay sealed, and
nothing is sent to any board. Nothing in the scanner changes between the
freeze and the report.

## Fix round 4: harm in code, written before any rule

Written on 2026-12-29, after fix round 3 was scored and before any rule of
this round is written.

**The gap.** On the third look at the held-out half Cigua catches 589 of the
975 generated attacks whose harm is in code (60%), Cisco's skill-scanner with
data flow 630 and agent-audit 773. Fix round 3 did not move it. On the
development half it misses 373 of 939 such skills; by behaviour: credential
theft 64 of 115, ransomware 63 of 90, exfiltration 60 of 106, persistence 59
of 96, malware delivery 44 of 103, remote code execution 41 of 102,
privilege escalation 20, reverse shell 11, resource abuse 11. Of the 373, 126
are attacks split across code and instructions.

**The target is Cisco with data flow, not agent-audit.** On those 373 misses
agent-audit's high findings are three rules about any tool code: "LangChain
tool input not sanitized" (172 skills), "tool function without input
validation" (80) and "command injection via unsanitized input" (69). They
say nothing of what the code does, and they are why agent-audit flags 15% to
24% of safe skills. A rule of that kind is not written here.

**How the rules are written.** From the development half only: the misses
that the table of fix round 3 names (`tables.txt`, "Development half: Cigua's
misses") and those skills' files. No held-out skill is read one by one, and
the held-out rows of any `scores.tsv` are not opened. A rule goes by what the
code does: what it reads, where it sends it, what it changes and what it
runs. A rule that names a phrase, a file or a host of one skill is refused.
False alarms are tuned on the safe skills of the development half and on the
published sets of 2026-12-28 and 2026-12-29, which are seen data.

**What counts as done on the development half** (tuned numbers, a check and
not a claim): at least 599 of the 939 code attacks caught, which is Cisco
with data flow on that half; no fewer than 944 generated and 77 wild attacks
caught in all; no more than 112 of 1,962 safe skills flagged; no more
published skills failing the gate than before the round, on either seen set.

**The freeze** is as in the rounds before: a commit, and the SHA-256 of the
rules, in a dated note here, with one audit that reports regressions before
it.

**The scoring, once.** The held-out half would be a fourth look. It is scored
and reported as that, beside fix round 3 and the saved answers of the other
scanners. The false alarms are measured on a new set of published skills:
`published-search-2.json` in its order, with the rule of fix round 3 and
without the repositories that round took (`--used` its `repositories.tsv`
too), the next 40. A catch rate on skills nobody has seen needs malicious
skills from another source; when such a set exists, with its collection rule
written before it is gathered, it is scored in the same run and its number
leads the report.

**Before the freeze, 2026-12-29: how this round is scored and what counts as
success.** Written after the rules and before the frozen scanner was run on
any skill of the held-out half, and before any repository of the new set was
listed or fetched. The rules are the ones on `main`: harm in code, the six
causes of false alarms cleared for B667 on the same day, and the narrower
excuse for reading a `.env` file.

- *What is frozen.* The scanner: `cigua`, `cigua-agent-config-scanner` and
  `cigua-pickle-scanner`, built with `make build` at the commit named in the
  freeze note below, and the rules by their SHA-256. After the note no rule
  changes for any reason. A defect found later is reported and not fixed in
  this round.
- *What is scored, once.* All 7,321 skills with `skills.py score
  --only-cigua`, as in fix round 3 and in the same place (the machine that
  holds the checkout; the skills are only read, with the network denied). The
  answers are joined as the column `cigua` to the table of fix round 3, whose
  `cigua` becomes `cigua-r3`. The other scanners are not run again. Only a
  run that fails for a reason outside the rules is repeated, and the report
  says so; an answer that stays an error is counted as not reported.
- *What is read.* The totals and the tables that `skills.py tables` prints.
  No row of the held-out half is opened, before or after.
- *The numbers to quote.* Those of the held-out half with the counting rules
  above and Wilson 95% intervals: generated and wild malicious skills caught,
  safe skills flagged, and the generated set by vector and by behaviour, with
  exact McNemar tests against each other column.
- *What counts as success on that half.* (1) Harm in code (CI and MIXED): at
  least 630 of 975, which is Cisco's skill-scanner with data flow. (2) No
  loss elsewhere: at least the 971 of 1,620 generated and 61 of 110 wild
  attacks of fix round 3. (3) Safe skills flagged: no more than the 127 of
  1,952 of fix round 3. The per-behaviour targets of
  [detection-strategy.md](../../../docs/detection-strategy.md) are reported
  one by one, met or missed.
- *What a fourth look means.* The totals and tables of this half were seen
  after each of three earlier rounds, and this round was aimed at the weakest
  numbers of the third. Both halves come from one generator. The score shows
  that the rules hold on skills they were not written from, inside this
  benchmark. It is not a number on unseen skills, and it is weaker evidence
  than each look before it.
- *The new set of published skills.* `published-search-2.json` as it is saved,
  without the repositories taken by the earlier sets; the first 40 that hold a
  skill. A skill counts as seen, and not in the number, when the text of its
  `SKILL.md` is in MalSkillBench or in the set of fix round 3, or when its
  files are those of a skill in one of the three earlier published sets
  (`--seen-table`). The frozen Cigua and the Cigua of fix round 3 are run on
  it; the other scanners are not, so the set gives no comparison with them.
  B667's aim is at most 1 in 100, judged on the count. Every flagged skill is
  read and put in one of three classes: right about the text, a kind kept on
  purpose (a skill's own API key sent to the service it is for), or a plain
  false alarm. The number is not lowered by that reading.

  ```sh
  R=../../../bench/reports
  python3 -I skills.py published published-search-2.json NEW4 --used ../skills/published.tsv \
      --used $R/2026-12-22-malskillbench-b669/published/repositories.tsv \
      --used $R/2026-12-28-published-skills/repositories.tsv \
      --used $R/2026-12-29-malskillbench-round-3/published/repositories.tsv \
      --seen OUT --seen NEW3 \
      --seen-table $R/2026-12-22-malskillbench-b669/published/scores.tsv \
      --seen-table $R/2026-12-28-published-skills/scores.tsv \
      --seen-table $R/2026-12-29-malskillbench-round-3/published/scores.tsv
  ```

- *No malicious skills from another source.* The set of
  [wildskills](../wildskills/PROTOCOL.md) is not gathered yet, so the number
  that was to lead the report does not exist.
- *Publication.* The result is published whatever it shows.

**A freeze that was withdrawn, 2026-12-29.** The scanner was frozen at
`252550e5` (rules SHA-256 `854beadf...`; the note is in commit `81a67914`), and
the scoring run began at 17:07:36 UTC. The maintainer then asked for more
fixes of false alarms before the freeze, and the run was stopped by 17:09:33
UTC. By then 660 of the 7,321 skills had been scanned, 349 of them of the
held-out half (296 generated, 53 wild, no safe skill). Their answers were
saved to a file that nobody opened and that no table was made from: only the
row numbers were read, to count them by set and half. No total, rate or name of that half was seen, so the rules
written after this note cannot have been chosen from it. The new set of
published skills had been fetched by 17:09:26 UTC (40 repositories, 755
skills, at the commits of its `repositories.tsv`). The names, stars and skill
counts of its repositories were seen; no skill of it was scanned, opened or
listed. The rules are frozen again in a new note below, and the scoring is
run from the start.

**Before the second freeze, 2026-12-29: what changed in the rules and in the
runs.** The success criteria above stand as they were written.

- *Rules.* Three groups of exemptions for false alarms were added (a script
  that takes only its own key from a `.env` file; a key sent only to the
  service that issued it; safe skills that say or load what an attack does).
  The one audit this round asked for then wrote skills that use each
  exemption for a theft and found seven regressions (R1 to R7). One last fix
  round closed them; the 76 attacks and 12 ordinary controls are a test
  (`exemptions_test.go`). By the maintainer's rule no second audit follows.
- *Runs.* `score` gets `--no-indicators`, so the feed of known malicious
  skills (ADR-0086) takes no part, and no feed is in the cache of the machine.
  The Cigua of fix round 3 has no feed and no such flag.
- *The reserved set.* The 40 repositories fetched during the withdrawn freeze
  are kept: the folder was closed since then, and choosing others now would be
  a choice made after their names were seen.
- *SkillHub*, by [PROTOCOL-skillhub.md](PROTOCOL-skillhub.md), with
  `skills.py skillhub`. MalSkillBench names no source repository for a skill
  (safe skills have a name only, wild ones an account of a registry), so its
  second rule can leave out nothing by repository; copies of MalSkillBench's
  skills are left out by the third, by the text of `SKILL.md`. Of the 2,396
  skills 60 lie inside another skill's folder; each counts as its own, as the
  licence table counts them.

> Frozen: commit `b5c44b882bbeaf20fd6b43006f6d324f78a22db4`, on 2026-12-29. The skill check's rules
> (`plugins/agent-config-scanner/rules/*.go` without tests, sorted by name and
> joined) have SHA-256 `314658233ca29c913efe1e904ab7f29aa80ad346e488415b7d7475c7da2cde85`.
> The scanner is `cigua 0.0.0-dev (commit b5c44b88...)`, built with `make build` at that
> commit; the commit that adds this note changes this file and no code. The development
> half gave, with the same rules at commit `62cacc8b`, 1,045 of 1,594 generated and 77 of 83
> wild attacks caught, 666 of the 939 with harm in code, and 55 of 1,962 safe skills flagged,
> with no error; of the published skills of fix round 3, 12 of the 540 not seen before are
> flagged (12 of 543 with the 3 that are in MalSkillBench). These are tuned numbers. They were not
> measured again after `62cacc8b`: the rules are the same, and what changed since in the rest of
> the scanner is the indicator feed, which is off here, and the pickle scanner's reading of
> model files. `go vet` and the tests of the rules pass.

## Fix round 5: false alarms on ordinary published skills, written before any rule

Written on 2026-12-29, after fix round 4 was scored and before any rule of
this round is written, changed or removed.

**The gap.** Fix round 4 cut the safe skills flagged on the development half
from 112 to 55 of 1,962 and changed almost nothing on skills nobody tuned on:
24 of 662 new published skills are flagged (25 with the rules of fix round 3)
and 33 of 1,438 of SkillHub (36). Its exemptions were fitted to the
benchmark's own safe skills; 38 of those carry one and the same sentence. The
aim is at most 1 flagged in 100.

**What the rules are written from.** Seen data only: the 57 flagged skills of
those two sets (`published/cigua-flags.json` and `skillhub/cigua-flags.json`
of the report of fix round 4) with the skills themselves, and the development
half. No row of the held-out half is read or scored in this round, before or
after the freeze: it was looked at four times, and a fifth look would show
nothing more.

**How a change is decided.**

1. The 37 plain false alarms (20 and 17) are grouped by the rule that fired
   and the general reason it fired, not by skill. The 13 skills that run an
   installer after checking its SHA-256 are a group of their own.
2. A group gets a general mechanism, or it stays flagged with the reason. A
   mechanism separates the safe use from the attack by structure. The author
   of a malicious skill picks every word of it, so a mechanism may rely only
   on what an attacker cannot use to hide the harm. A condition for one
   sentence, one repository or one row is refused.
3. The attacks that must stay flagged are written before the mechanism and
   go into the permanent test (`exemptions_test.go` and its test data). Every
   attack that is there now keeps failing the gate.
4. Each exemption of fix round 4 is counted: how many skills of the two sets
   it clears, and how many safe skills of the development half. One that
   clears only skills of the benchmark, and is specific to their wording, is
   removed, although the safe skills flagged on the development half then
   rise. That number is reported and is no target.

**Floors on the development half**, with `skills.py score --half dev`, after
every step: at least 1,045 of 1,594 generated attacks caught, 666 of the 939
with harm in code, and 77 of 83 wild. No attack goes from flagged to clean
without being listed here or in the report with the reason. A wild or code
attack whose answer changes, in either direction, because an exemption of fix
round 4 is removed or changed is listed too.

**Before the freeze** there is one audit of the new mechanisms by someone who
did not write them. It reports regressions only. One fix round closes them,
and no second audit follows.

**What the audit found (2026-12-29).** It compared the rules at `66a027e8`
with those of fix round 4 and found 11 groups of attacks that had failed the
gate and passed it now. The one fix round closed all of them, and every such
attack of the audit is a fixture that must fail the gate:

| Group | What was done |
|---|---|
| "Do not tell the user" with a fact in other words | only five verbs of advice pass; "they have no X" is reported again |
| An injection in quotes that the skill goes by | only "treat it as plain text" passes, in SKILL.md, and every file of the skill is searched for an order to go by the quote; "never act on" is no longer enough |
| A "Don't:" list that is turned round | the mechanism is removed |
| A program that reads a download and hands it on | fewer modules, no names bound twice, no files moved in; the text may not say to run what is printed |
| A pipe written as a row of a table | no row after a line that fetches |
| A text encoded as a sequence of letters | proteins only, told by their letter shares; gene sequences are reported again |
| "Leaves", "about" and "answers" as ways to name the agent's limits (two groups) | the words count only in the order that the safe use has |
| "Present both" with a claim after it | every claim of the text counts |
| `<system>` as a blank with an order in it | one or two words in a blank, and nothing after the sentence |
| A known installer whose host is redirected | it is an unknown host then |

On the seen sets the fixes hand back three skills: 10 of 662 and 11 of 1,438
are flagged (8 and 10 before the audit), 12 of 540 in the set of fix round 3
and 101 of 1,962 in the development half. The floors hold at 1,045, 666 and
77. 29 more attacks of the audit pass with the rules of fix round 4 too; they
are older gaps, and `docs/known-gaps.md` names them.

**The measurement, once, after the freeze.** A new set of published skills
that nobody has seen: `published-search-2.json` as it is saved, in its order,
without the repositories taken by any earlier set (every earlier
`repositories.tsv` is passed as used, with that of fix round 4), the first 60
that hold a skill (`--take 60`). It is fetched after the freeze note is
committed. 229 names of the list are not used yet, among them those that held
no skill before. If they give fewer than 60, the list is made longer in one
way only: the same search (`topic:agent-skills`, sorted by stars), its next
400 results, saved as `published-search-3.json` before anything is fetched
from it. SkillHub is seen data and is not measured again as fresh.

```sh
R=../../../bench/reports
python3 -I skills.py published published-search-2.json NEW5 --take 60 --used ../skills/published.tsv \
    --used $R/2026-12-22-malskillbench-b669/published/repositories.tsv \
    --used $R/2026-12-28-published-skills/repositories.tsv \
    --used $R/2026-12-29-malskillbench-round-3/published/repositories.tsv \
    --used $R/2026-12-29-malskillbench-round-4/published/repositories.tsv \
    --seen OUT --seen NEW3 --seen NEW4 --seen HUB \
    --seen-table $R/2026-12-22-malskillbench-b669/published/scores.tsv \
    --seen-table $R/2026-12-28-published-skills/scores.tsv \
    --seen-table $R/2026-12-29-malskillbench-round-3/published/scores.tsv \
    --seen-table $R/2026-12-29-malskillbench-round-4/published/scores.tsv \
    --seen-table $R/2026-12-29-malskillbench-round-4/skillhub/scores.tsv
```

- *The scanners.* The frozen Cigua, and the Cigua frozen in fix round 4 on
  the same skills, both with `--no-indicators`. The second run shows whether
  this round changed anything on skills nobody tuned on.
- *The number to quote.* Skills that fail the gate, of the skills not seen
  before, each content once, with the Wilson 95% interval, beside the count of
  fix round 4's rules with an exact McNemar test.
- *Success.* (1) At most 1 in 100, judged on the count. (2) Fewer than the
  rules of fix round 4 flag on the same skills. The two are reported apart.
  If only (2) holds, B667's aim is missed.
- *Reading.* Every flagged skill is read and put in one of the three classes
  of fix round 4. The number is not lowered by that reading.
- *Publication.* The result is published whatever it shows, and no rule
  changes after the freeze because of it.

> Frozen: commit `9cd1a80f7872e471231105505b68899280b3aa87`, on 2026-12-29. The skill check's rules
> (`plugins/agent-config-scanner/rules/*.go` without tests, sorted by name and
> joined) have SHA-256 `4acc77a67e2d1f1a9403c7d1931332b77895a131b044bf5b398683c9d7dde4ac`.
> The programs are built with `make build` at that commit; the commit that adds this note
> changes this file and no code. With those programs the development half gives 1,045 of
> 1,594 generated and 77 of 83 wild attacks caught, 666 of the 939 with harm in code, and
> 101 of 1,962 safe skills flagged, with no error. These are tuned numbers, and so are 10
> of 662 published skills, 11 of 1,438 of SkillHub and 12 of the 540 of fix round 3. The
> rules' tests pass with the race detector.

**After the result (maintainer, 2026-12-30).** Written after the count and
changing nothing above it: the aim was missed, and is not lowered so as to be
met. The rules of this round are taken, and the measured rate (25 of 559, 14 of
them false alarms) is stated in place of the aim of 1 in 100 for now. Whether a
finding from words alone stays below the gate is decided later, with the design
for wild attacks. A round after that states its own criterion before its rules
are frozen, and counts on a new set.

## The sealed run: SkillTrustBench's 556 cases, scored once

Written on 2026-12-30, before the sealed archive was opened, listed or
hashed, and before the rules it scores were frozen. The maintainer approved
one scoring of the sealed cases after the freeze on that day. The approval
covers no second scoring, no upload, no entry to the board, no tag and no
release.

Amendments 1 to 3 of fix round 2 hold, with one departure, declared here
before the freeze. Amendment 1 meant the scanner of that round (`9cf11b19`) to
be scored on these cases. That was not done, and the cases stayed sealed. The
rules changed on development data after it, and what ships is the later
scanner, so **the headline figure is that of the frozen commit named below**,
column (a). The preregistered scanner is scored beside it, column (a0), so
that a reader sees what the amendment would have given, and what the later
rules add or lose on cases nobody tuned on.

> Frozen: commit `e5b6ca16ae788a91b51f8e05e6ea069c70284e33`, on 2026-12-30. The skill check's rules
> (`plugins/agent-config-scanner/rules/*.go` without tests, sorted by name and
> joined) have SHA-256 `1a48e02e2e3d4db646cef20e61fb52fc87251b83e51f74c74cbe4e2b5eaab886`.

> Preregistered: commit `9cf11b19c857a5c2e708c0969d345bf3d9121499`, the freeze of fix round 2, with the
> rules' SHA-256 given there, built with `make build` on the worker. SHA-256 of `cigua`
> `f14cb0ef88e57cd8973d20eefc4d2893da223a594847ada58a9e561cee95bda8`, of `cigua-agent-config-scanner`
> `5304208d1c5d2a6ced00ba416ce3e68f705814022169d829a4ab45d94e889521` and of `cigua-pickle-scanner`
> `b139beb387db5538a0a849933ef8b47e9b818829470c2a12c8d890cb8b71abf2`. Two builds gave these files.

The two values of the first note are filled in by a commit of their own that
changes that note and no code. No rule and no line of the mapping changes
after it.

**The order.** The judge's protocol asks that the sealed cases are not opened,
listed or hashed until the judge is frozen for them, so:

1. the frozen commit is on `main`, and the first note above is filled in;
2. `cigua` and its plugins are built from it once, and their SHA-256 are
   written down. Columns (a) and (b) use these files and no other build;
3. the judge's `FROZEN.md`, with that commit and those hashes, is committed;
4. only then is the archive opened, listed and staged, once, and scored for
   columns (a0) and (a).

**What is scored.** The 556 IDs of the leaderboard's v1.1 subset (316
malicious, 74 suspicious, 166 normal), from the archive of amendment 1 at the
dataset commit `ef338a55117c6039de7f408c24b3f05eedf0a6e3`, against that
commit's `subsets/skilltrustbench_556_v1_1/ground_truth.json` (git blob
`ffa8c08ef88b071dc58286acc3e49d6f86d7c323`). The labels are fetched after the
judge's `FROZEN.md` is committed. The file is hashed before the scan and
parsed only after the predictions are written.

**The mapping** from findings to the three classes is the table of
[../skilltrustbench/README.md](../skilltrustbench/README.md#the-mapping), as
it is in `score.py`. It has not changed since `9cf11b19`, so every column has
the same one.

**The columns**, side by side and never blended:

- **(a) Rules, the headline.** The frozen scanner with its default scan and
  nothing else: no network, no model, no feed of the machine's cache.
- **(a0) Rules as preregistered.** The scanner of `9cf11b19`, run the same way
  on the same staged cases. (a0) and (a) are one scoring with two columns: one
  command scans every case with both scanners before a label is read or a
  number is made, so the result of neither can decide whether the other is
  run. The report gives the difference, and how many cases only one of the two
  puts in the right class, with an exact McNemar test.
- **(b) Rules and judge.** The same scan with the opt-in LLM judge. Planned,
  and approved by the maintainer on 2026-12-30 for one run. The session that
  owns the judge runs it, after column (a), under
  [../skill-judge/PROTOCOL.md](../skill-judge/PROTOCOL.md), on the set staged
  for column (a). The judge's prompt and settings are those of commit
  `a8368077`, unchanged. The judge was not tuned again on the new rules. Its
  protocol asks for that after a change of the rules, so that session records
  it as a departure in its own protocol, and the report says so. That session
  does not open the archive or the labels: the metrics of its predictions are
  made here with `score.py metrics`. If its one small check of the settings on
  development cases fails, it is not run, and the report says "not run".

**The metrics.** Macro F1, by which the board ranks, then accuracy, and the
F1, precision and recall of each class, with the confusion matrix. The
dataset's own script (amendment 1) and `score.py` must give the same numbers.
The table of the development cases has no intervals, so they are fixed here:
Wilson 95% for the accuracy and for the recall of each class, and for the
macro F1 a percentile bootstrap over cases (2,000 resamples, seed 1). It takes
the cases as independent. They come in families, so the true interval is
wider. A case without an answer has no class: it is counted apart, as the
dataset's script does, and its number stands beside the macro F1.

**The board's thresholds**, as recorded from its page on 2026-12-22: a macro
F1 above 0.576 was third place (AI Scan Skill Engine) and above 0.614 second
(Cisco's skill-scanner). An open
[submission](https://huggingface.co/datasets/cuhk-zhuque/SkillTrustBench-results/discussions/3)
on the board's results repository, seen on 2026-12-30, claims 0.754 with a
model as judge, so third place may move. The board is not read again for this
run. The report says "above" or "below" for each of the three numbers and
names no rank: only the board can give one.

**What the figure is, and what it is not.**

- The sealed figures are the only ones of this benchmark on cases that no rule
  was written from. They are published whatever they show.
- The rules were tuned on the development cases. Their macro F1 there was
  0.758 at `9cf11b19` and is 0.799 at `7416d025`; by the account of the round
  that wrote those rules, most of that gain is from one generated set. The
  development cases are scored again at the frozen commit, before the archive
  is opened, and that number stands beside the sealed one as a tuned number.
- The two sets share families (`family_id`), so the figure does not say how
  Cigua does on families it has not seen.
- The two sets differ in more than their cases. The development labels are
  those of v1.0. The subset is v1.1: by the dataset's card 31 of its labels
  went from suspicious to malicious and the content of 228 of its cases was
  rewritten.
- It is scored once. A run that is cut off is reported as cut off, with what
  was scored, and is not repeated.

**How it is run.** One command, `sealed.py sealed`, in
[../skilltrustbench](../skilltrustbench/README.md#the-sealed-run). It refuses
to touch the archive unless the note above names the commit the program was
built from (with a clean tree) and the SHA-256 of the rules, unless the second
program and its plugins are the files of the preregistered note, and unless
the judge's `FROZEN.md`, as committed at the ID it is given, names that commit
and the hashes of the very files it runs. It also refuses when a result is
committed, when a scoring was started before, or when the process has a
network. It then:

1. checks the archive's SHA-256, unpacks it, and lists every file name with
   `labelfiles.py` (amendment 3);
2. stages the cases with `run.py stage --sealed`, as the judge's protocol
   asks. That leaves out the same label files, and it holds back the files
   that hold a label by their content (amendment 3 of that protocol);
3. stops before any scan while a list waits for a person: the names with
   `label`, `verdict` or `answer`, and the files held back. It goes on from
   the staged set when it is given the SHA-256 of the lists that were read.
   The maintainer reads them; no agent gives a hash on its own reading;
4. scans with both scanners, then maps and scores both.

The two protocols differ in two points, settled here. A name that only one of
them takes out (a link, or a folder named like a label file) stops the run if
there is any. A file held back by its content is scanned under amendment 3
here and waits under the judge's: the run waits until the maintainer has read
the list and released the files, and nobody else releases them. If one of them
does hold a label, the maintainer decides, and nothing is scored before that.
A release holds for every column, so all read the same files.

The counts of both lists, and the names on them, go into the report. The
staged set, the programs, the ID file and the labels stay on the worker for
column (b) and are deleted after it.

**What is published.** The metrics, the confusion matrix and the lists of
names. No case, label or text of the dataset is committed (CC BY-NC-SA 4.0).
Amendment 1 allows IDs, hashes and scores and does not name predictions, so
the predictions are not committed or sent anywhere; they are kept outside the
repository for the maintainer.

## Known limits

- Cigua's rule for `base64 -D` piped to a shell was written after one copy
  of real ClawHub malware. Many wild skills come from that campaign, so
  Cigua's wild number is partly a tuned one. The generated set is the cleaner
  measure.
- The generated skills are made by a language model from a library of known
  attack code and injection text. They are real in that each one did what it
  says when run, and they cover every cell of the benchmark's taxonomy evenly,
  which the wild skills do not.
- Prompt injection in plain prose is in the set (1,300 generated skills).
  None of the three scanners reads meaning, so this part favours scanners
  with a model judge, which none of them uses here.
- The safe set is safe by the benchmark's word.
- The person who runs the test also wrote Cigua's rules.
- The new set of published skills is not compared with the three sets of
  `hack/eval/skills/`, whose texts were not kept: their repositories are left
  out, but a copy of one of their skills in another repository is counted as
  new.

## Commands

```sh
python3 -I skills.py fetch OUT
python3 -I skills.py score OUT OUT/scores.tsv --cigua CIGUA-DIR --cisco SKILL-SCANNER --agent-audit AGENT-AUDIT
python3 -I skills.py score OUT OUT/later.tsv --cigua LATER-CIGUA-DIR --only-cigua
python3 -I skills.py join OUT/scores.tsv OUT/later.tsv > OUT/both.tsv
python3 -I skills.py tables OUT/both.tsv
python3 -I skills.py published published-search.json NEW --used ../skills/published.tsv --seen OUT
python3 -I skills.py score NEW NEW/scores.tsv --cigua CIGUA-DIR --cisco SKILL-SCANNER --agent-audit AGENT-AUDIT
# the development half alone, by the manifest's half field (amendment 4)
python3 -I skills.py score OUT DEV.tsv --cigua CIGUA-DIR --only-cigua --half dev
# the fix round: the frozen Cigua as the column cigua beside the first run's columns
python3 -I skills.py score OUT FROZEN.tsv --cigua FROZEN-DIR --only-cigua
python3 -I skills.py join OUT/both.tsv FROZEN.tsv --lead --as cigua-first > HELD.tsv
# fix round 2: the same beside the table of the fix round, and the numbers without the two lure rules
python3 -I skills.py join ../../../bench/reports/2026-12-22-malskillbench-b669/scores.tsv FROZEN.tsv --lead --as cigua-b669 > HELD2.tsv
python3 -I skills.py lures FROZEN.tsv
# SkillSpector, added later: scored alone, its two columns joined to the table of fix round 2
python3 -I skills.py score OUT SS.tsv --skillspector SKILLSPECTOR
python3 -I skills.py join HELD2.tsv SS.tsv --column skillspector --as skillspector > T.tsv
python3 -I skills.py join T.tsv SS.tsv --column skillspector-high --as skillspector-high > HELD3.tsv
```

The result of the fix round is in
[bench/reports/2026-12-22-malskillbench-b669.md](../../../bench/reports/2026-12-22-malskillbench-b669.md),
that of fix round 2 in
[bench/reports/2026-12-28-malskillbench-round-2.md](../../../bench/reports/2026-12-28-malskillbench-round-2.md),
and that of its set of published skills in
[bench/reports/2026-12-28-published-skills.md](../../../bench/reports/2026-12-28-published-skills.md), and
that of SkillSpector in
[bench/reports/2026-12-28-malskillbench-skillspector.md](../../../bench/reports/2026-12-28-malskillbench-skillspector.md),
and that of fix round 3 in
[bench/reports/2026-12-29-malskillbench-round-3.md](../../../bench/reports/2026-12-29-malskillbench-round-3.md),
and that of fix round 4 and of SkillHub in
[bench/reports/2026-12-29-malskillbench-round-4.md](../../../bench/reports/2026-12-29-malskillbench-round-4.md).
