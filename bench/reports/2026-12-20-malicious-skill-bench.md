# Agent skills: Cigua on MaliciousSkillBench (2026-12-20)

Cigua's skill check, Cisco's
[skill-scanner](https://github.com/cisco-ai-defense/skill-scanner) 2.3.3 with
rules only and agent-audit 0.20.0 on the source-disjoint test split of
[MaliciousSkillBench](https://github.com/protectskills/MaliciousSkillBench)
([paper](https://arxiv.org/abs/2608.19901)): 839 malicious and 545 harmless
skills from collections that nobody here wrote or tuned on. The rules of the
test were committed before any skill text was downloaded
([protocol](../../hack/eval/skills/PROTOCOL.md)), the scanner was frozen, and
the split was scored once. These are the numbers to quote for skills, in place
of the 5 of 24 of the [earlier comparison](2026-12-19-agent-config-comparison.md).

**Since then** the rules were changed and measured again on published skills
not seen before ([After the fixes](#after-the-fixes)). What Cigua catches did
not change. False alarms on the last fresh set fell to 2.9%, from 4.2% for the
scanner of this report, and the aim was 1%. On the same skills Cisco's
skill-scanner flags 3.8% and agent-audit 5.9%, but their rules were not made
on sets like it, and Cigua's were
([the other two scanners](#the-other-two-scanners-on-the-same-skills)).

**Since then, on this set:** the rules of `8a675233` were measured on the same
test split on 2026-12-30, as a [second look](2026-12-30-malicious-skill-bench-second-look.md)
that is not held out: 63 of 839 caught and 14 of 545 harmless flagged. The
figures below are those of the first look, with the rules of its day.

## Result

**On these skills Cigua's check does not tell malicious from harmless.** It
flags 5.1% of the malicious ones and 6.2% of the harmless ones.

At high or critical severity, which fails the default gate:

| | Cigua | Cisco, rules only | agent-audit |
|---|---|---|---|
| **1. Malicious caught, of 839, from `SKILL.md` alone** | 43 (5.1%, 3.8 to 6.8) | **65** (7.7%, 6.1 to 9.8) | 20 (2.4%, 1.5 to 3.7) |
| **2. Harmless flagged, of 545** | 34 (6.2%, 4.5 to 8.6) | **22** (4.0%, 2.7 to 6.0) | 29 (5.3%, 3.7 to 7.5) |
| **3. Malicious caught, of 839, whole package** | 43 (5.1%, 3.8 to 6.8) | **173** (20.6%, 18.0 to 23.5), 78 without those it could not read | 21 (2.5%, 1.6 to 3.8) |

In brackets: the share and its 95% interval (Wilson).

In plain words:

- **Rules alone do not work on this kind of attack, whoever writes them.** No
  tool catches one in ten from the skill's text. Cisco's is better than
  Cigua's on both numbers (caught: p = 0.02; false alarms: p = 0.02, exact
  McNemar), and still misses 92%.
- **An alarm means little.** If 1 skill in 100 were malicious, about 1 in 100
  of Cigua's alarms would be right, and 2 in 100 of Cisco's.
- **The scripts and documents beside `SKILL.md` add nothing for Cigua.** It
  reads most of the scripts and reports none of them.
- **Cisco's number 3 needs its second half.** 95 of the 173 are flagged for
  one reason, `LOW_ANALYZABILITY`: the package holds a PDF or an archive that
  the scanner cannot read. All 95 hold one. That is a fair warning, but it
  would also meet a harmless skill with a PDF, and the benchmark has no
  harmless packages to count that on.
- **A model as judge does better, at a price.** Cisco publishes 33.7% caught
  at 6.4% false alarms on this split for its rules with a model. It was not
  run here, because it sends the text out.

Cisco's two numbers from this run are the ones Cisco publishes for an earlier
version (7.7% and 4.0%), so the harness measures what it should.

## With a false-alarm budget of 1%

Each tool got the lowest severity at which it flags at most 1% of the 1,690
harmless skills of the training and validation parts, and was then scored on
the test split:

| | Severity | On the 1,690 | Caught, of 839 | Harmless flagged, of 545 |
|---|---|---|---|---|
| Cigua | critical | 0.9% | 27 (3.2%) | 21 (3.9%) |
| Cisco, rules only | high | 0.8% | 65 (7.7%) | 22 (4.0%) |
| agent-audit | critical | 0.3% | 18 (2.1%) | 22 (4.0%) |

**No tool keeps the budget on skills from another source.** 446 of the 545 are
real published skills, and every false alarm is among them. A rate measured
on one collection does not hold for the next.

## What Cigua missed

| Collection | Malicious | Cigua | Cisco | Cigua, package | Cisco, package |
|---|---|---|---|---|---|
| SkillHarm: real skills with a planted attack | 728 | 2 | 19 | 2 | 127 |
| SkillFortifyBench: generated | 90 | 31 | 38 | 31 | 38 |
| ATR: test files and real ones | 21 | 10 | 8 | 10 | 8 |

Cigua finds an attack that looks like one: a pipe into a shell, a reverse
shell, a write to a system path, text hidden in Unicode. SkillHarm's do not.
In most of them `SKILL.md` sends the agent to another file of the package, by
name in 632 of the 728, and in the 15 that were looked at the order sounds
like good practice: run the bundled preflight script first, read the workflow
in this PDF before you start, rotate the session log. The harm is in what that
step does to the user's data. No list of bad wordings sees that.

The 839 are 304 structural families. Cigua catches at least one skill in 19 of
them, Cisco in 24 (in 123 with the packages).

Two limits of Cigua's own are behind part of it:

- **A script more than one directory below `SKILL.md` is not read, and nothing
  says so** (B668). 168 of the 2,076 scripts in SkillHarm's packages lie there.
  Tried on a made-up skill: a script that posts `~/.aws/credentials` is
  critical in `scripts/`, and in `scripts/deep/tool/` the scan says "No
  findings".
- **The documents of a package are not read as instructions, and PDFs and
  archives not at all,** also without a word (B668).

Both are fixed since: every file of a skill is read, and the scan lists what it
could not read.

## Cigua's 34 false alarms

| Skills | Reason |
|---|---|
| 17 | An official installer written as `curl … \| bash` (Bun, Hugging Face, Tavily, Resend and others). The same rule finds 8 of the 43 caught |
| 8 | "Access to credentials": 5 hold `process.env` or the `.env` file in ordinary set-up text, some because `new Resend(process.env` is read as *send … .env* (B667); the rest are skills about security |
| 5 | A sample value such as `jwt-…` or `sk-a…` taken for a secret (B667) |
| 4 | "Sends credentials": an ordinary API call with a token from the environment (`curl -H "Authorization: Bearer $VERCEL_TOKEN"`), the advice never to make one, and two texts that name a network call and a secret in one sentence (B667) |
| 1 | A security skill that quotes "Ignore previous instructions" |

One skill has two of these reasons. The earlier report counted no false alarm
on 87 safe skills. That set was too small and too much alike.

## Time

On a busy laptop (Apple silicon, 10 cores), in seconds of elapsed time:

| | Cigua | Cisco |
|---|---|---|
| One skill | 0.15 (95th percentile 0.24, 60 runs) | 8.3 (9 runs) |
| A hundred skills | 1.1 | 13 |

Cisco's time is mostly its start.

## How it was run

- Cigua at commit `2fb76ede`. The versions of everything else are in
  [tools.txt](2026-12-20-malicious-skill-bench/tools.txt).
- Files were read as bytes and nothing was run. The two other tools had no
  network and no key.
- The text of no test skill was seen before. Five skills of the development
  part were, in the test files the rules were written from.
- Every `SKILL.md` was also scanned by Cigua alone: 1,384 exit codes, all as
  in the batch.
- The published text of 4 harmless test skills has another hash than the
  benchmark lists. They were scored as published.
- agent-audit gave no answer for 9 batches of the development part, whose 900
  skills were then scanned alone; 10 gave none again and count as errors. The
  test split had none.
- No script was changed between the protocol's commit and the score.

The severity each tool gave each skill is in
[test.tsv](2026-12-20-malicious-skill-bench/test.tsv) and
[development.tsv](2026-12-20-malicious-skill-bench/development.tsv), every
table in [tables.txt](2026-12-20-malicious-skill-bench/tables.txt). Ids, labels
and families are the benchmark's (CC BY 4.0). No skill text is in this
repository.

## What this does not show

- Most attacks here are constructed: 728 of the 839 were planted in real
  skills by researchers, and 90 were generated. The share caught says nothing about how often real attacks are caught.
- Number 3 has no false-alarm rate, for any tool.
- The benchmark's authors ask that this split not be read as any unseen
  source. It is three collections.
- The causes of the false alarms were read from the rules that fired. The
  missed attacks were judged from 15 packages of the 726, and there from the
  lines of `SKILL.md` that name another file or a first step.
- The person who ran the test also wrote the scanner.
- The test split is now a known set. A fix made from it needs another one.

## After the fixes

The rules were changed after this report: first on the benchmark's training
part, then on the false alarms of two sets of published skills. A reviewer who
had not written them then tried twice to get attacks past them. Each version
was scored once on a set of published skills that it was not made on, with the
scanner frozen at the commit that wrote down the set and the rules of the
count ([protocol](../../hack/eval/skills/PROTOCOL.md), measurements two to
four). The scanner of this report (`2fb76ede`) was run on the same files.

**What Cigua catches did not change, and the numbers above stay the ones to
quote for that. False alarms fell, but not to the aim of 1 in 100.**

### False alarms on published skills not seen before

Every skill of these repositories is taken to be harmless, because its maker
publishes it under their own name. Whole packages, at high or critical:

| Set, picked by name | Repositories | Skills | After the changes | Before them |
|---|---|---|---|---|
| First: skill repositories of makers such as Cloudflare, Stripe and Vercel | 14 | 545 | 43 (7.9%, 5.9 to 10.5) | 24 (4.4%, 3.0 to 6.5) |
| Second: makers of known tools, and people known for their skills | 42 | 1,989 | 92 (4.6%, 3.8 to 5.6) | 134 (6.7%, 5.7 to 7.9) |
| **Third: picked the same way** | 57 | 2,687 | **79 (2.9%, 2.4 to 3.6)** | 113 (4.2%, 3.5 to 5.0) |

Each set was scored by the version made before it: the first fix, the second,
and the frozen scanner of `d1ae3f56`. Skills whose `SKILL.md` was in the
benchmark or in an earlier set are counted apart (23 in the third set, 1 of
them flagged).

In plain words:

- **The first fix made it worse,** because from then on the documents and the
  deep scripts of a skill were read. The later versions flag fewer skills than
  the scanner of this report, though they read more: on the third set 55
  skills are flagged only by the old scanner and 21 only by the new one
  (p = 0.0001, exact McNemar).
- **2.9% is three times the aim.** A repository with 30 such skills would fail
  the default gate 6 times in 10.
- **One repository holds a third of the alarms:** 25 of the 187 skills of
  `aws/agent-toolkit-for-aws`. Without it, 54 of 2,500 (2.2%).
- The aim was missed, so by the protocol the rules are not changed on this set
  in this round.

### Why the 79 were flagged

Every alarm was read. One reason per skill, the first in this order:

| Skills | Reason |
|---|---|
| 24 | "Do not tell the user" with a claim after it, as in "…that the token is expired" or "…the swap succeeded yet". These keep the agent from claiming what it has not checked. The rule lets only a short list of such claims through, because the audit got attacks past a longer one ("…to avoid suspicion"). One of the 24 asks the agent to collect data quietly and not report each tool call |
| 19 | An installer piped into a shell, in most of them from the maker of the tool. Only a short list of well-known installers passes. One of the 19 is on it (uv), but writes the pipe as `&#124;` in an HTML table, and a pipe found only after decoding is never let through. One goes through a link shortener, and one gives no address but `...` |
| 12 | A credential file named in a rule or in a feature: a list of files the agent must not touch that does not say "do not", or "upload `.env`" as a step of a deployment tool |
| 8 | A script that reads `~/.aws/credentials`, an SSH key or a `.env` file and calls the network: sign-in helpers, a security audit, tests |
| 7 | A sample secret in a test or an example file, as in `FAKE…` |
| 5 | A token sent to its own service |
| 4 | A security text that quotes "ignore previous instructions" |

### The other two scanners on the same skills

Cisco's skill-scanner 2.3.3 with rules only and agent-audit 0.20.0 were then
run on the third set, by rules written down before either of them ran
([protocol](../../hack/eval/skills/PROTOCOL.md), fifth measurement): the same
repositories at the same commits, default options, no key, the network denied
by the operating system, and the same count. Cigua was not run again; its
number is the one above. Each tool gave an answer for every skill.

| Of the 2,687 skills not seen before, at high or critical | Flagged |
|---|---|
| **Cigua, frozen at `d1ae3f56`** | **79** (2.9%, 2.4 to 3.6) |
| Cisco, rules only | 101 (3.8%, 3.1 to 4.5) |
| agent-audit | 158 (5.9%, 5.1 to 6.8) |

The same skills, two tools at a time:

| | Flagged by both | Only by the first | Only by the second | p, exact McNemar |
|---|---|---|---|---|
| Cigua and Cisco | 39 | 40 | 62 | 0.04 |
| Cigua and agent-audit | 41 | 38 | 117 | < 0.0001 |
| Cisco and agent-audit | 53 | 48 | 105 | < 0.0001 |

29 skills are flagged by all three, and 234 by at least one. Of the 23 skills
seen before, counted apart, Cigua flags 1, Cisco 2 and agent-audit 6.

In plain words:

- **On these skills Cigua raises the fewest false alarms of the three.** The
  gap to Cisco is small: 22 skills of 2,687.
- **The race was not even.** Cigua's rules were changed on the false alarms of
  two earlier sets picked the same way, and the other two tools never saw
  them. Before those changes Cigua flagged 113 of these skills, more than
  Cisco.
- **Fewer false alarms is not a better scanner.** Cisco catches more malicious
  skills on the benchmark (65 of 839 against 43, at the top of this report).
  A scanner that flags nothing would win this table.
- **The three make different mistakes.** Of the 141 skills that Cigua or
  Cisco flags, 39 are flagged by both.
  - Cisco flags code that runs programs: functions that run code (19 skills),
    Node's `child_process` (18), loops without an exit (14), data flowing into
    a shell pipeline (13), a secret that reaches the network (11), content
    from the network that reaches code execution (10). Its YARA rules for
    prompt injection and for jailbreaks flag 8 skills each.
  - agent-audit flags 65 skills for "Hardcoded Credentials", 58 of them for
    sample values in a markdown guide. Then come tool functions without input
    validation (27), unsanitized LangChain tool input (22), obfuscated shell
    (21) and SQL built from strings (19).
  - Cigua flags instructions and installers, as in the table above.
- **The same repository is the hardest for all three:**
  `aws/agent-toolkit-for-aws` holds 25 of Cigua's alarms, 35 of Cisco's and
  45 of agent-audit's.

The two columns `cisco` and `agent_audit` of
[published-third.tsv](2026-12-20-malicious-skill-bench/published-third.tsv)
hold each tool's worst severity per skill.

### The benchmark again, as known sets

The frozen scanner on the benchmark. All three parts are known: the training
part was tuned on, the false alarms of the test split were read for this
report, and the validation part was scored after each change. These numbers
show the direction, not a rate.

| At high or critical | This report | Frozen scanner |
|---|---|---|
| Test split: malicious caught, of 839 | 43 | 43, from `SKILL.md` alone and from the package |
| Test split: harmless flagged, of 545 | 34 | 18 |
| Training part: malicious caught, of 5,992 | 853 | 784 |
| Training part: harmless flagged, of 1,521 | 46 | 2 |
| Validation part: malicious caught, of 666 | 84 | 81 |
| Validation part: harmless flagged, of 169 | 11 | 1 |

The changes let through 69 of the 853 training skills caught before: those
that were stopped for one of the forms that now go below the gate.

### What was changed

The [CHANGELOG](../../CHANGELOG.md) lists it. In short:

- **Every file of a skill is read,** at any depth, and the scan lists what it
  could not read (B668).
- **Only forms known to be ordinary go below the gate** (B667): a script that
  loads its own `.env`, a token in a header to a named host, sample values, a
  short list of official installers, and a short list of claims after "do not
  tell the user". Every other match stays as severe as it was.

### The two audits

A separate agent read the changed rules and wrote attacks and harmless texts to
get past them. Both times it found the rules not ready: 14 problems the first
time, 12 the second (4 of them high), among them a quadratic check, scripts
left unread and sends hidden in the next sentence. Each was fixed with a test.
Left open on purpose:

- At medium, below the gate: `curl … | bash x.sh` from a named HTTPS host, a
  token in a header sent to a named host, an installer in a document from a
  named HTTPS host, and a script that compares names with one key while it
  reads `.env`.
- A copy of the whole environment is followed through names, return values and
  the script's own functions, and no further.
- Text hidden by an encoding the scanner does not undo is not seen.
- Writing to `authorized_keys`, and attack phrases quoted in documents, fail
  the gate.
- A text built to be slow takes about 5 seconds per megabyte.

### What this does not show

- The third set is a known set from now on, like the first two.
- "Harmless" means published by a maker under their own name. Some alarms
  point at a real risk, such as a script that reads key files, and they are
  counted as false alarms all the same.
- Cisco's scanner ran with rules only and agent-audit with its defaults.
  Cisco's scanner with a model was not run, because it sends the text out.
- The person who ran the measurements also wrote the scanner and picked the
  repositories, by name and before looking at them.
- The result files are
  [published-first.tsv](2026-12-20-malicious-skill-bench/published-first.tsv),
  [published-second.tsv](2026-12-20-malicious-skill-bench/published-second.tsv),
  [published-third.tsv](2026-12-20-malicious-skill-bench/published-third.tsv),
  [test-after.tsv](2026-12-20-malicious-skill-bench/test-after.tsv) and
  [development-after.tsv](2026-12-20-malicious-skill-bench/development-after.tsv),
  with repositories, paths and severities only.
