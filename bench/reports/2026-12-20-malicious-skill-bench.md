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
