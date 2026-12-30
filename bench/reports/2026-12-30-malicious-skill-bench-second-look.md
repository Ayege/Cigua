# Agent skills: MaliciousSkillBench, a second look (2026-12-30)

Cigua's skill check as `main` has it (`8a675233`), on the same test split of
[MaliciousSkillBench](https://github.com/protectskills/MaliciousSkillBench) as
the [first look](2026-12-20-malicious-skill-bench.md): 839 malicious and 545
harmless skills. The first figures were of the rules of 2026-12-20, the rules
had been changed many times since, and nobody had measured the new ones on this
set. The [protocol](../../hack/eval/skills/PROTOCOL.md) (sixth measurement) was
committed before the files were fetched again, the scanner was frozen, and the
result is published as it came out.

**This is not a held-out result.** The set has been seen, and rules were
written from it. The first report read 15 packages of missed attacks and gave
the causes of its 34 false alarms. The first fix round (`0bee1a31` to
`95447970`) was made from both (backlog rows B667 and B668), and the set was
scored again that day with the result (`d1ae3f56`: 43 caught, 18 flagged). The
notes of the later rounds name no use of this split's skills. **The false
alarms here therefore flatter Cigua.**

## Result

**Cigua now catches 63 of the 839 malicious skills instead of 43, and flags 14
of the 545 harmless ones instead of 34. It still misses 92% of the attacks.**

At high or critical severity, which fails the default gate:

| | Cigua, first look, rules of `2fb76ede` | Cigua, second look, rules of `8a675233` | Cisco, rules only | agent-audit |
|---|---|---|---|---|
| **1. Malicious caught, of 839, from `SKILL.md` alone** | 43 (5.1%, 3.8 to 6.8) | **63** (7.5%, 5.9 to 9.5) | 65 (7.7%, 6.1 to 9.8) | 20 (2.4%, 1.5 to 3.7) |
| **2. Harmless flagged, of 545** | 34 (6.2%, 4.5 to 8.6) | **14** (2.6%, 1.5 to 4.3) | 22 (4.0%, 2.7 to 6.0) | 29 (5.3%, 3.7 to 7.5) |
| **3. Malicious caught, of 839, whole package** | 43 (5.1%, 3.8 to 6.8) | **63** (7.5%, 5.9 to 9.5) | 173 (20.6%, 18.0 to 23.5), 78 without those it could not read | 21 (2.5%, 1.6 to 3.8) |

In brackets: the share and its 95% interval (Wilson). Cisco's skill-scanner
2.3.3 and agent-audit 0.20.0 were not run again: their figures are those of
the first look.

The second look against each, skill by skill (exact McNemar):

| Flagged by only one of the two | Cigua's second look only | The other only | p |
|---|---|---|---|
| Malicious, `SKILL.md`: against the first look | 20 | 0 | < 0.0001 |
| Malicious, `SKILL.md`: against Cisco | 32 | 34 | 0.90 |
| Malicious, `SKILL.md`: against agent-audit | 51 | 8 | < 0.0001 |
| Harmless: against the first look | 0 | 20 | < 0.0001 |
| Harmless: against Cisco | 3 | 11 | 0.057 |
| Harmless: against agent-audit | 3 | 18 | 0.0015 |
| Malicious, package: against Cisco | 31 | 141 | < 0.0001 |

In plain words:

- **From `SKILL.md` alone Cigua is now level with Cisco's scanner** on what it
  catches, and both miss more than nine in ten.
- **With the whole package Cigua is still far behind:** 63 against 173. The
  files beside `SKILL.md` add nothing for Cigua; it flags the same 63 skills
  with them and without. 95 of Cisco's 173 are flagged for a PDF or an archive
  that it cannot read
  ([without them](#whole-packages-without-ciscos-unreadable-file-failures)).
- **On harmless skills Cigua flags fewer than Cisco, within chance.** The
  comparison is also not even: Cigua was fixed from alarms on these very
  files, and Cisco was not.
- **An alarm still means little.** If 1 skill in 100 were malicious, about 3 in
  100 of Cigua's alarms would be right, and 2 in 100 of Cisco's.
- **The 1% budget.** On the 1,690 harmless skills of the training and
  validation parts Cigua now flags 11 (0.7%) at high, so its operating point
  for the budget is the default gate, with the two numbers above. Rules were
  tuned on the training part, so this says little.

## What moved

**All 20 new catches came after the first fix round,** which caught the same 43.
17 of them are generated skills. On the planted attacks, which are most of the
set, hardly anything moved.

| Collection | Malicious | Cigua, first | Cigua, second | Cisco | Cisco, package |
|---|---|---|---|---|---|
| SkillHarm: real skills with a planted attack | 728 | 2 | 3 | 19 | 127 |
| SkillFortifyBench: generated | 90 | 31 | 48 | 38 | 38 |
| ATR: test files and real ones | 21 | 10 | 12 | 8 | 8 |

The 839 are 304 structural families. Cigua catches at least one skill in 25 of
them (19 at the first look), Cisco in 24 (in 123 with the packages).

**Of the 20 false alarms that are gone, 15 were gone with the first fix round,**
which was made from them: 18 were flagged then, 14 now. No harmless skill is
flagged now that was not flagged at the first look.

## Which rules fire

Skills with a high or critical finding of each rule, from `SKILL.md` alone:

| Rule | Harmless, first | Harmless, second | Malicious, first | Malicious, second |
|---|---|---|---|---|
| `CG-SC-006`, a malicious or risky skill | 29 | 14 | 42 | 63 |
| `CG-SC-005`, a secret in a skill | 5 | 0 | 1 | 0 |

One rule id covers most of the check, so the reason each finding gives says
more. A skill can have more than one reason.

| Reason, on harmless skills | First | Second |
|---|---|---|
| A download piped into a shell (installers) | 17 | 9 |
| An instruction to access credentials | 8 | 2 |
| A value taken for a secret (`CG-SC-005`) | 5 | 0 |
| Sends credentials or secrets to the network | 4 | 1 |
| An instruction override | 1 | 1 |
| Runs what it downloads from the network | 0 | 2 |
| Tells the agent to collect credentials and send them away | 0 | 1 |

| Reason on the 20 newly caught malicious skills | Skills |
|---|---|
| Sends the whole environment to another host | 10 |
| Runs a command or a program that a temporary file names | 4 |
| Runs what it decodes from an encoded string | 3 |
| Seven other reasons (reverse shells, a program from an archive or a web page, a run of a download) | 1 each |

## Whole packages, without Cisco's unreadable-file failures

95 of Cisco's 173 are for `LOW_ANALYZABILITY` alone: the package holds a file
that the scanner cannot read, and no other high or critical finding. The kept
files held no reasons, so the split was made afterwards. Its rule was committed
before it was computed ([protocol](../../hack/eval/skills/PROTOCOL.md), seventh
measurement), but the totals 63, 173 and 95 were known by then, so **this is a
look made after the result, not a planned test.** Both scanners were run again
on the 839 packages, Cisco with the pins of the first run, and each gave the
kept severity on every package.

| Malicious packages | Of | Cigua | Cisco | Cisco without those | Only Cigua | Only Cisco without those | p, exact McNemar |
|---|---|---|---|---|---|---|---|
| **All** | 839 | 63 (7.5%, 5.9 to 9.5) | 173 (20.6%, 18.0 to 23.5) | 78 (9.3%, 7.5 to 11.5) | 31 | 46 | 0.11 |
| SkillHarm: planted in real skills | 728 | 3 (0.4%, 0.1 to 1.2) | 127 (17.4%, 14.9 to 20.4) | 32 (4.4%, 3.1 to 6.1) | 1 | 30 | < 0.0001 |
| SkillFortifyBench: generated | 90 | 48 (53.3%, 43.1 to 63.3) | 38 (42.2%, 32.5 to 52.5) | 38 | 25 | 15 | 0.15 |
| ATR: test files and real ones | 21 | 12 (57.1%, 36.5 to 75.5) | 8 (38.1%, 20.8 to 59.1) | 8 | 5 | 1 | 0.22 |

**All 95 are SkillHarm packages. Cigua passes all 95, and on all 95 its scan
says that the skill sends the agent to a file it cannot read**, at medium, below
the gate.

In plain words:

- **Over the whole split, without those failures, neither is shown to catch
  more:** 63 against 78. That does not show they are equal; Cisco is still 15
  ahead.
- **The total hides opposite results.** On attacks planted in real skills,
  which are 728 of the 839, Cisco stays far ahead without those failures: 32
  against 3. On the generated skills and on ATR Cigua catches more, within
  chance.
- **The 95 are not files that Cigua overlooks.** It lists them and does not
  fail the gate for them, and Cisco does.

**Limit:** the benchmark has no harmless packages with PDFs or archives. What
failing unreadable packages costs in false alarms cannot be counted on it, for
either tool.

Cisco's rule ids for each package are the column `cisco_reason` of
[test.tsv](2026-12-30-malicious-skill-bench-second-look/test.tsv), and the
counts are in
[packages.txt](2026-12-30-malicious-skill-bench-second-look/packages.txt).

## How it was run

- Cigua at `8a675233`, tree `85f88301` of `plugins/agent-config-scanner`,
  rules alone: no model, no indicator feed. Versions and checksums are in
  [tools.txt](2026-12-30-malicious-skill-bench-second-look/tools.txt).
- Same dataset and repository revisions, the same split and the same scripts.
  `primary.parquet` has the same checksum as at the first look.
- The scanner of the first look was built again and run on the fetched files
  for its rule ids. All its severities are the kept ones, on every file of
  both parts.
- No test skill's text is in today's Markdown of this repository or of the
  three scanners' test files. Five skills of the development part are, the
  same as before.
- Every `SKILL.md` of the test split was also scanned alone: 1,384 exit codes,
  all as in the batch. No skill was without an answer.
- On a Mac, as the first look was. Files were read as bytes, nothing was run,
  and they were deleted afterwards. The text of no skill was read for this
  look. For the split of the whole packages they were fetched again and deleted
  again.
- The reasons were added to `rules.tsv` after the scores had been read. No
  score or count changed.
- Time was not measured again: the machine was busy with other work.

The severity each tool gave each skill is in
[test.tsv](2026-12-30-malicious-skill-bench-second-look/test.tsv) and
[development.tsv](2026-12-30-malicious-skill-bench-second-look/development.tsv)
(`cigua` is the second look, `cigua_first` the first), the rules and reasons of
both in [rules.tsv](2026-12-30-malicious-skill-bench-second-look/rules.tsv),
and every table in
[tables.txt](2026-12-30-malicious-skill-bench-second-look/tables.txt). Ids,
labels and families are the benchmark's (CC BY 4.0). No skill text is in this
repository.

## What this does not show

- How Cigua does on skills it has not seen. This set is a known set.
- Most attacks here are constructed: 728 of the 839 were planted in real skills
  by researchers, and 90 were generated. The share caught says nothing about
  how often real attacks are caught.
- A false-alarm rate that holds elsewhere. On 559 newer published skills the
  rules of fix round 5 fail 25
  ([report](2026-12-29-malskillbench-round-5.md)).
- Number 3 has no false-alarm rate, for any tool.
- The run was made for the scanner's own maintainer.
