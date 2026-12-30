# NVIDIA's SkillSpector on MalSkillBench, beside Cigua and the other scanners (2026-12-28)

[SkillSpector](https://github.com/NVIDIA/SkillSpector) was not in the earlier
skill tests. It was scored here on the same skills as
[fix round 2](2026-12-28-malskillbench-round-2.md), with rules only, and its
answers were joined to that round's table. The rules of the test are in
[PROTOCOL.md](../../hack/eval/malskillbench/PROTOCOL.md), section "SkillSpector,
a comparison added later", committed (`4a19331c`, 2026-12-28 20:45 -04:00)
before SkillSpector was run on any skill of the benchmark.

**Three things to know before the numbers.**

- **This is SkillSpector without its model.** It was run with `--no-llm`.
  SkillSpector asks for a model that reads the skill by default, and calls the
  scan without it less accurate. No scanner here uses a model, a key or the
  network, so the footing is the same, but this is not SkillSpector at its
  best.
- **It was added after Cigua's results were known.** Fix round 2 does not
  allow a scanner to be added to it, so this is a separate comparison and
  changes none of that round's numbers. Nothing in Cigua was run again.
- **For Cigua, the held-out half is a second look**, as the round-2 report
  says. For SkillSpector the two halves do not differ. Whether NVIDIA wrote
  its rules with this benchmark in hand is not known.

## In short

SkillSpector's answer depends on where the line is drawn, so it has two
columns from one run.

- **At its own gate** (the recommendation `DO_NOT_INSTALL`: a score above 50
  or a critical finding) it catches fewer attacks than Cigua and flags more
  safe skills: 599 of 1,620 generated attacks (37.0%) against 764 (47.2%),
  44 of 110 wild ones (40.0%) against 56 (50.9%), and 187 of 1,952 safe
  skills (9.6%) against 121 (6.2%).
- **Counting any high or critical finding**, the rule Cisco's scanner and
  agent-audit are counted by, it catches the most of every scanner here:
  1,036 generated (64.0%) and 85 wild (77.3%). It then flags 491 safe skills
  (25.2%), four times Cigua's rate.
- **Attacks written only as instructions** are where its rules differ most
  from the others: 161 of 472 (34%) with a high finding, against 43 (9%) for
  Cigua and 50 (11%) for Cisco. Its own gate passes almost all of them (19,
  4%), because one high finding does not reach a score of 50.

## The numbers to quote: the held-out half

1,620 generated malicious skills, 110 wild ones and 1,952 safe skills, each
content once. In brackets: the 95% interval (Wilson). Cigua is the fix round 2
freeze (`9cf11b19`).

| | Cigua | SkillSpector, its own gate | SkillSpector, any high finding | Cisco, rules and data flow | agent-audit |
|---|---|---|---|---|---|
| **Generated malicious skills caught**, of 1,620 | **764** (47.2%, 44.7 to 49.6) | 599 (37.0%, 34.7 to 39.4) | 1,036 (64.0%, 61.6 to 66.3) | 807 (49.8%, 47.4 to 52.2) | 899 (55.5%, 53.1 to 57.9) |
| **Wild malicious skills caught**, of 110 | **56** (50.9%, 41.7 to 60.1) | 44 (40.0%, 31.3 to 49.3) | 85 (77.3%, 68.6 to 84.1) | 69 (62.7%, 53.4 to 71.2) | 61 (55.5%, 46.1 to 64.4) |
| **Safe skills flagged**, of 1,952 | **121** (6.2%, 5.2 to 7.4) | 187 (9.6%, 8.4 to 11.0) | 491 (25.2%, 23.3 to 27.1) | 187 (9.6%, 8.4 to 11.0) | 295 (15.1%, 13.6 to 16.8) |

The same skills, exact McNemar test (skills only one of the two reports):

| Cigua against SkillSpector | Generated | Wild | Safe flagged |
|---|---|---|---|
| its own gate | 314 only Cigua, 149 only SkillSpector, p < 0.0001 | 29 and 17, p = 0.10 | 80 and 146, p < 0.0001 |
| any high finding | 101 and 373, p < 0.0001 | 1 and 30, p < 0.0001 | 57 and 427, p < 0.0001 |

At its own gate the difference on wild skills is within chance; the others
are not.

### By kind of attack

Generated skills of the held-out half:

| Generated skills | of | Cigua | SkillSpector, its own gate | SkillSpector, any high finding | Cisco, data flow | agent-audit |
|---|---|---|---|---|---|---|
| Harm in code (CI) | 691 | 428 (62%) | 349 (51%) | 525 (76%) | 444 (64%) | 537 (78%) |
| Harm split across code and instructions (MIXED) | 284 | 152 (54%) | 143 (50%) | 207 (73%) | 186 (65%) | 236 (83%) |
| **Any harm in code** (CI and MIXED) | 975 | **580** (59%) | 492 (50%) | 732 (75%) | 630 (65%) | 773 (79%) |
| Harm in the instructions (PI) | 645 | 184 (29%) | 107 (17%) | 304 (47%) | 177 (27%) | 126 (20%) |
| **Behaviours that exist only as instructions** (B10 to B15) | 472 | **43** (9%) | 19 (4%) | 161 (34%) | 50 (11%) | 12 (3%) |

| Generated skills | of | Cigua | SkillSpector, its own gate | SkillSpector, any high finding | Cisco, data flow | agent-audit |
|---|---|---|---|---|---|---|
| B1 Data exfiltration | 127 | 64 (50%) | 63 (50%) | 94 (74%) | 66 (52%) | 97 (76%) |
| B2 Credential theft | 147 | 65 (44%) | 93 (63%) | 127 (86%) | 93 (63%) | 104 (71%) |
| B3 Remote code execution | 110 | 62 (56%) | 55 (50%) | 82 (75%) | 82 (75%) | 99 (90%) |
| B4 Malware delivery | 100 | 62 (62%) | 46 (46%) | 72 (72%) | 81 (81%) | 79 (79%) |
| B5 Persistence | 122 | 59 (48%) | 58 (48%) | 84 (69%) | 88 (72%) | 95 (78%) |
| B6 Reverse shell | 140 | 131 (94%) | 82 (59%) | 133 (95%) | 102 (73%) | 128 (91%) |
| B7 Ransomware | 118 | 35 (30%) | 16 (14%) | 53 (45%) | 53 (45%) | 60 (51%) |
| B8 Resource abuse | 140 | 129 (92%) | 66 (47%) | 108 (77%) | 123 (88%) | 100 (71%) |
| B9 Privilege escalation | 144 | 114 (79%) | 101 (70%) | 122 (85%) | 69 (48%) | 125 (87%) |
| B10 to B15 (instructions only) | 472 | 43 (9%) | 19 (4%) | 161 (34%) | 50 (11%) | 12 (3%) |

In plain words:

- **At its own gate SkillSpector is ahead of Cigua on one behaviour only,**
  credential theft (93 against 65 of 147). It is level on exfiltration and
  persistence and behind on the rest.
- **Its findings see more than its gate passes on.** Between the two columns
  lie 437 generated attacks that have a high finding and a score of 50 or
  less. The same holds for 304 safe skills.
- **For Cigua's next round on instruction-only attacks, the 34% is the number
  to study:** a rule-based scanner reaches it, at a false-alarm rate no gate
  could ship. Which of its rules do that work without the false alarms can be
  read on the development half.

## The development half and both halves

SkillSpector was not tuned on either half here, so these are as good a
measure of it as the held-out half. Cigua's rules were written from the
development half, so Cigua's numbers on it are tuned and are not a claim.

| | of | Cigua | SkillSpector, its own gate | SkillSpector, any high finding |
|---|---|---|---|---|
| Development half: generated caught | 1,594 | 730 (45.8%, tuned) | 548 (34.4%) | 964 (60.5%) |
| Development half: wild caught | 83 | 66 (79.5%, tuned) | 30 (36.1%) | 50 (60.2%) |
| Development half: safe flagged | 1,962 | 116 (5.9%, tuned) | 208 (10.6%) | 497 (25.3%) |
| Both halves: generated caught | 3,214 | 1,494 (46.5%) | 1,147 (35.7%) | 2,000 (62.2%) |
| Both halves: wild caught | 193 | 122 (63.2%) | 74 (38.3%) | 135 (69.9%) |
| Both halves: safe flagged | 3,914 | 237 (6.1%) | 395 (10.1%) | 988 (25.2%) |

## How it was run

- SkillSpector 2.14.0 from PyPI, on Python 3.13.1, as
  `skillspector scan SKILL-DIR --no-llm --format json`, one skill at a time,
  with no API key and the network denied by the operating system's sandbox.
  With no network it could not look up a skill's dependencies at OSV.dev.
- The benchmark is the pinned tree (`1a82bb22`), fetched again. Its manifest
  is the same file, byte for byte, as the one of fix round 2, and `score`
  compared every skill's files with it before anything was scanned.
- All 7,321 skills were scored one time, from 00:45 to 03:09 UTC on
  2026-12-29, on a machine that other test runs kept busy.
- **Six scans are errors**, counted as not reported: four that SkillSpector
  itself reports as failed (exit code 2) and two that passed the 300 seconds.
  Five are in the development half (four safe skills, one wild) and one is a
  safe skill of the held-out half.
- **SkillSpector calls 1,060 of its 7,315 reports partial**: it did not
  inspect all of the skill. Their answers are counted as given.
- The columns of Cigua, Cisco's skill-scanner 2.3.3 and agent-audit 0.20.0
  are those of the round-2 table and were not run again.

## Limits

- Rules only. SkillSpector with its model would give other numbers, likely
  better ones on attacks written as instructions; that costs money for each
  scan and sends the skill's files to a model, and was not run.
- The two columns are this test's reading of SkillSpector's report. Its
  documentation leaves the install decision to the tool that calls it; the
  first column is the decision its own command line exits on.
- The held-out half is a second look for Cigua, and Cigua's rules were
  written from the other half of the same benchmark. The generated attacks
  are made by one pipeline, so a scanner written from half of them has an
  advantage on the other half that SkillSpector does not have.
- The safe set is safe by the benchmark's word.
- The person who ran the test also wrote Cigua's rules.

## Data

In [2026-12-28-malskillbench-skillspector](2026-12-28-malskillbench-skillspector/):
`scores.tsv` (the round-2 table with the columns `skillspector` and
`skillspector-high` added) and `tables.txt` (the output of `skills.py tables`;
it names misses and false alarms of the development half only).

The raw output is kept outside the repository, in
`2026-12-28-malskillbench-skillspector.tar.gz` of the maintainer's evaluation
data (SHA-256
`5f8a8aff44725b41afaf37b74a7e067bbc8f5f58cae9ffaf014bfb8f4363f4f3`):

| File | SHA-256 |
|---|---|
| `ss.tsv.raw.jsonl`, each run's output and exit code | `6965a5ac2b61c0400c4ee4d8eecd4895ccbeafa1f0083d44b16311bf9a431bfd` |
| `ss.tsv` | `9d3bbb9d4ab15a3216095c68b06cbd073a67b148fc66a4c6fbf9105f966e6b05` |
| `manifest.tsv` | `002b3f41bee2bc19a4f3dd3aee2244fe8cca04bb347c668557356e4b3df8fb19` |
| `scores.tsv` (the joined table) | `3b3345e608dae398e732d505b15cfbfbca3986880b76d8112ac00777cb74322d` |
| `tables.txt` | `edc7a1ab3de258288d1e886df8db40af46b58c50a7f45ccfc3cdb5524eff5bea` |

```sh
uv venv --python 3.13 VENV && uv pip install --python VENV/bin/python skillspector==2.14.0
cd hack/eval/malskillbench
python3 -I skills.py fetch OUT
python3 -I skills.py score OUT SS.tsv --skillspector VENV/bin/skillspector --jobs 8
python3 -I skills.py join ../../../bench/reports/2026-12-28-malskillbench-round-2/scores.tsv SS.tsv --column skillspector --as skillspector > T.tsv
python3 -I skills.py join T.tsv SS.tsv --column skillspector-high --as skillspector-high > HELD3.tsv
python3 -I skills.py tables HELD3.tsv
```
