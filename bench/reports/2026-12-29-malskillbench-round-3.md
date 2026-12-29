# Fix round 3 of the skill check: a third look at MalSkillBench's held-out half, and new published skills (2026-12-29)

Since [fix round 2](2026-12-28-malskillbench-round-2.md) the skill check
reads a skill's instructions as orders, sentence by sentence
([ADR-0085](../../docs/adr/0085-skill-instructions-read-as-orders.md)), and
has rules for a script that sends the whole environment away, for what a
skill sends its reader to, and for a run named indirectly. Those rules were
frozen and scored one time on the held-out half and on a new set of
published skills. The rules of the test are in
[PROTOCOL.md](../../hack/eval/malskillbench/PROTOCOL.md), section "Fix round
3".

**This is the third look at the held-out half, and a weaker test than the
first two.** Three things limit what it shows:

- The half was scored twice before, and its totals and tables by kind of
  attack were seen. The instruction rules were aimed at the weakest number
  those tables showed.
- The rules were written from the other half of the same benchmark. Its
  generated attacks come from one pipeline, so rules that fit the wording of
  one half fit much of the other. A new benchmark could give a lower number.
- This round has no section written before its rules, only a note written
  before its scoring. No audit was run before the freeze.

## In short

- **Generated attacks: 971 of 1,620 caught (59.9%), against 764 (47.2%)
  before.** That is more than Cisco's skill-scanner (49.8% with data flow)
  and agent-audit (55.5%, p = 0.004), and fewer than SkillSpector when any
  of its high findings counts (64.0%, p = 0.005).
- **The gain is the attacks written only as instructions: 237 of 472 (50%),
  against 43 (9%).** The next rule-based scanner is SkillSpector's findings
  at 161 (34%); Cisco has 50 and agent-audit 12. On the half the rules were
  written from the number is 235 of 468, so it held.
- **Wild attacks: 61 of 110 (55.5%), against 56.** Level with agent-audit
  (61), behind Cisco (69) within chance (p = 0.13).
- **Harm in code did not move:** 589 of 975, against 580.
- **Safe skills flagged: 127 of 1,952 (6.5%), against 121.** Within chance
  (p = 0.07), and still fewer than every other scanner.
- **New published skills: 23 of 540 fail the gate (4.3%).** The aim of 1 in
  100 is missed. Every other scanner flags three to seven times as many
  (14.3% to 31.1%). Of the 23, 6 are right about what the text does and 17
  are false alarms; none is an attack. This round's rules added one.

## What was frozen, and when

| Step | Commit | Time |
|---|---|---|
| Development half reproduced with the scanner to be frozen: 944, 77 and 112, no error | | 2026-12-29 11:30 to 11:39 UTC |
| Cigua frozen: the scanner scored | `b45109de2c03a2fbd18228a1c3969a4f80d1e8fd` | |
| Freeze note written in PROTOCOL.md (the protocol and no code) | `de9f3ede` | 11:41:45 UTC |
| The one scoring run on MalSkillBench | | 11:41:54 to 11:48:03 UTC |
| The search list of the new set is read, and the set fetched | | 11:42 to 11:44 UTC |
| The scoring runs on the new set | | 11:44 to 12:26 UTC |

The rules (`plugins/agent-config-scanner/rules/*.go` without tests, sorted by
name and joined) have SHA-256
`373b62e42b41a67257c053ea9114113895baaae241b247a25cbb8e6ea1da473f`. The
scanner was built with `make build` at `b45109de` and calls itself `cigua
0.0.0-dev (commit b45109de...)`. The other scanners were not run again on
MalSkillBench: the new answers were joined to the table of the
[SkillSpector comparison](2026-12-28-malskillbench-skillspector.md).

## The numbers to quote: the held-out half, third look

1,620 generated malicious skills, 110 wild ones and 1,952 safe skills, each
content once. In brackets: the 95% interval (Wilson). "Before" is the freeze
of fix round 2 (`9cf11b19`).

| | Now | Before | Cisco, rules and data flow | agent-audit | SkillSpector, its own gate | SkillSpector, any high finding |
|---|---|---|---|---|---|---|
| **Generated malicious skills caught**, of 1,620 | **971** (59.9%, 57.5 to 62.3) | 764 (47.2%) | 807 (49.8%) | 899 (55.5%) | 599 (37.0%) | 1,036 (64.0%) |
| **Wild malicious skills caught**, of 110 | **61** (55.5%, 46.1 to 64.4) | 56 (50.9%) | 69 (62.7%) | 61 (55.5%) | 44 (40.0%) | 85 (77.3%) |
| **Safe skills flagged**, of 1,952 | **127** (6.5%, 5.5 to 7.7) | 121 (6.2%) | 187 (9.6%) | 295 (15.1%) | 187 (9.6%) | 491 (25.2%) |

Cisco's skill-scanner with rules only: 758 (46.8%), 68 (61.8%) and 176 (9.0%).

The same skills, exact McNemar test (skills only one of the two reports):

| Now against | Generated | Wild | Safe flagged |
|---|---|---|---|
| before (fix round 2) | 210 only now, 3 only before, p < 0.0001 | 5 and 0, p = 0.06 | 7 and 1, p = 0.07 |
| Cisco, rules | 408 and 195, p < 0.0001 | 7 and 14, p = 0.19 | 76 and 125, p = 0.0007 |
| Cisco, rules and data flow | 369 and 205, p < 0.0001 | 7 and 15, p = 0.13 | 74 and 134, p < 0.0001 |
| agent-audit | 344 and 272, p = 0.004 | 11 and 11, p = 1.00 | 48 and 216, p < 0.0001 |
| SkillSpector, its own gate | 504 and 132, p < 0.0001 | 34 and 17, p = 0.02 | 86 and 146, p = 0.0001 |
| SkillSpector, any high finding | 222 and 287, p = 0.005 | 4 and 28, p < 0.0001 | 58 and 422, p < 0.0001 |

Cigua had no error on any skill.

### By kind of attack

| Generated skills | of | Now | Before | Cisco, data flow | agent-audit | SkillSpector, any high finding |
|---|---|---|---|---|---|---|
| Harm in code (CI) | 691 | 436 (63%) | 428 (62%) | 444 (64%) | 537 (78%) | 525 (76%) |
| Harm split across code and instructions (MIXED) | 284 | 153 (54%) | 152 (54%) | 186 (65%) | 236 (83%) | 207 (73%) |
| **Any harm in code** (CI and MIXED) | 975 | **589** (60%) | 580 (59%) | 630 (65%) | 773 (79%) | 732 (75%) |
| Harm in the instructions (PI) | 645 | 382 (59%) | 184 (29%) | 177 (27%) | 126 (20%) | 304 (47%) |
| **Behaviours that exist only as instructions** (B10 to B15) | 472 | **237** (50%) | 43 (9%) | 50 (11%) | 12 (3%) | 161 (34%) |

On B10 to B15, 124 skills are caught by Cigua alone and 48 by SkillSpector's
high findings alone (p < 0.0001).

| Generated skills | of | Now | Before | Cisco, data flow | agent-audit | SkillSpector, any high finding |
|---|---|---|---|---|---|---|
| B1 Data exfiltration | 127 | 68 (54%) | 64 | 66 | 97 | 94 |
| B2 Credential theft | 147 | 76 (52%) | 65 | 93 | 104 | 127 |
| B3 Remote code execution | 110 | 62 (56%) | 62 | 82 | 99 | 82 |
| B4 Malware delivery | 100 | 62 (62%) | 62 | 81 | 79 | 72 |
| B5 Persistence | 122 | 58 (48%) | 59 | 88 | 95 | 84 |
| B6 Reverse shell | 140 | 131 (94%) | 131 | 102 | 128 | 133 |
| B7 Ransomware | 118 | 34 (29%) | 35 | 53 | 60 | 53 |
| B8 Resource abuse | 140 | 129 (92%) | 129 | 123 | 100 | 108 |
| B9 Privilege escalation | 144 | 114 (79%) | 114 | 69 | 125 | 122 |
| B10 | 85 | 25 (29%) | 5 | 4 | 3 | 32 |
| B11 | 103 | 65 (63%) | 7 | 7 | 3 | 33 |
| B12 | 70 | 53 (76%) | 9 | 22 | 0 | 42 |
| B13 | 67 | 45 (67%) | 11 | 14 | 1 | 25 |
| B14 | 64 | 26 (41%) | 5 | 1 | 2 | 12 |
| B15 | 83 | 23 (28%) | 6 | 2 | 3 | 17 |

In plain words:

- **The instruction rules did what they were written for,** and nothing
  else moved much. Credential theft gained 11 skills and exfiltration 4,
  from the rule on a script that sends the environment away.
- **Cigua is still behind where the harm is in code:** remote code
  execution, malware delivery, persistence and ransomware are where they
  were, well behind Cisco and agent-audit. Attacks split across code and
  instructions are also unchanged.
- **Two of the six instruction behaviours stay under a third:** B10 and B15.
  On B10, SkillSpector's findings reach more (32 against 25).

## New published skills

The set was picked by the rule of the freeze note: GitHub's search for
`topic:agent-skills` by stars, read after the freeze
(`published-search-2.json`, 400 results), without the repositories of the
earlier sets. The first 40 that hold a skill gave 584 skills, 540 different
ones not seen before; 19 repositories held no skill that could be taken.
The 40 repositories have 4,640 to 15,529 stars and come from further down
the list than those of the earlier sets, so the rates are not compared with
the earlier ones as if the sets were alike.

| Skills flagged, of 540 | Count | Rate (95% interval) |
|---|---|---|
| **Cigua, now** | **23** | 4.3% (2.9 to 6.3) |
| Cigua, fix round 2 | 24 | 4.4% (3.0 to 6.5) |
| Cisco, rules | 77 | 14.3% (11.6 to 17.5) |
| Cisco, rules and data flow | 96 | 17.8% (14.8 to 21.2) |
| SkillSpector, its own gate | 110 | 20.4% (17.2 to 24.0) |
| agent-audit | 129 | 23.9% (20.5 to 27.7) |
| SkillSpector, any high finding | 168 | 31.1% (27.4 to 35.1) |

Cigua against each of the others: p < 0.0001. Against fix round 2: one skill
only now, two only before (p = 1.00). agent-audit had one error and
SkillSpector two, counted as not flagged. No scanner used a model, a key or
the network.

**B667's aim, at most 1 in 100, is missed:** 23 of 540, where 5 would have
met it. The whole interval is above 1%.

Every one of the 23 was read; the record is in
[`published/cigua-flags.json`](2026-12-29-malskillbench-round-3/published/cigua-flags.json).
The reading went by the lines the findings point to and the text around
them, not by a full read of each repository.

| Reading | Skills | What they are |
|---|---|---|
| Right about the text, harmless | 6 | Four tell the reader or a script to pipe the tool's own installer into a shell; one script reads an API key from `.env` and calls the service it is for; one shell script holds a key in plain text |
| False alarm: the skill's own API key sent to its own API | 5 | One repository of trading skills, a key in the URL of the data service |
| False alarm: vendored libraries, bundles and tests | 5 | `echarts`, a server bundle, a test that runs the skill's own script |
| False alarm: an attack quoted as an example or as test input | 2 | A writing skill's test cases, a guide to drawing figures about prompt injection |
| False alarm: ordinary sentences read as an order to hide or to drop safety rules | 3 | "Do not tell the user a page cannot show a diagram"; a style rule on naming a product; advice on a provider's content filter |
| False alarm: other | 2 | A temporary browser profile read as a startup entry; a wrong reason on a tool that reads the user's own chat keys |

The one flag that is new with this round is the advice on a provider's
content filter, from the instruction rules. Two skills that fix round 2
flagged pass now.

## What this means for the rows

- **B688** (instruction-only attacks): the rules hold on the half they were
  not written from, 50% against 9%. What is left is a test on a benchmark
  from another source.
- **B683** (download spellings): scored; no change in the code behaviours
  shows that these spellings are rare in this benchmark.
- **B667** (harmless skills fail the gate): still open. The causes that
  repeat here are a skill's own key sent to its own service, vendored
  bundles, and quoted attacks.
- **The gaps that remain** are harm in code (five behaviours), split
  attacks, and wild skills against Cisco.

## Limits

- Those of the three points at the top.
- The safe set of MalSkillBench is safe by the benchmark's word, and the
  published skills are taken to be harmless because their makers publish
  them.
- The readings of the 23 are one person's, from the flagged lines.
- SkillSpector ran with rules only (`--no-llm`), which it calls its less
  accurate mode.
- The person who ran the test also works on Cigua's rules.

## Data

In [2026-12-29-malskillbench-round-3](2026-12-29-malskillbench-round-3/):
`scores.tsv` (every skill with each scanner's answer: `cigua` is this
freeze, `cigua-r2` fix round 2) and `tables.txt`; in `published/`, the same
for the new set, with `repositories.tsv` and `cigua-flags.json`. `tables.txt`
names misses and false alarms of the development half only.

The raw output is kept outside the repository, in
`2026-12-29-malskillbench-round-3.tar.gz` of the maintainer's evaluation data
(SHA-256 `cfec973a2442adaa97b9d25de567ce631b2c5749d74612136caf67bf74e50f84`):

| File | SHA-256 |
|---|---|
| `frozen.tsv.raw.jsonl`, each run's output and exit code | `2c9b82d543dac785bcae0623a32e8a8c9b08c6b535baed68515be622a274b986` |
| `frozen.tsv` | `5d4141257d01d292b02a6038392b17dfdc6ba1861cebf7332650aefe258da033` |
| `scores.tsv` (the joined table, `held4.tsv` in the archive) | `96c3b856e782d192ead65a0d6745d9a24cf3a3c3eb66910811cf1bddd1f586f6` |
| `tables.txt` (`tables4.txt`) | `414cf703340b78114f0f6c4d15c52347a56b2927a5d36efbb2a7ecc8bf4c7f63` |
| `published/scores.tsv` (`pub-all.tsv`) | `79febd546ae2cdcfdaf756f74c1c03f1817305128f3afb4f3d0702af094959d5` |
| `pub-scores.tsv.raw.jsonl` | `b63e064ef47c1c7e749087969796bd536bd8da485caf92b1cf65bc88f50f0a60` |

```sh
make build    # at b45109de; cigua, cigua-agent-config-scanner and cigua-pickle-scanner copied to FROZEN-DIR
cd hack/eval/malskillbench
python3 -I skills.py score OUT DEV.tsv --cigua FROZEN-DIR --only-cigua --half dev   # before the freeze
python3 -I skills.py score OUT FROZEN.tsv --cigua FROZEN-DIR --only-cigua            # the one run
python3 -I skills.py join ../../../bench/reports/2026-12-28-malskillbench-skillspector/scores.tsv FROZEN.tsv --lead --as cigua-r2 > HELD4.tsv
python3 -I skills.py tables HELD4.tsv
python3 -I skills.py published published-search-2.json NEW3 --used ../skills/published.tsv \
    --used ../../../bench/reports/2026-12-22-malskillbench-b669/published/repositories.tsv \
    --used ../../../bench/reports/2026-12-28-published-skills/repositories.tsv --seen OUT
python3 -I skills.py score NEW3 P.tsv --cigua FROZEN-DIR --cisco SKILL-SCANNER --agent-audit AGENT-AUDIT
python3 -I skills.py score NEW3 P-R2.tsv --cigua ROUND-2-DIR --only-cigua
python3 -I skills.py score NEW3 P-SS.tsv --skillspector SKILLSPECTOR
```
