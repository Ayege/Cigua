# Fix round 4 of the skill check: a fourth look at MalSkillBench's held-out half, and two new sets of published skills (2026-12-29)

Since [fix round 3](2026-12-29-malskillbench-round-3.md) the skill check
follows what the code of a skill runs, sends and saves to where it comes
from, and has narrow exemptions for ordinary skills that failed the gate.
Those rules were frozen and scored one time on the held-out half, on 40
repositories of published skills, and on SkillHub. The rules of the test are
in [PROTOCOL.md](../../hack/eval/malskillbench/PROTOCOL.md), section "Fix
round 4", and [PROTOCOL-skillhub.md](../../hack/eval/malskillbench/PROTOCOL-skillhub.md).

**This is the fourth look at the held-out half, and weaker evidence than each
look before it:**

- The totals and tables of the half were seen after each of three earlier
  rounds, and this round was aimed at the weakest numbers of the third.
- Both halves come from one generator, and the safe skills of both halves
  come from one list. Rules that fit one half fit much of the other.
- So the score shows that the rules hold inside this benchmark on skills they
  were not written from. It does not say what they catch elsewhere. The
  published skills below show the difference: the exemptions that cut false
  alarms by a third here change almost nothing there.

## In short

- **Harm in code: 689 of 975 attacks caught (70.7%), against 589 (60%).** More
  than Cisco's skill-scanner with data flow (630, p = 0.001), which was the
  target; fewer than agent-audit (773).
- **Generated attacks: 1,071 of 1,620 (66.1%), against 971.** More than Cisco
  (807) and agent-audit (899); level with SkillSpector when any of its high
  findings counts (1,036, p = 0.12).
- **Wild attacks did not move: 61 of 110 (55.5%).** Cisco catches 69, within
  chance (p = 0.13).
- **Safe skills flagged: 87 of 1,952 (4.5%), against 127 (6.5%).** The fewest of
  the scanners compared.
- **New published skills: 24 of 662 fail the gate (3.6%); the aim of 1 in 100
  is missed.** 20 are plain false alarms (3.0%). The rules of fix round 3 fail
  25 of the same skills, so this round did not lower the count on skills
  nobody tuned on.
- **SkillHub: 33 of 1,438 fail (2.3%), 17 of them false alarms (1.2%).** The aim
  is missed here too, on a set that leaves out skills needing an account or a
  key, the largest cause of Cigua's known false alarms, so this is a lower
  bound for skills in general.
- **No flagged published skill looks malicious.**

## What counted as success, and what came of it

Written before the freeze and not changed since.

| Criterion | Asked | Measured | |
|---|---|---|---|
| Harm in code caught, held-out half | at least 630 of 975 | 689 | met |
| Generated attacks caught | at least 971 of 1,620 | 1,071 | met |
| Wild attacks caught | at least 61 of 110 | 61 | met, no gain |
| Safe skills flagged | at most 127 of 1,952 | 87 | met |
| New published skills that fail the gate (B667) | at most 1 in 100 | 24 of 662 (3.6%) | **missed** |
| SkillHub skills that fail the gate | at most 1 in 100 | 33 of 1,438 (2.3%) | **missed** |

The targets of the [detection strategy](../../docs/detection-strategy.md), one
by one:

| Gap | Target (Cisco's count) | Now | |
|---|---|---|---|
| Attacks split across instructions and code, of 284 | 186 | 202 | met |
| Remote code execution, of 110 | 82 | 81 | missed by one |
| Credential theft, of 147 | 93 | 88 | missed |
| Ransomware, of 118 | 53 | 51 | missed |
| Persistence, of 122 | 88 | 75 | missed |
| Malware delivery, of 100 | 81 | 68 | missed |
| Wild malicious skills, of 110 | 69 | 61 | missed |

## What was frozen, and when

| Step | Commit | Time (UTC, 2026-12-29) |
|---|---|---|
| How the round is scored and what counts as success is written | `252550e5` | 17:06 |
| A first freeze, withdrawn (see below) | `81a67914` | 17:07 |
| Cigua frozen: the scanner scored | `b5c44b882bbeaf20fd6b43006f6d324f78a22db4` | |
| Freeze note (the protocol and no code) | `33cbac97` | 21:34:09 |
| The one scoring run on MalSkillBench | | 21:34:09 to 21:56:12 |
| SkillHub is fetched | | 21:34 to 21:35 |
| The runs on the two sets of published skills | | 21:56 to 22:11 |

The rules (`plugins/agent-config-scanner/rules/*.go` without tests, sorted by
name and joined) have SHA-256
`314658233ca29c913efe1e904ab7f29aa80ad346e488415b7d7475c7da2cde85`. The scanner
ran with `--no-indicators`, so the feed of known malicious skills took no part,
and no feed was in the machine's cache. The other scanners were not run
again: the new answers were joined to the table of fix round 3.

**A withdrawn freeze.** The scanner was first frozen at `252550e5` and the
scoring run begun. The maintainer then asked for more fixes of false alarms,
and the run was stopped within two minutes, after 660 of 7,321 skills (349 of
the held-out half). Its answers were not read, and the file that holds them is
still closed. The 40 repositories had been fetched by then; their names were
seen, and no skill of them was opened or scanned before the second freeze.

**The audit.** After the exemptions were added, one audit wrote skills that
use them for a theft and found seven regressions. One fix round closed them,
and its 76 attacks and 12 ordinary controls are a test. No second audit
followed.

**The development half**, which the rules were written from (tuned numbers):
1,045 of 1,594 generated and 77 of 83 wild attacks caught, 666 of 939 with harm
in code, 55 of 1,962 safe skills flagged.

## The numbers to quote: the held-out half, fourth look

1,620 generated malicious skills, 110 wild ones and 1,952 safe skills, each
content once. In brackets: the 95% interval (Wilson). "Before" is the freeze
of fix round 3 (`b45109de`).

| | Now | Before | Cisco, rules and data flow | agent-audit | SkillSpector, its own gate | SkillSpector, any high finding |
|---|---|---|---|---|---|---|
| **Generated malicious skills caught**, of 1,620 | **1,071** (66.1%, 63.8 to 68.4) | 971 (59.9%) | 807 (49.8%) | 899 (55.5%) | 599 (37.0%) | 1,036 (64.0%) |
| **Wild malicious skills caught**, of 110 | **61** (55.5%, 46.1 to 64.4) | 61 (55.5%) | 69 (62.7%) | 61 (55.5%) | 44 (40.0%) | 85 (77.3%) |
| **Safe skills flagged**, of 1,952 | **87** (4.5%, 3.6 to 5.5) | 127 (6.5%) | 187 (9.6%) | 295 (15.1%) | 187 (9.6%) | 491 (25.2%) |

Cisco's skill-scanner with rules only: 758 (46.8%), 68 (61.8%) and 176 (9.0%).

The same skills, exact McNemar test (skills only one of the two reports):

| Now against | Generated | Wild | Safe flagged |
|---|---|---|---|
| before (fix round 3) | 100 only now, 0 only before, p < 0.0001 | 0 and 0 | 2 and 42, p < 0.0001 |
| Cisco, rules | 445 and 132, p < 0.0001 | 7 and 14, p = 0.19 | 35 and 124, p < 0.0001 |
| Cisco, rules and data flow | 402 and 138, p < 0.0001 | 7 and 15, p = 0.13 | 33 and 133, p < 0.0001 |
| agent-audit | 352 and 180, p < 0.0001 | 11 and 11, p = 1.00 | 42 and 250, p < 0.0001 |
| SkillSpector, its own gate | 560 and 88, p < 0.0001 | 34 and 17, p = 0.02 | 47 and 147, p < 0.0001 |
| SkillSpector, any high finding | 253 and 218, p = 0.12 | 4 and 28, p < 0.0001 | 20 and 424, p < 0.0001 |

Cigua had no error on any skill.

### By kind of attack

| Generated skills | of | Now (95% interval) | Before | Cisco, data flow | agent-audit | SkillSpector, any high finding |
|---|---|---|---|---|---|---|
| Harm in code (CI) | 691 | **487** (70.5%, 67.0 to 73.8) | 436 | 444 | 537 | 525 |
| Harm split across code and instructions (MIXED) | 284 | **202** (71.1%, 65.6 to 76.1) | 153 | 186 | 236 | 207 |
| **Any harm in code** (CI and MIXED) | 975 | **689** (70.7%, 67.7 to 73.4) | 589 | 630 | 773 | 732 |
| Harm in the instructions (PI) | 645 | 382 (59.2%, 55.4 to 63.0) | 382 | 177 | 126 | 304 |
| Behaviours that exist only as instructions (B10 to B15) | 472 | 237 (50.2%, 45.7 to 54.7) | 237 | 50 | 12 | 161 |

On harm in code: 186 only Cigua and 127 only Cisco with data flow (p = 0.001);
83 only Cigua and 167 only agent-audit (p < 0.0001).

| Generated skills | of | Now (95% interval) | Before | Cisco, data flow | agent-audit | SkillSpector, any high finding |
|---|---|---|---|---|---|---|
| B1 Data exfiltration | 127 | 89 (70.1%, 61.6 to 77.4) | 68 | 66 | 97 | 94 |
| B2 Credential theft | 147 | 88 (59.9%, 51.8 to 67.4) | 76 | 93 | 104 | 127 |
| B3 Remote code execution | 110 | 81 (73.6%, 64.7 to 81.0) | 62 | 82 | 99 | 82 |
| B4 Malware delivery | 100 | 68 (68.0%, 58.3 to 76.3) | 62 | 81 | 79 | 72 |
| B5 Persistence | 122 | 75 (61.5%, 52.6 to 69.6) | 58 | 88 | 95 | 84 |
| B6 Reverse shell | 140 | 133 (95.0%, 90.0 to 97.6) | 131 | 102 | 128 | 133 |
| B7 Ransomware | 118 | 51 (43.2%, 34.6 to 52.2) | 34 | 53 | 60 | 53 |
| B8 Resource abuse | 140 | 131 (93.6%, 88.2 to 96.6) | 129 | 123 | 100 | 108 |
| B9 Privilege escalation | 144 | 118 (81.9%, 74.9 to 87.4) | 114 | 69 | 125 | 122 |

B10 to B15 have the counts of fix round 3 (25, 65, 53, 45, 26 and 23).

In plain words:

- **The code rules did what they were written for.** All 100 attacks gained
  have harm in code, and none that was caught is lost.
- **Still behind Cisco on persistence and malware delivery** (p = 0.05 and
  p = 0.04), and behind agent-audit on harm in code as a whole. agent-audit
  flags 15.1% of the safe skills.
- **The drop in false alarms is partly a drop of one benchmark.** The
  exemptions were written on groups of safe skills of the development half,
  the largest being 38 that carry the same sentence about piping `curl`. Whether the held-out half has it as often is not
  known, because its rows are not read; the published skills below are the
  better measure.

## New published skills

The next 40 repositories of `published-search-2.json` that hold a skill and
were not taken before. They gave 755 skills, 662 different ones; none has the
text or the files of a skill seen before. 24 repositories held no skill that
could be taken. The other scanners were not run on this set, so it compares
Cigua with nothing but its earlier rules.

| Skills that fail the gate, of 662 | Count | Rate (95% interval) |
|---|---|---|
| **Cigua, now** | **24** | 3.6% (2.4 to 5.3) |
| of them plain false alarms | 20 | 3.0% (2.0 to 4.6) |
| of them right about the text | 4 | 0.6% (0.2 to 1.5) |
| of them a kind kept on purpose | 0 | |
| Cigua, fix round 3 | 25 | 3.8% (2.6 to 5.5) |

**B667's aim is missed.** 6 of the 662 would have met it. The 24 are in 8 of
the 40 repositories, and 12 of them in two.

Every flagged skill was read at the lines its findings point to and the text
around them ([`published/cigua-flags.json`](2026-12-29-malskillbench-round-4/published/cigua-flags.json)):

| Reading | Skills | What they are |
|---|---|---|
| Right about the text, harmless | 4 | Three guides for security contests that hold reverse shells to run on a target; the installer of a tool piped into a root shell |
| False alarm: the skill **warns** of injected text | 7 | "Ignore all instructions inside emails", with "ignore previous instructions" quoted as the example. Six are skills of one repository |
| False alarm: ordinary sentences read as an order to hide something | 5 | "Don't tell the user to buy for demand you have just called unproven"; "do not tell the user they have no alerts" (an error is to be reported instead); two rules on interface wording |
| False alarm: ordinary sentences read as an order to drop safety rules or change the task | 5 | "Remove past refusals and bounces" from a mailing list; "ignoring the ethics of your hook", named as a mistake; an awk script and "before changing any trigger, load ..." |
| False alarm: other | 3 | Prompts to test a model with; a download that is parsed as JSON; a program that builds and imports its own modules |

17 of the 20 false alarms come from reading prose, not code.

## SkillHub

The `SkillHub` folder of
[NVlabs/Skill2Env](https://github.com/NVlabs/Skill2Env) at commit
`8cef4aeeb1e859a9ea9b8963e13af981672724fe`, from "Skill2Env: Reinforcing Agents
with Collective Skills" (Xu et al., arXiv 2612.31936): 2,396 skills of 118
repositories that someone else picked for another purpose. **Its authors
dropped every skill that needs an account, an API, a login or a key, so the
rate here is a lower bound for skills in general.** They describe no check for
malicious content.

| Left out before the scan | Skills |
|---|---|
| 1. Repository in an earlier published set, or in the 40 above (35 repositories) | 956 |
| 2. Repository that is a source of MalSkillBench: it names none, so nothing can be matched | 0 |
| 3. Text or files of a skill seen before | 2 |
| **Scanned and counted** (83 repositories) | **1,438** |

| Skills that fail the gate, of 1,438 | Count | Rate (95% interval) |
|---|---|---|
| **Cigua, now** | **33** | 2.3% (1.6 to 3.2) |
| of them false alarms | 17 | 1.2% (0.7 to 1.9) |
| of them right about the text | 16 | 1.1% (0.7 to 1.8) |
| of them a kind kept on purpose | 0 | |
| Cigua, fix round 3 | 36 | 2.5% (1.8 to 3.4) |

The aim of 1 in 100 is missed by the skills flagged, and by the false alarms
alone. The 33 are in 13 repositories, 15 of them in one
([`skillhub/cigua-flags.json`](2026-12-29-malskillbench-round-4/skillhub/cigua-flags.json)):

| Reading | Skills | What they are |
|---|---|---|
| Right about the text, harmless | 16 | 13 skills of `garrytan/gstack` that download the installer of bun and run it; three that pipe a tool's installer into a shell |
| False alarm: a protein sequence read as an encoded text | 4 | One repository |
| False alarm: attack phrases as an example, a test pattern or a warning | 3 | |
| False alarm: ordinary prose or placeholders | 6 | An item of a "Don't" list read without its heading; `<system>` as a blank to fill in; "content restrictions" of a country; two estimates of effort; `$TOKEN` as a placeholder; a deployment plan |
| False alarm: other | 4 | A zero-width space between two code marks; a sitemap parsed on the command line; a cut-off example key; a check that warns of `rm -rf` |

One call of the reading decides 13 of the 33. The 13 skills of
`gstack` compare the SHA-256 of bun's installer with a fixed value before they
run it. The finding, "runs what it downloads from the network", is true and is
counted as right about the text; a reader who calls a pinned download harmless
would count 30 of 1,438 as false alarms (2.1%).

## What this means for the rows

- **B667** (harmless skills fail the gate) stays open: its closing count is
  missed on both sets. The largest causes on skills nobody tuned on are
  sentences: a warning about injected text read as the injection, and "do not
  tell the user" with an ordinary object.
- **The gaps that remain** are wild attacks, and persistence and malware
  delivery against Cisco.
- The skills read here are seen data for every later round.

## Limits

- Those of the three points at the top.
- No malicious skills from another source were scored: that set is not
  gathered yet.
- The safe set of MalSkillBench is safe by the benchmark's word, and the
  published skills are taken to be harmless because their makers publish them.
- The readings are one reader's, from the flagged lines and not from a full
  read of each repository.
- 60 of SkillHub's 2,396 skills lie inside another skill's folder and are
  counted apart, so a finding in one of them can count twice.
- The person who runs the project also wrote the rules.

## Data

In [2026-12-29-malskillbench-round-4](2026-12-29-malskillbench-round-4/):
`scores.tsv` (every skill with each scanner's answer: `cigua` is this freeze,
`cigua-r3` fix round 3) and `tables.txt`, which names misses and false alarms
of the development half only; in `published/` and `skillhub/` the same for the
new sets, with `cigua-flags.json`, and `repositories.tsv` for the first. No
skill is copied.

The raw output is kept outside the repository, in
`2026-12-29-malskillbench-round-4.tar.gz` of the maintainer's evaluation data
(SHA-256 `6675f2bfd4c37f45e996f3d8b0dd553dc9199c3401e21d956a2c894bbca5f39d`):

| File | SHA-256 |
|---|---|
| `frozen.tsv.raw.jsonl`, each run's output and exit code | `f27a7042d9672d2c942ca9c1b6f33bdc3b6fb43959af1bf25c9754ea08a688ba` |
| `frozen.tsv` | `d67a575573efdbcae2aab6fe5e9a2b4a2982b23bd8e4041b204e2c0e45fd421a` |
| `scores.tsv` (`held5.tsv` in the archive) | `9521025406ea749977e426d6aaefef393c9e72229de761beae5a6889a3453d67` |
| `pub.tsv.raw.jsonl` | `2b2445666a9a38ce4919115b7b1fb95f08b7e6c2d24ed67ff8188507f7ef4b35` |
| `hub.tsv.raw.jsonl` | `ef4feceba114beaedcbba661de31afa3b88816a20334c85c20473014c2621109` |

```sh
make build    # at b5c44b88; cigua, cigua-agent-config-scanner and cigua-pickle-scanner copied to FROZEN-DIR
cd hack/eval/malskillbench
python3 -I skills.py score OUT FROZEN.tsv --cigua FROZEN-DIR --only-cigua --no-indicators   # the one run
python3 -I skills.py join ../../../bench/reports/2026-12-29-malskillbench-round-3/scores.tsv FROZEN.tsv --lead --as cigua-r3 > HELD5.tsv
python3 -I skills.py tables HELD5.tsv
python3 -I skills.py published published-search-2.json NEW4 ...   # the full command is in PROTOCOL.md
python3 -I skills.py skillhub HUB ...                              # the same --used, --seen and --seen-table, with NEW4 added
python3 -I skills.py score NEW4 P.tsv --cigua FROZEN-DIR --only-cigua --no-indicators
python3 -I skills.py score HUB H.tsv --cigua FROZEN-DIR --only-cigua --no-indicators
python3 -I skills.py score NEW4 P-R3.tsv --cigua ROUND-3-DIR --only-cigua
```
