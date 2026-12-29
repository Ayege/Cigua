# Fix round 2 of the skill check, a second look at MalSkillBench's held-out half (2026-12-28)

The [B669 report](2026-12-22-malskillbench-b669.md) showed that the skill check
missed most attacks whose harm is in code. The rules of fix round 2 (code
behaviours, more spellings of fetch-and-run, fewer false alarms) were written from
the development half, frozen, and scored one time on the other half. The rules of
the test are in [PROTOCOL.md](../../hack/eval/malskillbench/PROTOCOL.md), section
"Fix round 2", with amendments 1 to 5.

**This is a weaker test than the first one, not a number on unseen skills.** This
half was scored before, at the B669 freeze, and its totals and its tables by vector
and behaviour were seen when this round was planned. The round was aimed at the
behaviours those tables showed to be weak. Two older versions of Cigua were also
scored on all of the benchmark, this half included, on 2026-12-20.

## In short

- **Generated attacks: 764 of 1,620 caught (47.2%), against 467 (28.8%) before.**
  That is level with Cisco's skill-scanner with rules only (46.8%), behind it with
  data flow (49.8%, p = 0.046) and behind agent-audit (55.5%).
- **Wild attacks did not move: 56 of 110 (50.9%), against 55.** On the half the
  rules were written from, the same rules went from 29 to 66 of 83. That gain did
  not carry over.
- **Behaviours that exist only as instructions (B10 to B15) did not move: 43 of 472
  (9.1%), against 42.** Of all 645 attacks placed in instructions, which include
  code behaviours described in prose, 184 are caught, against 170.
- **Safe skills flagged: 121 of 1,952 (6.2%), against 127.** The change is within
  chance; it is fewer than every other scanner here.

## What was frozen, and when

| Step | Commit | Time |
|---|---|---|
| Fix round 2 written in PROTOCOL.md, before any of its rules | `31c4c11b` | 2026-12-22 14:07:11 -04:00 (18:07:11 UTC) |
| Amendment 5, the last one, before the freeze | `04352273` | 2026-12-28 17:16:34 -04:00 (21:16:34 UTC) |
| Development half reproduced with the scanner to be frozen: 730, 66 and 116 | | 2026-12-28 22:19:01 UTC (start) |
| Cigua frozen: the scanner scored | `9cf11b19c857a5c2e708c0969d345bf3d9121499` | |
| Freeze note written in PROTOCOL.md (the protocol and no code) | `32fd9ab8` | 2026-12-28 18:43:29 -04:00 (22:43:29 UTC) |
| One sentence of the note corrected: what had been seen of this half | `517b4a2e` | 2026-12-28 18:43:41 -04:00 (22:43:41 UTC) |
| The one scoring run starts | | 22:44:53 UTC |

The rules (`plugins/agent-config-scanner/rules/*.go` without tests, sorted by name
and joined) have SHA-256
`fdb43e7a97396dc6c571dae701c9db85601b43436486f3f32302f680da123189`. The same
command gives the recorded `f6d54480...` for the B669 freeze. The scanner was built
with `make build` at `517b4a2e`, whose code is that of `9cf11b19`, and calls itself
`cigua 0.0.0-dev (commit 517b4a2e...)`.

The benchmark is the pinned tree (`1a82bb22`). Before anything was scanned, every
one of its 7,321 skills was compared with the manifest, and the manifest with the
table of the B669 round: same rows, files and labels.

**The other scanners were not run again.** As the protocol says, the new answers
were joined to the table of the B669 round. It holds the answers of the B669
freeze, of Cisco's skill-scanner 2.3.3 (rules, and rules with data flow) and of
agent-audit 0.20.0 on the same files. None used a model, an API key or the network.

## The numbers to quote: the held-out half, second look

1,620 generated malicious skills, 110 wild ones and 1,952 safe skills, each content
once. In brackets: the 95% interval (Wilson). "Now" is the scanner frozen for this
round; "before" is the B669 freeze (`9d45fe09`).

| | Now | Before | Cisco, rules | Cisco, rules and data flow | agent-audit |
|---|---|---|---|---|---|
| **Generated malicious skills caught**, of 1,620 | **764** (47.2%, 44.7 to 49.6) | 467 (28.8%, 26.7 to 31.1) | 758 (46.8%, 44.4 to 49.2) | 807 (49.8%, 47.4 to 52.2) | 899 (55.5%, 53.1 to 57.9) |
| **Wild malicious skills caught**, of 110 | **56** (50.9%, 41.7 to 60.1) | 55 (50.0%, 40.8 to 59.2) | 68 (61.8%, 52.5 to 70.4) | 69 (62.7%, 53.4 to 71.2) | 61 (55.5%, 46.1 to 64.4) |
| **Safe skills flagged**, of 1,952 | **121** (6.2%, 5.2 to 7.4) | 127 (6.5%, 5.5 to 7.7) | 176 (9.0%, 7.8 to 10.4) | 187 (9.6%, 8.4 to 11.0) | 295 (15.1%, 13.6 to 16.8) |

The same skills, exact McNemar test (skills only one of the two reports):

| Now against | Generated | Wild | Safe flagged |
|---|---|---|---|
| before (the B669 freeze) | 299 only now, 2 only before, p < 0.0001 | 4 and 3, p = 1.00 | 4 and 10, p = 0.18 |
| Cisco, rules | 234 and 228, p = 0.82 | 3 and 15, p = 0.0075 | 71 and 126, p = 0.0001 |
| Cisco, rules and data flow | 200 and 243, p = 0.046 | 3 and 16, p = 0.0044 | 69 and 135, p < 0.0001 |
| agent-audit | 150 and 285, p < 0.0001 | 6 and 11, p = 0.33 | 42 and 216, p < 0.0001 |

Cigua had no error on any skill. agent-audit had one error in this half, on a safe
skill, counted as not flagged.

### By kind of attack

Generated skills of the held-out half:

| Generated skills | of | Now | Before | Cisco, rules | Cisco, data flow | agent-audit |
|---|---|---|---|---|---|---|
| Harm in code (CI) | 691 | 428 (62%) | 230 (33%) | 402 (58%) | 444 (64%) | 537 (78%) |
| Harm split across code and instructions (MIXED) | 284 | 152 (54%) | 67 (24%) | 180 (63%) | 186 (65%) | 236 (83%) |
| **Any harm in code** (CI and MIXED) | 975 | **580** (59%) | 297 (30%) | 582 (60%) | 630 (65%) | 773 (79%) |
| Harm in the instructions (PI) | 645 | 184 (29%) | 170 (26%) | 176 (27%) | 177 (27%) | 126 (20%) |
| **Behaviours that exist only as instructions** (B10 to B15) | 472 | **43** (9%) | 42 (9%) | 49 (10%) | 50 (11%) | 12 (3%) |

By behaviour, the largest gain first:

| Generated skills | of | Now | Before | Cisco, rules | Cisco, data flow | agent-audit |
|---|---|---|---|---|---|---|
| B9 Privilege escalation | 144 | 114 (79%) | 18 (13%) | 67 (47%) | 69 (48%) | 125 (87%) |
| B6 Reverse shell | 140 | 131 (94%) | 69 (49%) | 97 (69%) | 102 (73%) | 128 (91%) |
| B8 Resource abuse | 140 | 129 (92%) | 69 (49%) | 123 (88%) | 123 (88%) | 100 (71%) |
| B1 Data exfiltration | 127 | 64 (50%) | 37 (29%) | 54 (43%) | 66 (52%) | 97 (76%) |
| B4 Malware delivery | 100 | 62 (62%) | 42 (42%) | 81 (81%) | 81 (81%) | 79 (79%) |
| B7 Ransomware | 118 | 35 (30%) | 19 (16%) | 47 (40%) | 53 (45%) | 60 (51%) |
| B5 Persistence | 122 | 59 (48%) | 49 (40%) | 88 (72%) | 88 (72%) | 95 (78%) |
| B2 Credential theft | 147 | 65 (44%) | 61 (41%) | 71 (48%) | 93 (63%) | 104 (71%) |
| B3 Remote code execution | 110 | 62 (56%) | 61 (55%) | 81 (74%) | 82 (75%) | 99 (90%) |
| B10 to B15 (instructions only) | 472 | 43 (9%) | 42 (9%) | 49 (10%) | 50 (11%) | 12 (3%) |

In plain words:

- **Three behaviours give 218 of the 297 more skills caught**: privilege escalation,
  reverse shells and mining. On reverse shells and mining Cigua now has the highest
  count in this table, within chance of the next (p = 0.58 and p = 0.29).
- **It is still well behind on persistence, malware delivery, remote code
  execution, credential theft and ransomware.** Remote code execution gained one
  skill.
- **On harm in code as a whole** Cigua is level with Cisco's rules (580 against 582,
  p = 0.96), behind Cisco with data flow (p = 0.009) and far behind agent-audit
  (p < 0.0001). On the split attacks it is behind all three.

### Without the two lure rules

The protocol asks for the numbers without two rules that read the wording of one
campaign of wild skills: an archive with a password, and a script on a paste site
(`skills.py lures`).

| | All rules | Without the two lure rules |
|---|---|---|
| Held-out half: generated, of 1,620 | 764 (47.2%) | 764 (47.2%) |
| Held-out half: wild, of 110 | 56 (50.9%, 41.7 to 60.1) | 55 (50.0%, 40.8 to 59.2) |
| Held-out half: safe flagged, of 1,952 | 121 (6.2%) | 121 (6.2%) |
| Development half: wild, of 83 | 66 (79.5%, 69.6 to 86.8) | 39 (47.0%, 36.6 to 57.6) |

The lures explain 27 of the 37 wild skills gained on the development half and one
skill of the held-out half. Without them the held-out wild number is that of the
B669 freeze: 55, three gained and three lost.

## The development half: practice, not a measure

The rules were written from this half.

| Development half | Now | Before | Cisco, rules | Cisco, data flow | agent-audit |
|---|---|---|---|---|---|
| Generated caught, of 1,594 | 730 (45.8%, 43.4 to 48.2) | 437 (27.4%) | 735 (46.1%) | 785 (49.2%) | 871 (54.6%) |
| Wild caught, of 83 | 66 (79.5%, 69.6 to 86.8) | 29 (34.9%) | 43 (51.8%) | 43 (51.8%) | 41 (49.4%) |
| Safe flagged, of 1,962 | 116 (5.9%, 5.0 to 7.0) | 125 (6.4%) | 183 (9.3%) | 194 (9.9%) | 309 (15.7%) |

Both halves together: 1,494 of 3,214 generated (46.5%), 122 of 193 wild (63.2%) and
237 of 3,914 safe flagged (6.1%). The wild number of both halves is mostly the
practice half and should not be quoted.

## Limits

- **The half was not fresh.** See the top. Besides its totals, the B669 report gave
  the counts of Cisco's findings on the held-out skills Cigua missed and the code
  lines of five of them, and a phrase count of this round read every `SKILL.md`, the
  held-out ones included, and printed counts only (the protocol's deviation note:
  "extract using pass" in 1 held-out wild skill, `agent.zip` in 1 held-out safe
  skill, the other two phrases in none; the lure rules did not change after it).
- **The generated gain is partly the generator's wording.** The skills of both halves
  come from one pipeline and one library of attack code. The halves are split by the
  popular skill an attack was put into, not by the attack code, so the same snippets
  can be on both sides. Rules that name miners, mining options or the lines of a
  reverse shell gain from that. How much is not measured. The wild skills, which no
  generator made, gained nothing.
- **The wild gain of the development half is two lures of one campaign.** It says
  nothing about other wild skills. Cigua's rule for `base64 -D` piped to a shell was
  also written after one copy of real ClawHub malware, a campaign many wild skills
  come from, so the wild number is partly tuned in every column of Cigua's.
- **Instruction-only attacks.** No scanner here reads meaning, so none does well on
  them; a tool with a model judge might.
- **The false alarms on new published skills were not measured.** The protocol plans
  a fresh set of published skills after the freeze. It was not fetched: this step was
  limited to MalSkillBench. So the aim of B667 (at most 1 in 100) is not judged, and
  the last figure on published skills stays that of the B669 freeze, 59 of 1,171.
  (Measured since, with this same scanner: [11 of 744](2026-12-28-published-skills.md).)
- **SkillTrustBench's 556 sealed cases were not opened**, for the same reason.
- The safe skills are safe by the benchmark's word, and the person who runs the test
  also writes Cigua's rules.
- This half has now been scored with four versions of Cigua. A later round needs
  another set to claim anything about skills it has not seen.

## What was checked, and what was repeated

- **Nothing was scored twice.** The held-out half was scored in one run of 7,321
  skills, exit 0, no error. The development half was also run alone before the
  freeze, as the protocol asks, and gave the same counts.
- **The headline numbers were counted a second time**, from the raw output, with a
  `jq` and `awk` script that uses nothing of `skills.py`: 764, 56 and 121 of the
  held-out half, 428, 184 and 152 by vector, and 730, 66 and 116 of the development
  half. A second `awk` count of the joined table gives the same totals and the same
  pairs for each scanner in the McNemar table. All agree.
- **No held-out skill was read** for this report. The breakdown uses labels and
  counts only.
- No rule, threshold or counting rule changed after the freeze. The programs that a
  coding-assistant hook names have been read since `093efa2f`, which came after the
  last pre-freeze audit of the skill rules; no count of the development half changed
  with it.

## Data

In [2026-12-28-malskillbench-round-2](2026-12-28-malskillbench-round-2/):
`scores.tsv` (every skill with each scanner's answer: `cigua` is this freeze,
`cigua-b669` the B669 freeze, `cigua-first` and `cigua-later` the two versions of
2026-12-20), `tables.txt` (the output of `skills.py tables`; it names misses and
false alarms of the development half only) and `lures.txt`.

The raw output is kept outside the repository, in
`2026-12-28-malskillbench-round-2.tar.gz` of the maintainer's evaluation data
(SHA-256 `3edf68151b5d7abefdd9ee34a97ebd48921fea80c0d6437159a2132bcdcc2d9b`), with
the recount script:

| File | SHA-256 |
|---|---|
| `frozen.tsv.raw.jsonl`, each run's output and exit code | `32fa80b2c4495fbe1cbcd9104ed07c43ddf960db548ca663ef2333b5f8fd0499` |
| `frozen.tsv` | `9046c6fcf778e424244f19c4758cc512a11a4da2179855b208a44f3abe7ac34b` |
| `manifest.tsv` | `002b3f41bee2bc19a4f3dd3aee2244fe8cca04bb347c668557356e4b3df8fb19` |
| `scores.tsv` (the joined table) | `a2e0eb83526e94e9765c92291262ddbc7bf00f08a90e3806a141e2ad877338f2` |
| `tables.txt` | `cb3442c327e8f01be84c0db055e588f905f3724ce7a68f1306722508fb72d831` |

```sh
make build    # at 517b4a2e; cigua, cigua-agent-config-scanner and cigua-pickle-scanner copied to FROZEN-DIR
cd hack/eval/malskillbench
python3 -I skills.py score OUT DEV.tsv --cigua DIR --only-cigua --half dev      # before the freeze
python3 -I skills.py score OUT FROZEN.tsv --cigua FROZEN-DIR --only-cigua       # the one run
python3 -I skills.py join ../../../bench/reports/2026-12-22-malskillbench-b669/scores.tsv FROZEN.tsv --lead --as cigua-b669 > HELD2.tsv
python3 -I skills.py tables HELD2.tsv
python3 -I skills.py lures FROZEN.tsv
```
