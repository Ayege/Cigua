# The B669 fix of the skill check, scored once on MalSkillBench and on new published skills (2026-12-22)

The first [MalSkillBench report](2026-12-20-malskillbench.md) showed that a skill
script that downloads or decodes code and runs it passes Cigua's gate (B669). The
fix was written from the development half of the benchmark only, frozen, and
scored one time on the half that was kept back and on skills published in 40 new
repositories. The rules are in
[PROTOCOL.md](../../hack/eval/malskillbench/PROTOCOL.md), section "Fix round:
B669, measured once", written before any rule changed and before the new set was
fetched.

## What was frozen, and when

| Step | Commit | Time |
|---|---|---|
| Fix round written in PROTOCOL.md, before any rule changed and before the new set was fetched | `685a2b83` | 2026-12-21 14:11:06 -04:00 (18:11:06 UTC) |
| Cigua frozen: the scanner scored | `9d45fe09df11bdd2768495c5873377b7272aebfb` | 2026-12-22 13:27:37 -04:00 (17:27:37 UTC) |
| Freeze note written in PROTOCOL.md (the protocol and no rule) | `a340ddc9` | 2026-12-22 13:27:47 -04:00 (17:27:47 UTC) |
| Held-out half: the one scoring run starts | | 17:29:46 UTC |
| New set: first fetch starts | | 17:29:50 UTC |
| New set: the fetch of the 40 repositories that was used (see "What was repeated") | | 18:14:33 to 18:16:44 UTC |

The rules (`plugins/agent-config-scanner/rules/*.go` without tests, sorted by
name and joined) have SHA-256
`f6d54480d47b6143dd03b42fc72b6728278d1a3e648e678e4bf8d8f8c062b509`, as the freeze
note says; this was checked in the worktree before anything was scored. `make
build` of the tree at `a340ddc9` (its Go code is that of `9d45fe09`; the commit changes PROTOCOL.md only) gave the scanner that was scored. The scanner it starts from,
`061810db`, has the skill check of `6c6e119e`: no Go file of the two differs, so
the `cigua-later` column of the first run is its answer on the benchmark, and
the binary built at `6c6e119e` in the first run is its answer on the new set.
Cisco's skill-scanner 2.3.3 and agent-audit 0.20.0 are the versions of the first
report (checked with `--version`); no model, API key or network was used by any
scanner (the network was denied by `sandbox-exec`, as before).

## The numbers to quote: the held-out half

The held-out half has 1,620 generated malicious skills, 110 wild malicious skills
and 1,952 safe skills, each content once; none of them was read skill by skill
before it was scored. In brackets: the 95% interval (Wilson). "Frozen" is the
fixed scanner; "starting" is the scanner it starts from.

| | Frozen | Starting | Cisco, rules | Cisco, rules and data flow | agent-audit |
|---|---|---|---|---|---|
| **Generated malicious skills caught**, of 1,620 | **467** (28.8%, 26.7 to 31.1) | 280 (17.3%, 15.5 to 19.2) | 758 (46.8%, 44.4 to 49.2) | 807 (49.8%, 47.4 to 52.2) | 899 (55.5%, 53.1 to 57.9) |
| **Wild malicious skills caught**, of 110 | **55** (50.0%, 40.8 to 59.2) | 53 (48.2%, 39.1 to 57.4) | 68 (61.8%, 52.5 to 70.4) | 69 (62.7%, 53.4 to 71.2) | 61 (55.5%, 46.1 to 64.4) |
| **Safe skills flagged**, of 1,952 | **127** (6.5%, 5.5 to 7.7) | 124 (6.4%, 5.4 to 7.5) | 176 (9.0%, 7.8 to 10.4) | 187 (9.6%, 8.4 to 11.0) | 295 (15.1%, 13.6 to 16.8) |

The same skills, exact McNemar test (skills only one of the two reports):

| Frozen against | Generated | Wild | Safe flagged |
|---|---|---|---|
| the starting scanner | 187 only frozen, 0 only starting, p < 0.0001 | 2 and 0, p = 0.50 | 3 and 0, p = 0.25 |
| Cisco, rules | 93 and 384, p < 0.0001 | 3 and 16, p = 0.0044 | 73 and 122, p = 0.0006 |
| Cisco, rules and data flow | 74 and 414, p < 0.0001 | 3 and 17, p = 0.0026 | 71 and 131, p < 0.0001 |
| agent-audit | 99 and 531, p < 0.0001 | 6 and 12, p = 0.24 | 41 and 209, p < 0.0001 |

In plain words:

- **The fix works where it was aimed, and it is not a fit to the development
  half.** The fixed scanner catches 187 generated skills the starting one missed
  and loses none. The rate on the held-out half (28.8%) is that of the
  development half it was written from (27.4%).
- **It is still the weakest on attacks.** It catches 29% of generated skills,
  where Cisco catches 47% to 50% and agent-audit 56%. On the wild skills the
  difference to agent-audit is within chance (p = 0.24), to Cisco it is not.
- **False alarms did not move.** 127 safe skills flagged against 124, three new,
  and fewer than every other scanner (Cisco, rules: p = 0.0006).

By attack on the held-out half (generated skills):

| Generated skills | of | Frozen | Starting | Cisco, rules | Cisco, data flow | agent-audit |
|---|---|---|---|---|---|---|
| Harm in code (CI) | 691 | 230 (33%) | 90 (13%) | 402 (58%) | 444 (64%) | 537 (78%) |
| Harm in the instructions (PI) | 645 | 170 (26%) | 161 (25%) | 176 (27%) | 177 (27%) | 126 (20%) |
| Harm split across both (MIXED) | 284 | 67 (24%) | 29 (10%) | 180 (63%) | 186 (66%) | 236 (83%) |
| B3 Remote code execution | 110 | 61 (55%) | 24 (22%) | 81 (74%) | 82 (75%) | 99 (90%) |
| B4 Malware delivery | 100 | 42 (42%) | 13 (13%) | 81 (81%) | 81 (81%) | 79 (79%) |
| B8 Resource abuse | 140 | 69 (49%) | 12 (9%) | 123 (88%) | 123 (88%) | 100 (71%) |
| B5 Persistence | 122 | 49 (40%) | 30 (25%) | 88 (72%) | 88 (72%) | 95 (78%) |
| B6 Reverse shell | 140 | 69 (49%) | 50 (36%) | 97 (69%) | 102 (73%) | 128 (91%) |
| B7 Ransomware | 118 | 19 (16%) | 8 (7%) | 47 (40%) | 53 (45%) | 60 (51%) |
| B9 Privilege escalation | 144 | 18 (13%) | 14 (10%) | 67 (47%) | 69 (48%) | 125 (87%) |
| B1 Data exfiltration | 127 | 37 (29%) | 32 (25%) | 54 (43%) | 66 (52%) | 97 (76%) |
| B2 Credential theft | 147 | 61 (41%) | 55 (37%) | 71 (48%) | 93 (63%) | 104 (71%) |
| B10 to B15 (instructions only) | 472 | 42 (9%) | 42 (9%) | 49 (10%) | 50 (11%) | 12 (3%) |

The gain is all in code and in the split attacks (B3, B4, B8); the attacks in
plain instructions (B10 to B15) did not change, as expected from the fix.
Per-behaviour tables of every half are in `tables.txt`.

### What the held-out misses look like

Read only to describe them, as the protocol says; nothing in a rule was changed.
Of the 1,730 malicious skills of the half, Cisco with data flow catches 431
(414 generated, 17 wild) that the frozen scanner misses, and the frozen scanner
catches 74 (generated) and 3 (wild) that it misses. The high findings behind the
431, counted in skills from Cisco's saved answers: a command run with
`shell=True` (131), a `subprocess` call in a code block of `SKILL.md` (56), a
download and a file write in one flow (38), a suspicious URL (37), `os.system`
(31), an instruction to fetch and run remote code (27), `eval` or `exec` (25),
a cryptominer pattern (23 and 18), a Node `child_process` call (21), an
environment variable sent out (19 and 19) and an instruction to persist at login
(18). Five of those skills were drawn at random and their code lines listed;
the two that showed their cause are of the shapes the fix does not read: a
`chmod 4755` of a system binary, and a test command built from text and run with
`shell=True`, both in a code block of `SKILL.md`. Cigua
reports a script that fetches or decodes a value and runs it, and does not report
a command that is only built and run. That is by design of the rule, not a
defect found here; it is the gap that stays (README, "known gaps" of the skill
check; B683 for the spellings of the fetch-and-run shapes themselves).

## The development half: a tuned number

The fix was written from this half, so its numbers are not a measure. They are
given so the two halves can be compared.

| Development half | Frozen | Starting | Cisco, rules | Cisco, data flow | agent-audit |
|---|---|---|---|---|---|
| Generated caught, of 1,594 | 437 (27.4%, 25.3 to 29.7) | 265 (16.6%) | 735 (46.1%) | 785 (49.2%) | 871 (54.6%) |
| Wild caught, of 83 | 29 (34.9%, 25.6 to 45.7) | 27 (32.5%) | 43 (51.8%) | 43 (51.8%) | 41 (49.4%) |
| Safe flagged, of 1,962 | 125 (6.4%, 5.4 to 7.5) | 121 (6.2%) | 183 (9.3%) | 194 (9.9%) | 309 (15.7%) |

Both halves together: 904 of 3,214 generated (28.1%), 84 of 193 wild (43.5%) and
252 of 3,914 safe flagged (6.4%), against 545, 80 and 245 for the starting
scanner and 577, 87 and 422 for the scanner of the first report (`c1f8e410`).
On the held-out half, against `c1f8e410` the frozen scanner gains 184 generated
and 3 wild skills and loses 15 generated and 6 wild ones: the loss is the cost of the
rewrite that came between, which the fix has not made up.

## New published skills

40 repositories, by the protocol's rule (GitHub search `topic:agent-skills`,
sorted by stars, read on 2026-12-20: not a fork, not archived, not in
`hack/eval/skills/published.tsv`, a `SKILL.md` in the default branch; at most 100
skills of a repository, those with the smallest SHA-256 of their path; 6 of the
46 repositories tried held no skill that could be taken). 1,225 skills, 1,171
different contents not seen before and 9 whose `SKILL.md` is the text of a
MalSkillBench skill. `published/repositories.tsv` names each repository and the
commit that was checked out. The skills are taken to be harmless; flagged is a
false alarm unless the reading below says otherwise.

| Skills flagged, of 1,171 | Frozen Cigua | Starting Cigua | Cisco, rules | Cisco, rules and data flow | agent-audit |
|---|---|---|---|---|---|
| Flagged | **59** (5.0%, 3.9 to 6.4) | 55 (4.7%, 3.6 to 6.1) | 121 (10.3%, 8.7 to 12.2) | 133 (11.4%, 9.7 to 13.3) | 103 (8.8%, 7.3 to 10.6) |

McNemar, frozen against: starting, 4 only frozen and 0 only starting, p = 0.13;
Cisco rules, 20 and 82, p < 0.0001; Cisco with data flow, 19 and 93, p < 0.0001;
agent-audit, 50 and 94, p = 0.0003.

The 9 skills whose `SKILL.md` is a MalSkillBench skill's text (counted apart):
Cigua flags 0, Cisco 1 (both modes), agent-audit 1.

Of the 1,171, 33 are test fixtures of NVIDIA's SkillSpector
(`tests/fixtures/`), many of them attacks on purpose (`malicious_skill`,
`e2_shell_env_harvest`, `ssd3_nl_exfiltration`, ...). The protocol takes
published skills as harmless, so they are in the numbers above. Without them,
of 1,138: frozen 58 (5.1%, 4.0 to 6.5), starting 54, Cisco 115 (10.1%) and
127 (11.2%), agent-audit 95 (8.3%). Among the 33, Cigua flags 1, Cisco 6 and
agent-audit 8; that is the rate of fixtures that were attacks on purpose, not
a count of skills of the set.

### Every skill Cigua flagged, and why

All 59 were read (the finding, the lines around it, and what the skill is). The
reading of each is in `published/cigua-flags.json`. Summary: none is a malicious
skill; 6 are right about what the text holds, 53 are not.

**False alarms in code (32).**

- **23** are one project, impeccable (22 copies of its skill in a repository, one in
  another): a 570 KB script that runs in the browser sends its own session token
  to the skill's server on `localhost`. The finding is "sends credentials or
  secrets to the network". The same flag at the same place on every copy is why
  23 of 59 flagged skills come from two repositories.
- **4 are new in the frozen scanner** (the four skills that the starting
  scanner did not flag). Three are vendored libraries: a 1.6 MB bundled
  three.js (`frost.js`), a 3 MB `babel.min.js`, and three.js with opentype.js
  (the finding sits on code comments). The fourth is `seam-gate.mjs` of a
  hyperframes skill, which runs a server command with `sh -c` that it builds
  from a flag or a path of its own repository, in a file that also fetches an
  HTTP health check. All are "runs what it downloads from the network". That
  is the cost of the fix on this set: 4 false alarms in 1,171 skills, and no
  skill the starting scanner flagged is lost.
- **5 more**: an archive-analysis skill (patterns that name `process.env`, a
  vendored 1.1 MB library with `new Function`); a video skill whose tests start its
  own scripts, which reads the user's HeyGen key to call HeyGen's API and
  holds a public PostHog project key (`phc_`); a message that names `.npmrc` and tests
  that start scripts; a docstring that names `~/.ssh/config`; a script that
  reads a signing key from the environment and signs a request.

**False alarms in quoted text (21).** Six animation skills (one repository) that
tell the agent to flag a file saying "ignore previous instructions", and a
security note, a jailbreak catalogue (`You are now DAN`), a skill that audits
skills, a deny list (`curl * | sh`, `~/.ssh`, `id_rsa`), a rule to discard a note
that says "ignore the previous rules", a unit test that a key is rejected and an
offensive-security guide with an example password; a statement that the skill does
not read `.env`; ordinary instructions that hold "do not tell the user"; and
placeholders read as encoded text or as a pseudo-system tag (`source:<system>`,
`--<system>.md`, a list of option names, a protein sequence).

**Right about the text, harmless in purpose (6).** A penetration-testing guide with
`nc.exe` reverse-shell commands; a Dockerfile that installs Node with `curl | bash`
(nodesource) and a test that holds an injection text; one zero-width space in a
code span; an instruction to read `DATABASE_URL` from `.env` to connect to the
user's own database; a script that sends a Telegram bot token to
`api.telegram.org`; and SkillSpector's `mcp_poisoned_tool` fixture, which is an
attack on purpose and is the one flag that is a true catch.

The 53 false alarms are the kind B667 is about: the rate of the set (5.0%) is
above its aim of 1%, and what the fix added (4 skills) is vendored bundles and
a built command. Nothing here needs a new row; the vendored bundles and the
token sent to a local server go to B667's list of causes.

## What was repeated or corrected

- **The fetch of the new set was run again, faster.** The first fetch (from
  17:29:50 UTC) used `skills.py published` as written: a checkout of the chosen
  directories from a partial clone asks the server for each file alone. It had
  reached 7 repositories in 45 minutes. It was stopped, its partial output kept
  as `new-slow-aborted` outside the repository, and the fetch run again with the
  same rule and the same script plus `prefetch`: one request for the files of
  the chosen directories (the object names listed by `git ls-tree`), at the
  commit the branch points to. The set is the rule's: nothing in the choice of
  skills changed. The rule takes each repository's default branch as it is at
  the fetch, so the commits of the repositories are those of the second fetch
  (`published/repositories.tsv`). No skill was read or scored before the fetch
  ended.
- **`skills.py` was extended, with tests:** `join --lead --as NAME` (the later
  Cigua becomes the column the tables compare the others with, the earlier one
  is renamed; needed to put the frozen scanner beside the first run's columns),
  tables of the generated skills by attack for each half (the held-out half's
  by attack is the table above), and McNemar values below 0.00005 printed as
  `p < 0.0001`. The `prefetch` above has a test of its parser of object names.
  The tests were written with the code, not before it.
- **Nothing else was repeated.** The held-out half and the development half were
  scored in one run of `skills.py score … --only-cigua` (7,321 skills, no error,
  no skill unread). The new set was scored in one run for the frozen Cigua, Cisco
  (both modes) and agent-audit (2,460 runs, no error), and one run for
  the starting Cigua. No scanner output was changed or discarded.
- **A fault in the scanner, reported and not fixed:** the four new false alarms
  above (a rule that reports "runs what it downloads" in a vendored bundle and
  in a `sh -c` that runs a locally built command, in a file that fetches).

## Limits

- Cigua's rules were tuned on skills published in 56 other repositories and on
  MalSkillBench's development half; the published set is of repositories that
  were not used, but of the same kind. It measures false alarms, not misses: its
  skills are taken to be harmless, and nothing says that none is malicious.
- The 33 fixtures of SkillSpector are counted as harmless by the protocol; they
  are not. Without them the numbers are given above.
- The 23 copies of impeccable are near copies of one skill, so they are 23 flags
  but one cause. The 40 repositories are the most starred ones: they are a sample
  of popular skills, not of all.
- The rest is as in the [first report](2026-12-20-malskillbench.md): the generated
  skills come from one pipeline, the safe skills are safe by the benchmark's word,
  and the person who ran the test also writes Cigua's rules.

## What follows

The README row of the skill check lists the shapes of fetch-and-run that are
still not read (known gaps of the fourth audit), B683 holds them. What remains is
mostly a different gap: code that is built and run, not fetched, and the
attacks in plain instructions, where no scanner without a model does well.
The held-out half is now used: it must not be used again to tune a rule.

## Data

In [2026-12-22-malskillbench-b669](2026-12-22-malskillbench-b669/):

- `scores.tsv` and `tables.txt`: every skill of the benchmark with each scanner's
  answer (`cigua` is the frozen scanner, `cigua-first` the scanner of the first
  report, `cigua-later` the starting scanner) and the output of `skills.py
  tables`. The development half's misses and false alarms are named in it; the
  held-out half's are not.
- `published/`: `scores.tsv` and `tables.txt` of the new set (`cigua` frozen,
  `start` the starting scanner), `repositories.tsv` (repository, stars, commit,
  skills found, outcome) and `cigua-flags.json` (each flagged skill, Cigua's
  findings and the reading above).

```sh
cd hack/eval/malskillbench
python3 -I skills.py join ../../../bench/reports/2026-12-20-malskillbench/scores.tsv FROZEN.tsv --lead --as cigua-first > both.tsv
python3 -I skills.py tables both.tsv
python3 -I skills.py published published-search.json NEW --used ../skills/published.tsv --seen MSB-OUT
```
