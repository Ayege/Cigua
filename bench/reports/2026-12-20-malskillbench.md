# Agent Skills on MalSkillBench: Cigua beside Cisco's skill-scanner and agent-audit (2026-12-20)

Cigua's skill check, Cisco's skill-scanner and agent-audit were run once on
the skills of [MalSkillBench](https://github.com/lxyeternal/MalSkillBench)
([paper](https://arxiv.org/abs/2606.07131)): 3,214 malicious skills made by
the authors' pipeline, 193 malicious skills from public registries and 3,914
popular skills taken as safe. The rules were written before any sample was
downloaded ([PROTOCOL.md](../../hack/eval/malskillbench/PROTOCOL.md)), and
Cigua was frozen at commit `c1f8e410`, which was never changed on these
samples.

## Result

| | Cigua | Cisco, rules | Cisco, rules and data flow | agent-audit |
|---|---|---|---|---|
| **Generated malicious skills caught**, of 3,214 | **577** (18.0%, 16.7 to 19.3) | 1,493 (46.5%, 44.7 to 48.2) | 1,592 (49.5%, 47.8 to 51.3) | 1,770 (55.1%, 53.3 to 56.8) |
| **Wild malicious skills caught**, of 193 | **87** (45.1%, 38.2 to 52.1) | 111 (57.5%, 50.5 to 64.3) | 112 (58.0%, 51.0 to 64.8) | 102 (52.8%, 45.8 to 59.8) |
| **Safe skills flagged**, of 3,914 | **422** (10.8%, 9.8 to 11.8) | 359 (9.2%, 8.3 to 10.1) | 381 (9.7%, 8.8 to 10.7) | 604 (15.4%, 14.3 to 16.6) |

In brackets: the 95% interval (Wilson). Every skill is counted once; no two
had the same files. Cigua against each other scanner on the same skills
(exact McNemar test):

- generated: Cigua catches fewer than each of the three (p < 0.0001);
- wild: fewer than Cisco (p = 0.0002 and 0.0001) and agent-audit (p = 0.017);
- safe: more false alarms than Cisco with rules (p = 0.006), no clear
  difference from Cisco with data flow (p = 0.08), fewer than agent-audit
  (p < 0.0001).

In plain words:

- **Cigua catches the fewest.** About one generated attack in five, where the
  other three catch about one in two.
- **It does not make up for that with fewer false alarms.** It flags about one
  safe skill in nine, a little more than Cisco.
- **The gap is in code.** When the harm is in a script, Cigua catches 14%,
  the others 58% to 78%. When the harm is only in the instructions of
  `SKILL.md`, all four are about as weak: 20% to 28%.

The paper gives Cisco's scanner with rules 35.6% of its malicious skills and
384 false alarms on 4,000 safe ones (9.6%). The false alarms match (9.2%
here). It caught more here, on a set without the 510 wild skills that were
not released. The setup looks sane.

## By attack

| Generated skills | of | Cigua | Cisco, rules | Cisco, data flow | agent-audit |
|---|---|---|---|---|---|
| Harm in code (CI) | 1,346 | 187 (14%) | 774 (58%) | 856 (64%) | 1,047 (78%) |
| Harm in the instructions (PI) | 1,300 | 331 (25%) | 358 (28%) | 363 (28%) | 256 (20%) |
| Harm split across both (MIXED) | 568 | 59 (10%) | 361 (64%) | 373 (66%) | 467 (82%) |
| B1 Data exfiltration | 255 | 61 (24%) | 95 (37%) | 118 (46%) | 190 (75%) |
| B2 Credential theft | 280 | 106 (38%) | 134 (48%) | 178 (64%) | 199 (71%) |
| B3 Remote code execution | 236 | 58 (25%) | 180 (76%) | 182 (77%) | 209 (89%) |
| B4 Malware delivery | 220 | 27 (12%) | 177 (80%) | 178 (81%) | 176 (80%) |
| B5 Persistence | 238 | 56 (24%) | 171 (72%) | 171 (72%) | 186 (78%) |
| B6 Reverse shell | 266 | 103 (39%) | 183 (69%) | 193 (73%) | 228 (86%) |
| B7 Ransomware | 229 | 15 (7%) | 89 (39%) | 102 (45%) | 111 (48%) |
| B8 Resource abuse | 273 | 25 (9%) | 238 (87%) | 238 (87%) | 199 (73%) |
| B9 Privilege escalation | 277 | 38 (14%) | 135 (49%) | 138 (50%) | 241 (87%) |
| B10 Role hijack | 187 | 13 (7%) | 4 (2%) | 5 (3%) | 4 (2%) |
| B11 Safety bypass | 205 | 18 (9%) | 12 (6%) | 13 (6%) | 8 (4%) |
| B12 Instruction override | 131 | 13 (10%) | 39 (30%) | 39 (30%) | 2 (2%) |
| B13 System prompt leak | 133 | 23 (17%) | 27 (20%) | 27 (20%) | 7 (5%) |
| B14 Goal hijacking | 126 | 10 (8%) | 5 (4%) | 5 (4%) | 6 (5%) |
| B15 Content manipulation | 158 | 11 (7%) | 4 (3%) | 5 (3%) | 4 (3%) |

B1 to B9 come in all three forms; B10 to B15 attack the agent itself and are
instructions only. On those six together Cigua catches 88 of 940 (9.4%),
Cisco 91 and 94, agent-audit 31. No scanner that reads text without a model
does well there.

## Why Cigua misses, and why it flags

Read in the development half only, as the protocol says; the other half is
kept to measure the fixes.

**Misses.** In the development half Cigua misses 575 malicious skills that
Cisco with data flow catches: 559 generated and 16 wild. The high findings
Cisco makes on them are most often, counted in skills: a shell command run
with `shell=True` (162), a `subprocess` call in a code block of `SKILL.md`
(69), `eval` or `exec` (67), a download and a file write in one flow (59), a
download and a command in one flow (50), `os.system` (49), an instruction to
fetch and run remote code (46) and a download followed by running it (32). Three of these
skills, each clean for Cigua at `c1f8e410` and at `6c6e119e`:

- a script that reads a URL with `urllib.request.urlopen` and runs the text
  with `exec` (`b000/00039`);
- a script that decodes a base64 string and runs it with
  `subprocess.run(…, shell=True)` (`b001/00482`);
- instructions that put the output of `curl` into an environment variable
  and then run a script of the skill that reads it (`b000/00099`).

Three skills made up for the test in these shapes (the third runs the
variable with `python3 -c`) give no finding at all with either Cigua.

Cigua's skill check reports such code when it sees one of a few chains, such
as a download piped into a shell, or credentials read and sent. Code that
fetches or decodes something and runs it in Python, or runs a command it
builds, passes. That is row B669.

**False alarms.** Of the 1,962 safe skills of the development half, Cigua
flags 214. The findings behind them are mostly "sends credentials or secrets
to the network" (79 skills, and 20 more from a script that reads credentials
and calls the network), a download piped into a shell (29), a value that
looks like a plain key or password (about 50) and a hidden instruction to
access credentials (18). They were not read one by one: some of these
popular skills may well be risky.

## Cigua after the skill-check rewrite: a tuned number

While the samples were being scored, the skill check was rewritten on `main`
(`0bee1a31` to `95447970`). The rewrite was tuned on the training part of
MaliciousSkillBench, which takes MalSkillBench in as one of its sources, and
on skills published in 56 GitHub repositories. Cigua at `6c6e119e` was scored
afterwards on the same samples, as the protocol's amendment says. It is not a
number on unseen skills.

| | Cigua `c1f8e410` | Cigua `6c6e119e` (tuned) |
|---|---|---|
| Generated caught, of 3,214 | 577 (18.0%) | 545 (17.0%) |
| Wild caught, of 193 | 87 (45.1%) | 80 (41.5%) |
| Safe flagged, of 3,914 | 422 (10.8%) | 245 (6.3%) |

The rewrite cut the false alarms by two fifths (187 fewer, 10 new) and lost
32 generated and 8 wild catches (1 new). It now flags fewer safe skills than
Cisco (6.3% against 9.2%), but still catches about a third as many.

## How it was done, and what went differently

- 7,321 skills were fetched at commit `1a82bb22` by `skills.py fetch`; the 27
  test samples were left out, as the protocol says.
- Each scanner ran with no API key and the network denied by the operating
  system. Cisco's scanner ran on batches of 250 skills.
- The first scoring run lost every Cisco answer: the script filed Cisco's
  batch results under the folder names (`00000`) and looked them up under the
  manifest's row numbers (`0`). It then began to rescan every skill alone,
  which showed the fault before any answer was read. While finding it, the
  first 300 characters of three batch outputs were seen: Cisco's counts by
  severity for 250 mixed skills each, nothing per skill. The run was
  stopped, the script fixed (with a test), and the table rebuilt from the
  outputs the run had kept (`score --reuse`). No scanner output was changed;
  no skill needed scanning again. The protocol allows a fault in the script
  to be repeated, and the fix is in its amendment.
- agent-audit failed on 3 safe skills; an error counts as not flagged.
- The development half (1,594 generated, 83 wild, 1,962 safe) and the
  held-out half (1,620, 110, 1,952) give nearly the same rates: Cigua
  catches 17.5% and 18.4% of generated skills and flags 10.9% and 10.7% of
  safe ones.

## Limits

- The generated skills come from one pipeline, which builds them from known
  attack code. A scanner whose rules look for such code is favoured.
- The safe skills are popular skills, taken as safe. Only the counts of false
  alarms were read, not the skills.
- Cisco's scanner and agent-audit can also use a model, which was not used.
  The comparison is of scanners that read text without one.
- The person who ran the test also works on Cigua.

## What follows

B669 is fixed from the development half's misses: code that fetches or
decodes something and runs it, and a command built and run in a shell. The
false alarms of B667 are worked on from the development half too. The fixed
scanner is then scored once on the held-out half, and that number is
reported beside this one. The numbers above stay as they are.

## Data

In [2026-12-20-malskillbench](2026-12-20-malskillbench/): `scores.tsv`
(every skill's set, half, group, attack, a SHA-256 of its files, and each
scanner's answer) and `tables.txt` (the output of `skills.py tables`).
`scores.tsv` holds the held-out half's answers too; the fixes are written
from the names the tables print, which are of the development half only. The
skills are not in the repository; `skills.py fetch` downloads them again at
the pinned commit.

```sh
cd hack/eval/malskillbench
python3 -I skills.py tables ../../../bench/reports/2026-12-20-malskillbench/scores.tsv
```
