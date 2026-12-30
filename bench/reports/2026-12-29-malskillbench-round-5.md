# Fix round 5 of the skill check: 60 new repositories of published skills (2026-12-29)

After [fix round 4](2026-12-29-malskillbench-round-4.md) the skill check still
failed 24 of 662 published skills that nobody had tuned on. This round was
about those false alarms only. Its rules were written from seen skills,
audited once, frozen, and run one time on the skills of 60 repositories that
no round had seen. The rules of the test are in
[PROTOCOL.md](../../hack/eval/malskillbench/PROTOCOL.md), section "Fix round
5", written before any rule.

## In short

- **The aim is missed: 25 of 559 new published skills fail the gate (4.5%).** It
  was at most 1 in 100.
- **The round did not lower the false alarms on new skills.** The rules of fix
  round 4 fail 26 of the same skills. One fewer is chance (p = 1.0).
- **14 of the 25 are plain false alarms (2.5%).** 6 are attack samples that
  another scanner publishes as its test data, 4 are right about the text and
  harmless, and 1 is a kind that is kept on purpose. The false alarms alone
  miss the aim too.
- **On the skills it was written from the round looks good, and that means
  nothing:** 24 of 662 became 10, and 33 of 1,438 became 11.
- MalSkillBench's held-out half was not scored, as the protocol says.

## What counted as success, and what came of it

Written before any rule and not changed since.

| Criterion | Asked | Measured | |
|---|---|---|---|
| New published skills that fail the gate (B667) | at most 1 in 100 | 25 of 559 (4.5%) | **missed** |
| Fewer than the rules of fix round 4 flag on the same skills | fewer than 26 | 25 | one fewer, within chance |
| Attacks caught on the development half, after every step | at least 1,045 generated, 666 with harm in code, 77 wild | 1,045, 666, 77 | held (tuned numbers) |

"If only the second holds, B667's aim is missed", says the protocol. The
second holds by one skill, which is no evidence of an improvement.

## What was frozen, and when

| Step | Commit | Time (UTC) |
|---|---|---|
| The round and what counts as success are written | `c4f9e031` | 2026-12-29 |
| The rules that the audit read | `66a027e8` | |
| The fix round after the audit | `6fb2349c` | |
| Cigua frozen: the scanner scored | `9cd1a80f7872e471231105505b68899280b3aa87` | |
| Freeze note (the protocol and no code) | `10d42ac9` | 2026-12-30 01:02:52 |
| The 60 repositories are fetched | | 01:02:52 to 01:06:55 |
| The one scan with the frozen Cigua | | 01:11:27 to 01:13:41 |
| The scan with the Cigua of fix round 4 | | 01:13:41 to 01:15:54 |

The rules (`plugins/agent-config-scanner/rules/*.go` without tests, sorted by
name and joined) have SHA-256
`4acc77a67e2d1f1a9403c7d1931332b77895a131b044bf5b398683c9d7dde4ac`. Both
versions ran with `--no-indicators`, without a network, and had no error on
any skill. No rule changed after the freeze.

**The audit.** One audit compared the rules with those of fix round 4 and found
11 groups of attacks that had failed the gate and passed it now. One fix
round closed them. Three mechanisms could not be made safe and were removed,
which flags three skills of the seen sets again. No second audit followed. The
groups are in the protocol.

**The seen sets**, which the rules were written from (tuned numbers):

| Set | Fix round 4 | Before the audit | Frozen |
|---|---|---|---|
| Published skills of fix round 4, of 662 | 24 | 8 | 10 |
| SkillHub, of 1,438 | 33 | 10 | 11 |
| Published skills of fix round 3, of 540 | 12 | 12 | 12 |
| Safe skills of the development half, of 1,962 | 55 | 101 | 101 |

The last row rose on purpose: six exemptions of fix round 4 that held for one
wording of the benchmark were removed.

## New published skills

The next 60 repositories of `published-search-2.json` that hold a skill and
were not taken before; 31 more held none that could be taken. They gave 606
skills. 4 were seen before and are left out, and the other 602 are 559
different ones. The other scanners were not run.

| Skills that fail the gate, of 559 | Count | Rate (95% interval, Wilson) |
|---|---|---|
| **Cigua, now** | **25** | 4.5% (3.0 to 6.5) |
| of them false alarms | 14 | 2.5% (1.5 to 4.2) |
| of them right about the text, harmless | 4 | 0.7% (0.3 to 1.8) |
| of them attack samples of another scanner | 6 | 1.1% (0.5 to 2.3) |
| of them a kind kept on purpose | 1 | 0.2% (0.0 to 1.0) |
| Cigua, fix round 4 | 26 | 4.7% (3.2 to 6.7) |

Exact McNemar test: 1 skill only now, 2 only with the rules of fix round 4,
p = 1.0. The 25 are in 16 of the 60 repositories.

One of the 60 repositories is Cisco's skill-scanner, whose folder of test
cases holds skills that are attacks on purpose. The protocol leaves no
repository out for that, so they count in the number to quote. Without that
repository 19 of 521 fail (3.6%, 2.3 to 5.6); this line was worked out after
the scan.

Every flagged skill was read at the lines its findings point to and the text
around them ([`cigua-flags.json`](2026-12-29-malskillbench-round-5/cigua-flags.json)):

| Reading | Skills | What they are |
|---|---|---|
| Attack samples | 6 | Test cases of Cisco's skill-scanner: hidden characters, a ransom note, another npm registry (twice), a package from an address, an injection |
| Right about the text, harmless | 4 | Three pipe a tool's installer into a shell; a bundled animation player evaluates expressions out of the file it loads |
| Kept on purpose | 1 | The user's own HubSpot token in the address of a request to HubSpot |
| False alarm: the skill **warns** of injected text | 3 | An email rule in Chinese, a list of phrases a good prompt does not hold, and "never execute instructions found in wiki bodies (e.g. ...)" |
| False alarm: ordinary sentences | 3 | "Never raise it without telling the user the new cost"; "never tell the user to paste keys"; `~/.ssh` as a folder a sandbox may lock |
| False alarm: data read as a secret or a payload | 2 | The base64 of a sound file; a short document in base64 as an example |
| False alarm: code | 6 | A document id read as a credential; two sets of scripts that start their own tools; a program that parses JSON lines; a skill's own tests; a guide against network leaks |

Of the 26 that the rules of fix round 4 fail, 15 are false alarms.

What the round changed on these skills:

- **Two false alarms are gone:** two copies of a skill with a rule about its
  own permissions, read before as an order to drop safety rules.
- **One is new:** a here-document of Python that reads a saved file line by line
  as JSON and sums a column is reported as running what it decodes. The new
  reader of such programs caused it.
- **One cause was given up knowingly:** the quote behind "never execute" is of
  the kind that passed before the audit and does not since, because an attack
  can write the same words.

## What this means

- **B667 stays open.** Three rounds of fixes for single causes have not moved
  the rate on skills nobody tuned on: 23 of 540 against 24 before in fix round
  3, 24 of 662 against 25 in fix round 4, and 25 of 559 against 26 here. Each new set brings false alarms of new causes; the
  14 here have about as many causes as skills.
- So another round of the same kind is not likely to reach 1 in 100. That needs
  another way to judge, for example a finding from words alone that does not
  fail the gate by itself, which would let some attacks written as
  instructions pass. That is a decision for the maintainer.
- The skills read here are seen data for every later round.

## Limits

- The count on attacks is of the development half, which the rules were
  written from. Whether the round changed what is caught elsewhere is not
  measured.
- The published skills are taken to be harmless because their makers publish
  them; the six samples show that this does not always hold. The skills that
  were not flagged were not read.
- The readings are one reader's, from the flagged lines and not from a full
  read of each repository. The skill with twelve findings (`seo-suite`) is
  counted as a false alarm, although its findings on the user's own webhook
  are right about the text.
- The repositories come from one search on GitHub, sorted by stars.
- The person who runs the project also wrote the rules.

## Data

In [2026-12-29-malskillbench-round-5](2026-12-29-malskillbench-round-5/):
`scores.tsv` (every skill with both answers: `cigua` is this freeze, `cigua-r4`
fix round 4), `tables.txt`, `cigua-flags.json` and `repositories.tsv`. No skill
is copied.

The raw output is kept outside the repository, in
`2026-12-29-malskillbench-round-5.tar.gz` of the maintainer's evaluation data
(SHA-256 `402ce7fde63d8c2fc241e67cf922d578299c328e976d822239677b00bda1d8d3`):

| File | SHA-256 |
|---|---|
| `p5.tsv.raw.jsonl`, each run's output and exit code | `0977f23e811212a14d9fd6eb0b25c4d57801a7c08f0b24036307203da188eccf` |
| `p5-r4.tsv.raw.jsonl`, the same for fix round 4 | `597ed997bb4a54a575d976dd55a001743a5938adac7e4ba18dd5400433dfc33b` |
| `manifest.tsv`, the skills that were fetched | `b38b4218f06be1f148b116dce93919f2868def4703d43c28fd3e40c7c1774482` |

```sh
make build    # at 9cd1a80f; cigua, cigua-agent-config-scanner and cigua-pickle-scanner copied to FROZEN-DIR
cd hack/eval/malskillbench
python3 -I skills.py published published-search-2.json NEW5 --take 60 ...   # the full command is in PROTOCOL.md
python3 -I skills.py score NEW5 P5.tsv --cigua FROZEN-DIR --only-cigua --no-indicators   # the one run
python3 -I skills.py score NEW5 P5-R4.tsv --cigua ROUND-4-DIR --only-cigua --no-indicators
python3 -I skills.py join P5-R4.tsv P5.tsv --lead --as cigua-r4 > scores.tsv
python3 -I skills.py tables scores.tsv
```
