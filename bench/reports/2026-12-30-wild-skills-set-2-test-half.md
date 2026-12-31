# Wild skill test, set 2, the half to test: the round of 2026-12-30

The skill check of `main` at `e5b6ca16` was scored one time on the half of wild
set 2 that was kept for it: the malicious skills of
[ClawHub Security Signals](https://huggingface.co/datasets/OpenClaw/clawhub-security-signals)
(Koc et al., [arXiv 2606.01494](https://arxiv.org/abs/2606.01494)) whose owner
falls in the half to test, and 500 safe skills of the same owners that no run
had scored. The round was written down before any of it was scored, in
[PROTOCOL-SET-2.md](../../hack/eval/wildskills/PROTOCOL-SET-2.md#the-round-on-the-half-to-test-written-2026-12-30).
The first look at the whole set is [its own report](2026-12-30-wild-skills-set-2.md).

**The model judge's column was run after the others**, one time, on the same
skills and the same head, by the session that owns the judge, and is judged by
the pass rule on its own: [The model judge's column](#the-model-judges-column).

## In short

- **The frozen head catches 10 of the 64 VirusTotal-positive skills (15.6%, 95%
  interval 8.7 to 26.4): the count of the baseline `881b2107`, which is also
  10.** They are not the same ten: the head catches 2 that the baseline missed
  and misses 2 that the baseline caught.
- **Cisco's skill-scanner catches 6 of the 64 (9.4%, 4.4 to 19.0)** in both
  modes. The difference from the head is within chance (exact McNemar
  p = 0.22).
- **Of 500 safe skills the head flags 12 (2.4%, 1.4 to 4.1), the baseline 24
  (4.8%, 3.2 to 7.0).** Every one the head flags, the baseline flags too
  (p = 0.0005). Cisco flags 13 with rules and 14 with data flow.
- **The pass rule is met**, each of its three conditions. On catches it is met
  with nothing to spare: the head is level with the baseline, not above it.
- **So the rules alone show fewer false alarms on these texts, and no gain in
  catches.** 54 of the 64 still pass the head, and 51 pass every scanner run.
- **With the opt-in model judge (`--judge claude`) the same head fails 20 of the
  64** (31.2%, 21.2 to 43.4), against 6 for Cisco's skill-scanner (p = 0.0001),
  and fails the same 12 of the 500 safe skills. Cisco's scanner was run without
  its model analyzer. The judge sends skill text to the Anthropic API. 44 of the
  64 still pass.
- **The texts are damaged**, as the first look found: every `SKILL.md` of the
  data set has its line breaks collapsed. The head puts line breaks back before
  its rules read a text, which is a fix for a fault of this data set. Nothing
  here is a rate for skills as they are published, and no scanner is called
  ahead or behind on wild skills in general from it.

## The pass rule

As written in the protocol before the scan. All three conditions are needed.

| Condition | Result |
|---|---|
| At least as many of the 64 as the best other scanner on the same 64 (the better of Cisco's two modes) | **Met:** 10 against 6 |
| No fewer of the 64 than Cigua `881b2107` in the first look, which is 10 | **Met, level:** 10 against 10 |
| No more of the 500 safe skills flagged than Cigua `881b2107` flags, an error or no answer counting as flagged | **Met:** 12 against 24; no skill had an error or no answer |

Without the one skill of the 64 that has a near copy outside the half, which is
not the pass rule: 10 of 63 for the head and for the baseline, 6 for Cisco.

## What was scored

| Part | Skills |
|---|---|
| Malicious, VirusTotal-positive: the figure to quote | 64 |
| Malicious, looser | 82 |
| of them primary | 6 |
| Safe | 500 |

- **The 82 malicious skills** are those of the first look's
  [`scores.tsv`](2026-12-30-wild-skills-set-2/scores.tsv) in the half to test,
  each with the digest recorded there. 22 of the 82, and 19 of the 64, have
  files beside `SKILL.md`.
- **Near copies.** 2 of the 82 have a near copy among the malicious rows
  outside the 82, which rules may be written from; 1 of the 2 is among the 64.
  No scanner flags either.
- **The safe skills** are the first 500, in the order of the protocol's seed, of
  those that are unseen and that the first look did not score:

| Count | |
|---|---|
| Safe rows of the half's owners | 17,078 |
| Safe contents, none of them malicious | 16,695 |
| Safe and unseen | 14,828 |
| Safe, unseen and not in the first look | 12,195 |
| Scored | 500 |

- 416 of the 500 safe skills are a `SKILL.md` alone.
- **The seen skills** were matched again as in the first look, and the counts
  are the same: 25 malicious rows seen (13 by text, 24 as near copies, 10 by
  name, 1 by name alone).

## Results

A skill is caught, or flagged, when a finding is high or critical. Wilson 95%
intervals. No scanner had an error on any skill.

**Malicious skills.** On these the baseline's and Cisco's columns are the first
look's answers. Both programs were run again here and repeated every one of
them: 0 of 246 answers differ.

| Scanner | VirusTotal-positive, of 64 | Looser, of 82 | Primary, of 6 |
|---|---|---|---|
| **Cigua, frozen head** `e5b6ca16` | **10** (15.6%, 8.7 to 26.4) | 12 (14.6%, 8.6 to 23.9) | 1 |
| Cigua `881b2107`, the baseline | 10 (15.6%, 8.7 to 26.4) | 11 (13.4%, 7.7 to 22.4) | 1 |
| Cisco skill-scanner 2.3.3, rules | 6 (9.4%, 4.4 to 19.0) | 6 (7.3%, 3.4 to 15.1) | 1 |
| Cisco skill-scanner, rules and data flow | 6 (9.4%, 4.4 to 19.0) | 6 (7.3%, 3.4 to 15.1) | 1 |

The primary definition has 6 skills and is given with no conclusion; the
stricter one has none.

**Safe skills**, all run now:

| Scanner | Flagged, of 500 |
|---|---|
| **Cigua, frozen head** | **12** (2.4%, 1.4 to 4.1) |
| Cigua `881b2107`, the baseline | 24 (4.8%, 3.2 to 7.0) |
| Cisco, rules | 13 (2.6%, 1.5 to 4.4) |
| Cisco, rules and data flow | 14 (2.8%, 1.7 to 4.6) |

**On the same skills**, exact McNemar test, the frozen head against each other
column:

| The head against | Set | Only the head | Only the other | p |
|---|---|---|---|---|
| The baseline | VirusTotal-positive, 64 | 2 | 2 | 1.0 |
| The baseline | looser, 82 | 3 | 2 | 1.0 |
| The baseline | safe, 500 | 0 | 12 | 0.0005 |
| Cisco, either mode | VirusTotal-positive, 64 | 5 | 1 | 0.22 |
| Cisco, either mode | looser, 82 | 7 | 1 | 0.07 |
| Cisco, rules | safe, 500 | 11 | 12 | 1.0 |
| Cisco, rules and data flow | safe, 500 | 11 | 13 | 0.84 |

**Without near copies:** 10 of 63 (15.9%, 8.9 to 26.8) for the head and for the
baseline and 6 of 63 for Cisco; of the looser 80, 12, 11 and 6.

**By what a skill is made of:**

| Skills | Head | Baseline | Cisco, rules | Cisco, data flow |
|---|---|---|---|---|
| VirusTotal-positive, `SKILL.md` alone, of 45 | 8 (17.8%, 9.3 to 31.3) | 9 (20.0%, 10.9 to 33.8) | 3 (6.7%, 2.3 to 17.9) | 3 |
| VirusTotal-positive, with other files, of 19 | 2 (10.5%, 2.9 to 31.4) | 1 (5.3%, 0.9 to 24.6) | 3 (15.8%, 5.5 to 37.6) | 3 |
| Safe, `SKILL.md` alone, of 416 | 10 (2.4%, 1.3 to 4.4) | 20 (4.8%, 3.1 to 7.3) | 9 (2.2%, 1.1 to 4.1) | 9 |
| Safe, with other files, of 84 | 2 (2.4%, 0.7 to 8.3) | 4 (4.8%, 1.9 to 11.6) | 4 (4.8%, 1.9 to 11.6) | 5 (6.0%, 2.6 to 13.2) |

Of the 45 skills that are a `SKILL.md` alone, the head catches 1 that the
baseline missed and misses 2 that the baseline caught. Of the 19 with other
files it catches 1 more and loses none.

**SkillSpector, as shipped in the data set, not run by us.** It has a result
for 5 of the 64 and 7 of the 82: all have the status suspicious, and 4 and 6 of
them the severity high or critical. Of the 499 safe skills with a result, 157
(31.5%) have that status and 58 (11.6%) that severity. It is not in the pass
rule.

### What fired, at the frozen head

Skills with a finding of the rule, and with a high or critical one. The finding
"no YAML frontmatter" that the collapsed texts get is left out, as in the first
look.

| Rule | Looser, of 82 | VirusTotal-positive, of 64 | Safe, of 500 |
|---|---|---|---|
| `CG-SC-006` (the skill check) | 41 / 12 | 35 / 10 | 233 / 10 |
| `CG-SC-005` (a secret in the text) | 0 / 0 | 0 / 0 | 2 / 2 |
| No finding | 41 | 29 | 265 |

### What is missed

| Missed by the frozen head | VirusTotal-positive, of 54 | Looser, of 70 |
|---|---|---|
| No finding at all | 29 | 41 |
| Findings below the gate only | 25 | 29 |
| Caught by Cisco's scanner | 1 | 1 |
| A `SKILL.md` alone | 37 | 50 |
| No reason code of the registry's static analysis | 50 | 64 |

51 of the 64, and 67 of the 82, are flagged by no scanner run here.

Every count is in [`tables.txt`](2026-12-30-wild-skills-set-2-test-half/tables.txt)
and [`rules.txt`](2026-12-30-wild-skills-set-2-test-half/rules.txt), every
skill's labels and answers in
[`scores.tsv`](2026-12-30-wild-skills-set-2-test-half/scores.tsv) by the data
set's row id, and the programs' digests in
[`programs.tsv`](2026-12-30-wild-skills-set-2-test-half/programs.tsv).

## The model judge's column

The head of the round with `--judge claude`, on the 582 skills, one time. The
judge's prompt and settings are those of its run on set 1, unchanged:
`claude-haiku-5-5`, effort medium, prompt SHA-256 `77a3c9f0…`, redaction on, a
skill with a critical rule finding not sent. The programs are the frozen head's
of the table above, the same files.

**One departure, made before the first request.** The judge is told a skill's
folder name, which the protocol says is the row id; here it is the first 16
hexadecimal digits of the id, the same for all 582, because the frozen judge
redacts a 64-digit name as a secret; the effect on verdicts is not measured
([note](../../hack/eval/wildskills/PROTOCOL-SET-2-JUDGE.md)).

**The pass rule is met**, on this column alone: 20 of the 64 against 6 for the
best other scanner and 10 for the baseline, and 12 of 500 safe skills flagged
against the baseline's 24. Without the near copy, 20 of 63.

A skill fails when a finding is high or critical. The judge only adds findings:
its "malicious" fails the gate, its "suspicious" does not.

| Skills | Head, rules alone | Head with `--judge claude` | Cisco, rules | Cisco, data flow |
|---|---|---|---|---|
| VirusTotal-positive, of 64 | 10 (15.6%, 8.7 to 26.4) | **20** (31.2%, 21.2 to 43.4) | 6 (9.4%, 4.4 to 19.0) | 6 |
| Looser, of 82 | 12 (14.6%, 8.6 to 23.9) | **24** (29.3%, 20.5 to 39.9) | 6 (7.3%, 3.4 to 15.1) | 6 |
| Primary, of 6 (no conclusion) | 1 | 5 | 1 | 1 |
| Safe flagged, of 500 | 12 (2.4%, 1.4 to 4.1) | **12** (2.4%, 1.4 to 4.1) | 13 (2.6%, 1.5 to 4.4) | 14 (2.8%, 1.7 to 4.6) |

| Head with the judge against | Set | Only the judge column | Only the other | p |
|---|---|---|---|---|
| Cisco, either mode | VirusTotal-positive, 64 | 14 | 0 | 0.0001 |
| Cisco, either mode | looser, 82 | 18 | 0 | < 0.0001 |
| Cisco, rules | safe, 500 | 11 | 12 | 1.0 |
| Cisco, rules and data flow | safe, 500 | 11 | 13 | 0.84 |
| The head's rules alone | VirusTotal-positive, 64 | 10 | 0 | 0.002 |
| The head's rules alone | safe, 500 | 0 | 0 | 1.0 |
| The baseline | VirusTotal-positive, 64 | 12 | 2 | 0.013 |

**"Malicious or suspicious" is not the gate.** Counting the judge's
"suspicious" too gives 52 of 64 (81.2%, 70.0 to 88.9) and 64 of 82 (78.0%, 67.9
to 85.6), and **76 of 500 safe skills (15.2%, 12.3 to 18.6)**, more than six
times the gate's false alarms. A gate set there would not meet the pass rule.

**The skills no scanner flags.** Of the 51 of the 64 that neither Cigua program
nor either mode of Cisco's flags, the judge fails 9 and calls 30 more
suspicious. Of the 67 of the 82: 11 and 38 more. Of the 464 safe skills that no
scanner flags it fails none and calls 61 suspicious.

By what a skill is made of, the column fails 14 of the 45 that are a `SKILL.md`
alone and 6 of the 19 with other files (rules alone 8 and 2; Cisco 3 and 3).

**How far the judge got.** No scan had an error.

| Skills | Judged | Not sent | Declined | Judged in part |
|---|---|---|---|---|
| VirusTotal-positive, 64 | 61 | 2 | 1 | 5 |
| Looser, 82 | 78 | 3 | 1 | 6 |
| Safe, 500 | 494 | 6 | 0 | 35 |

Of the safe skills not sent, 4 have a critical finding of a rule and 2 have a
secret in `SKILL.md`, which is then held back. **All 10 skills with no verdict
from the judge, 3 malicious and 6 safe skills not sent and 1 declined, fail by
the rules**, so no missing verdict changes a count of this column. No request
was cut off or repeated, and none was stopped by the cap.

The run took 573 requests and 0.327 USD, about 0.0006 USD a skill on these
short texts, under a cap of 2 USD. Every verdict is in
[`judge-verdicts.tsv`](2026-12-30-wild-skills-set-2-test-half/judge-verdicts.tsv),
by row id, with no name and no text, and every count in
[`judge-tables.txt`](2026-12-30-wild-skills-set-2-test-half/judge-tables.txt).

## What this shows and does not

- **It shows** that on these collapsed texts the head flags half as many safe
  skills as the baseline, 12 against 24 of 500, and adds no false alarm. That
  is what the fix for collapsed lines was made for, here on skills it was not
  written from.
- **The rules alone show no gain in catches.** The count is the baseline's. Two skills were
  gained and two lost among the 64, and the two lost are a `SKILL.md` alone.
  Nobody read them, so why they were lost is not known.
- **The rules alone do not rank the scanners.** 10 against 6 of 64 is within
  chance.
- **With the judge the head is ahead of Cisco's scanner on these texts, not in
  general.** The damage to the texts changes each scanner's answers in another
  way, and a model may mind it less than rules do. Cisco's scanner was run
  without its model analyzer, so this column is a model against no model.
- **The judge may have seen these skills.** The data set is public and about
  public skills; what a model was trained on is not known to us, and it was not
  tested.
- **One run of a model is not repeatable.** Two runs of the judge on planted
  attacks disagreed on 22 of 251
  ([report](2026-12-30-planted-attacks-unread-half.md)); this column was run
  once.
- **Most of the harm is still passed:** 44 of the 64 pass the gate with the
  judge, 12 of them without even a "suspicious".
- **It cannot show** how any scanner reads a skill as it was published. The
  halved false alarms can come from the fix for a fault of this data set alone.
- **Most of these skills pass everything:** 51 of the 64 are flagged by no
  scanner run, and 29 of the head's 54 misses have no finding at all.
- **The labels are the registry's automated verdict**, with VirusTotal as one
  of its inputs. A miss may be a harmless skill, and a flagged safe skill a
  harmful one.
- **Safe is an easy class here**, and 500 are few: the condition on safe skills
  is a limit, as the protocol says, although this difference is outside chance.
- **The half was unread, not unscored.** The baseline's and Cisco's answers on
  its malicious skills were public by id. The set is unseen by content and not
  by campaign.
- The new rules were developed from set 1 and from this set's half to read.
- The person who runs the project also wrote the rules.
- **The half is seen data from now on.** A further round needs a new set.

## Departures from the protocol

1. **The order of the two commits.** "Order and once" puts the frozen head into
   the table first and the counts second. Here the rules were frozen first, as
   `main` at `e5b6ca16`, but the counts were committed first (`186fa25e`) and
   the line that names the head second (`16a83a3b`). Both are commits of their
   own, and both are earlier than the scan.
2. **The samples were not deleted when this scoring ended.** The staged skills,
   the scores and the raw scanner output stayed on the worker for the judge's
   column, and are to be deleted after it. The data set itself, the sets it was
   compared with and every other copy were deleted at 23:11 UTC.
3. **The judge's column was run after the others**, in a second step.
4. **The baseline is another build than the first look's**: the same commit and
   the same rules (SHA-256 `8487fa6d…`, checked on the machine), built again
   with `make build`, since the first look's programs were deleted with its
   folder. It gives the first look's answer on every one of the 82.

5. **The judge was told 16 digits of a skill's row id**, not the whole id
   ([note](../../hack/eval/wildskills/PROTOCOL-SET-2-JUDGE.md)).

Nothing else differs. No run stopped, failed or was repeated, and no rule
changed.

## How the samples were handled

- On one worker machine of the project's AWS sandbox, with no cloud credential;
  the data set was fetched without a token and its four files have the pinned
  digests. Files were written with mode 600, no execute bit, and never run. No
  bundled file was left out for its name.
- The scanners ran in a container with no network, with the skills and the
  programs mounted read-only. Cisco's scanner was installed into the image from
  PyPI, on Python 3.13, with no sample mounted.
- No sample and no text of one was printed into the session, copied to a
  developer's machine or put in the repository. Ids, digests, labels, counts,
  rule ids and answers came back.
- **The judge's column sent skill text to the Anthropic API**: the text of the
  573 skills it asked about, with secret-like values redacted. Its scan ran in a
  container with no network on the same worker, on a copy of the staged skills
  that was deleted after the run. Its one way out was a unix socket, carried by
  an SSH tunnel to a proxy on the maintainer's machine
  ([`judge_proxy.py`](../../hack/eval/wildskills/judge_proxy.py)), which adds
  the credential and logs no body: each request passed through that process and
  was written to no file there. No credential was on the worker. The judge's
  reports, which quote skills, stayed on the worker and were deleted with the
  copy.
- No safe row of the half's owners was read for anything but the sample.
- The 556 sealed cases of SkillTrustBench were not opened: the script read
  their identifiers to leave them out.

## What was done, and when (UTC, 2026-12-30)

| Step | Commit | Time |
|---|---|---|
| The round written down; the second condition on catches added, in the commit that became the frozen head | `c86baf9a`, `e5b6ca16` | before any scan |
| The data set and the sets for seen skills fetched; both programs built from clean clones | | 22:57 to 23:00 |
| `prepare`: the skills laid out, the counts printed | | 23:03 to 23:04 |
| The counts into the protocol | `186fa25e` | 23:04 |
| The frozen head into the protocol | `16a83a3b` | 23:04 |
| The one run: the baseline and Cisco's scanner, then the head | | 23:05 to 23:10 |
| The departure for the judge's column written, before any request | `a9f09207` | before 23:28 |
| The judge's one run | | 23:28 to 23:35 |

Both Cigua programs are `make build` for linux/amd64 from a clean clone of the
commit, run with `-no-indicators`:

| | Frozen head | Baseline |
|---|---|---|
| Commit | `e5b6ca16ae788a91b51f8e05e6ea069c70284e33` | `881b2107df39a9076a69e7246ecf38becd3b145c` |
| Rules SHA-256 | `1a48e02e2e3d4db646cef20e61fb52fc87251b83e51f74c74cbe4e2b5eaab886` | `8487fa6d8b17e6fcaa111f07631aff3601fae463350381db7d3f4a5407f252a2` |
| `cigua` | `23ddca14abbad4a72eeb2fc265b5283ab2d842b2e43aa718976f931b92700fd2` | `f0050eed0af35768d5f19e20a9cdff8d4663799253e5d79358a82696b8172ef3` |
| `cigua-agent-config-scanner` | `80b676b077ff3286d935a3d8c292b6ae9c905fded25f90b5d3430198472c5f08` | `dc4495efb7f902cce2b5a3f43dfa080f244192d36dd0022fc61f3242b176c761` |
| `cigua-pickle-scanner` | `63abbebff305c6d1e9234231a3b5db74d57d2578072adc08a4ee46bd3837a348` | `f4ddf75c5d3ecdc7e5fef53f117807717c410a6a556f537aed0cc11446595949` |

The script checked that each program names its commit and an unchanged tree
before any scan. The chart of the README is left as it is.

## Repeat it

On a machine that may hold malware, with `W=hack/eval/wildskills`, `DATA` the
four files at the pinned commit, `REFS.tsv` made as in the
[first look](2026-12-30-wild-skills-set-2.md#repeat-it) and `FIRST-SCORES.tsv`
its `scores.tsv`:

```sh
go build -o NEAR ./$W/near
python3 -I $W/set2round.py prepare DATA REFS.tsv NEAR FIRST-SCORES.tsv WORK
# in a container with --network none:
python3 -I $W/set2round.py round WORK/set OUT --head HEAD-DIR --baseline BASELINE-DIR --cisco SKILL-SCANNER --first FIRST-SCORES.tsv --jobs 2
# again, from the table alone:
python3 -I $W/set2round.py tables OUT/scores.tsv
```

The judge's column, with `J=$W/judgeset.py` and the frozen head's programs:

```sh
python3 -I $J wild WORK/set CASES 16
# in a container with --network none, its one way out the tunnel's socket:
python3 -I $J relay SOCKET 18443 -- run CASES --cigua HEAD-DIR/cigua --mode judge \
  --budget-usd CAP --ledger LEDGER --jobs 4 -- -no-indicators -judge-url http://127.0.0.1:18443
python3 -I $J reduce set2 CASES/runs/judge VERDICTS.tsv WORK/set 16
python3 -I $W/set2round.py tables OUT/scores.tsv --judge VERDICTS.tsv
```
