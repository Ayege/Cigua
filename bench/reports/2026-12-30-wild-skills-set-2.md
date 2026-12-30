# Wild skill test, set 2: ClawHub Security Signals (2026-12-30)

The skill check frozen at `881b2107` was scored one time on the malicious
skills of [ClawHub Security Signals](https://huggingface.co/datasets/OpenClaw/clawhub-security-signals)
(Koc et al., [arXiv 2606.01494](https://arxiv.org/abs/2606.01494)), a snapshot
of the ClawHub registry of 31 May 2026, and on a sample of its safe ones. The
rules of the test are in
[PROTOCOL-SET-2.md](../../hack/eval/wildskills/PROTOCOL-SET-2.md).

## In short

- **The data set's texts are damaged, so this is not a catch rate for skills as
  they are published.** None of its 67,453 `SKILL.md` texts has a line break:
  all white space is collapsed to single spaces. Frontmatter, code blocks and
  scripts inside `SKILL.md` can no longer be read as such. This was found after
  the scoring, and neither the card nor the paper mentions it.
- **On the texts as shipped, Cigua catches 18 of 129 unseen malicious skills
  (14.0%, 95% interval 9.0 to 21.0)** and Cisco's skill-scanner 10 (7.8%, 4.3
  to 13.7), with or without data flow. The difference is within chance
  (p = 0.06). 108 of the 129 are reported by neither.
- **Of 5,000 unseen safe skills Cigua flags 249 (5.0%, 4.4 to 5.6)**, Cisco 94
  with rules (1.9%, 1.5 to 2.3) and 100 with data flow (2.0%).
- **The damage alone moves these numbers a lot.** On skills already used for
  tuning, collapsing `SKILL.md` in the same way doubles the safe skills that
  Cigua flags (101 to 208 of 1,962) and cuts its catches of code attacks that
  sit in `SKILL.md` alone from 101 to 23 of 141.
- **So neither "ahead on catches" nor "behind on false alarms" can be concluded
  from this set.** What it does show: most of these skills pass both scanners.
- **The labels are automated.** No person checked them, and VirusTotal, which
  the headline definition uses, is one of the inputs of the verdict.

## What was scored

| Step | Skills |
|---|---|
| Rows of the data set | 67,453 |
| of them malicious / suspicious / clean by the registry's verdict | 206 / 25,504 / 41,743 |
| Malicious, each content once | 200 |
| of them seen before, taken out | 24 |
| **Malicious and unseen** | **176**, of 166 owners |
| **of them VirusTotal-positive, the figure to quote** | **129**, of 122 owners |
| Safe by the definition | 33,340 |
| **Safe and unseen, sampled** | **5,000** |
| No target (verdict suspicious) and unseen, sampled | 1,000 |

**Definitions**, by the label fields alone:

| Name | Rule | Rows | Unseen, each content once |
|---|---|---|---|
| **VirusTotal-positive** (to quote) | verdict malicious; VirusTotal status suspicious or malicious | 150 | 129 |
| Primary | verdict malicious; VirusTotal status malicious | 18 | 9 |
| Stricter | verdict malicious; 2 engines or more | 0 | 0 |
| Looser | verdict malicious | 206 | 176 |
| Safe | verdict clean, high confidence; VirusTotal clean, no engine; static analysis clean | 33,340 | 5,000 sampled |

**The figure to quote was changed after the label counts were seen, and before
any skill was scanned or read.** The first three definitions, with primary to
be quoted, were fixed before the download. They rested on the counts of the
host's statistics service, which turned out not to describe the files. In the
files primary has 18 rows, too few to say much. The definition that replaced it
is the paper's own meaning of a positive scanner. All four are in every table.

**Seen skills.** Compared with both halves of set 1, MalSkillBench,
MaliciousSkillBench, the development cases of SkillTrustBench, SkillHub and the
published skills of earlier rounds:

| | Gone through | Seen, taken out |
|---|---|---|
| Malicious, contents | 200 | 24 |
| Safe, contents | 5,627 | 627 |
| No target, contents | 1,097 | 97 |

25 malicious rows are seen: 13 have the text of a known `SKILL.md`, 24 are near
copies of one, 10 have a known name (1 by name alone). A digest could match
none, because every text had been changed. The count is a lower bound: the
texts are also redacted. **The set is unseen by content, not by campaign.**

## Results

A skill is caught, or flagged, when a finding is high or critical. Wilson 95%
intervals. No run had an error on any skill.

**Malicious and unseen:**

| Scanner | VirusTotal-positive, of 129 | Primary, of 9 | Stricter, of 0 | Looser, of 176 |
|---|---|---|---|---|
| **Cigua**, frozen `881b2107` | **18** (14.0%, 9.0 to 21.0) | 3 | none | 21 (11.9%, 7.9 to 17.6) |
| Cigua of set 1's first report, `b5c44b88` | 16 (12.4%, 7.8 to 19.2) | 3 | none | 19 (10.8%, 7.0 to 16.2) |
| Cisco skill-scanner 2.3.3, rules | 10 (7.8%, 4.3 to 13.7) | 3 | none | 11 (6.2%, 3.5 to 10.8) |
| Cisco skill-scanner, rules and data flow | 10 (7.8%, 4.3 to 13.7) | 3 | none | 11 (6.2%, 3.5 to 10.8) |

**The same by half:**

| Scanner | To read, VirusTotal-positive, of 65 | To test, of 64 | To read, looser, of 94 | To test, of 82 |
|---|---|---|---|---|
| **Cigua** | 8 (12.3%, 6.4 to 22.5) | 10 (15.6%, 8.7 to 26.4) | 10 (10.6%) | 11 (13.4%) |
| Cigua of the first report | 7 (10.8%) | 9 (14.1%) | 9 (9.6%) | 10 (12.2%) |
| Cisco, either mode | 4 (6.2%, 2.4 to 14.8) | 6 (9.4%, 4.4 to 19.0) | 5 (5.3%) | 6 (7.3%) |

Primary has 3 skills in the half to read (Cigua and Cisco catch 2 each) and 6 in
the half to test (1 each).

**Safe skills and skills with no target:**

| Scanner | Safe flagged, of 5,000 | Verdict suspicious, flagged, of 1,000 |
|---|---|---|
| **Cigua** | 249 (5.0%, 4.4 to 5.6) | 76 (7.6%) |
| Cigua of the first report | 242 (4.8%, 4.3 to 5.5) | 75 (7.5%) |
| Cisco, rules | 94 (1.9%, 1.5 to 2.3) | 53 (5.3%) |
| Cisco, rules and data flow | 100 (2.0%, 1.6 to 2.4) | 56 (5.6%) |

Nothing says whether a skill with the verdict suspicious should be flagged.

**On the same skills**, exact McNemar test:

| Cigua against | Set | Only Cigua | Only the other | p |
|---|---|---|---|---|
| Cisco, either mode | VirusTotal-positive | 11 | 3 | 0.06 |
| Cisco, either mode | looser | 14 | 4 | 0.03 |
| Cisco, rules | safe | 227 | 72 | below 0.0001 |
| Cisco, rules and data flow | safe | 227 | 78 | below 0.0001 |
| Cigua of the first report | VirusTotal-positive | 2 | 0 | 0.50 |
| Cigua of the first report | safe | 7 | 0 | 0.02 |

The nine rules written after set 1 add 2 catches of 176 and 7 flagged safe
skills of 5,000.

**The 24 seen malicious skills**, apart: Cigua 5, Cisco 7.

**SkillSpector, as shipped in the data set, not run by us.** 14 of the 206
malicious rows have a result and 192 have none, so there is no catch rate to
quote. All 14 have the status suspicious; so do the 11 that are unseen, 9 of
them at severity high or critical. Of the 4,976 sampled safe skills with a
result, 1,577 (31.7%) have the status suspicious and 638 (12.8%) that severity.
Its results are an input of the verdict.

### What the missing line breaks do

A control, made after the scoring to read it, on data that was already seen:
the 3,639 skills of MalSkillBench's development half, scanned as released and
again with the white space of `SKILL.md` collapsed, other files unchanged.

| Skills | Scanner | As released | Collapsed |
|---|---|---|---|
| Safe, of 1,962 | **Cigua** | 101 (5.1%) | **208 (10.6%)** |
| | Cisco, rules | 183 (9.3%) | 166 (8.5%) |
| Generated attacks, of 1,594 | **Cigua** | 1,049 (65.8%) | 1,003 (62.9%) |
| | Cisco, rules | 735 (46.1%) | 627 (39.3%) |
| of them code attacks in `SKILL.md` alone, of 141 | **Cigua** | 101 (71.6%) | **23 (16.3%)** |
| | Cisco, rules | 83 (58.9%) | 22 (15.6%) |
| of them instructions in `SKILL.md` alone, of 640 | **Cigua** | 370 (57.8%) | 387 (60.5%) |
| | Cisco, rules | 172 (26.9%) | 138 (21.6%) |
| Wild, of 83 | **Cigua** | 77 (92.8%) | 77 (92.8%) |
| | Cisco, rules | 43 (51.8%) | 53 (63.9%) |

Cigua's rules were written from this half, so its levels mean nothing here;
only the change does. 103 of the 129 malicious skills are a `SKILL.md` alone,
the form that loses most. The size of the effect cannot be carried over to set
2 as a correction: its skills are other ones. The whole table is in
[`control.txt`](2026-12-30-wild-skills-set-2/control.txt).

### What is missed

Of the 129, Cigua misses 111. Every skill of the set gets one low finding, "no
YAML frontmatter", from the lost line breaks; it is left out here.

| Missed by Cigua | VirusTotal-positive, of 111 | Looser, of 155 |
|---|---|---|
| **No finding at all** | **104** | **146** |
| Findings below the gate only | 7 | 9 |
| Caught by Cisco's scanner | 3 | 4 |
| A `SKILL.md` alone, no other file | 89 | 122 |

By the reason codes of the registry's static analysis (a skill can have
several):

| Code | VirusTotal-positive, of 111 | Looser, of 155 |
|---|---|---|
| **no code** | **94** | **134** |
| `suspicious.dangerous_exec` | 10 | 12 |
| `suspicious.env_credential_access` | 8 | 9 |
| `suspicious.exposed_secret_literal` | 6 | 7 |
| `malicious.stealth_browser_abuse` | 3 | 4 |
| `suspicious.potential_exfiltration` | 2 | 2 |
| `suspicious.destructive_delete_command` | 1 | 1 |

The registry's own static analysis has nothing to say about most of them
either. The data set gives no kind of attack, so what they do is not known.

**Caught, by the same codes**, looser definition, codes with 5 skills or more:
no code 19 of 153 (Cisco 8), `dangerous_exec` 1 of 13 (2),
`env_credential_access` 1 of 10 (1), `exposed_secret_literal` 2 of 9 (2),
`stealth_browser_abuse` 1 of 5 (1).

### What fired

| Rule | Malicious, looser, of 176: any finding / high or critical | Safe, of 5,000 | No target, of 1,000 |
|---|---|---|---|
| `CG-SC-006` (the skill check) | 30 / 21 | 391 / 245 | 126 / 73 |
| `CG-SC-005` (a secret in the text) | 0 / 0 | 5 / 4 | 5 / 3 |
| `CG-SC-007` | 0 / 0 | 0 / 0 | 1 / 1 |

Every count is in [`tables.txt`](2026-12-30-wild-skills-set-2/tables.txt), every
skill's labels and verdicts in
[`scores.tsv`](2026-12-30-wild-skills-set-2/scores.tsv), by the data set's row
id.

## What this shows and does not

- **It shows** that 108 of 129 skills that the registry calls malicious and
  VirusTotal reports pass both scanners, on the texts as shipped.
- **It does not give a rate for whole skills**, for the reason above, and it is
  not to be put beside set 1's figure (11 of 69) as a trend.
- **It cannot rank the scanners.** The damage changes each scanner's answers in
  another way.
- **The label is an automated verdict**, by a language model for nearly every
  row, which its authors call a silver standard. It reads VirusTotal, the
  registry's static analysis and SkillSpector, so the headline definition is
  the agreement of a verdict with one of its own inputs. A miss may be a
  harmless skill, and a flagged "safe" skill may be a harmful one.
- **Safe is an easy class here.** The definition leaves out what the registry's
  static analysis or VirusTotal finds odd and what the verdict is less sure of,
  so its rate of false alarms is a lower bound for the registry.
- **Unseen by content only**: a known campaign with a text of its own stays in.
  Copies within the set are few: 2 of the 129 are near copies of another, and
  no owner has more than 2.
- **The half to test is not wholly apart**: 4 malicious rows of it, seen ones
  included, have a near copy in the half to read.
- One registry, one day, mostly English.
- The person who runs the project also wrote the rules.

## Departures from the protocol

1. The figure to quote, as said above, before any scan.
2. No row has the verdict unknown, and the 25,504 suspicious ones were sampled
   (1,000, by a rule fixed before the scan).
3. SkillSpector's fields are given over the rows that have a result.
4. The control, the tables by `SKILL.md` alone or with other files, the
   breakdown of what is missed and leaving out the frontmatter finding were
   added after the scoring. None changes a verdict.

## How the samples were handled

- On one worker machine of the project's AWS sandbox, without a cloud
  credential; the data set was fetched without a token. Files were written with
  mode 600, no execute bit, and never run. 7 bundled files of the gathered rows
  were left out for a name that cannot be written safely.
- Each scanner ran in a container with no network and the skills mounted
  read-only.
- No sample and no text of one was printed into the session, copied to a
  developer's machine or put in the repository.
- The 556 sealed cases of SkillTrustBench were not opened: the script read
  their identifiers to leave them out and checked the rest against the recorded
  digest.
- The folder with the samples, the sets they were compared with and the raw
  scanner output was deleted at 17:11 UTC.

## What was done, and when (UTC, 2026-12-30)

| Step | Commit | Time |
|---|---|---|
| The protocol, before any download | `ea1978fa` | 13:05 |
| The correction of the counts and the added definition, before any scan | `e8ec4ef1` | 13:09 |
| The figure to quote, before any scan | `521e0832` | 13:10 |
| Seen skills matched; the tools timed on 200 skills that are not scored: 107 s, so the sample is the largest allowed, 5,000 | | 13:12 to 13:14 |
| The one run: Cigua and Cisco's scanner, then the first report's Cigua | | 13:14 to 14:06 |
| The control | | 14:07 to 14:52 |

The machine was close to idle when the tools were timed (load 0.7). Cigua is built
with `make build` at `881b2107df39a9076a69e7246ecf38becd3b145c` (rules SHA-256
`8487fa6d8b17e6fcaa111f07631aff3601fae463350381db7d3f4a5407f252a2`, checked on
the machine) and at `b5c44b882bbeaf20fd6b43006f6d324f78a22db4`
(`314658233ca29c913efe1e904ab7f29aa80ad346e488415b7d7475c7da2cde85`), run with
`-no-indicators`. The rules of `main` were those of the freeze.

The README chart is unchanged: it holds results of whole files.

## Repeat it

With `W=hack/eval/wildskills`, `M=hack/eval/malskillbench/skills.py` and `DATA`
the four files at the pinned commit:

```sh
python3 -I $W/set2.py gather DATA CAND
python3 -I $M fetch MSB && python3 -I hack/eval/skills/fetch.py MSKB ANY-FOLDER   # the second needs pyarrow
python3 -I $W/refs.py WORK MSB MSKB REFS.tsv
python3 -I $W/set2.py lists CAND REFS.tsv LISTS
go run ./$W/near LISTS/refs.tsv LISTS/texts.tsv NEAR.tsv
python3 -I $W/set2.py seen CAND REFS.tsv NEAR.tsv SEEN.tsv
python3 -I $W/set2.py layout CAND SEEN.tsv SET 5000
# each in a container with --network none:
python3 -I $W/runset.py run SET PEERS.tsv --jobs 2 --cigua FROZEN-DIR --cisco SKILL-SCANNER
python3 -I $W/runset.py run SET FIRST.tsv --jobs 2 --cigua FIRST-REPORT-DIR
# outside it:
python3 -I $W/set2.py scores SET/labels.tsv PEERS.tsv FIRST.tsv SCORES.tsv
python3 -I $W/set2.py tables SCORES.tsv PEERS.tsv.raw.jsonl
# the control: run each of CTL/asis and CTL/flat like the first run, between these two lines
python3 -I $W/set2.py flatten MSB CTL
python3 -I $W/set2.py pair ASIS.tsv FLAT.tsv CONTROL.tsv && python3 -I $W/set2.py control CONTROL.tsv
```

## Addendum, 2026-12-30: the control after the fix

The skill check now puts the line breaks back before its rules read a skill's
text (commits `4f051dc4` and `5d55d6ce`, threat T329). The control was run
again with that build, on the same 3,639 skills in the same two forms, with
`runset.py run` in a container with no network. Nothing above this section was
changed, and set 2 was not scored again. The skills are seen data: the rules
were written from this half, and the fix was made while looking at counts of
this control. So it shows that the effect of the damage is gone here, not how
many attacks are caught in new skills.

| Skills, Cigua | As released, before | As released, after | Collapsed, before | Collapsed, after |
|---|---|---|---|---|
| Safe, flagged, of 1,962 | 101 | 101 | 208 | **107** |
| Code attacks in `SKILL.md` alone, of 141 | 101 | 101 | 23 | **103** |
| Instructions in `SKILL.md` alone, of 640 | 370 | 370 | 387 | 375 |
| Generated attacks, of 1,594 | 1,049 | 1,049 | 1,003 | 1,062 |
| Wild, of 83 | 77 | 77 | 77 | 77 |

- **As released no verdict changed.** Two malicious skills gained a finding of
  severity low.
- **Collapsed, 6 safe skills more are flagged than as released.**
  Each has another finding; paragraphs that
  have no mark between them are still one paragraph, which is the likely cause.
  No skill that is flagged as released, safe or malicious, passes when it is
  collapsed.
- Instructions in `SKILL.md` alone go from 387 to 375 collapsed, against 370 as
  released: a part of the catches on a collapsed text came from the same words
  far apart that flagged the safe skills.
- On SkillTrustBench's 4,964 development cases every finding is the same as
  before the fix, so its figures did not move.
- With the rules that `main` got the same day added (`7416d025`), measured
  inside one process and not with the program: 101 and 101 as released, 103 and
  107 collapsed; generated attacks 1,104 and 1,110.
- Cisco's skill-scanner was not run again: its answers do not depend on Cigua
  and stand in the table above.

What is still not read is in [known gaps](../../docs/known-gaps.md). The whole
table is in [`control-after-fix.txt`](2026-12-30-wild-skills-set-2/control-after-fix.txt),
made by `set2.py control` from the new Cigua columns and the Cisco columns of
[`control.tsv`](2026-12-30-wild-skills-set-2/control.tsv).
