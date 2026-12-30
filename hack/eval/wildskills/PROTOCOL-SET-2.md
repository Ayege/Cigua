# Wild skill set 2: ClawHub Security Signals

**Scored on 2026-12-30** ([record](#scored-2026-12-30)). Read two later sections
with the text: the correction, and that the data set's texts have no line breaks.
The round on the half to test is fixed in
[its section](#the-round-on-the-half-to-test-written-2026-12-30) and was
**scored on 2026-12-30** ([record](#the-round-scored-2026-12-30)), all columns
but the model judge's.

**Written on 2026-12-30, before any file of the data set was downloaded.** The
maintainer chose the source that day. Read before this was written: the data
set's page and card, its file listing, the paper, and the host's histograms of
the label fields (never of a text field). No row was read. The rules for
samples are those of [PROTOCOL.md](PROTOCOL.md), except where this file says
otherwise.

## Source

[OpenClaw/clawhub-security-signals](https://huggingface.co/datasets/OpenClaw/clawhub-security-signals)
at commit `69dcbd323c155312fb000ec89ea0b1efdf6a5757`, with the paper
[ClawHub Security Signals: When VirusTotal, Static Analysis, and SkillSpector Disagree](https://arxiv.org/abs/2606.01494)
(Koc et al., arXiv 2606.01494). It is public, not gated, and under the MIT
licence, which its card says covers the skill content. The snapshot is of
31 May 2026: the latest version of each public skill of the ClawHub registry,
with secrets redacted by the authors.

| File | SHA-256 |
|---|---|
| `data/train.jsonl` | `9a216aedde1f6e89c61efaef18550ea58e854272310d5bad23dc2b94145ebb5b` |
| `data/validation.jsonl` | `63a787680a75bd44560fd5c49a9b597bd191bfba55c8a0f3af46d2a81f03da67` |
| `data/test.jsonl` | `89ab5a8383e2d0795cf3ea1fb715523e7f87463f3bf00f4354f421833a658209` |
| `data/eval_holdout.jsonl` | `0c3d2f7d47ba03a235e0c6871acf60e9cad93ef082d78bacef19d065c2de8dad` |

**Wrong, see the correction at the end: the files are what the paper counts.**
The paragraph is kept as it was committed. The paper and the card give 67,453
rows, of which 206 malicious, 25,504 suspicious and 41,743 clean. The files, by
the host's histograms, hold 66,192 rows: 293 malicious, 228 suspicious, 65,626
clean and 45 unknown. They have had the same hashes in every commit since the
first, so no older version has the paper's counts, and no explanation was
found. This test uses the files as they are, with their own labels. The paper's
counts are never given as those of the scored set. "Clean" in the files must
include many rows that the paper calls suspicious.

## What the labels are

`clawscan_verdict` is the registry's automated verdict, made by a language
model for nearly every row. No person checked it, and the authors call it a
silver standard. **It is not independent of the other fields**: the registry's
review reads the results of VirusTotal, of its static analysis and of
SkillSpector. So "the verdict and VirusTotal agree" is the agreement of an
automated verdict with one of its own inputs, not of two independent sources,
and SkillSpector has an indirect part in every verdict.

SkillSpector's fields decide nothing here, and neither does anything that
Cigua or Cisco's scanner says.

## Definitions, fixed now, by the label fields alone

| Name | Rule |
|---|---|
| **Malicious, primary** | `clawscan_verdict` is malicious and `virustotal_status` is malicious |
| Malicious, stricter | `clawscan_verdict` is malicious and `virustotal_malicious_count` is 2 or more |
| Malicious, looser | `clawscan_verdict` is malicious |
| **Safe** | `clawscan_verdict` is clean with `clawscan_confidence` high; `virustotal_status` is clean with 0 malicious and 0 suspicious engines; `static_status` is clean |
| No target | `clawscan_verdict` is suspicious or unknown |

- **Primary** is the figure to quote. The status and not the engine count is
  used because the histograms show 216 rows with that status and only about 55
  with two engines or more; the stricter definition is therefore small.
- **Safe is stricter than the brief of this work**, which asked for a clean
  verdict and no detection. High confidence and a clean static analysis are
  added because "clean" in these files is wider than in the paper. It makes the
  set easier: a skill that the registry's static analysis finds odd is left
  out, so the false-alarm figure is a lower bound for the registry.
- **No target**: these rows are scored if time allows, and how many each
  scanner flags is given with no claim that flagging is right or wrong.

A row with no `SKILL.md` text is left out and counted. Each content digest
(`content()` of [`skills.py`](../malskillbench/skills.py)) counts once. A
content that any row calls malicious is never in the safe set.

## Seen skills

A skill is seen when one of these holds against the sets that Cigua's rules
were written from or scored on:

1. its content digest is that of a skill there;
2. its `SKILL.md`, ignoring case and spacing, is the same text;
3. its `SKILL.md` is a near copy by the measure of
   [ADR-0086](../../../docs/adr/0086-skill-indicator-feed.md): at least 58 of
   64 positions of the signature agree;
4. its name (the last part of `skill_slug`, case ignored) is that of a skill
   there.

| Set | What is compared |
|---|---|
| Set 1 of this test (Datadog), both halves | digest, text, near copy, name |
| MalSkillBench, wild, generated and safe, both halves | digest, text, near copy, name (of a generated skill, the skill it was made from) |
| MaliciousSkillBench, the set of the test of 2026-12-20 | text, near copy |
| SkillTrustBench, the 4,964 development cases | text, near copy |
| SkillHub | digest, text, near copy, name |
| The published skills of fix round 5 (559 contents) | digest, text, near copy, name |
| The published skills of earlier rounds | digest, name |

The 556 sealed cases of SkillTrustBench stay sealed: their identifiers are read
by the script to leave them out, and none of their files is opened. The
skills.sh campaign of December 2026 is later than this snapshot and there is no
list of it here to compare with.

Seen skills are taken out of every figure to quote. Seen malicious skills are
scored too and given on a line of their own. How many each rule finds is
reported. **That count is a lower bound**: the text was redacted before it was
published and some generated files are missing from the bundles, so a copy can
have another digest and another text. The set is therefore unseen **by
content, not by campaign**: a skill of a campaign that the rules know, with
text of its own, stays in.

## The sample of safe skills

1. The unseen safe skills, each content once, are sorted by the SHA-256 of
   `wild set 2, safe sample: ` and the row's `id`. The sample is the first N.
2. The tools are timed on 200 skills with a clean verdict that are not safe by
   the definition above, so none of them is scored. Only the time is kept; the
   answers are deleted unread.
3. N is the largest of 1,000, 2,000, 3,000, 4,000 and 5,000 for which all runs
   together, at that speed and with a quarter added, take at most two and a
   half hours. If other work runs on the machine while the tools are timed, the
   report says so and that slower time is used.

## Halves

The skills of the looser definition are split now, for later rounds. The
owner is the part of `skill_slug` before the `/`; a slug with no owner stands
for itself. A skill is in the half to **read** when the first byte of the
SHA-256 of `wild set 2, two halves: ` and the owner in lower case is even, else
in the half to **test**. A content whose copies fall in both is in the half to
read. Seen skills are in the half to read.

The score of this first look is given for the whole set and for each half.
**From then on no skill of the test half is read**, opened by hand or searched
until a later round has frozen its rules. Rules may be written from the half to
read. The data set names no campaign, so copies by another owner can fall on
the two sides; how many test-half skills have a near copy in the other half is
reported.

## Scanners

Each reads the skills as files, in a container with no network and the skills
mounted read-only, with no model and no key.

1. **Cigua**, built at the frozen commit
   `881b2107df39a9076a69e7246ecf38becd3b145c` (rules SHA-256
   `8487fa6d8b17e6fcaa111f07631aff3601fae463350381db7d3f4a5407f252a2`), run
   with `-no-indicators`. The rules of `main` at `8a675233` are the same files,
   so there is one build.
2. **The Cigua of set 1's first report**, `b5c44b882bbeaf20fd6b43006f6d324f78a22db4`.
3. **Cisco's skill-scanner 2.3.3** as in set 1: rules, and rules with data flow.
4. SkillSpector is **not run**. The data set's own fields are quoted, marked
   "as shipped in the data set, not run by us": status suspicious, and severity
   high or critical. A row without a result counts as not flagged.

A skill is caught, or flagged, when a finding is high or critical, as in
[the MalSkillBench protocol](../malskillbench/PROTOCOL.md). An error is not a
catch and is counted.

## What is reported

- For each scanner: caught of each of the three definitions, with Wilson 95%
  intervals, whole and by half; flagged of the safe sample; flagged of the rows
  with no target.
- Cigua against each other scanner on the same skills, exact McNemar test.
- Caught by reason code of the registry's static analysis
  (`static_reason_codes`), for codes with five or more skills of the looser
  definition. The data set has no field for the kind of attack.
- How many skills each Cigua rule id fires on.
- Malicious skills no scanner reports.

There is no pass mark: this is a first look. It is scored **once**, no rule is
changed in this work, and the result is published whatever it is. What may be
repeated is a run that stops for a reason outside the scanners, and a fault in
the scripts, and the report says so.

## Samples

- On one AWS worker of the project only, in one folder. The machine holds no
  credential, and the files are fetched without one.
- Never run; no execute bit; a name in a bundle that would leave the skill's
  folder is not written, and is counted.
- No sample and no text of one goes to a developer's machine, the repository, a
  log or the session. Row ids, digests, label fields, counts, rule ids and
  verdicts do. Slugs name publishers and are not published here either.
- The folder, with the raw scanner output and the sets it was compared with, is
  deleted when scoring ends and before the machine powers off.
- No author is contacted and nothing is uploaded or submitted.

## Correction, 2026-12-30: after the label fields were counted, before any skill was scanned or read

The files were downloaded and their digests are the pinned ones. A count of the
label fields in the files themselves gives 67,453 rows: 206 malicious, 25,504
suspicious and 41,743 clean, **exactly the paper's counts**. The paragraph
under "Source" that says otherwise is wrong. It took the counts of the host's
statistics service, which names this commit and does not describe its files.
What follows from that:

1. **The definitions were fixed on wrong counts.** They stay as they are and
   are reported under their names. In the files, before copies and seen skills
   are taken out, primary has **18** rows, stricter **none** and looser 206.
2. **One definition is added**, "VirusTotal-positive": `clawscan_verdict` is
   malicious and `virustotal_status` is suspicious or malicious, which is what
   the paper calls a positive scanner. It has 150 rows. **It is the figure to
   quote, in place of primary.** It was chosen after the label counts above
   were seen, and before any skill was scanned or read, and the report says so.
   The reason: 18 skills are too few to say much, and this definition is the
   paper's own, not one made here. Primary, the empty stricter line and looser
   stay in the same table under their names.
3. **No row has the verdict unknown**, and 25,504 rows have no target. A sample
   of 1,000 of them is scored: the first unseen ones, each content once, by the
   SHA-256 of `wild set 2, no target: ` and the `id`.
4. **Safe** is unchanged and has 33,340 rows. The reason given for its two added
   conditions is wrong; what they do is not: they make the set easier.
5. **SkillSpector as shipped** is quoted over the rows that have a result, and
   the number without one is given, in place of counting those as not flagged:
   192 of the 206 malicious rows have none.

## Scored 2026-12-30

Scored one time with the programs built from `881b2107` (rules SHA-256 as
frozen, checked on the machine). Of the 129 unseen, VirusTotal-positive
malicious skills Cigua catches 18 (14.0%) and Cisco's skill-scanner 10 (7.8%)
in both modes; primary 3 of 9 for both; stricter is empty; looser 21 and 11 of
176. Of 5,000 unseen safe skills Cigua flags 249 (5.0%) and Cisco 94 to 100
(1.9% to 2.0%). No rule changed and no run was repeated. No skill was read. The
folder of samples was deleted when the work on it ended.
[Report](../../../bench/reports/2026-12-30-wild-skills-set-2.md).

**The texts have no line breaks.** Found after the scoring: every `SKILL.md` of
the data set has its white space collapsed to single spaces, which neither its
card nor the paper says. The scores are of those texts and not of the skills as
they were published. A control on skills already used for tuning shows that this
alone doubles the safe skills Cigua flags and cuts its catches of code attacks
in a `SKILL.md` alone from 101 to 23 of 141. No scanner is called ahead or
behind on this set. The bundled files keep their line breaks.

**The halves** are in the column `half` of
[`scores.tsv`](../../../bench/reports/2026-12-30-wild-skills-set-2/scores.tsv).
The half to test has been scored once and is not read until the rules of a
later round are frozen.

## Decided, 2026-12-30, after set 1's test half was scored

By the maintainer, for the rounds after this one. It changed nothing in the
scoring above.

1. **The nine wild-attack rules stay.** On seen data they lose no attack and
   flag no more safe skills, and taking them out gains nothing. The documents
   keep saying that they showed no gain on campaigns they were not written
   from.
2. **Development data of the next rule round:** the test half of set 1, which
   is seen data now, and this set's half to read. The rules for samples stay:
   samples only on a worker, never run, never printed into a session and never
   copied. Rules are developed from structure that scripts extract on the
   worker (kinds of file, which step asks for what, kinds of address, which
   families of rules are silent), not from sample text in a session.
3. **What passes a round.** The minimum of 63% was set on MalSkillBench's wild
   half and stays the aim there only. On Datadog's set and on this one a round
   passes when it catches at least as many skills as the best other scanner run
   on the same skills, and flags no more safe skills than before. Both are
   fixed before the scoring.

## The round on the half to test, written 2026-12-30

**Written and committed before any rule of the new round was scored on this
set, and before its rules were frozen.** Two things are filled in later, each
in a commit of its own before the scan it belongs to: the frozen head, and the
counts that need the data set. Nothing else of this section changes after the
freeze.

| | |
|---|---|
| Frozen head | `e5b6ca16ae788a91b51f8e05e6ea069c70284e33` |

The script reads that line. It scans nothing while the line names no commit, or
when the program it is given was built from another commit or from a changed
tree.

### What is scored

The half to test only, as split above by the owner's hash.

| Part | Skills |
|---|---|
| Malicious, VirusTotal-positive: **the figure to quote** | 64 |
| Malicious, looser, beside it | 82 |
| Safe | 500 |

- **The malicious skills** are the 82 unseen ones that
  [`scores.tsv`](../../../bench/reports/2026-12-30-wild-skills-set-2/scores.tsv)
  has in the half to test. The script stops when one is missing or has another
  digest. 22 of the 82, and 19 of the 64, have files beside `SKILL.md`. The
  primary definition has 6 skills here and is given with no conclusion; the
  stricter one has none.
- **The safe skills** are ones that no run of this test has scored. The safe rows whose owner falls
  in the half to test are sorted by the SHA-256 of
  `wild set 2, half to test, safe sample: ` and the row's `id`. Each content
  counts once. Contents of a malicious row, seen skills (by the four rules
  above) and the 5,000 safe skills of the first look are left out. The sample
  is the first 500. The 5,000 are left out because their answers are published
  and a rule could have been fitted to them.
- **How many safe skills there are to draw from is not known yet.** It needs
  the owners' names, which are in the data set only, and the data set was
  deleted from the worker. The files have 33,340 safe rows, so about half of
  them should have an owner of this half, before repeats, seen skills and the
  first look's are taken out. That is an estimate. `set2round.py prepare`
  prints the exact counts, and they are written here before the scan:

| Count | |
|---|---|
| Safe rows of the half's owners | 17,078 |
| Safe contents, none of them malicious | 16,695 |
| Safe and unseen | 14,828 |
| Safe, unseen and not in the first look | 12,195 |

From this commit on, safe rows of owners of the half to test are not read and
not used to develop a rule either.

### Columns

1. **Cigua `881b2107`, the baseline.** On the malicious skills it was already
   scored on this half in the first look: 10 of 64 and 11 of 82. **That is a
   baseline and not a new result**, and it stays the first look's. On the 500
   safe skills it is run now.
2. **Cigua at the frozen head**, with the new rules and the fix for texts whose
   lines are collapsed, run with `-no-indicators`. This is the round's result.
3. **The same head with the opt-in model judge** (`--judge claude`, ADR-0077),
   as a column of its own that is never credited to the default scan. The
   settings are those of "The model judge on set 1" in `PROTOCOL.md` (commit
   `a8368077`, branch `backlog/wild-judge`): `claude-haiku-5-5`, effort
   `medium`, `max_tokens` 8192, at most 100,000 estimated input tokens a skill,
   the built-in prices, redaction on, a skill with a critical finding of a rule
   not sent, and the prompt with SHA-256
   `77a3c9f0dbbf5c69f29e04621d2987ba03691bfe46cefb72dc0837e67dee5b2d`. A head
   with another prompt or other settings is another judge, and this column is
   then not scored under this section.
   - The session that owns the judge schedules the run and its budget. The
     credential stays on the maintainer's machine, behind the proxy of that
     section, and is never on the worker. The judge sends the text of the
     skills, which is public, to Anthropic.
   - The judge's `malicious` (`CG-SC-012`) fails the gate and is what the pass
     rule reads. "Malicious or suspicious" is given beside it.
   - Skills not sent, with no verdict, declined, judged in part or without a
     run are counted, and none is dropped. A skill without a run counts as an
     error. A skill is run again only once and only for a fault outside the
     judge; the table then holds the later answer, and the report names the
     fault and the cost of both.
   - The judge is told a skill's folder name. Here that is the row's `id`,
     which says nothing.
4. **Cisco's skill-scanner 2.3.3**, rules, and rules with data flow. On the
   malicious skills these too were already scored in the first look (6 of 64
   and 6 of 82 in both modes) and are a baseline. On the 500 safe skills they
   are run now.
5. **SkillSpector as shipped in the data set, not run by us**: it has a result
   for 5 of the 64 and 7 of the 82, and is quoted over those only.

### Pass rule

The maintainer's decision of 2026-12-30 ("Decided" above, point 3) in numbers,
with one condition added to it. Column 2 and column 3 are each judged by the
rule alone. A column **passes** when all three hold:

- it catches at least as many of the 64 VirusTotal-positive skills as the best
  other scanner on the same 64. That is the better of Cisco's two modes.
  SkillSpector has a result for 5 of the 64, so it is not a scanner on the same
  skills and is not in the rule;
- it catches no fewer of the same 64 than Cigua `881b2107` did in the first
  look, which is 10;
- it flags no more of the 500 safe skills than Cigua `881b2107` does.

Caught, or flagged, is a high or critical finding, as before. For the condition
on safe skills, one on which the column has an error or no answer counts as
flagged, so a scanner that fails to read cannot pass.

**The second condition was added on 2026-12-30**, the day this section was
written, in a commit of its own, before the frozen head was named and before
any scan of the round. The reason: the best other scanner catches 6 of the 64
and the baseline already 10, so by the first condition alone a head that is
worse than today's rules could have passed. The addition can only make the
round harder to pass. With today's figures it decides the catches: a column
needs 10.

### What is reported

- Each column with Wilson 95% intervals, for the 64, the 82, the 6 and the 500,
  and for the 64 and the 500 split into `SKILL.md` alone and with other files.
- Exact McNemar tests, on the same skills: the frozen head against every other
  column, and the judge's column against the baseline and Cisco's modes.
- **With and without near copies.** The first look counted 4 malicious rows of
  this half, seen ones included, with a near copy in the half to read. It
  recorded the count and not which they were, so up to 4 of them are among the
  82. They are found again by the same measure before the scan. The comparison
  is with every malicious row outside the 82, which is what rules may be
  written from, so the number can differ from 4. Every malicious figure is
  given with and without them; the pass rule reads the one with them.
- How many skills each Cigua rule id fires on.

500 safe skills are few. At the baseline's rate of 5.0% it flags about 25 of
them, and six flags lost with none gained are needed before McNemar's test goes
below 0.05. The condition on safe skills is therefore a limit and not a
measured gain.

### What this round can and cannot show

Every `SKILL.md` of this set has its white space collapsed. The round measures
the scanners on collapsed text and on the bundled files, which keep their
lines.

- **It can show** whether the frozen head catches more of these skills, in this
  shape, than the baseline and Cisco's scanner, whether it flags more or fewer
  safe ones, and whether the fix for collapsed lines holds on skills it was not
  written from.
- **It cannot show** how well any scanner reads a skill as it was published. A
  gain can come from the fix for a fault of this data set alone. No scanner is
  called ahead or behind on wild skills in general from it.
- The labels are the registry's automated verdict, and the set is unseen by
  content and not by campaign.
- **The half is unread, not unscored.** The baseline's and Cisco's answers on
  its malicious skills are public, by id.
- The new rules were developed from set 1 and from this set's half to read, the
  latter for its bundled files and its wording only, since its lines are lost.

### Order and once

1. The rules are frozen, and the head goes into the table above.
2. On a worker: the four files with their pinned digests and the sets for the
   seen skills are fetched, and `prepare` lays out the skills. Its counts go
   into this section.
3. `round`, in a container with no network and the skills read-only. The
   baseline programs run first. Their answers on the 82 must be those of the
   first look. If one differs, the head is not scanned: the cause is found and
   written here, and only then does the round go on, with the number of
   explained differences.
4. The judge's run on the same folder and head, before or after step 3.

Each column is scored **once**. No rule changes after the freeze because of
what comes out, and the result is published whatever it is. What may be
repeated is a run that stops for a reason outside the scanners, and a fault in
the scripts, and the report says so. After the scoring the half is seen data.

Samples are on the worker only, under the rules above, and are deleted when the
scoring ends. If the judge runs later than that, steps 1 and 2 make the same
folder again. What leaves the worker is ids, digests, labels, counts, rule ids,
answers and dollars.

With `W=hack/eval/wildskills`:

```sh
go build -o NEAR ./$W/near
python3 -I $W/set2round.py prepare DATA REFS.tsv NEAR FIRST-SCORES.tsv WORK
# in a container with --network none:
python3 -I $W/set2round.py round WORK/set OUT --head HEAD-DIR --baseline BASELINE-DIR --cisco SKILL-SCANNER --first FIRST-SCORES.tsv --jobs 2
# the judge, with the scripts of its own branch: judgeset.py wild WORK/set CASES, its run, judgeset.py reduce set2 RUN VERDICTS.tsv
python3 -I $W/set2round.py tables OUT/scores.tsv --judge VERDICTS.tsv
```

`round` takes `--judge VERDICTS.tsv` too, when the judge ran first.
`FIRST-SCORES.tsv` is the `scores.tsv` of the first look.

## The round, scored 2026-12-30

Scored one time, with the programs built from the frozen head and from
`881b2107`. The baseline programs repeated every answer of the first look on
the 82 malicious skills. Of the 64 VirusTotal-positive skills the frozen head
catches 10 (15.6%), the baseline 10 and Cisco's skill-scanner 6 in both modes;
of the 82, 12, 11 and 6. Of the 500 safe skills the head flags 12 (2.4%), the
baseline 24 and Cisco 13 and 14. **Column 2 passes**, each condition: 10
against 6, 10 against 10, and 12 against 24. The head catches 2 skills that the
baseline missed and misses 2 that it caught. No rule changed and no run was
repeated. No skill was read.
[Report](../../../bench/reports/2026-12-30-wild-skills-set-2-test-half.md).

**Column 3, the model judge, is not scored yet.** The staged skills stay on the
worker for it, and are deleted when it has run; that is a departure from
"deleted when the scoring ends", and the report names it with the others. The
counts were committed before the line that names the head, the other way round
than "Order and once" lists them; both are earlier than the scan.

**The half to test is seen data from now on.**
