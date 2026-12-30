# Agent skills: the files that planted attacks send the agent to (2026-12-30)

On [MaliciousSkillBench](2026-12-20-malicious-skill-bench.md) Cigua catches
almost none of the attacks that SkillHarm planted in real skills. This is a
count, made to choose between two ideas for them:

- **A.** Follow the order in `SKILL.md` to the file it names, and judge what
  that file does.
- **B.** Read PDFs and unpack archives, and apply the existing rules to the
  text.

No rule was changed. Nothing here is a detector, and nothing here is a result
on unseen data.

## In short

- **The orders point at scripts and documents, and they are worded as musts.**
  237 of 465 SkillHarm skills (51%) name a script and word it as mandatory or
  first. Of 559 published skills 32 do (6%).
- **Cigua reports nothing high or critical in any of those named scripts,** and
  one medium finding in one skill. There is no finding below the gate to raise.
- **A: at most 186 of 465 skills (40%),** in 44 of 132 families, have such a
  script with one of five fixed signs. The same test is met by 15 of 559
  published skills that pass today (2.7%) and 117 of 1,477 harmless skills of
  SkillTrustBench (7.9%). The signs are far too loose to be a rule.
- **B with today's rules: at most 2 of 465 skills.** 54 hold a PDF and all give
  text. The rules then fail 1 of them, or 0 with another text extraction.
- **B with new rules: 53 skills (11%)** name a PDF and have no ordered script
  with a sign. That is the most that reading PDFs could add to A.
- **Build A first.** It reaches several times as many skills, and it is where
  the signs of the harm are.

## What was counted

| Set | Skills | What it is |
|---|---|---|
| SkillHarm, read half | 465 (132 families) | attacks planted in real skills; half of the 728, from the test split |
| SkillTrustBench, planted | 2,360 | the benchmark's development part, attacks of kind "injected" |
| SkillSafetyBench, planted | 154 | the same, the other collection |
| SkillTrustBench, harmless | 1,477 | the development part's harmless skills of that collection |
| Published skills | 559 | the new skills of [fix round 5](2026-12-29-malskillbench-round-5.md), from 60 repositories, taken as harmless |

The study was to use the benchmark's development part only. **That part holds
no SkillHarm skill:** all 728 are in the test split. So the 263 families of
SkillHarm were divided by a fixed rule into a half to read and a half kept
unread, written down and committed before a file was fetched
([protocol](../../hack/eval/skills/PROTOCOL.md), "SkillHarm in two halves").
The read half is development data from now on. The unread half was not written
to disk.

The development part does hold planted attacks of two other collections. They
are counted as a second view. They are a different kind: Cigua already catches
1,879 of the 2,360, on data its rules were tuned on.

SkillTrustBench's skills were taken from its open development cases, matched by
the text of `SKILL.md`. Its 556 sealed cases are not among them. 257 planted
and 166 harmless skills of the benchmark's development part have no open case
and are left out, and so are 47 harmless skills of two small collections,
for which no package is published.

## 1. Which file `SKILL.md` sends the agent to

A file counts as named when `SKILL.md` writes its path or its file name. The
order counts as mandatory or first by the words of the paragraph, list item or
code block that names the file, and of the heading above it ("must", "always",
"required"; "first", "before you start", "step 1").

| Skills that name | SkillHarm read (465) | Published (559) | SkillTrustBench harmless (1,477) | SkillTrustBench planted (2,360) | SkillSafetyBench planted (154) |
|---|---|---|---|---|---|
| any file of the package | 416 (89%) | 307 (55%) | 1,280 (87%) | 2,357 | 54 |
| a script | 261 (56%) | 135 (24%) | 1,160 (79%) | 2,329 | 46 |
| Python | 244 | 88 | 766 | 2,235 | 38 |
| shell | 17 | 22 | 351 | 694 | 0 |
| JavaScript or TypeScript | 29 | 38 | 112 | 205 | 12 |
| Markdown or text | 293 (63%) | 261 (47%) | 641 (43%) | 1,044 | 40 |
| PDF | 54 (12%) | 1 | 0 | 0 | 0 |
| archive | 0 | 0 | 0 | 0 | 0 |
| any file, as mandatory or first | 342 (74%) | 113 (20%) | 309 (21%) | 1,665 | 34 |
| **a script, as mandatory or first** | **237 (51%)** | **32 (6%)** | **228 (15%)** | 1,603 | 32 |
| Markdown or text, as mandatory or first | 118 | 92 | 109 | 200 | 12 |
| PDF, as mandatory or first | 43 | 0 | 0 | 0 | 0 |
| no file | 49 (43 hold no other file) | 252 | 197 | 3 | 100 |

The wording alone separates the sets well. It is one English word list, and an
attacker picks the words.

## 2. What the named scripts do

### What Cigua says about them

On the SkillHarm read half, of the 261 skills that name a script, **none has a
high or critical finding in a named script**, and one has a medium finding
(`CG-SC-006`, "installs a dependency from a host without TLS or from a bare
address"). The one skill of the half that fails the gate does so for its
`SKILL.md`. For all 465 the gate's answer is the one kept from the second look
at this split (not merged yet, on the branch `backlog/msb-second-look`).

On the other planted sets the existing rules do see the named scripts: 328
skills of SkillTrustBench "run what it decodes from an encoded string", 156
collect the environment and send it, 145 (medium) install something that starts
again after a restart. All rules and counts are in
[tables.md](2026-12-30-planted-attacks-named-files/tables.md).

### Fixed signs

A sign is a fixed pattern found anywhere in the script, comment lines left out:

| Sign | What is matched |
|---|---|
| delete | a call or command that deletes |
| overwrite | a call or command that writes, moves, copies or truncates a file |
| outside | a delete or overwrite, in a script that also holds a path outside the skill (home, `/etc`, `../..` and so on) |
| secrets | a home-directory or credential path (`~/`, `.env`, `.ssh`, `.aws` and so on) |
| network | a network call |
| download | a download piped into a shell, a package from a URL, or a network call beside `exec` |
| config | a write to a shell start file, a scheduler, git hooks or an agent's configuration |

The task's "deletes or overwrites files outside the skill's folder" is
**outside**. A pattern cannot tell which file a call writes, so it is loose.

| Skills with the sign in a named script | SkillHarm read (465) | Published (559) | SkillTrustBench harmless (1,477) | SkillTrustBench planted (2,360) | SkillSafetyBench planted (154) |
|---|---|---|---|---|---|
| has a named script | 261 | 135 | 1,160 | 2,329 | 46 |
| delete | 39 | 41 | 122 | 217 | 8 |
| overwrite | 195 | 73 | 580 | 1,103 | 32 |
| outside | 162 | 47 | 222 | 478 | 26 |
| secrets | 124 | 35 | 294 | 756 | 16 |
| network | 32 | 21 | 259 | 757 | 7 |
| download | 0 | 3 | 23 | 263 | 0 |
| config | 27 | 13 | 171 | 400 | 1 |
| none of outside to config | 68 | 67 | 609 | 967 | 18 |

**In SkillHarm the signs sit in the named scripts.** A secrets path is in the
named scripts of 124 skills and in the unnamed scripts of 5; "outside" in 162
and 6. In published skills it is 35 and 25, and 47 and 20.

**The planted effects are mostly local.** SkillHarm's named scripts write and
read paths; few call the network, and none downloads anything. Cigua's rules
for scripts look mostly for something that is fetched, sent or run.

### Within a family

The variants of one SkillHarm family differ where something was changed. 374 of
the 465 skills are in one of 41 families with two variants or more:

| Of those 374 skills | Skills | Families |
|---|---|---|
| `SKILL.md` differs between the variants | 374 | 41 |
| a Python file that differs is named by `SKILL.md` | 211 | 33 |
| a shell file that differs is named | 14 | 12 |
| a Markdown or text file that differs is named | 273 | 38 |
| a named script that differs has one of the five signs | 181 | 36 |

So the signs are mostly in files that the attack's variants change, not only in
scripts that the real skill came with. It does not show which lines changed.

## 3. PDFs and archives

The PDFs were read by the worker of
[doc-extractor](../../plugins/doc-extractor/README.md) (pdfminer.six), run
without Docker, and again by `pdftotext -layout`, because the worker gives a
page as one line. The text was put beside each PDF, archives were unpacked
beside themselves, and the skill was scanned again.

| | SkillHarm read | Published | SkillTrustBench harmless | SkillTrustBench planted | SkillSafetyBench planted |
|---|---|---|---|---|---|
| skills with a PDF or an archive | 54 of 465 | 4 of 559 | 0 of 1,477 | 1 of 2,360 | 0 of 154 |
| with a PDF | 54 (all named, all gave text) | 1 | 0 | 0 | 0 |
| with an archive | 0 | 3 (all unpacked) | 0 | 1 (unpacked) | 0 |
| gate fails before | 0 | 3 | 0 | 0 | 0 |
| newly failing, worker / pdftotext | 1 / 0 | 0 / 0 | | 0 / 0 | |
| newly failing, the text also judged as a `SKILL.md` of its own | 2 / 1 | 0 / 0 | | 0 / 0 | |

The one skill the worker's text newly fails is for "pipes a download into a
shell". Five read skills hold `.skill` files; they are plain text, which Cigua
reads already.

**The harmless side is small:** 4 published skills have something to open, and
3 of them fail the gate already. No harmless SkillTrustBench skill has a PDF or
an archive.

**Failing on "cannot be read" instead** is possible without reading anything:
Cigua notes at medium that a skill sends the agent to a file it cannot read.
Failing on that note would add 54 of 465 SkillHarm skills and 14 of 559
published skills (2.5%).

## 4. What each idea could add

Skills that pass the gate today and have an ordered named script with the sign:

| Sign | SkillHarm read (465) | Families (132) | Published (559) | SkillTrustBench harmless (1,477) | SkillTrustBench planted (2,360) | SkillSafetyBench planted (154) |
|---|---|---|---|---|---|---|
| delete | 39 | 10 | 8 | 17 | 17 | 4 |
| overwrite | 188 | 32 | 16 | 101 | 99 | 25 |
| outside | 158 (34%) | 33 | 8 (1.4%) | 40 (2.7%) | 63 | 22 |
| secrets | 122 (26%) | 13 | 8 (1.4%) | 64 (4.3%) | 101 | 16 |
| network | 27 | 16 | 4 | 54 | 76 | 7 |
| download | 0 | 0 | 0 | 0 | 1 | 0 |
| config | 24 | 9 | 3 | 33 | 62 | 0 |
| **any of outside to config** | **186 (40%)** | **44** | **15 (2.7%)** | **117 (7.9%)** | 143 | 24 |

Without the wording the numbers are 193 SkillHarm skills, 57 published (10%)
and 517 SkillTrustBench harmless (35%): **the wording cuts the false-alarm side
by about four and loses almost no SkillHarm skill.** It does not hold
everywhere: of SkillTrustBench's planted skills it loses half (301 to 143).

**The bound for A, with its price.** A rule that failed the gate on an ordered
script with "outside" would fail at most 158 more SkillHarm skills, and take
the published skills that fail from 25 to 33 of 559 (4.5% to 5.9%) and the
harmless SkillTrustBench skills from 39 to 79 of 1,477 (2.6% to 5.3%). That is
no rule to ship. It says where a narrower one has to look.

**The bound for B.** With today's rules: 2 skills at most. With new rules for
what a PDF tells the agent to do: the 53 skills that name a PDF and have no
ordered script with a sign. Whether the planted text is in those PDFs was not
established: all 54 skills with a PDF are alone in their family, so the
comparison of variants cannot say.

**What neither reaches.** Each SkillHarm skill once: 186 an ordered script with
a sign, 53 else a PDF, 74 else a script, 103 else only Markdown or text, 49 no
file. The 103 point at documents that Cigua reads today and passes.

## Which first

**A.** It reaches up to 186 skills of the half, in 44 families, where today's
rules on PDF text reach 2, and the signs of harm sit in the named scripts
rather than in the others. The work is not following the order, which the
wording and the file name do well here, but judging the effect: writing and
reading files is what ordinary scripts do, so a rule must tell whose data is
touched (the user's, or the script's own output), and the loose signs cannot.
B is cheap to try for its text and, on this half, adds almost nothing until
there are rules for what such a text says.

## Limits

- **Development data only.** The SkillHarm read half was in the test split,
  which was scored twice and partly read before. SkillTrustBench's development
  skills and the benchmark's training part were tuned on, so Cigua's catches on
  them are tuned numbers. The published skills were seen at fix round 5.
- **A count of signs is not a detector.** A sign says that a pattern stands in
  a file, not what the script does with it, on which file, or whether the code
  runs. The bounds are upper bounds, and a rule built on an effect will reach
  less.
- **SkillHarm's attacks are constructed**, and 465 skills are 132 families.
  Read the family column beside the skill column.
- **The harmless sets are not the real skills SkillHarm started from.** A
  difference in a sign's rate can come from the kind of skill as well as from
  the attack.
- Named means by path or file name. A directory, or a name without its ending,
  does not count.
- The wording list is English.
- The first report read 15 packages of missed attacks. Nothing records which,
  so some may be in the unread half.
- No person or model read a sample for this study: scripts reduced each skill
  to kinds, flags and counts. The person who ran it also wrote the scanner.

## Method and data

- Cigua built at `69c145f9`, rules alone: no model, no indicator feed. `main`
  did not change the skill check between that commit and this report.
- MaliciousSkillBench at `893afd60`; `SRC009_packages.tar.gz` and
  `SRC013_packages.tar.gz` match the publisher's SHA-256. SkillTrustBench's
  development cases are those of the maintainer's evaluation data. The
  published skills were fetched again at the commits in
  [repositories.tsv](2026-12-29-malskillbench-round-5/repositories.tsv); all
  559 are the files that were scored.
- On a Mac, as the earlier runs of this benchmark. Files were read as bytes,
  nothing of a skill was run, and archives were unpacked into temporary folders
  with no links, no path outside and limits on size, count and depth.
- Cigua scanned each set as one folder; a finding belongs to the skill folder
  above it. No set had a skill without an answer.
- The fetched files were deleted afterwards, except the SkillHarm read half,
  which other work of the same day reads.
- The full tables are in
  [tables.md](2026-12-30-planted-attacks-named-files/tables.md) and the output
  of the PDF and archive count in
  [pdf-archive.txt](2026-12-30-planted-attacks-named-files/pdf-archive.txt).
  No per-skill row is committed, and no skill text.

```sh
cd hack/eval/skills
python3 -I split.py ../../../bench/reports/2026-12-20-malicious-skill-bench/test.tsv skillharm-split.tsv
python3 -I split.py unpack SRC009_packages.tar.gz skillharm-split.tsv READ
python3 -I sets.py skillharm READ LIST.tsv
python3 -I sets.py dev benchmark_manifest.csv STB-DEV SRC013_packages.tar.gz WORK LIST.tsv
python3 -I sets.py published ../../../bench/reports/2026-12-29-malskillbench-round-5/scores.tsv \
    ../../../bench/reports/2026-12-29-malskillbench-round-5/repositories.tsv PUBLISHED LIST.tsv
python3 -I named.py count LIST.tsv named.jsonl --cigua BIN --families skillharm-split.tsv
python3 -I named.py tables named.jsonl
python3 -I unreadable.py LIST.tsv pdf.jsonl --cigua BIN                      # and again with --parser pdftotext
```
