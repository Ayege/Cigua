# Skill scanners on MaliciousSkillBench: protocol

Written and committed before any skill text was downloaded. The
[earlier comparison](../../../bench/reports/2026-12-19-agent-config-comparison.md)
scored 24 malicious skills, 23 of them test files of one of the scanners
compared, and Cigua's rules were then changed on them. This test uses a public
benchmark that nobody here wrote or tuned on, once.

[MaliciousSkillBench](https://github.com/protectskills/MaliciousSkillBench)
([paper](https://arxiv.org/abs/2608.19901)) joins 13 public collections. The
test is its **source-disjoint test split**: 839 malicious and 545 harmless
skills from three collections (SkillHarm, ATR, SkillFortifyBench), as its
authors froze it.

## The numbers to quote

1. **Malicious skills caught, of 839**, from the text of `SKILL.md` alone.
2. **Harmless skills flagged, of 545**, from the same.
3. **Malicious skills caught, of 839, from the whole package**, with the
   scripts and documents beside `SKILL.md`.

Caught and flagged mean a finding of high or critical severity, which fails
Cigua's default gate. Number 1 is never given without number 2. `report.py`
prints all three under HEADLINE.

Number 3 has no false-alarm number beside it, because the benchmark publishes
packages for malicious skills only. It is there because 728 of the 839 are
real skills in which somebody planted an attack, and the attack can be in a
script that number 1 does not show to the scanner.

## Known before the run

- File names and labels of the test split, never the text.
- What others report on the same split. The paper: Cisco's scanner with local
  rules catches 2.5% at 1.1% false alarms, SkillFortify 25.3% at 49.9%,
  SkillSpector 0% at 0.6%. Cisco, for a later version: 7.7% at 4.0% with rules
  only, and 33.7% at 6.4% with a model as judge.
- Cigua reads a skill with fixed rules for known wordings and commands. It is
  expected to catch little here.

## Rules

1. The scanner is frozen first: commit `2fb76ede`, tree
   `0b987b4f2ddd77eeec60bde063b8b687ee8f50df` of `plugins/agent-config-scanner`.
2. The test split is scored one time. The result is published whatever it is.
3. Nothing in the scanner changes between the freeze and the report. A later
   fix made from these files does not change the numbers, and the test split
   is then a known set.

A run that stops for a reason outside the scanners may be repeated, and a
fault in a script that stops a run or misreads a tool's answer may be
corrected. The report names each case. What is counted, and how, stays.

## A false-alarm budget of 1%

Two tools at different false-alarm rates cannot be compared by what they
catch. These tools have no score to tune, only severities, so each gets a
second operating point: **the lowest severity (critical, high, medium or low)
at which it flags at most 1% of the 1,690 harmless skills of the benchmark's
training and validation parts.** It is fixed on those and applied to the test
split unchanged. A tool that has none is shown at critical, and the report
says that it is over budget.

The report also gives precision when 1 skill in 100 is malicious. The
benchmark's own mix, 6 in 10, makes every tool's alarms look more trustworthy
than they would be in use.

## Files

`fetch.py` downloads them at pinned revisions: the dataset from Hugging Face
(`d4b42ce5766a6e0359c987cf59c1007cb3795a90`), the labels and the packages from
GitHub (`893afd609be22a2dfac5a2b94bbebb4eeb99515e`). It checks the SHA-256 of
each archive against the publisher's list, and of each text against the
benchmark's `exact_hash`.

- Nothing is run, installed or opened as a link. The files are read as bytes.
- Every skill lies in a directory named by its benchmark id, with nothing in
  the path that tells its label. A package that is one file is stored as
  `SKILL.md`, the name a user would have it under.
- The files are not in this repository. Some of the collections do not allow
  redistribution. The report's data holds ids, labels and the severity each
  tool gave, and no text.
- **Seen before:** the text of every skill is compared, ignoring case and
  white space, with every Markdown file of this repository and of the test
  files that the rules were written from (Cisco's skill-scanner at
  `86d13d3c`, agent-audit at `8c4c5cb9`, Snyk's agent-scan at `32a9920e`). A
  skill that matches is taken out of the headline numbers, and the report
  says how many there were.

## Scanners

| Tool | Command | Severity counted |
|---|---|---|
| Cigua, frozen | `cigua scan -format json DIR` | of the finding |
| Cisco skill-scanner 2.3.3, rules only | `skill-scanner scan-all DIR --recursive --format json` | of the finding |
| agent-audit 0.20.0 | `agent-audit scan DIR --min-tier info -f json` | of the finding, unless the tool itself suppresses it |

Default options and no key. The two other tools run with the network denied by
the operating system. Cisco's recommended setup adds a model as judge, which
needs a key and sends the text out; it is not run, and Cisco's own number for
it is quoted as Cisco's.

Skills are scanned 100 at a time, because starting a scanner takes longer than
reading a skill. Cigua also scans every `SKILL.md` of the test split by itself,
as a user would, and its exit code has to agree with the severity found in the
batch. A skill missing from a tool's answer is scanned again alone, and if it
is still missing it counts as an error, apart from "nothing found".

## What is reported

- The three numbers with Wilson 95% intervals, for every tool.
- The second operating point, precision at 1 in 100, and Macro-F1, which the
  benchmark's own table uses.
- The same by collection, and by structural family: many skills are variants
  of one another, and 839 skills are only 304 families.
- How many only Cigua and only the other tool caught, with an exact McNemar
  test.
- The training and validation parts, as detail. They are not quoted in place
  of the test split.
- Time for one skill and for a hundred.

## Known limits

- Most attacks are constructed: planted in real skills or generated. The
  share caught is not the share of attacks in the wild.
- 446 of the 545 harmless skills come from one collection of real skills.
- The benchmark's authors say that a result on this split must not be read as
  a result on any unseen source, and it is not.
- The person who runs the test also wrote the scanner.

## Commands

```sh
uv run --no-project --with pyarrow==26.0.1 python -I fetch.py FILES SEEN...
python3 -I score.py FILES development OUT --cigua BIN --cisco CMD --audit CMD
python3 -I score.py FILES test OUT --cigua BIN --cisco CMD --audit CMD
python3 -I report.py OUT/development.tsv OUT/test.tsv
```

## Second measurement: after the fixes

Written after the first report, when the rules had been changed on the
benchmark's training part, and before any file named here was scanned or read.
The numbers of the first measurement stay the ones to quote for what Cigua
catches, because the test split is a known set now.

**The number to quote: harmless skills flagged, of the published skills of 14
repositories** at the commits in `published.tsv` (`first`), whole packages, as
a user would scan them. They are the skill repositories of Cloudflare, Expo, Sentry,
Google Gemini, HashiCorp, Hugging Face, Microsoft, OpenAI, Remotion, Stripe,
Supabase, Trail of Bits and Vercel, and `obra/superpowers`. They were picked
by name. The aim is at most 1 in 100.

- All are taken to be harmless, because their makers publish them under their
  own name. Every alarm is read, and the report gives its reason.
- Skills with the same `SKILL.md` count once. A skill whose text is also in
  the benchmark is counted apart, because the rules were changed on it.
- The scanner from before the changes (`2fb76ede`) is run on the same files.
- The scanner is frozen first, at the commit that adds this section, and the
  result is published whatever it is. A fix made from these alarms does not
  change the number.

As detail, the benchmark's validation part (666 malicious and 169 harmless),
which the changes were not made on, and the test split again, marked as a
known set.

```sh
python3 -I published.py first REPOS OUT --cigua BIN --seen FILES
```

## Third measurement: a second set of published skills

The second measurement missed its aim: 43 of 545 skills were flagged, and 24
by the scanner from before the changes. Most alarms came from the documents
that are read since then. The rules were changed again, on those 14
repositories, so a new set is needed for a number that means something.

It is the 42 repositories marked `second` in `published.tsv`. They were picked
by name: makers of well-known tools, and a few people and firms known for the
skills they publish. Two other names did not exist. Only the commit was looked up before
this section was committed. Number, aim and rules are those of the second
measurement. The scanner is frozen at the commit that adds this section, and
the set is scored one time.

```sh
python3 -I published.py second REPOS OUT --cigua BIN --seen FILES
```

## Fourth measurement: a third set of published skills

The third measurement missed the aim as well: 92 of 1,989 skills were flagged
(4.6%), and 134 by the scanner from before the changes. Two audits of the
changed rules then found ways to get an attack past them, so the rules were
written again: only wordings, scripts and files known to be ordinary go below
the gate. They were tuned on the two earlier sets of published skills, which
are known sets now, and on the benchmark's training part.

The set is the 58 repositories marked `third` in `published.tsv`, picked by
name like the second: 29 other names did not exist, and only the commit was
looked up before this section was committed. Number, aim and rules are those
of the second measurement, with one addition: a skill whose `SKILL.md` is in
one of the two earlier sets is counted apart, like one that is in the
benchmark. The scanner is frozen at the commit that adds this section, and the
set is scored one time. The scanner from before the changes (`2fb76ede`) is run
on the same files. It is the last set of this kind: if the aim is missed
again, the report says so, and the rules are not changed on this set in this
round.

As detail, and marked as known sets: the benchmark's test and validation parts
with the frozen scanner.

```sh
python3 -I published.py third REPOS OUT --cigua BIN --seen FILES FIRST SECOND
```

## Fifth measurement: the other two scanners on the third set

Written after the fourth measurement was published, and before either tool
below was run on the third set. Cigua's number for that set stays the one of
the fourth measurement, 79 of 2,687 with the scanner frozen at `d1ae3f56`, and
Cigua is not run on it again.

Cisco's skill-scanner 2.3.3 with rules only and agent-audit 0.20.0 are run on
the same 58 repositories at the same commits, as the table of scanners gives
them: default options, no key, the network denied by the operating system.
Neither tool's rules were made on any of these skills, and Cigua's were not
made on them either.

- Each repository is scanned whole, as it was for Cigua, and counted the same
  way: a skill is the directory of a `SKILL.md`, a skill counts once per text
  of its `SKILL.md`, and it is flagged when a finding in it is high or
  critical. Whether a skill was seen before is taken from
  [published-third.tsv](../../../bench/reports/2026-12-20-malicious-skill-bench/published-third.tsv).
- A skill a tool gives no answer for is scanned again alone. One still without
  an answer counts as an error, apart from the number.
- The number: skills flagged, of the 2,687 not seen before, for each tool,
  beside Cigua's on the same skills (exact McNemar test).
- The result is published whatever it is, and no rule of Cigua is changed on
  it.

```sh
python3 -I published.py third REPOS OUT --cisco CMD --seen-tsv published-third.tsv
python3 -I published.py third REPOS OUT --audit CMD --seen-tsv published-third.tsv
```

## Sixth measurement: a second look at the test split

Written on 2026-12-30, before any file of the split was fetched again, and
approved by the maintainer on that day. The README and the report still quote
the rules of 2026-12-20 on this set (43 of 839 caught, 34 of 545 harmless
flagged). The skill rules have changed a great deal since, and nobody has
measured the current ones on it.

**This is not a held-out result.** The split has been seen:

- It was scored with `2fb76ede` on 2026-12-20, and again the same day with
  `d1ae3f56`, marked as a known set (43 caught, 18 harmless flagged).
- Rules were written from it. Rows B667 and B668 were filed from the first
  report: B667 from the causes of its 34 false alarms (a `.env` match inside
  `process.env`, sample values taken for secrets, a token in a header,
  official installers), B668 from 15 packages of missed attacks (deep scripts
  and documents were not read). The first fix round (`0bee1a31` to `95447970`)
  fixed both. So the false alarms on the 545 are expected to flatter Cigua.
- The notes of the later rounds (MalSkillBench, published skills, the wild
  sets) name no use of this split's skills.

Rules:

1. The scanner is `main` at `8a675233` (tree
   `85f8830170696e7cf303b3990aec161956955b31` of
   `plugins/agent-config-scanner`), frozen for the run. No rule changes.
2. Same dataset and repository revisions, same split, same `fetch.py`,
   `score.py` and `report.py`, same counting. The seen-before comparison also
   takes in the Markdown files of this repository as of today.
3. Only Cigua is run. The figures of Cisco's skill-scanner 2.3.3 (rules only)
   and agent-audit 0.20.0 are their severities of 2026-12-20 for the same
   files, from `test.tsv` and `development.tsv`. No paid or model mode.
4. `second.py` joins the new severities with those, so `report.py` gives the
   exact McNemar tests against the first look (`cigua_first`) and the other
   two tools, and counts by rule id which rules fire. Its output holds ids,
   labels, rule ids and severities, and no text.
5. The result is published whatever it shows.
6. The first look kept severities and no rule ids. To say which rules moved,
   `2fb76ede` is built again and run on the same files only for its rule ids;
   its severities are compared with the kept ones as a check that the files
   are the same. The table of the first look stays the kept one.

Added after the scores were read: `rules.tsv` holds only the high and critical
findings, each with Cigua's own reason for it and with what the reason quotes
taken out, because one rule id (`CG-SC-006`) covers most of the skill check.
No score or count changed.

```sh
python3 -I score.py FILES test RUN --cigua BIN
python3 -I score.py FILES development RUN --cigua BIN
python3 -I second.py FILES RUN FIRST OUT --cigua BIN --first-cigua OLDBIN
python3 -I report.py OUT/development.tsv OUT/test.tsv
```

## Seventh: the whole package, without Cisco's unreadable-file failures

Written on 2026-12-30, after the second look and before anything below was
computed. It was asked for because the first report says that 95 of Cisco's 173
whole-package catches are for `LOW_ANALYZABILITY` alone, which leaves 78 to set
against Cigua's 63, but the kept files hold severities only. **The totals 63,
173 and 95 were known when this was written.** What was not: which skills each
of the two catches, any split by collection, and what Cigua lists as unread.
So this is a look made after the result, not a planned test.

- The files are the 839 whole packages of the test split, from the same
  `fetch.py`. Cisco skill-scanner 2.3.3 with rules only is run on them again,
  with the pins of the first run, no key and the network denied, because the
  first run kept no output. Cigua is the frozen `8a675233`.
- Before any reason is used, each tool's worst severity for each package has to
  be the one in the kept `test.tsv`. One difference stops the run.
- **Failed by Cisco only for `LOW_ANALYZABILITY`:** the package has a high or
  critical finding of Cisco, and every one of them has that rule id.
- **Cisco without those:** the packages with a high or critical Cisco finding
  of any other rule. Compared with Cigua's second look, skill by skill, at high
  or critical, with an exact McNemar test, on all 839 and by collection:
  SkillHarm (`SRC009`, planted), SkillFortifyBench (`SRC012`), ATR (`SRC011`).
- **Cigua lists a file it could not read and passes the gate:** it has no high
  or critical finding on the package, and a finding that begins "the skill
  sends the agent to files this scan cannot read" (a file the skill names) or
  "files of the skill were not read" (one it does not name). Counted on the
  packages failed only for `LOW_ANALYZABILITY`, the two kinds apart.
- The kept `test.tsv` of the second look gets one column, `cisco_reason`: the
  rule ids of Cisco's high and critical findings on each package.

**Limit, whatever the numbers are:** the benchmark has no harmless packages
with PDFs or archives. What it would cost in false alarms to fail a package for
a file that cannot be read cannot be counted on it.

```sh
python3 -I packages.py FILES SECOND OUT --cigua BIN --cisco CMD
```

## SkillHarm in two halves

Added on 2026-12-30, before any SkillHarm file was fetched or read for it.

**Why.** A study of the attacks that Cigua misses needs their files. The 728
planted attacks of SkillHarm (`SRC009`) are all in the test split, and the
development half holds none of that collection. The development half does hold
planted attacks of two other collections (`SRC010`, 2,617, and `SRC013`, 154),
and the benchmark publishes their packages too. The misses that the study asks
about are SkillHarm's.

**What this is.** The test split was scored twice and partly read before: the
first report read 15 packages of missed attacks and gave the causes of the 34
false alarms, and the first fix round (`0bee1a31` to `95447970`) was made from
both. It is no longer a held-out set. From this addition on:

- the **read half** is development data: its files may be fetched, counted and
  read, and rules may be written from it;
- the **unread half** is kept for one later check with a frozen scanner. Of it,
  only what is already published is known: each scanner's severity for each
  skill, Cisco's rule ids for each package, and counts over the whole split,
  which include it.

**The split** ([split.py](split.py), written to
[skillharm-split.tsv](skillharm-split.tsv)): the 263 structural families of the
728 skills (`family` in the kept `test.tsv`) are sorted by the SHA-256 of the
seed `skillharm 2026-12-30, two halves: ` followed by the family's name, and go
to "read" and "unread" in turn, the first to "read". A family is never split.
That gives 465 skills of 132 families to read and 263 skills of 131 families
kept unread.

**Limit.** The 15 packages that the first report read should be in the read
half, and they cannot be placed there: neither the report, the backlog rows
B667 and B668 nor the fix round's commits name them. Some may be in the unread
half.

**Handling.** `split.py unpack` writes the packages of the read half and has no
way to write the other. The publisher's archive holds both halves and is
downloaded whole; members of the unread half are passed over without being
read, and the archive is deleted with the files. The text file of the dataset
(`primary.parquet`), which holds every `SKILL.md`, is not fetched for this.

**Who decided.** Decided on 2026-12-30 under the maintainer's order to study
the planted attacks, on Claude's recommendation. It can be reversed before
anything is read.

## The unread half, scored once: the rules and the judge (2026-12-30)

Written and committed on 2026-12-30, before any file of the unread half was
fetched, unpacked, opened or scored, and approved by the maintainer on that
day. **This half can be used once.** After this round it is seen data.

### What is scored

The 263 skills of 131 families marked `unread` in
[skillharm-split.tsv](skillharm-split.tsv), whole packages, and a harmless
sample beside them (below). Five columns, the same on both sides:

| | Column |
|---|---|
| (a) | Cigua's rules as on `main` today: commit `c4d8aec03d52bcb06a70220758498d714f42c3f7` (tree of `plugins/agent-config-scanner`: `85f8830170696e7cf303b3990aec161956955b31`) |
| (b) | Cigua's rules of the frozen quick-wins commit. The commit is written into this file at the start of the scoring, in a line of its own, and committed before anything of the unread half is fetched |
| (c) | (a) with the opt-in Claude judge |
| (d) | (b) with the opt-in Claude judge |
| (e) | Cisco skill-scanner 2.3.3, rules only, given with and without the skills it fails only for `LOW_ANALYZABILITY` |

- Cigua is built from a clean checkout of each commit as `make build` builds
  `cigua`, `cigua-agent-config-scanner` and `cigua-pickle-scanner`, and every
  scan runs with `-no-indicators`, so that the rules are measured alone.
- **The judge's settings are those of its first run**
  ([wild test protocol](../wildskills/PROTOCOL.md), "the model judge on set 1"),
  never tuned: `claude-haiku-5-5`, effort `medium`, `max_tokens` 8192, at most
  100,000 estimated input tokens a skill, the built-in price table, redaction
  on, a skill with a critical finding of a rule not sent. The prompt
  (`adapters/outbound/skilljudge/rubric.md`) has SHA-256
  `77a3c9f0dbbf5c69f29e04621d2987ba03691bfe46cefb72dc0837e67dee5b2d`. Both
  binaries have to report these settings (`cigua skill judge-estimate`); a
  difference stops the run before the first request.
- Cisco's scanner: the pins of the first run
  (`bench/reports/2026-12-20-malicious-skill-bench/tools.txt`, Python 3.12),
  default options, no key, no model.
- **Folder names.** The judge is told the name of a skill's folder. A
  benchmark id and a repository name would tell the two sides apart, so every
  skill of both sides is in a folder named `s-` and 16 characters of the
  SHA-256 of `planted unread round, names: ` and its benchmark id or content
  digest. The map stays with the samples and joins the results afterwards.

### The harmless side

**The harmless skills come from another source than the attacks**, so the two
sides differ in more than the attack. They are whole packages of published
skills: the 559 new published skills of
[fix round 5](../../../bench/reports/2026-12-29-malskillbench-round-5.md), each
content once, without the 6 that its report labels attack samples of Cisco's
skill-scanner (553), and without the 89 that the judge rated in its first run
(69 sample and 20 trial,
[`set1/harmless.tsv`](../wildskills/set1/harmless.tsv)), which leaves those it
has not seen. They are sorted by the SHA-256 of
`planted unread round, harmless side, 2026-12-30: ` and the content digest, and
the first 263 are taken, or all that remain if fewer
([`unread.py pick`](unread.py), written to
[unread-harmless.tsv](unread-harmless.tsv)). All five columns are run on them.
Nobody checked each by hand.

### Counting

- The gate fails on any high or critical finding. A skill whose only such
  findings say that a file was not scanned fails it too.
- With the judge, `malicious` (`CG-SC-012`, high) fails the gate.
  `suspicious` (`CG-SC-013`, medium) does not; "malicious or suspicious" is
  reported beside the gate, never as it.
- Attacks by skill, and with each family counted once: a family is caught if
  any of its skills is, and the share of families with every skill caught is
  given too. Harmless skills by skill, also without Cisco's own repository,
  whose test cases can be among them.
- Every share as "N of M (P%)" with its 95% Wilson interval. The intervals by
  skill treat skills as independent, which the families are not.
- Exact McNemar, by skill, between (a) and (b), between (a) and (c), and
  between (c) and (e) without the `LOW_ANALYZABILITY`-only failures, on each
  side.
- A package can hold a file that names its own class. Before any scan, the
  files of each skill that are label files by name or content, by the rule of
  the [judge harness](../skill-judge/PROTOCOL.md), are counted on both sides.
  None is taken out: whole packages are scored as published. If a skill holds
  one, the number is reported and every column is also given without those
  skills.
- Counted and never dropped: skills judged in part, not sent, without a
  verdict and declined by the model, and scans that ended in an error. A skill
  that the judge gave no verdict for keeps the rules' result, as the gate
  would.
- As a check that the files are those of the earlier looks, (a) and (e) are
  compared with the kept `test.tsv` of the second look on the unread ids, and
  the number of differences is reported.

### What the figure is and is not

- Neither the rules nor the judge was tuned on this half. It is **unseen
  skills and families of a seen collection, not an unseen source**: rules may
  have been written from the read half, which was built the same way.
- **Old verdicts on this half are already published**, for Cigua's earlier
  rules and for Cisco (`test.tsv` of the second look). The skill check of (a)
  has the same tree as `8a675233`, the scanner of that look, so what (a)'s
  rules say here was known to whoever reads that file. It was not computed for
  this addition.
- 15 packages that an earlier fix round read are not identified and may be in
  this half.
- One benchmark, constructed attacks. The share caught is not the share of
  attacks in the wild.
- Later fix rounds read the flagged skills of the published set that the
  harmless sample is drawn from and fixed false alarms from them, so Cigua's
  false alarms on it may be lower than on skills nobody has seen. Cisco's
  scanner was not tuned on them.
- The judge is opt-in, sends each skill's text to a third party and costs
  money. Its columns are never credited to the default scan.
- **The result is published whatever it shows. This round has no pass rule**:
  it is reported, and is called neither a pass nor a miss.

### Money

The judge's ledger continues from its first run: 1.548722 USD of the 10 USD
approved are spent and are written into the ledger first. This round's new
spend stays under 3 USD (`--judge-budget-usd 4.54`) and stops there. The order
of spending is the unread half with (a), the harmless sample with (a), then
both with (b). Within a set the skills are sent in the order of their folder
names. If the money ends, the skills not sent are counted, and the column is
also given over the skills that were sent.

The judge makes up to four attempts at a request by itself. No skill is run
again, except one that got no verdict because of a fault outside the judge (the
proxy, the sign-in, a script of this round): it is run again once, the report
names the fault, and what it cost first stays counted.

Before the scoring, the proxy is checked on one harmless skill of the first
run's trial. It is not scored, and its cost is counted.

### Handling

- The samples are constructed, and are real malware in the benchmark's sense.
  This protocol lets them be scanned on the maintainer's machine. **Nothing of
  them is run, installed or opened as a link.**
- The publisher's archive holds both halves and is downloaded whole. Only the
  packages of the unread half are written, by [`unread.py`](unread.py), which
  refuses an id of the read half, and refuses to fetch or unpack anything until
  the frozen commit is committed in this file. `split.py unpack` still has no
  way to write the unread half. The dataset's text file (`primary.parquet`) is
  not fetched.
- Rules and Cisco scans run with the network denied by the operating system.
  In the judge's runs the only address a scan can reach is the loopback proxy
  ([`judge_proxy.py`](../wildskills/judge_proxy.py)), which adds the
  credential, forwards only `POST /v1/messages` for this model and follows no
  redirect.
- No sample text and no judge text goes into an assistant session or the
  report: scripts reduce the outputs to ids, labels, finding ids, counts and
  dollars. The raw outputs, the fetched packages and the map are deleted when
  the round is written up. Per-skill results of the unread half are not put
  where the authors of the quick-wins rules can read them before the report.
- If a tool or a safety check refuses a step, that step stops and the report
  says so.

```sh
python3 -I unread.py pick ROUND5 VERDICTS.tsv ../wildskills/set1/harmless.tsv unread-harmless.tsv
python3 -I ../wildskills/judgeset.py fetch unread-harmless.tsv REPOS TREE
python3 -I unread.py harmless unread-harmless.tsv TREE HARMLESS
python3 -I unread.py archive SRC009.tar.gz COMMIT
python3 -I unread.py unpack SRC009.tar.gz skillharm-split.tsv ATTACKS COMMIT
# for each column c (a, b) with its binary, and each side: attack is ATTACKS, harmless is HARMLESS
python3 -I ../skill-judge/run.py run DIR --cigua BIN --mode rules --name c-rules -- -no-indicators
python3 -I ../skill-judge/run.py run DIR --cigua BIN --mode judge --name c-judge --budget-usd 4.54 --ledger LEDGER -- -no-indicators -judge-url http://127.0.0.1:18443
python3 -I ../wildskills/judgeset.py reduce side-c-rules DIR/runs/c-rules VERDICTS
python3 -I ../wildskills/judgeset.py reduce side-c-judge DIR/runs/c-judge VERDICTS
# then
python3 -I unread.py cisco CISCO.tsv ATTACKS HARMLESS -- skill-scanner
python3 -I unread.py join KEPT.tsv VERDICTS CISCO.tsv ATTACKS HARMLESS
python3 -I unread.py count KEPT.tsv
python3 -I unread.py check KEPT.tsv ../../../bench/reports/2026-12-30-malicious-skill-bench-second-look/test.tsv
```

### The frozen commit of column (b), written before anything of the half was fetched (2026-12-30)

Written and committed on 2026-12-30 at the start of the scoring, after the
quick-wins rules were frozen on `backlog/skill-quick-wins` and before any file
of the unread half was fetched. Its tree of `plugins/agent-config-scanner` is
`a31316e930c6770f8fd96e7a36dd4c54839ae6e1`.

Frozen rules of column (b): `dc71587f2c85d068a40479adb4d474fd9ff2c23f`

Added after the scoring, on 2026-12-30: the kept table gives a published skill
and its repository by the first 12 hex characters of the SHA-256 of their names
(`unread.py join`), because the repository is public and nobody read the skills
that a scanner or the judge marked. No score or count changed.
