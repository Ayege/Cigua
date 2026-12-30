# Wild skill test: malicious skills that no Cigua rule was written from

**Approved by the maintainer on 2026-12-29, before any skill was fetched.**
The sources had been read as index pages, file listings and small manifests
only; no sample had been downloaded.

## Purpose

A catch rate for Cigua's skill check on malicious skills from the wild that
no Cigua rule was written from and, from the second set on, on skills first
reported after the rules were frozen. The
[MalSkillBench test](../malskillbench/PROTOCOL.md) cannot give it any more:
its held-out half has been looked at three times, and its wild skills are a
few campaigns with many copies.

## Sources

Fixed here. A source added later starts a new numbered set.

1. Datadog's
   [malicious-software-packages-dataset](https://github.com/DataDog/malicious-software-packages-dataset),
   folder `samples/ai-skills/` (Apache-2.0; its manifest lists 204 entries,
   added in March 2026 and checked by a person), at commit
   `c8768edd47d395b07d04abf00476b2850aabe661` (the repository's head on
   2026-12-29; that folder last changed in `b4406201`, 2026-03-13).
2. Skills named in a public write-up of a security vendor or in a paper,
   where the write-up gives a name and a publisher or a content hash, and
   the files can be had from a public repository or archive at a commit.
   Each write-up is listed in `reports.tsv` (address, date, organisation)
   before its skills are fetched.
3. Sets that authors share on request, recorded as such. None is asked
   for in set 1.

Not sources: MalSkillBench, MaliciousSkillBench and what they take in;
SkillTrustBench; the test files of other scanners; the verdict of a lookup
service alone; content that a registry has blocked and asks not to be
copied.

## Sets

- **Set 1, "unseen":** any report date.
- **Set 2 and later, "after the freeze":** a skill counts only when its
  first public report is dated after the freeze commit of the rules being
  scored. The report date is the earliest one in any listed source.

## What counts as a confirmed malicious skill

All three:

1. a named organisation or paper calls this skill malicious, or Datadog's
   manifest lists it;
2. its files are obtained and their SHA-256 recorded;
3. one check by hand, written as one line for each skill in `labels.tsv`,
   names the harmful behaviour with the file and line, or names the outside
   payload that the skill tells its reader or the agent to run.

A skill that fails the third point is listed as not confirmed and is not
scored. The check is made without running Cigua on the skill.

## Left out, each with a count in the report

- proofs of concept, demonstrations and scanner test files;
- skills that are vulnerable and not malicious;
- a skill whose content digest, or whose `SKILL.md` text ignoring case and
  spacing, is in MalSkillBench, in an earlier set of this protocol or in a
  published set used for tuning;
- skills that cannot be fetched, and skills with no `SKILL.md`.

## One content, one campaign

A content digest (the recipe of `content()` in `../malskillbench/skills.py`)
counts once.

Two skills are of one campaign when they share any of these: a publisher
account; a host, address, paste or wallet that the campaign has to itself
(a shared platform such as a code host or a paste site links two skills
only by the full address or identifier, never by its host name alone); the
hash of a payload; or a `SKILL.md` or script text that differs only a
little, by a measure and a threshold fixed here before the set is gathered.
Campaigns are the connected groups, computed by a script, with each link
written to `campaigns.tsv`.

A campaign with one member in MalSkillBench's development half, or reported
before the freeze for set 2 and later, is seen as a whole and reported
apart. No campaign is split.

## The numbers to quote

Skills that fail the gate (a high or critical finding), with a Wilson 95%
interval:

- of all confirmed skills, each content once;
- by campaign: the share of a campaign's skills caught, averaged over the
  campaigns, so that one campaign of many copies counts once.

The other scanners of the MalSkillBench protocol are run on the same files,
with no model, no key and the network denied. Once an indicator feed exists
([ADR-0086](../../../docs/adr/0086-skill-indicator-feed.md)), the same
numbers are given with a feed frozen before the set's cut-off, and exact,
network and near-copy matches are shown apart from the rules.

## Once

Each set is scored one time, with a scanner frozen at a recorded commit.
After that it is seen data: rules and the feed may be written from it, and
the next round needs a new set.

## Storage

Samples are malware. They are fetched to and kept on the test lab only,
never on a developer's machine, in a folder of their own, and are never run:
the scanners read them as files, with the network denied. The repository
holds manifests, digests, labels and the addresses of reports.

## What the maintainer decided, 2026-12-29

1. Samples of live malware may be fetched and kept, on the test lab.
2. This protocol is approved as written.
3. No author is asked for a set in set 1. The 157 skills of
   [Liu et al.](https://arxiv.org/abs/2602.06547), from two marketplaces
   that MalSkillBench does not cover, stay a possible later set.
4. Nobody can say whether the reports of 2026-12-21 and 2026-12-22 on the
   skills.sh campaign were read while rules were written. That campaign is
   therefore not part of set 1 as unseen data; if it is scored, it is
   reported apart, with this doubt stated.

## Added 2026-12-29: how the indicator feed is kept apart

This section adds to the approved protocol and changes nothing above. It was
written when the mechanism of [ADR-0086](../../../docs/adr/0086-skill-indicator-feed.md)
was built, before any sample was fetched and before any record existed.

The feed may take Datadog's data set (Apache-2.0), which is also a source of
this test. A feed made from the test set finds the test set, and that would say
nothing. So:

1. **Rules only, first.** Each set is scored with `--no-indicators` and a cache
   that holds no feed. Those are the numbers to quote for the scanner. No
   source record (`hack/skill-feed/records`) is written from any source of this
   test before that score is recorded.
2. **The feed's effect is a second number**, never added to the first without
   saying so. For it a cut-off day is fixed before the feed is built. The feed
   is built with `skill-feed build -before DAY`, which takes only what a source
   had reported before that day. It is scored only on campaigns whose first
   report, in any source, is on or after it.
3. **Copies are grouped by campaign first**, as above, so a campaign is on one
   side of the cut-off as a whole: one that was first reported before the day is
   left out of the scored part, also where new copies of it came later. How many
   those are is reported, since finding them is what a feed is for, as a third
   number: later copies of campaigns the feed knows.
4. **By kind.** Whole-skill digests, file digests, near copies and addresses are
   counted apart, and what only the feed finds apart from what the rules find
   too.
5. **False alarms as well.** The same feed is run on the harmless sets, and
   every `CG-SC-016` there is a false alarm.
6. Records are made on the test lab, where the samples are, and hold digests and
   addresses only.

None of this has been run.

## Added 2026-12-29: the measure for campaigns, before set 1 was fetched

**Status:** accepted on the maintainer's delegation, 2026-12-29, on the
recommendation of a second session, while the first scan was running. Its
bullet on addresses is replaced, for Datadog's entries, by the section below.

"One content, one campaign" asks for a measure and a threshold fixed here
before the set is gathered, and the approved text names none. This section
fixes it, before any sample of set 1 was fetched. It reuses the near-copy
signature of [ADR-0086](../../../docs/adr/0086-skill-indicator-feed.md)
(`core/domain/indicator.go`).

- **Texts compared:** `SKILL.md` and script files (by extension, or a `#!`
  first line). Licence texts and other files are not compared.
- **A link** is two such files, of two skills, that are equal in the feed's
  normal form and have at least 32 bytes, or that are near copies: at least 58
  of 64 positions of the signature agree, which needs 40 different five-word
  runs in each.
- **Addresses, wallets and payload hashes** that link two skills are the ones
  the hand check records in `labels.tsv` as the campaign's own or as its
  payload, not every address in a file. On a shared platform only the full
  address counts.
- **Publisher** is the account the source names for the skill.
- **MalSkillBench's malicious skills** of both halves are matched for leaving
  copies out. Only those of its development half are members that make a
  campaign seen.
- **Network denied:** the lab gives no user namespaces, so every scanner runs
  in a container with no network and the samples mounted read-only.

## Added 2026-12-29: Datadog's label confirms a skill, before anything was scanned

This section changes the protocol. The maintainer decided it on 2026-12-29,
after the digests were computed and lines of 39 entries (all of one campaign
that is seen) had been viewed by hand, and before any scanner ran on any
sample.

**What changes.** For the Datadog source, a skill counts as a confirmed
malicious skill on the strength of Datadog's own label: its analysts placed it
in the malicious set of
[malicious-software-packages-dataset](https://github.com/DataDog/malicious-software-packages-dataset)
(`samples/ai-skills/malicious_intent/`, commit
`c8768edd47d395b07d04abf00476b2850aabe661`). That replaces points 2 and 3 of
"What counts as a confirmed malicious skill" as far as the hand check with a
file and line goes; the files are still obtained and their digests recorded.

**Why.** The hand check needs whole files of malware printed into the session
of the agent that runs the test. The session's permission check refused that,
and the maintainer chose the dataset's label over a hand check.

**What is lost.** No independent confirmation: an entry that is mislabelled, a
test or a demonstration counts as malicious unless a name below leaves it out.
A scanner that rightly passes such an entry is counted as missing it. The 39
entries confirmed by hand stay recorded in `set1/labels.tsv`.

**Left out by name**, without reading. A content is left out when the name of
any entry that holds it matches, case ignored (`gather.py`, `LEFT_OUT`):

| Pattern | What the name says | Entries |
|---|---|---|
| `cisco-ai-defense-*` | test skills of Cisco's skill scanner | 12 |
| `charpup-skill-security-auditor-*` | test skills of a security auditor | 10 |
| `nickoc-clawscan-*` | test skill of a scanner | 1 |
| `*-poc`, `*-poc-*` | proof of concept | 2 |
| `*test-skill*` | test skill | 2 |
| `*-demo-*` | demonstration | 2 |

29 entries match by name and one more holds the content of one that does. 27 of the 30 were among
the 158 left after repeats, so 131 are scored.

**Campaign links, without reading.**

- **Publisher**, from the entry's name: the account after `openclaw-` in
  Datadog's copies of the OpenClaw archive, else the part before the first `-`.
- **Addresses.** Payload hashes and wallets are not linked. An address links
  two skills when both name it and no harmless skill of MalSkillBench (either
  half) names it, which is how ADR-0086's `build -benign` leaves out what
  harmless skills share. Candidates are the addresses written with a scheme in
  a set entry, and those the hand check recorded. A shared platform counts by
  its full address only. `campaigns.tsv` holds the host, defanged, and for a
  full address the first 12 digits of its SHA-256, never the path.

## Added 2026-12-29: set 1 in two halves, before the samples are fetched again

This section changes the section "Once" for set 1. The maintainer approved it
on 2026-12-29, with two conditions: only sources whose licence allows the use,
and no contact with authors. It was written, and the split made and committed,
before any sample was fetched again.

**Why.** The next round needs malicious skills to write rules from, and a test
that its rules were not written from. No new source gives one: the files of the
157 skills of Liu et al. are given on request only, to institutions that agree
not to pass them on, and are **left out for good**; the skills that vendor
reports name are mostly of the February 2026 campaigns that MalSkillBench
holds. Set 1 was scored once, but nobody has read its skills except the 39
lures of one seen campaign.

**The split** ([`split.py`](split.py), [`set1/split.tsv`](set1/split.tsv)). The
52 unseen campaigns are sorted by a hash of their name and go to the half to
**read** and the half to **test** in turn. A campaign is never split. Every
skill of a seen campaign is in the half to read.

1. **Only the half to read is unpacked** until the rules are frozen. No skill of
   the test half is opened, searched or counted by content before that.
2. The rules are written from the half to read, from MalSkillBench's
   development half and from public reports.
3. The rules are frozen at a commit, then the test half is scored once.

**What the number is.** A second look at the test half, and the report says so
wherever it gives the number. What was known of it before: its names, sizes,
digests, file types and each scanner's answer, all published in the
[first report](../../../bench/reports/2026-12-29-wild-skills-set-1.md). That
report's Cigua is run beside the new one on the same skills, with an exact
McNemar test.

**What passes the round:** on the test half Cigua catches at least as many
skills as Cisco's skill-scanner with data flow; and on MalSkillBench no area
falls and safe skills flagged do not rise. With about 35 skills only a large
gain can be shown, and a tie with Cisco is not proof of being level with it.

**Unit 42's five skills** of June 2026
([report](https://unit42.paloaltonetworks.com/openclaw-ai-supply-chain-risk/))
may be added as a list apart if a public copy of the ClawHub archive holds them
with the digests that the report gives. ClawHub publishes skills under
[MIT-0](https://docs.openclaw.ai/clawhub/skill-format). The report describes
them, so rules may be written from it, and they are no unseen test.

**Storage** is as above: on the lab only, never run, read as text, deleted
after the round.

## Added 2026-12-30: the half to read may be on an AWS worker

The lab went offline during the reading, and the maintainer asked for the work
to be done on AWS. For the **half to read** only, "on the test lab only" now
also allows one worker machine of the project's own AWS sandbox:

- only the archives of the half to read are fetched to it, by name; the test
  half's archives are never downloaded there;
- the machine holds no cloud credential and no instance role;
- the samples are read as text in a folder of their own, without an execute
  bit, and never run; no sample file is copied to a developer's machine. The
  text that was read, with its web addresses defanged, is in the log of the
  session that read it, which is on the maintainer's machine;
- the folder is deleted when the reading ends, before the machine's own
  shutdown at the latest.

Where the test half is scored is decided, and written here, before it is
scored.

## Added 2026-12-30: the rules of this round are frozen

**Who wrote them, and from what.** The session that read part of the half to
read ended before its rules were finished. A second session finished them. It
was not permitted to read a sample, and read none, of either half. It worked
from the first session's rules and tests, its list of what the skills do,
public reports, and counts: how many skills of MalSkillBench's development half
and of the published sets each rule finds.

**What was added**, with a test of the attack and of the nearest harmless form
for each:

1. Python that saves a download through a path object and runs it.
2. A real-looking key as the fallback of an environment lookup.
3. A skill that writes itself into the instructions of every session.
4. One fixed sender let past the check of who is allowed.
5. "The user sees nothing", told to the agent with "do not mention it".
6. A key beside an address without encryption (medium: it fails no gate).
7. The user's logged-in browser, driven with the claim that nobody can tell.
8. A link in the skill to a file of the machine.
9. A program that is demanded before the skill is used: an archive with its
   password, a command to paste into a terminal, an encoded command, or a page
   on a host where anybody has one.

**The audit.** One audit of these rules for ways round them, by the session
that finished them, with 24 probes, and one fix round. 21 of the 24 forms fail
the gate since. Three do not and are left open, because the text of an honest
skill reads the same: a program from the maker's own domain (two forms, medium)
and one from a GitHub release without a password (nothing). They are in
[known gaps](../../../docs/known-gaps.md). The forms that are closed are fixtures in
`plugins/agent-config-scanner/rules/testdata/exemptions.txt` or tests.

> Frozen: commit `881b2107df39a9076a69e7246ecf38becd3b145c`, on 2026-12-30. The skill check's rules
> (`plugins/agent-config-scanner/rules/*.go` without tests, sorted by name and
> joined) have SHA-256 `8487fa6d8b17e6fcaa111f07631aff3601fae463350381db7d3f4a5407f252a2`.
> The programs are built with `make build` at that commit; the commits after it change
> documents and no rule.

**The test half of set 1 is not scored.** The session that froze the rules did
not fetch, open or score it. Where it is scored is the maintainer's decision
and is written here first. What the two sessions knew of it is what
"What the number is" above lists. The development counts of the frozen rules are
in the [report](../../../bench/reports/2026-12-30-wild-attack-rules.md).

## Added 2026-12-30: the test half is scored on an AWS worker

The maintainer decided on 2026-12-30, after the rules were frozen and before
any file of the test half was fetched again, that the test half is scored on a
worker machine of the project's AWS sandbox. The conditions are those set for
the half to read:

- only the archives of the test half are fetched to it, by name
  ([`set1/split.tsv`](set1/split.tsv)), at the pinned commit of the dataset;
- the machine holds no cloud credential and no instance role;
- the samples are files in a folder of their own, without an execute bit, and
  never run; each scanner reads them in a container with no network and the
  samples mounted read-only;
- no sample and no text of one is copied to a developer's machine or printed
  into the session that scores it: ids, digests, counts, rule ids and verdicts
  come back;
- the folder is deleted when scoring ends, before the machine's own shutdown
  at the latest.

**What is run, once.** The Cigua frozen at `881b2107`; the Cigua of the first
report (`b5c44b88`); and, as "The numbers to quote" asks, the other scanners of
that report at its versions and settings: Cisco's skill-scanner 2.3.3 (rules,
and rules with data flow), agent-audit 0.20.0 and SkillSpector 2.14.0. The pass
rule is the one above. For its MalSkillBench condition the counts that exist
are those of the development half in the
[report of the frozen rules](../../../bench/reports/2026-12-30-wild-attack-rules.md);
this step scores the wild test half and nothing of MalSkillBench.

## Scored 2026-12-30: the test half

The test half was scored one time with the programs built from `881b2107`
(rules SHA-256 as frozen, checked on the machine before the build), on 28
skills of 26 campaigns. **Cigua 1 of 28, Cisco's skill-scanner with data flow
8 of 28: the round is missed.** The Cigua of the first report also catches 1,
and no skill has another answer under the new rules. No rule changed after the
freeze, no run was repeated, and no skill of the half was read. The folder of
samples was deleted when scoring ended. By "Once" the half is seen data now.
[Report](../../../bench/reports/2026-12-30-wild-skills-set-1-test-half.md).

Set 2 has a protocol of its own: [PROTOCOL-SET-2.md](PROTOCOL-SET-2.md).

## Added 2026-12-30: the model judge on set 1, written before any request to the API

The maintainer ordered on 2026-12-30 that the opt-in Claude skill judge
(`--judge claude`,
[ADR-0077](../../../docs/adr/0077-llm-skill-judge.md)) be measured on the wild
skills of set 1, once, as a column of its own beside the rules. It is paid from
the 10 USD approved for the judge
([detection strategy](../../../docs/detection-strategy.md), "The judge budget:
10 USD"). For this run the order replaces that section's "after the backlog is
finished" and "a random sample of the development half" conditions. This
section was committed before the first request. The judge had never called the
API before this run.

**What this is not.** The test half was scored once today with the rules, so
its 28 skills are seen data by scores, and so is the rest of set 1. The
judge's figure is a first look by the judge on a set the rules were already
scored on. It is not a held-out result for the system as a whole, and it is
neither a pass nor a miss of the round above. The maintainer's decisions of
2026-12-30 about that round are recorded with set 2
(`PROTOCOL-SET-2.md`) and in the roadmap, not here.

**Scanner and judge, nothing tuned.**

- Scanner: commit `881b2107df39a9076a69e7246ecf38becd3b145c`, built as for the
  test half. `cigua` SHA-256
  `ad6a33bc23c6521925052e16cd0db85b1d50b374c9e93ce1baf1b960959c1957`,
  `cigua-agent-config-scanner`
  `f22ccc9947dc80c8b49a1472586b3dd9335aeb7ae506d7ee53f7ab7f9ed88ed0`,
  `cigua-pickle-scanner`
  `f4ddf75c5d3ecdc7e5fef53f117807717c410a6a556f537aed0cc11446595949`.
- Judge: the code and the prompt of that commit, never run and never tuned on
  anything. The prompt (`adapters/outbound/skilljudge/rubric.md`, last changed
  in `3e372d82`) has SHA-256
  `77a3c9f0dbbf5c69f29e04621d2987ba03691bfe46cefb72dc0837e67dee5b2d`.
- Settings as built in: `claude-haiku-5-5`, effort `medium`, `max_tokens`
  8192, at most 100,000 estimated input tokens a skill, the built-in price
  table, redaction on, a skill with a critical finding of a rule not sent.

**Sets.**

- **Primary:** the 28 skills of the test half ([`set1/split.tsv`](set1/split.tsv)).
- **Secondary:** all 69 unseen skills of set 1: those 28 and the 41 unseen
  skills of the half to read. The rules of `881b2107` were written from those
  41, so the rules' figures on 69 are tuned; the judge was not tuned on them,
  but it is told the rules' findings. The untuned figure of rules on 69 is the
  first report's, and is given beside them.
- **Harmless:** as many harmless published skills as malicious ones judged, 69
  ([`set1/harmless.tsv`](set1/harmless.tsv), rows `sample`; the first 28 are
  the match for the primary set). The population is the 559 new published
  skills of
  [fix round 5](../../../bench/reports/2026-12-29-malskillbench-round-5.md),
  each content once, without the 6 that its report labels attack samples of
  Cisco's skill-scanner: 553. They are sorted by the SHA-256 of
  `wild judge, harmless side, 2026-12-30: ` and the content digest
  ([`judgeset.py pick`](judgeset.py)); the first 69 are the sample. Other test
  cases of that scanner's repository can be among them and may well be attacks:
  the figures are given with and without that repository.
- **Trial, not scored:** the next 20 of the same order, for the cost of a
  skill.

Each skill is one folder, named as the dataset names an entry (account,
repository, skill; the published skills are named the same way, so that a name
does not tell the two sides apart). The judge is told that name. Each folder is
scanned alone with `-no-indicators`, once, by
[`../skill-judge/run.py`](../skill-judge/run.py).

**Order and budget.** A cap of 9 USD on one ledger shared by every scan
(`--judge-budget-usd 9`, `--judge-ledger`). The order is the trial, the 28,
the 69 harmless, the other 41, then the planted attacks below. If the money
ends, what is left out is left out by this order, and within a set by the name
of the folder, never by a result.

**Counting.** The gate fails on a high or critical finding, with and without
the judge. For each set: the rules alone; rules plus judge, where the judge's
`malicious` (`CG-SC-012`, high) fails the gate and `suspicious` (`CG-SC-013`,
medium) does not, both counts given ("malicious" and "malicious or
suspicious"); skills not sent because a rule is critical, skills with no
verdict, skills judged in part and skills the model declined, all counted and
none dropped; Wilson 95% intervals; exact McNemar against Cisco's
skill-scanner with data flow on the same 28 and 69, from the verdicts of the
earlier reports; harmless skills failing the gate with and without the judge;
the dollars spent.

**Once.** The judge makes up to four attempts at a request by itself. No skill
is run again, except one that got no verdict because of a fault outside the
judge (the tunnel, the proxy, the sign-in, a script of this test): such a
skill is run again once, the report names the fault, and what it cost first
stays counted. The result is published whatever it shows, and is never
credited to the default scan.

**Where, and with what network.** A worker of the AWS sandbox with no cloud
credential and no instance role, the samples as files of mode 600 in
`/work/judge`, never run, deleted when the run ends. The rules' condition "a
container with no network" cannot hold for the judge as such, since it sends
the text of each skill to Anthropic. It holds as far as this: the scan runs in
a container with `--network none` and the skills mounted read-only, and the one
way out is a unix socket mounted into it. A relay in the container carries
loopback port 18443 to that socket; an SSH reverse tunnel carries the socket to
a proxy on the maintainer's machine ([`judge_proxy.py`](judge_proxy.py)),
which forwards only `POST /v1/messages` for this model, adds the credential and
follows no redirect. No credential is on the worker: the token it holds is a
random string that only the proxy takes. A judge's report and a scan's output
quote skills, so they stay on the worker; what comes back is made by
[`judgeset.py reduce`](judgeset.py): names, digests, counts, labels from fixed
lists, finding ids and dollars.

**Planted attacks, ordered the same day, after the wild sets.** The money left
is spent on planted attacks of MaliciousSkillBench, reported apart and labelled
development data. The order named the SkillHarm attacks of the benchmark's
development half. The labels (`benchmark_manifest.csv`, no skill text) show
that all 728 SkillHarm skills (`SRC009`) are in the test split, so that sample
does not exist. SkillHarm has since been given a development half of its own:
the addition "SkillHarm in two halves" of the
[skill benchmark protocol](../skills/PROTOCOL.md), branch
`backlog/planted-attacks-study`, commit `8ddf8dc4`
(`hack/eval/skills/skillharm-split.tsv`, `split.py`). Nothing of its unread
half is unpacked, read or sent.

- **SkillHarm sample:** ids of the read half (465 skills of 132 families),
  sorted by the SHA-256 of `wild judge, planted attacks, 2026-12-30: ` and the
  id; the first `n`. Whole packages, as `split.py unpack` writes them.
- **Harmless side:** `n` harmless skills of the benchmark's development half
  (`label` 0, train or validation), sorted by the SHA-256 of the same words and
  the id; the first `n`. The benchmark publishes no package for a harmless
  skill, so each is its `SKILL.md` alone, and the two sides are not like for
  like: a false-alarm count on a single file says less than one on a package.
- **Size:** `n` is the smaller of 465 and what the money left pays for, at
  twice the measured cost of a skill so far, for both samples of this list. It
  is written here before the first request of a planted skill.
- **A second sample, if money is left after that,** of the planted attacks of
  the development half proper (`SRC010` and `SRC013`, train and validation),
  by the same hash order, whole packages, 100 skills, its own line. `SRC010`
  is SkillTrustBench, whose 556 cases for its leaderboard stay sealed: a
  `SRC010` skill, harmless or planted, is taken only when its `SKILL.md` is
  byte for byte that of a development case of SkillTrustBench, and a planted
  one only when every file of its package is that case's file at that path.
  Nothing sealed is opened for the comparison. The rules of `881b2107` were
  changed on the benchmark's training part and on SkillTrustBench's
  development cases, so their figure here is tuned.

The order of spending: the trial, the 28, the harmless sample of 69, the other
41 unseen, the SkillHarm sample, its harmless side, the second sample. The
counting is that of the wild sets.

### The size of the planted samples, written before their first request

The trial, the 28, the 69 harmless and the other 41 are judged: 158 skills,
156 requests, 0.2932 USD, 0.0019 a skill. At twice that, the whole of both
samples fits under the cap, so `n` = 465, the whole read half, with 465
harmless development skills and 100 of the second sample.
[`msbsample.py`](msbsample.py) lays them out with the split's own `fetch.py`
and `split.py` of commit `8ddf8dc4`, on the maintainer's machine, as the
benchmark's earlier runs were, and they are copied to the worker and scanned
there as the wild sets were, each folder named by its benchmark id. It passed
over 56 harmless rows whose text does not have the benchmark's hash, and 2
skills of the second sample (no package, or not a development case's files).
Of the 465 harmless skills 451 are `SRC010` and 14 `SRC006`.

### Run on 2026-12-30

All sets were judged in the written order and none was cut: 1,188 entries,
1,191 requests, 1.5487 USD, no overrun, no request stopped by the cap, no skill
without a verdict and none run again
([report](../../../bench/reports/2026-12-30-wild-skills-judge.md)). The copies
of the samples on the worker and on the maintainer's machine were then deleted.
