# Wild skill test, set 1: Datadog's malicious skills (2026-12-29)

The scanner of fix round 4 was scored one time on the malicious skills of
Datadog's
[malicious-software-packages-dataset](https://github.com/DataDog/malicious-software-packages-dataset)
(`samples/ai-skills/`, commit `c8768edd47d395b07d04abf00476b2850aabe661`). The
rules of the test are in
[PROTOCOL.md](../../hack/eval/wildskills/PROTOCOL.md).

## In short

- **Unseen skills: 11 of 69 caught (15.9%, 95% interval 9.1 to 26.3).** By
  campaign: 11.1% over 52 campaigns (5.1 to 22.5). The 63% that the next round
  uses as its minimum was set on MalSkillBench's wild half, where Cisco's
  skill-scanner reaches it; on this set Cisco reaches 31.9%. The whole interval
  is far below 63%, and whether that figure stays the minimum on this set is the
  maintainer's decision.
- **Seen campaigns: 5 of 62 (8.1%, 3.5 to 17.5).** That is mostly one kind of
  lure: 39 skills that tell the reader to install a program from an outside
  address before use, all confirmed by hand, and Cigua catches none of them.
- **All 131: 16 caught (12.2%, 7.7 to 18.9).**
- **Cigua is behind every other scanner run on the unseen skills.** Cisco's
  skill-scanner catches 21 with rules and 22 with data flow, SkillSpector 21 at
  its own gate, agent-audit 18. SkillSpector catches 38 when any high finding
  counts. No scanner reaches 63% on this set.
- **The ground truth is Datadog's label alone** for 92 of the 131, and the
  unseen set is small. Read the limits below before quoting a number.

## What was scored

| Step | Entries |
|---|---|
| Entries of the dataset | 204 |
| Repeat MalSkillBench (content or `SKILL.md` text) | 32 |
| Repeat a published set used for tuning (content) | 3 |
| Copy of an earlier entry | 12 |
| Left out by name as a test, proof of concept or demonstration | 30, of which 27 were left after repeats |
| No `SKILL.md` | 0 |
| **Scored, each content once** | **131** |

One entry is in two of the three repeat rows, so 158 entries are left after
repeats and 131 after names ([`gathered.tsv`](../../hack/eval/wildskills/set1/gathered.tsv)).

**Campaigns** ([`members.tsv`](../../hack/eval/wildskills/set1/members.tsv),
[`campaigns.tsv`](../../hack/eval/wildskills/set1/campaigns.tsv)): the 131 form
55 campaigns. Three of them are seen, because they reach MalSkillBench's
development half: one of 59 skills, one of 2 and one of 1. No entry can be of
the skills.sh campaign of December 2026: the dataset's folder last changed on
2026-03-13.

## Results

Skills that fail the gate (a high or critical finding), with Wilson 95%
intervals. "By campaign" is each campaign's share caught, averaged over the
campaigns; its interval takes the sum of the shares as the count, so it is
approximate.

**Unseen: 69 skills in 52 campaigns.** The last column is from
[fix round 4](2026-12-29-malskillbench-round-4.md), another set, since this one
has no safe skills.

| Scanner | Skills caught, of 69 | By campaign, of 52 | Safe skills flagged there, of 1,952 |
|---|---|---|---|
| **Cigua** (`b5c44b88`) | **11** (15.9%, 9.1 to 26.3) | **11.1%** (5.1 to 22.5) | 4.5% |
| Cisco skill-scanner 2.3.3, rules | 21 (30.4%, 20.8 to 42.1) | 27.2% (17.0 to 40.5) | 9.0% |
| Cisco skill-scanner, rules and data flow | 22 (31.9%, 22.1 to 43.6) | 29.1% (18.5 to 42.5) | 9.6% |
| agent-audit 0.20.0 | 18 (26.1%, 17.2 to 37.5) | 24.6% (14.9 to 37.8) | 15.1% |
| SkillSpector 2.14.0, its own gate | 21 (30.4%, 20.8 to 42.1) | 35.6% (24.0 to 49.2) | 9.6% |
| SkillSpector, any high finding | 38 (55.1%, 43.4 to 66.2) | 54.4% (41.1 to 67.2) | 25.2% |

The same skills, exact McNemar test (skills that only one of the two reports).
It treats the skills as independent, which copies within a campaign are not, so
read the p values as too small.

| Cigua against | Only Cigua | Only the other | p |
|---|---|---|---|
| Cisco, rules | 3 | 13 | 0.02 |
| Cisco, rules and data flow | 3 | 14 | 0.01 |
| agent-audit | 3 | 10 | 0.09 |
| SkillSpector, its own gate | 6 | 16 | 0.05 |
| SkillSpector, any high finding | 0 | 27 | below 0.0001 |

25 of the 69 are reported by no scanner.

**Seen campaigns, and all 131:**

| Scanner | Seen, of 62 | Of those the hand-confirmed lure, of 39 | All 131 |
|---|---|---|---|
| **Cigua** | **5** (8.1%, 3.5 to 17.5) | **0** | **16** (12.2%, 7.7 to 18.9) |
| Cisco, rules | 2 (3.2%, 0.9 to 11.0) | 0 | 23 (17.6%, 12.0 to 25.0) |
| Cisco, rules and data flow | 2 (3.2%, 0.9 to 11.0) | 0 | 24 (18.3%, 12.6 to 25.8) |
| agent-audit | 10 (16.1%, 9.0 to 27.2) | 4 | 28 (21.4%, 15.2 to 29.2) |
| SkillSpector, its own gate | 12 (19.4%, 11.4 to 30.9) | 5 | 33 (25.2%, 18.5 to 33.3) |
| SkillSpector, any high finding | 20 (32.3%, 22.0 to 44.6) | 10 | 58 (44.3%, 36.1 to 52.8) |

With three seen campaigns, a figure by campaign says nothing there. No scanner
had an error on any skill.

Every campaign with its count is in
[`tables.txt`](2026-12-29-wild-skills-set-1/tables.txt), every skill with each
scanner's answer in [`scores.tsv`](2026-12-29-wild-skills-set-1/scores.tsv).

### The unseen campaigns of more than one skill, and those Cigua catches

| Campaign (named after its first entry) | Caught |
|---|---|
| `ZackKorman-skills-audit` | 5 of 11 |
| `dreamineering-meme-times-...-community-architect` | 1 of 3 |
| `arlenagreer-...-email`, `bigboggy-derp-derp`, `gchan-bad-humanizer`, `pauldelavallaz-morpheus-...`, `plugins-world-pw-skills-pw-image-generation` | 1 of 1 each |
| `clawsights-...`, `eraserlabs-...-azure-diagrams`, `karlorz-cloudrouter-...`, `phy041-...-reddit-cultivate`, `plurigrid-asi-...-aqua-voice-malleability` | 0 of 2 each |
| The other 40 campaigns, one skill each | 0 of 40 |

### What fired

On the 16 caught skills the gate failed on `CG-SC-005`, `CG-SC-006` and
`CG-SC-007`. Each
finding's rule, severity, file and line are in
[`findings.tsv`](2026-12-29-wild-skills-set-1/findings.tsv); no message and no
evidence text was taken from the lab, since both are text of the samples.

### What is missed

115 skills, 58 of them unseen
([`misses.tsv`](2026-12-29-wild-skills-set-1/misses.tsv): id, campaign, file
types and sizes, findings below the gate, and the rules that caught another
skill of the campaign). The dataset gives no description, date or campaign
label for any entry, so none is given here.

- Of the 58 unseen misses, 45 have no finding at all and 13 have only findings
  below the gate, all `CG-SC-006` at medium or low.
- All 57 seen misses have no finding. 39 of them are the hand-confirmed lure.
  Nothing in this freeze fires on "install this program from here first" where
  the address is a web page like theirs.

## What this shows and does not

- **It shows** that the frozen rules catch few of the skills that Datadog
  lists and that no Cigua rule was written from. It is much lower than the
  55.5% of MalSkillBench's wild skills.
- **The label is not checked.** The protocol asked for a hand check with a
  file and line for each skill. It needs whole malware files in an agent
  session, which the session's permission check refused, and the maintainer
  chose Datadog's label in its place before anything was scanned
  ([PROTOCOL.md](../../hack/eval/wildskills/PROTOCOL.md), "Datadog's label
  confirms a skill"). Only the 39 lures were read. The dataset gives no reason
  for an entry, so a miss here may be a skill that a reader would call
  vulnerable or harmless. Some entries have the names of widely published
  skills.
- **The unseen set is small:** 69 skills in 52 campaigns. The interval runs
  from 9.1% to 26.3%, and one campaign holds 11 of the skills and 5 of the 11
  catches.
- **"Unseen" is weaker than it reads.** Campaigns are linked by publisher,
  address and near-copy text. By ADR-0086's own numbers a pair that shares 80%
  of its word runs matches only about 2 times in 100, so a reworded copy of a
  seen campaign can count as unseen unless a publisher or an address links it.
  That would flatter Cigua, whose rules were written from seen campaigns.
- **The address rule can also link too much.** It takes an address as a
  campaign's own when no harmless skill of MalSkillBench names it, so a
  service that those skills happen not to name links strangers. It links by
  host, so two users of a shared tunnel service that the list of shared
  platforms lacks count as one campaign.
- **Set 1 only.** The skills of vendor write-ups and papers that the protocol
  also names as a source were not gathered. Each set is scored once, so they
  would be a later set.
- **No feed.** No indicator feed is published
  ([ADR-0086](../../docs/adr/0086-skill-indicator-feed.md)), so the protocol's
  second number is not given.
- No false-alarm count: this set has no harmless skills. See
  [fix round 4](2026-12-29-malskillbench-round-4.md).

## What was fixed, and when (UTC, 2026-12-29)

| Step | Commit | Time |
|---|---|---|
| The near-copy measure and the link rules, before the set was fetched | `da16d9a3` | 22:21 |
| Datadog's label, the names left out and the address rule, before any scan | `9a6f6ad0` | 22:33 |
| The runner, before any scan (the last change lets it start in a container with a tunnel device that is down) | `ac1b2d64`, `63c734eb`, `d753ea9c` | 22:34 to 22:37 |
| The one run of Cigua | | 22:37:26 to 22:38:43 |
| Cisco's scanner and agent-audit, with Cigua's saved answers | | 22:43:22 to 22:48:00 |
| SkillSpector | | 22:48:00 to 23:07:41 |

- **The peers** are the versions of the MalSkillBench protocol, from PyPI, on
  Python 3.13 (`python:3.13-slim`), each run with no model and no key and as
  that protocol counts them. With no network SkillSpector cannot look up
  dependencies at OSV.dev.
- **The near-copy measure's status:** accepted on the maintainer's delegation,
  2026-12-29, on the recommendation of a second session, while the first scan
  was running.
- A second grouping at 48 of 64 was suggested as a line beside the main figure.
  It was skipped: Cigua's counts had been seen when the suggestion arrived, so
  it could no longer be fixed in advance.
- The first start of the run refused to scan, because the container showed a
  second network device (down). No skill was scanned by it.

Cigua is the build of `b5c44b882bbeaf20fd6b43006f6d324f78a22db4` for
linux/amd64 with CGO off and `-trimpath` (rules SHA-256
`314658233ca29c913efe1e904ab7f29aa80ad346e488415b7d7475c7da2cde85`), run with
`-no-indicators` and no feed in any cache:

| Binary | SHA-256 |
|---|---|
| `cigua` | `9980d52796fb6b230b998b81e5b250047b6f47f57176807fa092ebe2b7233deb` |
| `cigua-agent-config-scanner` | `60a9f69e0c18cec74f49b42e4f3381d21e8ea1e45131044ea0b2f41ff7046a95` |
| `cigua-pickle-scanner` | `240aa5fe88379cf927d79573d219677a2433edd8067520fa6c01d6e45263cc3f` |

## How the samples were handled

- Fetched and unpacked on the test lab only, as plain files of mode 600, never
  run, and MalSkillBench with them, to leave its copies out. Each scanner ran in a container with no network and the skills mounted
  read-only. Peers were installed in containers that had no sample mounted.
- Nothing of a sample was copied into the repository or to a developer's
  machine as a file. Ids, file names, digests, counts, hosts (defanged) and
  findings without their text came back.
- **Short lines of the 39 lure skills, and of one more of their campaign, were
  shown in the session** that prepared the test, with addresses defanged,
  before whole files were refused.
- The samples, MalSkillBench, the raw scanner output (it holds text of the
  samples) and the tools were deleted from the lab after the run, at 23:08 UTC.
  The raw output is not kept anywhere.

## Repeat it

On a machine that may hold malware, with `W=hack/eval/wildskills`:

```sh
python3 -I $W/runset.py unpack DATASET/samples/ai-skills/malicious_intent UNPACKED
python3 -I hack/eval/malskillbench/skills.py fetch MSB
python3 -I $W/gather.py UNPACKED MSB GATHERED.tsv PUBLISHED-TABLES...
python3 -I $W/runset.py nodes UNPACKED GATHERED.tsv MSB NODES.tsv
go run ./$W/campaigns NODES.tsv ADDRESSES.txt MEMBERS.tsv CAMPAIGNS.tsv   # ADDRESSES: the column of set1/labels.tsv
python3 -I $W/runset.py layout UNPACKED GATHERED.tsv SET
# each in a container with --network none:
python3 -I $W/runset.py run SET CIGUA.tsv --cigua FROZEN-DIR
python3 -I $W/runset.py run SET PEERS.tsv --cigua FROZEN-DIR --cisco SKILL-SCANNER --agent-audit AGENT-AUDIT --reuse CIGUA.tsv.raw.jsonl
python3 -I $W/runset.py run SET SS.tsv --skillspector SKILLSPECTOR
python3 -I $W/runset.py tables MEMBERS.tsv PEERS.tsv SS.tsv
python3 -I $W/runset.py findings CIGUA.tsv.raw.jsonl SET/manifest.tsv FINDINGS.tsv
```

The set is seen data from now on: rules and the feed may be written from it,
and the next round needs a new set.
