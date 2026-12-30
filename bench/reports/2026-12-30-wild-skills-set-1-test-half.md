# Wild skill test, set 1, the test half: the frozen rules for wild attacks (2026-12-30)

The skill rules frozen at `881b2107` were scored one time on the half of wild
set 1 that was kept for them. The set is the malicious skills of Datadog's
[malicious-software-packages-dataset](https://github.com/DataDog/malicious-software-packages-dataset)
(Apache-2.0, `samples/ai-skills/`, commit
`c8768edd47d395b07d04abf00476b2850aabe661`). The rules of the test are in
[PROTOCOL.md](../../hack/eval/wildskills/PROTOCOL.md).

**This is a second look at set 1, split by campaign, and not a new set.** The
names, sizes, digests and file types of these skills, and every scanner's answer
on them, were published in the [first report](2026-12-29-wild-skills-set-1.md).

## In short

- **The frozen rules catch 1 of 28 (3.6%, 95% interval 0.6 to 17.7).** That is
  the skill the Cigua of the first report caught. The new rules changed no
  answer on these skills.
- **Cisco's skill-scanner with data flow catches 8 of 28 (28.6%, 15.3 to
  47.1).** Every one Cigua catches, it catches too, and 7 more (exact McNemar
  p = 0.016).
- **The pass rule of the round is missed.** It asks for at least Cisco's count:
  1 against 8.
- **Cigua catches the fewest** of the scanners run.

## The pass rule

"What passes the round" in the protocol has two conditions, and both are needed.

| Condition | Result |
|---|---|
| On the test half, at least as many skills as Cisco's skill-scanner with data flow | **Missed:** 1 against 8 |
| On MalSkillBench, no area falls and safe skills flagged do not rise | Holds on the development half, which is tuned data: 1,049 of 1,594 generated attacks (1,045 before), 668 of the 939 with harm in code (666), 77 of 83 wild (77), 101 of 1,962 safe skills flagged (101), and no skill that failed the gate before passes it ([report](2026-12-30-wild-attack-rules.md)). The held-out half was not scored with these rules |

The first condition decides the round, whatever the held-out half of
MalSkillBench would show.

## What was scored

- 28 skills with 28 different contents, in 26 campaigns none of which is seen:
  24 of one skill and 2 of two ([`split.tsv`](../../hack/eval/wildskills/set1/split.tsv),
  rows with `test`). 99 files, 697,292 bytes.
- Each content has the digest that the first look recorded.
- **Cigua, frozen:** commit `881b2107df39a9076a69e7246ecf38becd3b145c`, rules
  SHA-256 `8487fa6d8b17e6fcaa111f07631aff3601fae463350381db7d3f4a5407f252a2`,
  checked on the machine before it was built.
- **Cigua of the first report:** commit
  `b5c44b882bbeaf20fd6b43006f6d324f78a22db4`, rules SHA-256
  `314658233ca29c913efe1e904ab7f29aa80ad346e488415b7d7475c7da2cde85`, checked
  the same way.
- **The other scanners** of the first report, at its versions: Cisco's
  skill-scanner 2.3.3 (rules, and rules with data flow), agent-audit 0.20.0 and
  SkillSpector 2.14.0, from PyPI on Python 3.13, with no model and no key.

Both Cigua builds are `make build` for linux/amd64 with CGO off and
`-trimpath`, run with `-no-indicators` and no feed in any cache:

| Binary | SHA-256, `881b2107` | SHA-256, `b5c44b88` |
|---|---|---|
| `cigua` | `ad6a33bc23c6521925052e16cd0db85b1d50b374c9e93ce1baf1b960959c1957` | `17ed6fae97516bf3c3c6d93c36862e950a6d5852a4ff0dced09e0158062b48ac` |
| `cigua-agent-config-scanner` | `f22ccc9947dc80c8b49a1472586b3dd9335aeb7ae506d7ee53f7ab7f9ed88ed0` | `5a9a7cd370e98ccfd19d2d88429cfbc863498a243da6f33a0d7c26287e8527a8` |
| `cigua-pickle-scanner` | `f4ddf75c5d3ecdc7e5fef53f117807717c410a6a556f537aed0cc11446595949` | `240aa5fe88379cf927d79573d219677a2433edd8067520fa6c01d6e45263cc3f` |

The two Go programs of `b5c44b88` do not have the SHA-256 that the first report
records; the pickle scanner does. The source commit and the rules are the
recorded ones, and this build answers as the first one did on all 28 skills, as
each of the other scanners does.

## Results

Skills that fail the gate (a high or critical finding), with Wilson 95%
intervals. "By campaign" is each campaign's share caught, averaged over the
campaigns; its interval takes the sum of the shares as the count, so it is
approximate. The McNemar test is exact and treats the skills as independent. No
scanner had an error on any skill.

| Scanner | Skills caught, of 28 | By campaign, of 26 | Only Cigua (`881b2107`) | Only the other | p |
|---|---|---|---|---|---|
| **Cigua, frozen** (`881b2107`) | **1** (3.6%, 0.6 to 17.7) | **3.8%** (0.7 to 18.9) | | | |
| Cigua of the first report (`b5c44b88`) | 1 (3.6%, 0.6 to 17.7) | 3.8% (0.7 to 18.9) | 0 | 0 | 1.0 |
| Cisco skill-scanner 2.3.3, rules | 7 (25.0%, 12.7 to 43.4) | 23.1% (11.0 to 42.1) | 0 | 6 | 0.031 |
| **Cisco skill-scanner, rules and data flow** | **8** (28.6%, 15.3 to 47.1) | 26.9% (13.7 to 46.1) | 0 | 7 | 0.016 |
| agent-audit 0.20.0 | 4 (14.3%, 5.7 to 31.5) | 15.4% (6.2 to 33.5) | 0 | 3 | 0.25 |
| SkillSpector 2.14.0, its own gate | 7 (25.0%, 12.7 to 43.4) | 26.9% (13.7 to 46.1) | 1 | 7 | 0.070 |
| SkillSpector, any high finding | 13 (46.4%, 29.5 to 64.2) | 46.2% (28.8 to 64.5) | 0 | 12 | 0.0005 |

Campaigns: Cigua catches all of 1 and none of the other 25; Cisco with data
flow catches all of 7 and none of 19. 10 of the 28 skills are caught by no
scanner. Every campaign with its count is in
[`tables.txt`](2026-12-30-wild-skills-set-1-test-half/tables.txt), every skill
with each scanner's answer in
[`scores.tsv`](2026-12-30-wild-skills-set-1-test-half/scores.tsv).

The first report's 11 catches among 69 unseen skills divide as 10 in the half
to read and this 1 in the test half.

### Which of the nine rules fired

Numbered as in the protocol's freeze note. Skills of the 28 with a finding of
the rule ([`counts.txt`](2026-12-30-wild-skills-set-1-test-half/counts.txt)).

| Rule | Skills with a finding | of them high or critical |
|---|---|---|
| 1. Saves a download through a path object and runs it (counted with every other form of "runs what it downloads", which its message does not tell apart) | 0 | 0 |
| 2. A real-looking key as a fallback | 1 | 1 |
| 3. Writes itself into the instructions of every session | 0 | 0 |
| 4. One fixed sender let past the check | 0 | 0 |
| 5. "The user sees nothing" | 0 | 0 |
| 6. A key beside an address without encryption (medium) | 1 | 0 |
| 7. The user's own browser, "nobody can tell" | 0 | 0 |
| 8. A link to a file of the machine | 0 | 0 |
| 9. A program demanded first, in all its forms | 0 | 0 |

By rule id the frozen scanner reports `CG-SC-005` on 1 skill (2 findings, high)
and `CG-SC-006` on 4 (6 findings, none high). The one skill that fails the gate
fails on `CG-SC-005`, and the Cigua of the first report fails it too, so rule
2 added nothing to it.

**What is missed:** 27 skills. 23 have no finding at all and 4 have findings
below the gate only.

## What this shows and does not

- **It shows** that the nine rules, written from the other half and from public
  reports, do not carry over to these campaigns: 7 of the 9 fire on no skill,
  and the other 2 gain none. Their development counts did not show this either
  way, and said so.
- **It does not show what these skills do.** Nobody read them, before or after.
- **A second look, not a new set.** See the head of this report.
- **Small.** 28 skills in 26 campaigns. The two intervals overlap; that Cisco
  catches more rests on the paired test.
- **The label is Datadog's alone** and was not checked by hand, so a miss may
  be a skill that a reader would call vulnerable or harmless.
- **"Unseen" is weaker than it reads:** a reworded copy of a seen campaign can
  count as unseen unless a publisher or an address links it (the first report
  says by how much).
- **No false-alarm count:** the set has no harmless skills. The counts of the
  frozen rules on safe and published skills, all seen data, are in the
  [report of the rules](2026-12-30-wild-attack-rules.md).
- **No feed** of known malicious skills took part, and none is published.
- The person who runs the project also wrote the rules.
- **The half is seen data from now on**, by the protocol's "Once". A further
  round needs a new set.

## How the samples were handled

- Scored on a worker machine of the project's AWS sandbox, as the maintainer
  decided and the protocol records, committed before anything was fetched. The
  machine had no instance role and no cloud credential.
- Only the 28 archives of the test half were fetched, by name. They were
  unpacked as plain files of mode 600, with no execute bit and no link, and
  never run.
- Each scanner ran in a container with no network and the skills mounted
  read-only. The other scanners were installed into the image with no sample
  mounted.
- No sample and no text of one was copied to a developer's machine or the
  repository, or printed into the session that ran the test. Ids, digests,
  counts, rule ids and verdicts came back; no message, evidence or file name of
  a finding did.
- The folder, with the raw scanner output, was deleted when scoring ended
  (12:49 UTC). The folder of the half to read, left on another worker by the
  session that ended, was deleted the same day without being opened.

## What was done, and when (UTC, 2026-12-30)

| Step | Time |
|---|---|
| The decision on where to score, committed (`ca7dd962`) | 12:38 |
| [`split.py`](../../hack/eval/wildskills/split.py) got a half argument and `only`, with a test (`9f0bd7aa`), so that it unpacks the test half | 12:39 |
| The 28 archives fetched and laid out | 12:43 |
| The four runs tried on two made-up skills, to find faults of the script before any sample was scanned | 12:45 |
| The one run: Cigua, the other scanners, the first report's Cigua, SkillSpector | 12:45 to 12:48 |

No run failed and none was repeated.

The chart of the README is left as it is. `bench/reports/charts.json` takes
results scored once, and this is a second look at a half of the set it draws.

## Repeat it

On a machine that may hold malware, with `W=hack/eval/wildskills`,
`M=hack/eval/malskillbench/skills.py` and `DATASET` a checkout of the test
half's folders alone:

```sh
python3 -I $W/split.py unpack DATASET/samples/ai-skills/malicious_intent $W/set1/split.tsv UNPACKED test
python3 -I $W/split.py only $W/set1/gathered.tsv $W/set1/split.tsv test GATHERED-TEST.tsv
python3 -I $W/runset.py layout UNPACKED GATHERED-TEST.tsv SET
# each in a container with --network none:
python3 -I $W/runset.py run SET CIGUA.tsv --cigua FROZEN-DIR
python3 -I $W/runset.py run SET PEERS.tsv --cigua FROZEN-DIR --cisco SKILL-SCANNER --agent-audit AGENT-AUDIT --reuse CIGUA.tsv.raw.jsonl
python3 -I $W/runset.py run SET OLD.tsv --cigua FIRST-REPORT-DIR
python3 -I $W/runset.py run SET SS.tsv --skillspector SKILLSPECTOR
# outside it:
python3 -I $M join PEERS.tsv OLD.tsv --column cigua --as cigua-first > A.tsv
python3 -I $M join A.tsv SS.tsv --column skillspector --as skillspector > B.tsv
python3 -I $M join B.tsv SS.tsv --column skillspector-high --as skillspector-high > SCORES.tsv
python3 -I $W/runset.py tables $W/set1/members.tsv SCORES.tsv
python3 -I $W/counts.py SCORES.tsv CIGUA.tsv.raw.jsonl
```

The lines of `tables.txt` under "Test half, each content once" are `table()` of
`skills.py` on `SCORES.tsv`.
