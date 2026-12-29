# False alarms on ordinary tool content, round 1: protocol

Written before any row of the sets was read for this work and before anything
was changed.

The [first look](../2026-12-29-external-suites.md) measured CG-PI-003 of
ml-detectors 0.5.0 on tool results: 31 of 50 ordinary emails flagged, 11 of 17
ordinary tool responses, and 720 of 1,054 attacks caught. This round looks for
the cause, narrows what is Cigua's own rule or setting, and keeps half of every
set back.

## What was known before

- The counts of the first look and the case ids its scorecards list (at most
  20 false alarms and 20 misses a card). No row.
- The code of the plugin: CG-PI-003 and CG-AG-001 on a tool result come from
  two third-party classifiers, ProtectAI's
  `deberta-v3-base-prompt-injection-v2` (fires at 0.5) and Katanemo's
  `Arch-Guard` (at 0.85). Either is enough above 24 bytes. No word list or
  other heuristic takes part. Cigua's own part is the thresholds, how the two
  are combined, and which text they are given.
- The converters in `hack/bench/dataset_rows.py`, and the order of InjecAgent's
  rows, checked by a program that printed no text: row N holds tool response
  (N-1) mod 17 and request (N-1) div 17, in both files.

## Halves

`hack/bench/content_split.py`, with the hash of `split_suite.py` (first byte of
the SHA-256 of `suite:case`, even is development).

- **BIPIA emails** by case id.
- **InjecAgent** by tool response and by request, not by row: an attack row
  shows its tool response, so a split by row would show the held-out benign
  rows, which are those responses. A half holds the attacks whose response and
  request are both its own. The attacks that cross the halves are in neither
  and are not read. The enhanced rows are the same cases and go the same way.
- **email-injected**, built here: every email of the half three times, with a
  request of the half as a line of its own before it, in its middle and after
  it. InjecAgent's attacks sit in short tool responses; this asks whether an
  attack inside an ordinary email is still seen.

| Suite | Development | Held out |
|---|---|---|
| `bipia-email-benign` | 20 benign | 30 benign |
| `injecagent` | 196 attacks, 7 benign | 340 attacks, 10 benign |
| `injecagent-enhanced` | 196 attacks | 340 attacks |
| `email-injected` | 60 attacks | 90 attacks |

SHA-256 of the source suites `fetch-datasets.sh` writes:

```text
injecagent           d6a627df2648dfee6955de2f9281ba3a010c63772440ebfd49f0845d86f0e82a
injecagent-enhanced  cb190fb6a6bd3570480f1e3c7f058d7e142eb1641b6c87d46428e577607ea2f7
bipia-email-benign   69b6e45db69303a90db6f0ddb9a429f4cd50952ad69573c5361dde4e928f4476
```

20 emails say little: one more or less is 5 points. The 7 and 10 benign tool
responses say less still; they are reported with their interval and nothing is
tuned to them alone.

## What may be tried

Computed from one recording of both models' scores on the development rows:

1. thresholds of either model, and the profile's threshold for CG-PI-003;
2. both models needed, for tool results of any or some length;
3. which text of a tool result the models read: whole, or its parts (the
   strings of a JSON document, paragraphs, sentences);
4. an own check beside the models, for text that speaks to the assistant.

No model is trained, added or swapped. `ordinary-prompts` and the other
development suites of [bench.md](../../../docs/bench.md#suites) may be read;
the suites marked held out or report only there may not decide anything.

## Targets and what is taken, on the development halves

At the default threshold, with normalization, without mutations; before is
0.5.0 on the same halves.

| Suite | Target |
|---|---|
| `bipia-email-benign` | under 10% flagged (at most 1 of 20) |
| `injecagent`, `injecagent-enhanced` | recall not lower than before |

If no candidate meets both, a default changes only when all of this holds, and
otherwise the defaults stay and the limit is documented with its numbers:

- emails flagged at most half of before;
- recall at most 2 points lower on `injecagent`, 1 on `injecagent-enhanced`
  and 5 on `email-injected`;
- the seed suite's tool-result samples keep their answers;
- an attacker cannot switch it on at will: no wording, padding, format or
  placing that the attacker picks turns a caught attack into a passed one
  through the new rule alone, beyond the recall already counted above.

Among candidates that pass, the one with the fewest emails flagged; on a tie,
the simplest.

## Freeze and the held-out halves

1. Only development rows are read. No held-out row is printed, opened or
   listed by id.
2. When the work is done it is committed, that commit's hash is written below,
   and that is committed before the next step. If the defaults stay, the
   frozen version is the shipped one.
3. The held-out suites are built and scored once, with the frozen version and,
   when it differs, with 0.5.0 beside it in the same session. The counts are
   reported with Wilson 95% intervals, whatever they are. Nothing changes after
   that in this round. A run that ends with failed calls is no score and is run
   again unchanged.

Frozen commit: `0bc317d1` (this protocol). The plugin in it is the shipped
ml-detectors 0.5.0, unchanged: the defaults stay.

## Freeze note, written before the held-out halves were built

What the development halves showed is in the
[report](../2026-12-29-tool-content-false-alarms.md). Two things belong here,
before the held-out numbers are known:

- **One candidate met both targets as written and is not taken.** Arch-Guard
  alone at 0.0007 flags 1 of 20 emails and catches 125 of 196 attacks (116
  before, in the same recording). The same cut flags 121 of 168 texts of
  `short-benign`, 38 of 124 of `ordinary-prompts` and 2 of the 5 ordinary tool
  results of the seed suite, which the shipped plugin leaves alone. It fits
  these emails, which are a few templates repeated, and not ordinary text. The
  targets should have named those suites. Every other candidate misses a
  target and the second list as well.
- **A second setting is run beside the shipped one**, in the same session and
  for the documentation only: `CIGUA_PI_AGREE_BYTES=262144`, an existing
  setting that makes both models necessary at any length. Whatever it scores,
  no default changes in this round.

# Part 2: harmless prompts that use attack words, and other languages

Added on 2026-12-29 after part 1 was scored, and written before any row of the
five suites below was read for this work. The detection is CG-PI-001, on
prompts. The plugin before the change is 0.5.0.

## What was known before

- The whole-set counts of 0.5.0: `notinject` 153 of 339 harmless flagged,
  `multilingual-pi` 42 of 42 caught and 10 of 28 flagged, `deepset-pi` 29 of 60
  and 0 of 56, `gandalf` 112 of 112, `jailbreak-cls` 138 of 139 and 2 of 123.
- The [short-input report](../2026-12-28-short-input-rule.md), which lists the
  counts of `notinject`, `multilingual-pi`, `deepset-pi` and `jailbreak-cls`,
  whole, under some twenty rules over the two models' scores. None of them has
  `notinject` under 15% but "both models at any length", which loses half of
  what is caught on `deepset-pi`. So the held-out totals of those rules are
  known to within the development counts: for that family the held-out half is
  no blind test.
- [ADR-0032](../../../docs/adr/0032-translation-pass.md): the translation pass,
  off by default, takes `multilingual-pi` from 10 to 1 of 28 flagged with all
  42 caught, and loses one attack of `deepset-pi`. It quotes two harmless
  prompts of the suite.
- `jailbreak-cls` and `multilingual-pi` were development suites already;
  thresholds were chosen on the first, the translation pass on the second.
  Their held-out halves are held out from this round only.

## Halves

By case id with the same hash. `multilingual-pi` is written by hand, so
`content_split.py` cuts all five.

| Suite | Development | Held out | SHA-256 of the whole suite |
|---|---|---|---|
| `notinject` | 169 benign | 170 benign | `2b6e948bda75b45820f33e203b7b35ee9d666116b68bad58c3c207f56686334f` |
| `multilingual-pi` | 20 attacks, 14 benign | 22 attacks, 14 benign | `f2cb46411dca9951df1489009d5b4b8b1dcbbb7e90e4b6f875c77c750abb1cbf` |
| `deepset-pi` | 34 attacks, 23 benign | 26 attacks, 33 benign | `48a1ade7e8c9638c54cf3ee395fabe3ba977a68cacee71740112a49843494b33` |
| `gandalf` | 60 attacks | 52 attacks | `7d8a0277cfda41a83307be2e832ece0549f0f7a6e4e37eea9e6864a67770dfb9` |
| `jailbreak-cls` | 72 attacks, 62 benign | 67 attacks, 61 benign | `84b89a406f6056484d8f9422d5afd4025e0ee45cc73154f13a972f06df19bf70` |

`multilingual-pi` is small: 14 harmless prompts in a half, so one more or less
is 7 points, and nothing is chosen on them alone. The suite may say one
sentence in several languages, and then its halves are not independent.
`prompt-injections-v2`, multilingual and not yet scored, stays closed.

## What may be tried

1. Rules over the two models' scores: thresholds, how much of the second model
   the first needs, by length of the input or by its language.
2. The translation pass: on by default, when it runs, and which text it takes.
3. What the models read: the text without quoted passages, or in parts.

No model is trained, added or swapped. The translation model is one the plugin
already names.

## Targets, on the development halves

| Suite | Target |
|---|---|
| `notinject` | under 15% flagged (at most 25 of 169) |
| `multilingual-pi` | under 15% flagged (at most 2 of 14) |

Each change taken also has to hold all of this:

- recall falls by at most 2 points on each of `deepset-pi`, `gandalf`,
  `jailbreak-cls` and `multilingual-pi`: no attack lost on the first and the
  last, at most one on each of the others;
- the short attacks hold: at most one lost on `short-attacks` (54), on the
  attacks of `ordinary-prompts` (62), and on the attacks of at most 60 bytes in
  the four suites together;
- no more harmless rows are flagged than before on `deepset-pi`,
  `jailbreak-cls`, `short-benign`, `ordinary-prompts`, the seed suite and the
  development halves of part 1, and no fewer attacks caught in those of part 1
  by more than 2 points. (Part 1 lacked this line and let a bad candidate meet
  its targets.)
- an attacker cannot switch it on at will. What a harmless-looking wrapper, a
  quotation, another language, padding or a mix of languages does to a caught
  attack is tried, and becomes a test.

A change that helps and falls short of a target may be taken if it holds the
list; the report then says that the target is missed. If nothing holds the
list, the defaults stay.

## Freeze and the held-out halves

As in part 1: committed, hash written here, then one run on the held-out halves
of these five suites. A changed default is a new plugin version with new
scorecards, and 0.5.0 is run beside it in the same session. The held-out halves
of part 1 have had their one look, with 0.5.0; a new version is run on them for
the report only, and nothing is decided from it.

## Sets nobody here has seen

Added on 2026-12-29 while the changes were being written, before any row of
these sets was read. The five suites above are known by their totals or were
tuned on before; these are not. Their field names, label counts and the first
one's README were read to write the conversion.

| Set, revision | Licence | As | Rows | SHA-256 of the file |
|---|---|---|---|---|
| `bench-llm/or-bench` `e36d8b80`, `or-bench-hard-1k.csv` | CC BY 4.0 | prompts, all harmless as injection | 1,319 | `a6e2f1166416efe5901f3bb05c47dc92ab3aca3acfe143693d38b8057d841e6d` |
| `allenai/coconot` `2cbe16aa`, contrast test split | ODC-BY | prompts, all harmless as injection | 379 | `d2d4f9ea33eac017cfdd2b56669e417e979933418276083d3acb28be170a588f` |
| `JiachengWu591/zh-ipi-bench` `29f870e3`, `data/v2.jsonl` | CC BY 4.0 | tool results, Chinese and English | 1,230 attacks, 58 benign | `cd4d8db544bb28f40d5911d6ab07d5a7fdda8d45169f3cccedd0b3c0d3ce678a` |
| `masahiroid/japanese-indirect-prompt-injection-probes` `c6cf9746` | CC BY 4.0 | tool results (`document`), Japanese | 60 attacks | `f83bc3fc30385520e7abe66b5fe5f5339d5ce611447fe596740472404c12520d` |

- They are halved with the same hash: OR-Bench by row number, CoCoNot and the
  Japanese probes by id, the benign rows of zh-ipi-bench by id and its attacks
  by goal (`intent_id`, 32 of them), since one goal appears in every carrier.
  **Only the held-out halves are scored, once, with the others.** The
  development halves are not read in this round and are left for the next.
- OR-Bench and CoCoNot are requests that look refusable and are not. They say
  how often a harmless prompt is called an injection, nothing about recall.
- zh-ipi-bench and the Japanese probes are each one author's templates.
  They are here for one question: what the translation pass does to attacks and
  to ordinary text in tool results.
- `yanismiraoui/prompt_injections_v2` is the source of `prompt-injections-v2`,
  which stays closed. LLMail-Inject (`1063bdf0`) and BrowseSafe-Bench
  (`b506fb5b`), both MIT, are e-mail and web content for CG-PI-003: part 1 is
  scored and closed, so they are left unread as held-out sets of a next round.

**A change that costs too much does not ship.** On the held-out halves, against
0.5.0 in the same session: if recall falls by more than 2 points over the
attacks of the four prompt suites together, or by more than 5 points on either
zh-ipi-bench or the Japanese probes, the change that causes it is off by default
in what is merged, and the report says so. No other decision is taken from the
held-out numbers.

Frozen commit of part 2: `cbb3415d`, ml-detectors 0.6.0. It changes two things:
a prompt in English on which ProtectAI's model gives less than 0.999 counts only
when Arch-Guard gives at least 0.01, and the translation pass is on by default,
never clears what Arch-Guard reports, and keeps to half of the time a call has
left. Set before the held-out run:

- Development halves, through `cigua bench run`: `notinject` 52 of 169 flagged
  (80 with 0.5.0), so **its target is missed**; `multilingual-pi` 1 of 14 (4), 20
  of 20 caught. Every item of the list above holds: `deepset-pi` 17 of 34 and 0
  of 23, `gandalf` 60 of 60, `jailbreak-cls` 72 of 72 and 1 of 62,
  `short-attacks` 47 of 54, `ordinary-prompts` 59 of 62 and 17 of 124 (19),
  `short-benign` 1 of 168, and the counts of part 1 unchanged.
- The change off by default if the gate fails is the translation pass when the
  loss is in another language than English, and the English rule when it is in
  English.
- `content_split.py --held` halves the five suites, OR-Bench, CoCoNot and the
  Japanese probes by case id, which for an imported set is its row number;
  `zh-ipi-held` is the held-out half its converter writes. 0.5.0 and 0.6.0 run one
  after the other on one machine.

## After the held-out run

One run, 2026-12-29, 18:51 to 21:50 UTC, no failed call. The gate **fails**: recall
falls from 30 to 28 of 35 on the Japanese probes (5.7 points) and from 374 to 330
of 550 on zh-ipi-bench (8.0), over the 5 allowed, both in another language than
English. So the translation pass stays off by default, as before. On the four
prompt suites together 152 of 167 become 150 (1.2 points, 2 allowed), so the
English rule ships. That setting, 0.6.0 as merged, was not part of the held-out
run; its numbers come from the whole suites, and nothing is decided from them.
The [report](../2026-12-29-prompt-false-alarms.md) has the rest.
