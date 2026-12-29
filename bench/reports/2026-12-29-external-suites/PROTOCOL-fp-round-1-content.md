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
