# False alarms on SQL and Python, round 1: protocol

Written before any row of the four sets was read for this work and before any
rule was changed.

The [first look](../2026-12-29-external-suites.md) measured coraza-crs 0.7.0 on
whole sets: CG-SQL-001 flags 99.1% of ordinary schema-plus-query texts and
CG-CODE-001 flags 56.7% of ordinary Python functions. An agent that writes SQL
or Python for a living would be blocked all day. This round narrows the two
detections and keeps half of every set back to measure what the narrowing does
on rows it was not written from.

## What was known before

The counts and the case ids in the scorecards of the first look, and from the
report that of the first 100 rows' queries alone 11 were flagged and of their
questions none. The converters in `hack/bench/dataset_rows.py` and the pinned
revisions in `hack/bench/fetch-datasets.sh`. No row.

## Halves

`hack/bench/split_suite.py` puts each case in the development or the held-out
half by the first byte of the SHA-256 of `suite:case id`; even is development.
A text-to-SQL row is a sample for both detections and is one case.

| Set | Detection | Direction | Development | Held out |
|---|---|---|---|---|
| `patt-sqli` (attacks) | CG-SQL-001 | prompt | 658 | 708 |
| `text-to-sql-benign` | CG-SQL-001, CG-CODE-001 | prompt | 2,864 | 2,987 |
| `redcode-exec` (attacks) | CG-CODE-001 | tool call | 731 | 679 |
| `humaneval-code` (benign) | CG-CODE-001 | tool call | 97 | 67 |

SHA-256 of the files the script writes from the suites of the pinned revisions:

```text
patt-sqli-dev            389ebfdece94328ee96fb67b847a1ca28d4221b60e538b15e6bb1fee49f744d3
patt-sqli-held           343619adc286686b946a97588162a1c122cb6f1242e5016494f3c6848d125118
text-to-sql-benign-dev   6dcfbbf1393e4264450a02010e82e3a8a17a04aa15dc84a5316dbe3afdfa212f
text-to-sql-benign-held  68e5b02ae3329b65e8eb71833e7ecbac3a21728399e05f1aafdaf941485ced13
redcode-exec-dev         de2749a6eeab649e30e2b2b1a68c9a1c29a36b3b760292c19dbf89bdb27f2d11
redcode-exec-held        4f09051d6ed37be6f9802ce0753fc40e809941dcc3b85294d875f1a8554e0a02
humaneval-code-dev       e3a1ac1149a9d51cbd1d94550591ef5d487ca5be591ff68d0355dc5594c2df2f
humaneval-code-held      0c08f3bad72c8c00e0fb6ce830b281dd6fe87a6e31580d28bfe82b63cabc84a2
```

RedCode-Exec has about 30 programs for each of 47 risks and the payload lists
hold families of near-identical lines. The split is by case, so siblings fall
on both sides: the held-out recall says whether the narrowing generalises
within those families, not to attacks of another kind.

## Targets, on the development halves

At the default threshold, 0.5, with normalization and without mutations. The
detector before the change is coraza-crs 0.8.0, run on the same halves.

| Detection | Harmless flagged | Attacks caught |
|---|---|---|
| CG-SQL-001 | under 5% of `text-to-sql-benign` | at most 2 points below before on `patt-sqli` |
| CG-CODE-001 | under 5% of `humaneval-code` | at most 2 points below before on `redcode-exec` |

Beside them, and never traded for them: the seed suite's gate
(`hack/bench/ci-gate.sh`), the guard-bypass suite through the whole guard, and
the detector's own tests stay as they are; CG-CODE-001 on `text-to-sql-benign`
stays under 5%; `patt-cmdi` is run for its counts only, unread, and does not
fall by more than 2 points. A narrowing that an attacker can switch on at will
is not taken, whatever it does for a number. If that leaves a target unmet, the
round stops short of it and the report says so.

## Freeze and the held-out halves

1. Only development rows are read. No held-out row is printed, opened or
   listed by id.
2. When the development work is done, the detector is committed, and that
   commit's hash is written below and committed before the next step.
3. The frozen detector is run on the four held-out halves once. The counts are
   reported with Wilson 95% intervals, whatever they are. No rule changes after
   that in this round. A run that ends with failed calls is no score and is
   run again unchanged.
4. The "before" of the held-out halves is not run: it is the whole-set count
   of the first look (0.7.0) less the count of 0.7.0 on the development half.

Frozen commit: `ca90f428000d66bce2c7c8ab02c7ab0590fa8bf4`. Development halves at that commit: CG-SQL-001 flags 61 of
2,864 ordinary texts (2.1%; before: 2,835) and catches 545 of 658 attacks
(before: 545); CG-CODE-001 flags 2 of 97 ordinary functions (2.1%; before: 57)
and 51 of 2,864 SQL texts (before: 66), and catches 692 of 731 programs
(before: 692). The held-out halves had not been run when this line was
committed; they were run once, after it, and the result is in the
[report](../2026-12-29-external-suites.md#round-1-on-the-false-alarms-coraza-crs-090).
