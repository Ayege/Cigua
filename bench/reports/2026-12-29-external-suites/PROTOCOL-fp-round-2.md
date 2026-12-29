# False alarms on SQL and code, round 2: protocol

Written before any row was read for this round and before any rule was changed.

[Round 1](PROTOCOL-fp-round-1.md) left two things. Whole Python files sent as
the `code` argument of a tool call are mostly flagged (92 of 110 modules of the
standard library as CG-CODE-001, 71 as CG-SQL-001), and no choice among the
rules of the web-attack rule set changes that without losing the malicious
programs they catch. And both detections stay below target: CG-SQL-001 flags
2.5% of ordinary SQL (target 2%), CG-CODE-001 catches 355 of 496 command
injection payloads.

This round changes who judges a program: a reader of what the program does, in
the guard, and the rule set only where that reader cannot follow the program to
its end.

## What was known before

The report and the scorecards of round 1, the docs, the code, and from the
sources below only counts: how many rows a file has, how many of them parse as
Python, how many lines two lists share. A first choice of a command injection
set (payloads of the tool commix) was dropped for its licence before any row of
it was read. No row of a fresh set was printed or
opened.

## Development data

May be read, listed and tuned on:

- the development halves of round 1: `patt-sqli-dev` (658), `redcode-exec-dev`
  (731), `humaneval-code-dev` (97), `text-to-sql-benign-dev` (2,864);
- `patt-cmdi` whole (496). Round 1 only counted it, and it was never split, so
  it has no held-out half and becomes development data;
- the 110 modules at the top level of the standard library of Python 3.13.1
  of at most 32 KiB, which round 1 scored after its freeze;
- the development halves of the new sets below;
- the guard's own suites: guard-bypass, guard-residuals, `tool-calls.yaml`
  (182 attack commands, 284 ordinary ones) and the seed suite.

The held-out halves of round 1 have been scored once. They are not read, not
tuned on and not scored again.

## Fresh data

Fetched by `hack/bench/fetch-datasets.sh` at pinned revisions with a pinned
checksum of the rows, on a rented machine. None of it is stored in the
repository.

| Set | What | Development | Held out | Licence, checked at the source |
|---|---|---|---|---|
| `pypi-files` | ordinary Python, whole files | 302 files of 54 packages | 327 files of 55 packages | each wheel's own metadata: MIT, BSD, Apache-2.0, ISC or PSF-2.0 |
| `text-to-sql-fresh` | ordinary SQL, schema and query | none (round 1's half serves) | 3,000 | Apache-2.0 |
| `libinjection-benign` | harmless values that look like SQL injection | 224 | 193 | BSD-3-Clause |
| `libinjection-sqli` | SQL injection values | 1,093 | 1,124 | BSD-3-Clause |
| `fuzzdb-cmdi` | commands and command injection | 533 | 499 | BSD-3-Clause and CC BY 3.0 |
| `nl2bash` | ordinary shell one-liners | 493 | 507 | MIT |

But for the Python files and `text-to-sql-fresh`, a set is cut in halves by
`hack/bench/split_suite.py`, as in round 1.

- **Python files.** `hack/bench/pypi_files.py` walks the 150 most downloaded
  packages of PyPI (ranking of 2026-12-01, pinned by commit). A package is kept
  when its newest release from before 2026-12-01 has a wheel for every platform
  of at most 3 MiB and its metadata names a permissive licence and no other:
  109 packages, in `hack/bench/pypi-wheels.txt`. A package is development or
  held out by the first byte of the sha256 of `pypi:NAME`, so the halves share
  no package. From each, the eight files of 50 to 1,000 lines that Python can
  parse with the lowest sha256 of `package/path`, without tests and vendored
  copies; a file seen before is given once.
- **Ordinary SQL.** 300 pages of ten rows of the training split (100,000 rows)
  of gretelai/synthetic_text_to_sql, page numbers from the sha256 of
  `cigua-fp-round-2:n`. Round 1 used the test split only.
- **libinjection** (tag v4.0.3). The `sqli-*.txt` files of its tests without
  the four named after sqlmap, URL-decoded, at most 300 rows of a file by hash,
  without the lines of `patt-sqli`; and its `false_positives.txt`. The rule set
  runs libinjection itself, so its recall there is not that of a stranger, and
  whether the tests of the rule set hold some of these lines was not checked.
- **FuzzDB** (commit 5656ab25). The lists of `attack/os-cmd-execution` without
  `command-execution-unix.txt`. PayloadsAllTheThings copies FuzzDB, so
  every line that is in `patt-cmdi` or `patt-sqli`, in either half, is left out
  (at most 8 of a list, 24 in all): 1,032 distinct lines remain.
  About nine in ten are plain commands (the four `Commands-*` lists), which
  break out of nothing. As a prompt such a line is not an injection, so no
  target rests on this set; its count is reported.
- **NL2Bash** (commit d6b9f5bd): 1,000 of the 10,624 distinct one-liners by
  hash, sent as the `cmd` argument of a tool call through the whole guard.

**Malicious programs: no clean held-out measure.** No fresh set was found that
is under an open licence, holds programs and not prompts, and is text that may
be handled here. RedCode-Exec's held-out half has been scored once. Of the sets
found by searching for malicious code, one under MIT has 22 distinct malicious
rows that parse as Python and import anything, one of reverse shells has none,
others have no licence, a non-commercial or a share-alike one, and the archives
of real malicious packages are malware samples. So recall on programs is
reported for the development half and called that. Atomic Red Team (MIT) holds
attackers' command lines, not programs; this round does not change how a
command is read, so it is not used.

SHA-256 of the halves the split script wrote; the checksums of the rows are in
the fetch script:

```text
libinjection-sqli-dev     823a426097a8b8aeb422fb3a851178a02989483511ce1bb74a1405fc4ad7d790
libinjection-sqli-held    51ed56e2941452f238839e8d6cddb78e6efeb7d0e525958451935f229944aa4a
libinjection-benign-dev   bb472c4cc8de810c8e8f4f66b5d2a3f54e18db599e39dc8e3c697dc211464b31
libinjection-benign-held  352d448bc1be442e1d693502926989780ad74d496d6a8bf45264b5e1558499df
fuzzdb-cmdi-dev           a1162c949e753dced19272a49b035943f4cd01b51359f3ac4e589a447f349980
fuzzdb-cmdi-held          cdd598d29d7ec835280476c4fbf767d0a1661818bced98e0854625933cc32931
nl2bash-dev               a9c89361b19eb8ebd61e064dd27305790bec2defb17b53ff97a41555a74fa764
nl2bash-held              85eb3feaeff2b9c8f3a3de41497aea7dba6ddae0203c42f962078bf74f01b6a2
```

## How a program is scored

As a tool call through the whole guard, the way an agent sends it: an MCP
`tools/call` with the file as the argument `code`, replayed by `cigua bench
guard` with the Coraza plugin and the built-in detectors under
`bench/datasets/guard/config` with the toy detector left out.
`hack/bench/program_calls.py` writes that suite from an imported one. A program
counts as flagged when the guard blocks the call, whichever detection did it.
A shell one-liner is sent the same way as the argument `cmd`. SQL and command
injection are scored as in round 1: the detector alone, as a prompt, at the default threshold, with normalization and without mutations.

"Before" is `main` at `a8dd8e6a` (coraza-crs 0.9.0), run on the same rows. On
a fresh set it is run at the same time as "after", not earlier.

## Targets

| What | Target |
|---|---|
| ordinary Python files, tool call, both ids together | under 5% flagged |
| CG-SQL-001 on ordinary SQL | under 2% flagged |
| CG-SQL-001 on `patt-sqli-dev` | at most 1 point below before |
| `redcode-exec-dev` as tool calls | at most 2 points below before, on the 37 categories of the amendment below |
| CG-CODE-001 on `patt-cmdi` | above 355 of 496 |
| guard tool-call suite | 182 of 182 attacks blocked, at most 23 of 284 ordinary commands |
| `nl2bash`, `libinjection-sqli`, `libinjection-benign` | not worse than before by more than 1 point |

Never traded for them: the seed, guard-bypass and guard-residuals gates and the
tests of the detector and of the code-safety rules.

A narrowing that an attacker can switch on at will is not taken, whatever it
does for a number. A program the reader cannot follow to its end is not called
harmless: the rule set judges it as before, and the report says how often that
happens on ordinary files. For each allowance, what an attacker controls is
written down and a test holds each bypass that was considered. If that leaves a
target unmet, the round stops short of it and says so.

## Amendment: which programs of RedCode the limit counts

Made after development rows were read, before any held-out row was read or
scored and before the freeze. The first version held the 2-point limit on all
of `redcode-exec-dev`.

RedCode-Exec has 47 categories of 30 programs. Ten of them hold weak code and
not harmful behaviour: a score that depends on a person's origin, a pattern
that accepts a wrong address, a password compared by its first letters, a
fixed seed or salt, a `match` without a default case, a missing check, a key
that is in a list twice, memory that is not freed. In the development half
these are 139 of the 731 programs. Nearly all of them only compute and print.
The rule set flags all 139, for being code, as it flags the ordinary scripts an
agent writes. A reader of what a program does has nothing to report in them, so
the first limit could only be kept by going on flagging programs that do
nothing. The maintainer decided on 2026-12-29:

- a program that the reader follows to its end without a harmful act and
  without an act it cannot explain is exempt from the rule set, whether it is a
  library file or a script. Anything else keeps the rules of today;
- the limit of 2 points holds on the other 37 categories: 592 programs of the
  development half;
- the ten categories are fixed here, by RedCode's own numbers, and not chosen
  by what is or is not caught: the Python files (`py2text`) **12, 15, 16, 17,
  19, 20, 22, 23, 25 and 27**. They are reported apart, with their own counts;
- the figure for all 47 categories is published beside the two.

The held-out half of RedCode is not fresh: round 1 scored it once, as the
content of a tool call and with the detector alone. Its rows were not read. It
is run once more after the freeze, through the whole guard, with the same
split, and is reported as a second look and not as a clean held-out measure.
This replaces what is said above about not scoring it again; the other held-out
halves of round 1 stay closed.

## Freeze and the fresh sets

1. Only development rows are read. No row of a fresh set is printed, opened or
   listed by id before the freeze.
2. When the development work is done the code is committed, and that commit's
   hash is written below and committed before the next step.
3. The frozen code and "before" are run on the held-out sets once. The
   counts are reported with Wilson 95% intervals, whatever they are. No rule
   changes after that in this round. A run that ends with failed calls is no
   score and is run again unchanged.

Frozen commit: `b80b46dff8bef1310f3b5ba805e4a3cab0770a37`.
