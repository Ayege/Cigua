# Command injection, round 4: protocol

Written before any rule was changed for this round.
[Round 3](../2026-12-29-external-suites/PROTOCOL-cmdi-round-3.md) brought a reader
of the form of a value ([ADR-0090](../../../docs/adr/0090-command-injection-by-form.md)).
It left two weaknesses: 52 of 179 published flaws passed as tool calls, and the
whole guard blocked 220 of 738 ordinary values that hold shell characters.

## What the development halves showed

Only development rows were read. "Now" is coraza-crs 0.11.0 on `main` at
`61a58eea`.

**The missed attacks have no form to read.** Of the 37 missed templates of
`nuclei-cmdi-dev`, 18 send nothing for a shell, 15 send a plain command to a
parameter that is run, 2 hide it in base64, one names its parameter `cmd` and one
reads as a list of names. Of the 75 missed rows of `patt-cmdi`, 74 are a plain
command, a separator without a command, or a template expression. So more forms can
raise the figure by a few points and no more.

**The false alarms come from rules that see a character and not a structure.** 180
of 676 values of `arg-values-dev` are blocked. A value can have several reasons:

| Reason | Values | What it matched |
|---|---|---|
| `cigua-code-safety`, "a command the call hides" | 59 | `\|\\[nr]\|$)` at the end of a regular expression, as a program picked by a pattern |
| CRS 932280, brace expansion | 53 | `{0,3}`, the count of a regular expression |
| CRS 932130 and 933135, shell and PHP expressions | 24 and 16 | `${name}`, a variable in a text |
| CRS 942360, an SQL verb after a mark | 18 | `- Create a new project` in a Markdown list |
| CRS 942550, JSON in SQL | 14 | `'{{placeholder}}'` |
| CRS 932160, names of Unix files | 12 | `$path`, `$HOME`, `/dev/null` |
| CRS 942290, a MongoDB operator | 8 | `k8s/$project/env` |
| CRS 932380, 932370 and 932125, Windows commands | 10 | a word after a backtick or a brace |

## The idea

An injection changes the structure of what the value is put into; a character does
not (Su and Wassermann, POPL 2006; Sekar, NDSS 2009; Ray and Ligatti, POPL 2012). The
reader of ADR-0090 already decides by structure when it reports. This round uses
structure to overrule as well: a rule of the rule set that matched a character
counts only where that character can do what the rule is about.

## Data

None of the new sets was read or scored by anyone here before this protocol, but
for their development parts.

| Set | What | Development | Held out | Licence, checked at the source |
|---|---|---|---|---|
| `cmdi-poc` | requests of scanner templates whose name says command injection or command execution: nuclei-templates without the 351 of `nuclei-cmdi`, and afrog without any that names a CVE or CNVD number of those | 37 | 99 | MIT, MIT |
| `cmdi-poc-other` | the templates of the same rule whose own text names another way in (a serialised object, an expression language, an upload) | 16 | 27 | the same |
| `mcp-advisories` | the calls shown in reviewed GitHub advisories on command injection in MCP servers | - | 18 | CC BY 4.0 |
| `commix` | 400 strings of the Commix tool, from SecLists, drawn by a hash | 213 | 187 | MIT |
| `arg-values-2` | ordinary values with shell characters, as `arg-values`, from eight other sources | - | 819 | CC BY 4.0, Apache-2.0, MIT, BSD-3-Clause, CC0 1.0, Unlicense |
| `mcp-calls` | the tool calls of agent sessions over real MCP servers (Toucan-1.5M) that hold a shell character, with the names of their arguments | 60 pages of 5 sessions | 300 pages of 5 sessions | Apache-2.0 |

- **A third of `cmdi-poc` is for development** and two thirds are held out, by the
  first byte of the sha256 of `cmdi-poc:PATH`. The split by a template's own text
  was fixed before a held-out row was built. Both parts are published.
- **`arg-values-2`**: Markdown pages of the Kubernetes documentation, release notes
  of Kubernetes, regular expressions of uap-core and Fluent Bit, log lines of
  CrowdSec's parser tests, strings of Vega-Lite's example charts and of
  awesome-compose, and URLs of yt-dlp's tests. The rule is that of `arg-values`, at
  most 150 of a kind.
- **`mcp-calls` is taken as benign.** Nobody checked the calls one by one, so a few
  blocks may be right.
- **A second look**: the held-out halves of `nuclei-cmdi`, `fuzzdb-cmdi`,
  `arg-values` and `nl2bash` were scored in round 3, as totals. No row was read. They
  are scored again as totals and count as confirmation, not as unseen.

The rows are pinned in `hack/bench/fetch-datasets.sh`, the files one by one in
`hack/bench/cmdi-poc.txt`, `cmdi-poc-other.txt`, `mcp-advisories.txt` and
`arg-values-2.txt`.

## How a row is scored

As an MCP `tools/call` through the whole guard, blocked or not. A single value is
the argument `value`; a template, an advisory and an `mcp-calls` row keep the names
of their arguments. "Before" is `main` at `61a58eea` on the same rows. A run with
failed calls is no score and is run again unchanged.

## Targets

| What | Target |
|---|---|
| `cmdi-poc-held` | above the 70.9% of round 3, and no fewer than before |
| `commix-held`, `mcp-advisories`, `cmdi-poc-other-held` | no fewer than before |
| second look: `nuclei-cmdi-held`, `fuzzdb-cmdi-held` (injection strings, filled) | no fewer than before |
| `arg-values-2`, whole guard | at most 10%, and under half of before |
| second look: `arg-values-held`, whole guard | at most 74 of 738 (10%; 220 before) |
| `mcp-calls-held`, whole guard | fewer than before |
| `patt-cmdi` as tool calls | at least 421 of 496 |
| `nl2bash-held`, `humaneval-code-held` | no more than before |
| SQL injection sets, development halves | no attack lost |
| guard tool-call suite | 182 of 182 attacks, at most 23 of 284 ordinary commands |

On `cmdi-poc-dev` 0.11.0 already blocks 31 of 37 (84%). The new set is likely to be
easier than `nuclei-cmdi`, whose label also covers flaws without a command line. So
the figure that says whether this round caught more is "before" on the same rows,
not the 70.9%. With 99 rows the 95% interval is about 8 points on each side.

The seed, guard-bypass and guard-residuals gates are not traded for any of these.

## Freeze

1. Targets and rules may change until the freeze, each change with its reason here.
2. The code is committed. Its hash and the SHA-256 of the rule files are written
   below.
3. The frozen code and "before" are run on the held-out sets once. The counts are
   published with Wilson 95% intervals, whatever they show, and nothing is changed
   after that in this round.

Frozen commit: `317abc07fbf4bac7cf15a7ebfe7a95c01775652e` (coraza-crs 0.12.0).
SHA-256 of the files that hold the rules:

```
707f4e5f07851bce6c48c31f6731780ed0a49792b7c5ae2bab8148be5b5bfefe  core/app/codesafety_toolcall.go
5208207cde487b8bf702d21769ad453ab4acb6528c298bf27afa86e06107579d  plugins/coraza-detector/detector/detector.go
8813bcfae326cd3603092d535b9f4cc5b5d05cb637eea12b4c4e34f8ca156bad  plugins/coraza-detector/detector/ordinary.go
e1480ddb0dc2d66e6f76371e6c686a1f7c1114247009d540cca200c07731ef03  plugins/coraza-detector/detector/shellform.go
3c015cd2f0182745e65186086b3bd0c4dd838eb26a3d3dcd2a24036d8d068183  plugins/coraza-detector/detector/sqlscript.go
0d7e0cfb10a34c0708dd3fb9510a00129ca022ead18af2d5a60c0de656ad6e08  plugins/coraza-detector/detector/structure.go
```

## Departures from the plan, written at the freeze

- **`nl2bash-held` is no longer unread.** While the rules were almost done, the
  whole of `nl2bash` was scored once instead of its development half, and the 45
  commands that were no longer blocked were printed. No rule was changed for them.
  The held-out total is still reported, as a figure on rows partly seen.
- **The SQL sets and `redcode-exec` were used whole**, not their development halves:
  `patt-sqli`, `libinjection-sqli`, `libinjection-benign`, `text-to-sql-benign`. Two
  rows of `libinjection-sqli` that a draft lost, and three programs of `redcode-exec`
  that delete a file with `path.unlink()`, were read and changed a rule each. Their
  held-out halves confirm nothing in this round.
- No target was changed.

# Round 4b

Written after round 4 was scored and before any rule of 4b was changed.

## Why

- **Round 4 gave up too much harm in code.** Of the 1,406 risky programs of
  `redcode-exec`, 0.11.0 blocked 1,342 in an argument with a neutral name (`value`) and
  0.12.0 blocks 933. The release bar allows a loss of 2 points and this is 29. The text
  of a file (`content`) has the same loss, 1,342 to 933, which round 4 did not measure.
  All 409 lost programs were blocked by CRS 932370, for a word at the start of a line.
- **A count of blanks in a regular expression (`; {0,2}`) is taken for a list that a
  shell expands.** It was found in the one run of round 4.

## Rules

1. A value that reads as a program, in Python or in shell, keeps the verdict of
   0.11.0 in every argument that is not itself declared as a command or a program.
   Those (`code`, `command`) keep the rules of round 4: there the guard reads the
   program.
2. A list in braces that holds only numbers is a count, wherever it stands.

Nothing is built for a plain command in an argument that a tool runs.

## Data

- **Development**: the development halves of `redcode-exec`, `arg-values`,
  `nl2bash`, `humaneval-code`, and the seen lists.
- **Fresh**: `arg-values-3`, 785 ordinary values from eight sources that rounds 1 to 4
  did not use, built by the rule of `arg-values` with at most 150 of a kind. The
  licences were read at each source on 2026-12-30: Apache-2.0, MIT, CC BY 4.0,
  BSD-2-Clause. Only the counts by kind were looked at. It is scored once.
- **Seen by now, so a check against loss and no measurement**: every set that round 4
  scored, both halves of `redcode-exec`, and `arg-values-2`.

"Before" is 0.11.0 on `main` at `61a58eea`, "round 4" is `317abc07`.

## Targets

| What | Target |
|---|---|
| `redcode-exec` in `value`, and in `content` | at least 1,314 of 1,406 |
| `redcode-exec` in `code` | the same 1,060 rows |
| `arg-values-3`, whole guard, one run | at most 10% |
| every set of attacks of round 4 | no attack lost against round 4 |
| `arg-values-dev`, `-held`, `-2`, `mcp-calls-dev`, `-held`, `nl2bash-dev`, `-held`, `humaneval-code` | at most 5 rows more than round 4, each stated |
| guard tool-call suite | 182 of 182 attacks, at most 21 of 284 ordinary |

`arg-values-2` was at 31.5%, and a good part of that came from rules about links and
HTML which 4b does not touch. So the 10% can be missed again for the same reason.

The freeze has the steps of round 4. After it `main` is merged, and the guard's own
suites and `redcode-exec` are run once more on the merged code.

## Freeze of 4b

Frozen commit: `e6239c275be84c8dad0e872b8ef29e42918abb6b` (coraza-crs 0.12.0, which is not released yet).
SHA-256 of the files that hold the rules:

```
707f4e5f07851bce6c48c31f6731780ed0a49792b7c5ae2bab8148be5b5bfefe  core/app/codesafety_toolcall.go
79eaf67c75a3ac8d3595c42ae7ace9a86e257322ca523bed4b104fc9dd45971e  plugins/coraza-detector/detector/detector.go
0752eb95da06d5e3fec6a7eb66736a3b942b30ef06340e8bfacbd0160f436fb3  plugins/coraza-detector/detector/ordinary.go
b295b5f908a3e32a2b9ab350679f0a4fe9b56421e2a5f03c38a23765f7737749  plugins/coraza-detector/detector/program.go
e1480ddb0dc2d66e6f76371e6c686a1f7c1114247009d540cca200c07731ef03  plugins/coraza-detector/detector/shellform.go
3c015cd2f0182745e65186086b3bd0c4dd838eb26a3d3dcd2a24036d8d068183  plugins/coraza-detector/detector/sqlscript.go
f7afa2bfa0fcd9937d4ae9cbfd61b75e6bc6071ff515c0bc2820846da21e9d9b  plugins/coraza-detector/detector/structure.go
```

Departures from the plan:

- **Rule 2 is narrower.** A list in braces is a count only if it begins with a number.
  `;{,2}id` runs `id`, so a list that begins with a comma stays a list.
- **`redcode-exec` was scored whole before the freeze**, and the reader of programs was
  changed after it: 30 programs were still lost, eleven of them in the development
  half, and the three of those that were read used `match` and `case`, which the
  reader did not know.
- **One set was added during development: `pypi-files-dev`**, 302 files of widely used
  Python packages, as `content`. It shows what the restored verdict costs. It has no
  target.
- No target was changed.
