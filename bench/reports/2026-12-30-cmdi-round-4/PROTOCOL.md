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
