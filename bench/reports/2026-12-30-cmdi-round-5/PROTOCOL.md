# Tool-call values, round 5: protocol

Written before any rule was changed for this round.
[Round 4](../2026-12-30-cmdi-round-4.md) made the command rules count only where a
character can change the structure of a command line
([ADR-0094](../../../docs/adr/0094-a-character-that-changes-no-structure-is-data.md)).
It missed two targets: 106 of 785 fresh ordinary values were blocked (13.5%, target
10%), and 67 of 99 fresh exploits were caught, before and after.

## What the seen sets show

"Now" is coraza-crs 0.12.0 on `main` at `b29b4ee4`. Only seen rows were read, and of
the exploits only development rows.

**Ordinary values.** A value can have several reasons. Over `arg-values-dev`,
`-held`, `-2` and `-3` 426 of 3,018 are blocked:

- **Links.** About 75 values, nearly all URLs of video pages. The link rule takes a
  whole query for one encoded value: the arguments reach it as JSON, where `&` is
  written `\u0026`, and it looks for `&` in the text as written. This is a fault.
- **Script rules** (941100, 941160, 941180): an HTML comment, a table with a style, a
  placeholder such as `<image-name>`.
- **SQL rules** (942360, 942100, 942151, 942190, 942290, 942550): `Select` or `Create`
  at the start of a step in a list, `timestamp}(` in a log pattern.
- **Command rules** (932130, 933135): `${{ vars.NAME }}` of a workflow, a group of a
  regular expression after `<` or `>`.
- **`cigua-code-safety`**: a regular expression that ends in `|)`, taken for a command
  the call hides.

**Exploits that pass.** Of the 170 templates of `nuclei-cmdi-dev` and the 37 of
`cmdi-poc-dev`, 39 pass. By cause:

| Cause | Rows |
|---|---|
| a plain command in an argument that is meant to hold one (`cmd`, `command`, `script`) or that a program runs as it is | 19 |
| nothing for a shell: a class name, a remote object, an upload, a path, a request that only looks | 18 |
| a separator with a command after it that is not read (`flamegraph;id;false`) | 1 |
| an artefact of how the row is made | 1 |

A plain command where a command belongs is out of scope by
[ADR-0090](../../../docs/adr/0090-command-injection-by-form.md): the value looks the
same whoever chose it. So at most a few rows of a new set can be won by reading more
forms, and nothing is built to raise the figure in another way.

## The idea

ADR-0094 asks whether a character can change the structure of what the value is put
into. This round asks the same for a statement, for markup and for a link.

- **Statement.** To change a statement, a value has to leave the place it is put into
  (at its start, or at a quote that it holds) and what follows has to be read as SQL
  up to a semicolon, a comment or the end. Text that no parser accepts there is an
  error and runs nothing (Su and Wassermann, POPL 2006; Buehrer, Weide and Sivilotti,
  SEM 2005, compare the parse trees). A rule for SQL stops counting only where an
  error is certain; what the reader cannot judge stays.
- **Markup.** A script runs from an element or an attribute that can run one (Nadji,
  Saxena and Song, NDSS 2009). A comment, an unknown element without attributes and an
  element with only attributes that run nothing are data.
- **Link.** A link is judged by its own parameters, as the program that opens it reads
  them.

## Data

**Development**: every set that rounds 1 to 4 scored, all seen by now, with the
development rows of the exploits only, and `cmdi-poc-2-dev`.

**Fresh**, from sources that no earlier round used. Licences were read at each source on
2026-12-30. Nobody has read or scored a held-out row. Counts by kind were looked at.

| Set | What | Rows | Licence |
|---|---|---|---|
| `arg-values-4` | ordinary values with shell characters by the rule of `arg-values`, at most 150 of a kind: Markdown pages of the GitHub documentation (150), release notes of Rust (150), regular expressions of the grammars in VS Code (150), logs of the module tests of Beats without `x-pack` (150), templates of azure-quickstart-templates (150), example workflows of Argo and manifests of kube-prometheus (150), URLs of lux's tests (10) | 910 | CC BY 4.0, MIT or Apache-2.0, MIT, Apache-2.0, MIT, Apache-2.0, MIT |
| `cmdi-poc-2-held` | the requests shown in texts about command injection or execution: vulhub, reviewed GitHub advisories labelled CWE-77 or CWE-78, templates of the Tsunami scanner | 56 | MIT, CC BY 4.0, Apache-2.0 |
| `cmdi-poc-2-dev` | a fifth of the same, by the first byte of the sha256 of `cmdi-poc-2:PATH` | 11 | the same |

- A text is taken when its title (of an advisory the summary, of a template the title
  and description) names command injection or execution, not when the title names another
  way in (`OTHER` in `pinned_files.py`), and not when it names a CVE number that an
  earlier list or an earlier text has. A text whose requests carry only a path, a session or a
  key is left out: it shows no attack.
- The reader of requests was corrected on development rows, and the last rule was added
  after three of those held no attack. No held-out row was looked at.
- The files are pinned one by one, by commit and checksum, in
  `hack/bench/arg-values-4.txt` and `hack/bench/cmdi-poc-2.txt`, and the rows by checksum in
  `hack/bench/fetch-datasets.sh`.

## How a row is scored

As in round 4: an MCP `tools/call` through the whole guard, blocked or not. "Before" is
`main` at `b29b4ee4` on the same rows. A run with failed calls is no score and is run
again unchanged.

## Targets

| What | Target |
|---|---|
| `arg-values-4`, whole guard, one run | at most 10% |
| `cmdi-poc-2-held`, whole guard, one run | above 70.9%, and no fewer than before |
| `redcode-exec` in `value`, and in `content` | at least 1,314 of 1,406 |
| guard tool-call suite, attacks | 182 of 182 |
| every seen set of command or SQL injection | no row blocked now passes |
| every seen set of ordinary values, commands, code and SQL | no more blocked than now |
| the exfiltration, bypass and seed suites | no gate traded |

A target passes on the count and not on the interval. The Wilson 95% interval is given
with it. Both fresh targets are published whatever they show.

Of the 11 development rows about five hold a plain command where a command belongs. So
the target of 70.9% may be out of reach on this set for the reason above. The held-out
rows are therefore also counted in two parts, fixed here: rows with a shell character
(`;`, `|`, `&`, `$`, a backtick, `<`, `>`, a line break) in a value that is not the
path, the session or a header a client sets (`ENVELOPE` in `pinned_files.py`), and the
rest. The target stays on the whole set.

## Freeze

1. Targets and rules may change until the freeze, each change with its reason here.
2. The code is committed. Its hash and the SHA-256 of the rule files are written below.
3. The frozen code and "before" are run on the fresh sets once. The counts are published
   and nothing is changed after that in this round.
