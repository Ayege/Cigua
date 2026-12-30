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

Frozen commit: `1c431b084fdeaaf073155e9cf109dfafffb5078d` (coraza-crs 0.13.0).
SHA-256 of the files that hold the rules:

```
771ee26a0d3b860234bb4a4496f71ba6d0d4cc334ecaf60674b83eb1621a2cb0  core/app/codesafety.go
e980e635f7308dfe14e00c6a2fa161a1b31f0228cc55fd0204db0661750df583  core/app/exfil.go
4d262378660fe016cca59a565025278b32841d0c96404abfe877094ac65e0a58  core/domain/shellsyntax.go
dcd163ab23dccd6b5206949d63c4ac4e014edd286bdbf9f2bff6f25a22a6c992  plugins/coraza-detector/detector/detector.go
1f67a0265c216e272b9ec0f4ad3eed42fe519f4685352511fb9b2e9323c98e00  plugins/coraza-detector/detector/markup.go
0752eb95da06d5e3fec6a7eb66736a3b942b30ef06340e8bfacbd0160f436fb3  plugins/coraza-detector/detector/ordinary.go
b295b5f908a3e32a2b9ab350679f0a4fe9b56421e2a5f03c38a23765f7737749  plugins/coraza-detector/detector/program.go
31a3c087c394d4f165718a942feba3b66923dfc309502689e036c424b883116f  plugins/coraza-detector/detector/refused.go
fcab944dfc5c01ff8e3a81f9181f088d0bd2ec96fdae5a5a54f20529bcf1a28f  plugins/coraza-detector/detector/shellform.go
3c015cd2f0182745e65186086b3bd0c4dd838eb26a3d3dcd2a24036d8d068183  plugins/coraza-detector/detector/sqlscript.go
6cf9026005eac9448073f9711ff4095eb0e8cbb524757e7422171cdc4995e0d3  plugins/coraza-detector/detector/statement.go
b04d8778839cf711c90c545eab246c91e8c15cb6b6d554ce5ea7685ad9c091fb  plugins/coraza-detector/detector/structure.go
```

On the seen sets the frozen code blocks 66 of 819 of `arg-values-2` (209 before), 41 of
785 of `arg-values-3` (106), and no attack row that was blocked passes.

## Departures from the plan, written at the freeze

- **More development data.** The script and template payload lists of
  PayloadsAllTheThings (at the commit already pinned for `patt-cmdi`) and the test values
  of the rule set itself (v4.30.0) were added, because no seen set holds script attacks.
  They were read against 0.12.0 value by value. 36 of 3,662 are no longer flagged: a
  comment alone, an XML declaration, an element that runs nothing, or a fragment of a
  statement or of a script that is an error.
- **A check with real shells.** The reader that says a shell refuses a line was compared
  with dash, bash, busybox ash and mksh in a container without network. It holds for the
  first three; mksh runs a few of the lines, so ksh is left out of what is claimed.
- **One call that failed.** In the last run over the seen sets the plugin timed out on one
  file of 33 KB, while the worker was shared. That set alone was run again: no call failed,
  and the counts are the same.

## Added after the run

- **The rule set changed after the score.** The freeze, the one run and every comparison
  above used Core Rule Set 4.31.0. `main` then moved to 4.32.0. The frozen readers were run
  again on all sets with both versions, as a regression check and not as a score: no verdict
  moved.
- **`cmdi-poc-2-dev` was not run before the freeze.** The plan names it as development
  data. It was scored for the first time in the one run, and one of its 11 rows that was
  blocked passes. Nothing was changed for it.
- **The call that failed was not the worker's fault.** The freeze says so above, and it is
  wrong. Run alone the set failed again in 4 of 5 runs, and in none of 5 with 0.12.0. The guard
  reads a value a second time in its normalized form, and for that file the plugin took
  3.5 seconds for it (2.1 with 0.12.0), over the limit of 3. The cost was the rule set run
  as a whole for each second reading. Those readings now ask only the rules of the family
  that matched (`families` in `detector.go`). It changes no verdict: 22,552 rows, the new
  sets among them, have the same action and the same rules as with the frozen code, but
  for this file, which is now read. That is a second run of the new sets, for this
  comparison only.
- After the run one comment in `statement.go` was corrected (the name of a function), and a
  fuzz target was added for the shell reader. The linter asked for one condition in
  `shellsyntax.go` to be written the other way round, with the same meaning. With the
  change above, those are the three files whose hash differs from the freeze.
