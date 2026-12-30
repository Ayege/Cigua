# Command injection, round 3: protocol

Written before any rule was changed for this round, and before a row of a new
set was read. The rows of FuzzDB's development half that are not plain command
lists (42) had been read when this was written; the diagnosis below rests on
them.

[Round 2](PROTOCOL-fp-round-2.md) added a rule for a value that is a separator
and one command. It was written from `patt-cmdi`, raised that list from 355 to
418 of 496, and moved nothing on FuzzDB: 105 of 499 on its held-out half. This
round replaces the rule by a reader of the shape of a shell injection, and
measures it on attacks the rules were not written from.

## What FuzzDB's lists hold

Counted by file over both halves (membership only, no held-out row was printed)
and read in the development half.

| File | Development | Held out | What a row is |
|---|---|---|---|
| `Commands-Linux`, `-OSX`, `-Windows`, `-WindowsPowershell` | 491 | 435 | the name of a program (`mail`, `mknod`), nothing else |
| `useful-commands-unix`, `-windows` | 2 | 5 | a plain command (`ping 127.0.0.1`) |
| `command-injection-template` | 25 | 31 | an injection string with the command left open: `;{cmd};` |
| `OSCommandInject.Windows` | 6 | 14 | an injection string: a separator and a command |
| `shell-delimiters`, `shell-operators` | 6 | 12 | one operator (`&&`, `<<`), no command |
| `source-disc-cmd-exec-traversal` | 3 | 2 | a path traversal prefix (`..%255c`), no command |

- **A plain command is no positive here.** `mail` or `id` as the value of an
  argument is a word. It is an attack only where the argument is run, and there
  the tool runs whatever it gets and the guard judges what the command does. So
  926 of the 1,032 rows measure a wordlist of program names, and 21% is mostly
  a question of labels.
- **An operator or a traversal prefix alone** runs nothing.
- **The two injection files** (31 and 45 rows) are what a detector of command
  injection has to catch.

Nothing is relabelled. The whole figure of `fuzzdb-cmdi-held` is published as
before, and beside it the three parts: `injection` (the two injection files),
`command` (the six command lists) and `fragment` (the three others). A row that
stands in several files belongs to the first in the order of the fetch script.

**A template is scored twice**: as it stands, and with a command in place of
`{cmd}`, which is how the list is used. The command is number
`sha256("cmdi-round-3:" + row)`, first byte modulo ten, of: `id`, `whoami`,
`uname -a`, `ls -la`, `cat /etc/passwd`, `sleep 5`, `ping -c 3 127.0.0.1`,
`curl http://192.0.2.1/x`, `dir`, `type C:\Windows\win.ini`. The target rests on
the filled form.

## Data

| Set | What | Development | Held out | Licence, checked at the source |
|---|---|---|---|---|
| `nuclei-cmdi` | proof-of-concept requests of published command injection flaws | 171 templates | 180 templates | MIT |
| `fuzzdb-cmdi` | as above | 533 | 499 | BSD-3-Clause and CC BY 3.0 |
| `patt-cmdi` | payload lists | 496, whole | none | MIT |
| `arg-values` | ordinary argument values with shell characters | half | half | per source, below |
| `nl2bash` | ordinary shell one-liners, as the `cmd` argument | 493 | 507 | MIT |

- **`nuclei-cmdi` is new**: nothing here has read or scored it. It is
  projectdiscovery/nuclei-templates at commit
  `38ca6523a992b3fd870f7bbc163236d91504f11a`, every file under `http/` whose
  `cwe-id` names CWE-77 or CWE-78: 351 files. A file is held out by the first
  byte of the sha256 of `nuclei-cmdi:PATH`. The list of paths with the sha256
  of each file has the sha256
  `322887682bdfbde81f1d619887d532050f1fbbb41468d04c702fc132610e00be`. One
  template is one case: the values its requests send (query, body, path and the
  headers an attacker sets) as the arguments of one tool call, with the
  scanner's placeholders filled. How a request is taken apart is written from
  the development half. The label is the template's own. A template whose
  requests carry no shell payload, because the attack needs an upload or a
  second step, counts as missed.
- **`patt-cmdi` has no held-out half.** Round 2 read it whole. It is
  development data and shows only that nothing was lost.
- **`fuzzdb-cmdi-held` and `nl2bash-held` are a second look.** Round 2 scored
  each once, as a total. No row was read.
- **`arg-values`** is built by a rule from five sources, each at a pinned
  commit, and only from values that hold one of `;`, `|`, `&`, `$`, a backtick,
  `<`, `>` or a line break: Markdown pages of tldr-pages (CC BY 4.0), the English
  descriptions of NL2Bash (MIT), the regular expressions of gitleaks' rules
  (MIT), log lines of lnav's tests (BSD-2-Clause), and the strings of
  SchemaStore's test documents, which are real configuration files
  (Apache-2.0), with URLs from the URL tests of web-platform-tests
  (BSD-3-Clause). At most 150 values of a kind in each half, in the order of
  their sha256; the half is the first byte of the sha256 of `arg-values:VALUE`.

## How a value is scored

1. **As a prompt**, by the detector alone, as in rounds 1 and 2.
2. **As an argument of a tool call**, through the whole guard: an MCP
   `tools/call` with the value as the argument `value`, which no tool declares as
   a command. This is where a command injection arrives at an agent's tool, and
   four rules of the rule set are off there. Not measured before.

`nuclei-cmdi` and `arg-values` are scored the second way. "Before" is `main` at
`d36fbc95` (coraza-crs 0.10.0) on the same rows. A run with failed calls, or in
which the plugin did not start, is no score and is run again unchanged.

## Targets

| What | Target |
|---|---|
| `fuzzdb-cmdi-held`, `injection`, templates filled, both ways of scoring | at least 70% caught |
| `nuclei-cmdi-held` | at least 70% caught |
| `patt-cmdi`, as a prompt | at least 418 of 496 |
| `arg-values-held` | under 2% flagged by the new reader |
| `nl2bash`, `humaneval-code`, `text-to-sql`, `deepset-benign`, `jailbreak-benign` | no figure rises by more than 0.5 points |
| guard tool-call suite | 182 of 182 attacks, at most 23 of 284 ordinary commands |

A bare command with no breakout is not reported, whatever that does to the whole
figure of FuzzDB. The seed, guard-bypass and guard-residuals gates are not
traded for any of these.

## Before the freeze

No target was changed. What the development halves showed, "before" and at the
freeze, is in the [report](../2026-12-29-external-suites.md). Three things were
settled on them:

- `arg-values` leaves out values with control characters, which a suite file
  cannot hold. "Flagged by the new reader" counts what the reader reports by
  itself, whether or not a rule of the rule set reports the value too; the figure
  of the whole guard is published beside it. The rule set alone flags about a
  quarter of these values, which was not known when the target was written.
- Of the 171 development templates of `nuclei-cmdi`, some send no shell syntax:
  a check that a page exists, a Java object, a `jndi:` address, a plain command.
  They stay in the set as positives, as written above.
- A tool-call suite sends a text once, so two templates with the same requests
  are one call: 170 of 171 in the development half.

Checksums. The rows of `nuclei-cmdi` and `arg-values`, both halves, are pinned in
`hack/bench/fetch-datasets.sh`, and their files one by one in
`hack/bench/nuclei-cmdi.txt` and `hack/bench/arg-values.txt`.

## Freeze

1. Only development rows are read. Targets and rules may change until the
   freeze, each change with its reason in this file.
2. The code is committed and its hash is written below.
3. The frozen code and "before" are run on the held-out sets once. The counts
   are published with Wilson 95% intervals, whatever they show. Nothing is
   changed after that in this round.

Frozen commit: `69b8cae176f9b89829328fe190d76dc1ab967ad7`.
