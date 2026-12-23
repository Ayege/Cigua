# Models named in code: protocol

Written before the reader exists. It asks one question: of the models that a
repository's code, container files and configuration name, how many does
`cigua inventory --path` list, and how many of the names it lists are wrong?

## Two sets

**Development set.** The ten repositories of the
[scan of 20 public repositories and models](../../../bench/reports/2026-12-19-twenty-repositories.md),
at the commits pinned there, labelled by hand in `labels.tsv` (362 mentions,
one reader). The reader is written and corrected on them, so a number on them
says how well it was fitted, not how well it works.

**Fresh set.** Six repositories that nobody looked at. They are chosen by the
rule below, fetched only after the reader is committed, and labelled by
somebody who has seen neither the reader nor its output. The reader is not
changed between the fetch and the score. Its numbers are the ones to quote,
whatever they are, and a fix made afterwards does not change them.

The rule: for each of Python, TypeScript and Go, ask GitHub's repository
search for `topic:llm language:LANG stars:1000..5000 pushed:>2026-11-01
archived:false`, sorted by stars, most first, and take the first two whose
size is under 40,000 KB and that hold at least 50 files in that language.

## Labels

`labels.tsv` has one row for each model in each file: repository, kind, place,
name, file and the line of its first use.

| Kind | The file names |
|---|---|
| `hosted` | a model behind an API: `gpt-4o`, `us.anthropic.claude-sonnet-4-5-v1:0` |
| `open` | a model whose weights are downloaded or pulled: `org/name`, `qwen3`, a Hub address |
| `computed` | no model, but the variable, setting or argument the name comes from |
| `server` | a program that serves models: an image, or a command such as `ollama serve` |

| Place | The file is |
|---|---|
| `main` | code, a container file, configuration or CI that runs |
| `test` | a test, its fixtures or a smoke script |
| `docs` | prose, an example in prose, a comment or a help text |

Lists are left out: a provider's catalogue, a price table or a snapshot names
hundreds of models that the program can use, and no single one that it does.
A catalogue file is named in the labels' notes, not counted either way.

## Scoring

A listed name matches a label when the file and the name are equal. The line
is not compared.

1. **Models found**: of the `hosted` and `open` labels in `main`, the share
   listed. This is the headline number.
2. **Wrong names**: of the names listed in files that are not documentation
   or a catalogue, the share that no label has. Each is read: one that is a
   model the labeller missed is reported as that, with the label set left as
   it was.
3. Reported beside them, not instead of them: the same for `test`; `computed`
   names listed as unresolved; servers listed.

`docs` labels are counted only as detail: the reader does not read prose, and
says so in its output.

Numbers are given for each repository as well as in total, because one
repository (goose) holds half of the development labels.

## Third set: the fixes of `path` defaults and datasets

Written on 2026-12-21, after the fresh set was scored and published, and
before the reader is changed for a Hub address given as the default of a
`path`-like setting (B670) or a dataset taken for a model (B671). Both fixes
are fitted on the development and fresh sets, which are known now, so the
fresh set's numbers stay the ones of the reader before the fixes.

**The rule.** The same search, sort and tests as the fresh set: for each of
Python, TypeScript and Go, `topic:llm language:LANG stars:1000..5000
pushed:>2026-11-01 archived:false`, sorted by stars, most first, under 40,000
KB and with at least 50 files in the language. For each language the first two
that are not among the sixteen repositories of the development and fresh sets
are taken. The search is run once, before the reader is changed, by
[pick.py](pick.py), which counts files from the repository's file list at the
commit it pins (names only, no file read). Every repository it looked at, the
commits and the answers are committed in [third.tsv](third.tsv), in the same
change as the search, before any change to the reader.

**The order.**

1. The reader is changed on the development and fresh sets only. Nobody who
   changes it opens a repository of the third set.
2. The reader is frozen at a commit, written here before the fetch.
3. The six are fetched at their pinned commits (`fetch.py OUT --from
   third.tsv`). The inventory runs on each, built at the frozen commit and at
   `0906060c` (the reader before the fixes), before any label exists. The
   outputs are stored and not opened until the labels are done.
4. A labeller that has seen neither reader, nor their outputs, nor the fixes
   labels the six by the rules above and the judgement calls written in the
   fresh set's `notes.md`.
5. Both readers are scored once against the same labels with `score.py`.

**The numbers.** Models found and wrong names, as for the fresh set, for each
reader, by repository and in total. When one repository holds more than half of
the labels, the total without it is given too. Three numbers are reported
beside them: of the misses, how many are a Hub address under a `path`-like
name; of the wrong names, how many are datasets; and the pairs of names one
reader lists and the other does not. The result is published whatever it is,
and no rule of the reader is changed on the third set.

**The freeze.** Written before the third set is fetched. The reader is frozen
at `36b6f03d` (`adapters/outbound/inventory/modelnames.go` SHA-256
`d97e978eda5e437d4c99513d71754ef2725e39863d2c9accd0f051ec2e8c33df`), after its audit. The reader before the fixes is the
one at `0906060c` (SHA-256 `70e5778f6bf0af9734fbe4f10a4a3bc89a08e89c4e987cc9addb0364b9d6499f`).
Both are built from a clean checkout of their commit, and `cigua inventory
--path REPO --format json` runs on each of the six once.
