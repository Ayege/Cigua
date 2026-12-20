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
