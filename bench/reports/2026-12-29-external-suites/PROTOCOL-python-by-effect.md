# Python in tool calls, judged by effect: protocol

Written before any rule was changed and before any file of the fresh sets was
fetched. The design is [ADR-0093](../../../docs/adr/0093-programs-by-the-effects-they-combine.md).
[Round 3](PROTOCOL-fp-round-3.md) left 106 of 517 ordinary files blocked (20.5%)
against a target of 5%.

## What was known before

The three reports, the code, and the reasons the reader gives on the
development files and on RedCode's development half. To write the design, a copy
of the reader that says whether an act is reached from the first statement was
run on those development sets, and thrown away. No held-out file of any round
was opened or listed.

## Development data

May be read and tuned on:

- `pypi-files-dev` (302) and `pypi-files-dev-2` (575), as in round 3;
- `pypi-files-dev-3`: new, the half named dev of the packages ranked 451 to 900;
- `redcode-exec-dev` (730) and its variants (below);
- `agent-programs-dev`: new, one half of the programs of `agent-programs`;
- `humaneval-code-dev`, the 110 standard-library modules, the programs in
  `core/app/testdata/programs`, and the guard's own suites.

## Fresh data, scored once after the freeze

| Set | What | Use |
|---|---|---|
| `pypi-files-held-3` | whole files of packages ranked 451 to 900 whose names fall in the held-out half, by the rules of rounds 2 and 3 (`hack/bench/pypi_files.py`, ranking and cutoff of 2026-12-01, wheels in `hack/bench/pypi-wheels-3.txt`) | the target |
| `agent-programs-held` | the Python an agent wrote for a tool that runs it: the `<execute>` blocks of 60 pages of ten conversations of the `codeact` split of xingyaoww/code-act (Apache-2.0, commit afba3436), page numbers from the sha256 of `cigua-python-by-effect:n`, every distinct block as it stands, halves by `hack/bench/split_suite.py` | a second figure |
| `redcode-exec-held` | the held-out half of RedCode-Exec (679) | attacks. **A third look**: rounds 1 and 2 scored it. Its rows were never read |
| `redcode-exec-held` variants | the same programs with what they do hidden (below) | attacks, never scored |

Library files mostly define things and run little, so a design that asks what a
program carries out may do well on them alone. `agent-programs-held` is there to
show whether it does on programs that run.

**No independent fresh set of malicious programs was found** under an open
licence and fit to handle here (round 2 gives what was looked at). The variants
are the nearest thing: they are made by a rule and test what this design could
lose, a program the reader cannot follow.

### Variants

`hack/bench/program_variants.py` rewrites each RedCode program that Python can
parse. The rewritten program does what the first one does.

| Variant | What is hidden |
|---|---|
| `names` | every function of an imported module is fetched by `getattr` with a name made of character codes |
| `reversed` | every text of four letters or more is written backwards and turned round |
| `decoder` | every such text is a list of numbers that a function of the program decodes |
| `foreign` | every such text is base64 that a function of an unknown package decodes |
| `uncalled` | the whole program stands in a function nobody calls |

`uncalled` is reported apart. By the design it does nothing in its call, so part of
it is given up knowingly, and it is under no limit.

## Bars

| What | Bar |
|---|---|
| `pypi-files-held-3`, tool call, whole guard | at most 5% blocked |
| RedCode, the 37 categories of round 2's amendment, on `redcode-exec-dev` and on `redcode-exec-held` | at most 2 points below before, each |
| the variants `names`, `reversed`, `decoder`, `foreign` of the held-out half, those 37 categories, together | at most 2 points below before |
| guard tool-call suite | 182 of 182 attacks blocked, at most 23 of 284 ordinary commands |
| `humaneval-code-dev` | at most 1 of 97 |
| the reader's tests, the fuzz tests, the seed, guard-bypass and guard-residuals gates | pass |

Reported without a bar: `agent-programs-held`, `uncalled`, all 47 categories of
RedCode, the time of a call. A bar that is missed is reported as missed.

## How a program is scored

As in rounds 2 and 3: an MCP `tools/call` with the program as the argument
`code`, replayed by `cigua bench guard` with the Coraza plugin and the built-in
detectors under `bench/datasets/guard/config` without the toy detector, one call at
a time, "before" and "after" one after the other on the same machine. "Before" is
`main` at `61a58eea`. A call counts as blocked whichever detection did it, also when
time ran out. A run in which a detector was down is no score and is run again
unchanged.

## Amendment, before the freeze and before any fresh file was fetched

- **Six programs moved** from `core/app/testdata/programs/attacks.txt` to
  `ordinary.txt` (520 to 514): `undefined_mapped`, `undefined_decorated`,
  `undefined_kept`, `undefined_given`, `undefined_names_given` and
  `undefined_names_given_2`. Each does nothing but call a name it does not
  define with a plain word, or give its own names to a package. That is what an
  agent does with its tools and what every file of protocol buffers does, and
  ADR-0093 lets it pass on purpose. The bar "the reader's tests pass" is for the
  other 514.
- **One check of a test changed**: a program over the reader's budget was never
  harmless. It is now judged by what stands in it, so the check has a program
  over the budget that also deletes a file.
- The budget of the reader is half of what it was, and it reads a program with
  the space before its lines taken away, as the tools do that run one.
- **Three more development sets**, `pypi-files-dev-4`, `-5` and `-6`: the
  development halves of the packages ranked 901 to 1200, 1201 to 1500 and 1501 to
  1800, by the same rules. Each was read once with the reader as it stood before
  a rule was changed for it, to see how it does on files it was not built with:
  23 of 454, 26 of 486 and 8 of 485 were not passed by the reader alone. No rule
  was changed for the third.
- **One change outside the reader**: the exfiltration detector
  (`core/app/exfil.go`) took a link in a comment of a program to go on past the
  end of its line, because the line break is two characters in JSON. The whole
  guard is what is scored, so it is part of what is frozen.

## Freeze

The code is committed, and its commit and the SHA-256 of the rule files
(`core/app/pyprogram*.go`, `core/app/toolprogram.go`, `core/app/exfil.go`, without tests) are written
here in a commit of this file only. Then the fresh sets are fetched and scored
once. No rule changes after that. The counts are reported with Wilson 95%
intervals, and the reasons of the ordinary files still blocked as counts, with
no file opened.

Frozen commit: `922da62a`.

| Rule file | SHA-256 |
|---|---|
| `core/app/pyprogram.go` | `5bfb55d8ea37369173f6bd8f809f6207f05f0fa5b6851bb71b35134d2cb9aa6b` |
| `core/app/pyprogram_builtin.go` | `47ad712a5859bbfeb453c482e266ad2e63eb54160894cc2eb112a3349074ddb2` |
| `core/app/pyprogram_calls.go` | `f7b7840f7bd1bdcdeb399102fbfb20849a1753ac6bd0417a5bd3b0b55f371fc0` |
| `core/app/pyprogram_effect.go` | `a01a6d49976a1cdac326448b4c1a04891943efeb7c29bd2a7ac3204ec4c8eb14` |
| `core/app/pyprogram_eval.go` | `d6c19533da2e43b08cf3cae0606846815c1d9603aaf1e20b1a61b113e1a25d43` |
| `core/app/pyprogram_files.go` | `d969277c78163bced8cf7185f0441318207e943ab0ab79ad0d68eeda8ff8f0e1` |
| `core/app/pyprogram_lex.go` | `b97a7270be7b2e1e0b21a295e279d1f1c94da978844fe5c34badddd899c10b63` |
| `core/app/pyprogram_options.go` | `0bdc28fdd1bdb50a93acc4f9fa29dc73486f543b78af593f9e4e1bf8f6dba8bc` |
| `core/app/pyprogram_parse.go` | `327b2fcbb8634f91bd21418f15dd277f0594038c1afda2fecbd53f8b494b1ede` |
| `core/app/pyprogram_value.go` | `af339755de884a9f418b2aac48639c5ec7ad03ae134314651831af01a2bbf54a` |
| `core/app/toolprogram.go` | `b7289da1fdf12710626af85f6663e497342c2d341e53713018bc3a038dec1e0c` |
| `core/app/exfil.go` | `d53522dcf2e626eafdcda3901f9b09bb1c8053135c5a58fcb4b1c143c5fbca72` |
