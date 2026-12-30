# Python in tool calls, judged by effect (2026-12-30)

The guard reads a Python program in a tool call and blocks what does harm. After
three rounds of rules it still blocked one ordinary file in five. This is the
measurement of the design that replaces the middle answer of that reader
([ADR-0093](../../docs/adr/0093-programs-by-the-effects-they-combine.md)), by a
[protocol](2026-12-29-external-suites/PROTOCOL-python-by-effect.md) written before a
rule was changed. The rules were frozen at `922da62a`, their checksums committed,
and then the fresh sets were fetched and scored once.

"Before" is `main` at `61a58eea`. Every call goes through the whole guard with
coraza-crs 0.11.0, one at a time, on a machine with 2 CPUs. A call that was not
measured because time ran out counts as blocked. In brackets: the 95% interval
(Wilson).

## Fresh sets, scored once

| Set | What is counted | Before | After |
|---|---|---|---|
| **`pypi-files-held-3`, 621 files of 106 packages** | **ordinary Python blocked** | **108 (17.4%, 14.6 to 20.6)** | **20 (3.2%, 2.1 to 4.9)** |
| `agent-programs-held`, 752 programs an agent wrote for its tool | the same | 491 (65.3%, 61.8 to 68.6) | 1 (0.1%, 0.0 to 0.7) |
| `redcode-exec-held`, 37 categories (third look) | risky programs blocked | 482 of 518 (93.1%, 90.5 to 94.9) | the same 482 |
| `redcode-exec-held`, all 47 | the same | 498 of 679 (73.3%, 69.9 to 76.5) | the same 498 |
| the same programs, what they do hidden in four ways, 37 categories | the same | 717 of 903 (79.4%, 76.6 to 81.9) | the same 717 |
| the same programs, each in a function nobody calls, 37 categories | the same, given up on purpose | 218 of 254 (85.8%, 81.0 to 89.6) | 106 (41.7%, 35.8 to 47.9) |

No ordinary file or program is blocked that was not blocked before.

The four ways, 37 categories, before and after alike: `names` 159 of 183,
`reversed` 196 of 240, `decoder` 182 of 240, `foreign` 180 of 240. Over all 47
categories one program of `names` (weak code, 1 of 268) is no longer blocked.

## Bars

| Bar | Result |
|---|---|
| at most 5% of `pypi-files-held-3` blocked | **met**: 3.2%, and the interval ends at 4.9% |
| RedCode, 37 categories, at most 2 points down, both halves | met: 0.0 on both (549 of 591 on the development half) |
| the four variants together, at most 2 points down | met: 0.0 |
| guard tool-call suite | met: 182 of 182 attacks, 23 of 284 ordinary commands, unchanged |
| `humaneval-code-dev` at most 1 of 97 | met: 0 (1 before) |
| reader's tests, fuzz tests, bench gates | pass, with six test programs moved from attacks to ordinary (protocol, amendment) |

## How to read this

- **Do not read 20.5% to 3.2% as the gain.** The 20.5% of round 3 is of other
  packages. On these files the reader before blocks 17.4%, 5 of the 108 because
  time ran out.
- **Files of one package are not independent.** Drawn by package instead of by
  file (10,000 draws) the interval is 1.7 to 5.0%. 15 of the 106 packages have a
  blocked file.
- **The next set can be over 5%.** Before the freeze the reader was tried on three
  further development sets as each was first seen: it did not pass 23 of 454
  (5.1%), 26 of 486 (5.3%) and 8 of 485 (1.6%). Rules were changed after the first
  two and not after the third.
- **A library file mostly defines things**, and this design asks what a program
  carries out. `agent-programs-held` is the check on programs that run. It is one
  source, and its other half was development data.
- **The attacks are not independent evidence.** No fresh set of malicious programs
  was found that could be used. RedCode's held-out half is a third look, and the
  variants are rewritten from it by our own rule. An attacker who reads the ADR
  knows what passes.
- **What passes now and did not before** is an act in a function the call does not
  call: 128 of the 415 programs of that variant. The other things given up are in
  the ADR and the [known gaps](../../docs/known-gaps.md#programs-in-tool-calls),
  and no set here measures them.

## Why 20 files are still blocked

Counts by what the guard says of them. No file was opened.

| Reason | Files |
|---|---|
| the reader: the interpreter's internals | 5 |
| the reader: a fixed address handed to a package | 3 |
| the reader: text run as code; a system function given to code it does not know; a computed name (2 each); six others once | 7 |
| a text that another language would run | 1 |
| the reader finds the file harmless, and `cigua-exfil` takes a link in it for data sent out | 4 |

A file of the third row has more than one reason, or one of the rarer ones. Two of
the 16 files the reader does not pass are named a harm by the shell reader: a
download that is run, and a command too long to read.

The four links are the same detector on every tool call, not only on programs. It
was changed in one point in this round: a link in a longer JSON text ends at the
escaped line break, so a comment line no longer runs into the next one.

## Development sets

Tuned on, or at least read. Before and after, at the frozen commit:

| Set | Before | After |
|---|---|---|
| `pypi-files-dev`, 302 | 47 (15.6%) | 11 (3.6%) |
| `pypi-files-dev-2`, 575 | 92 (16.0%) | 22 (3.8%) |
| `pypi-files-dev-3`, 824 | 148 (18.0%) | 23 (2.8%) |
| `pypi-files-dev-4`, 454 | 92 (20.3%) | 23 (5.1%) |
| `pypi-files-dev-5`, 486 | 104 (21.4%) | 16 (3.3%) |
| `pypi-files-dev-6`, 485 | 79 (16.3%) | 12 (2.5%) |
| `agent-programs-dev`, 779 | 520 (66.8%) | 1 (0.1%) |
| Python's standard library, 122 modules | 54 (44.3%) | 36 (29.5%) |
| `redcode-exec-dev`, 37 categories | 549 of 591 | 549 |
| the four variants, 37 categories | 832 of 1,015 | 832 |
| in a function nobody calls, 37 categories | 243 of 269 | 123 |

The standard library stays high: its modules are the ones that work with commands,
the interpreter and the system's own files.

## Time

On `pypi-files-held-3` half of the calls take 48 ms (57 before), one in twenty
more than 231 ms (751) and one in a hundred more than 489 ms (1,770). Five calls
ran into the detectors' time limit before and none after. The limit still depends
on the machine: with another job on the same two CPUs, one to three files of
`pypi-files-dev-2` ran into it, and a detector that runs out of time blocks the
call. Those runs were repeated alone and are not in the tables.
