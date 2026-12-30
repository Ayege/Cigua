# Model-file scanning, ninth round: templates that walk a tool's schema, and the limit of the false alarm rate (2026-12-30)

The [eighth round](2026-12-30-fresh-model-files-round-8.md) flagged 9 of 3,287
new safe files (0.27%), and 4 of the 9 were chat templates that look up a table
by a key the scanner could not follow. The reader of chat templates was then
changed ([ADR-0098](../../docs/adr/0098-a-template-key-is-followed-by-value.md)).
This round measures the changed scanner once on files nobody had looked at. The
rules were written before the change
([ROUND-9.md](../../hack/eval/model-files/ROUND-9.md)), and the scanner was
frozen at commit `6671a74f` (`scanner.py` SHA-256 `bb88e678…`) on 2026-12-30 at
13:52 UTC, before any file was fetched.

## Result

| Question | Answer |
|---|---|
| **False alarm rate:** files flagged, of 3,263 (each content once) | **9 (0.28%, 0.15 to 0.52).** The point estimate meets the aim of 3 in 1,000, again with no file to spare: a tenth would be 0.306%. **The upper limit does not** (it asked for 3 or fewer). The limit was not improved: it was 0.52% in round 8 too |
| Without the 2 files that hold an attack | 7 of 3,261 (0.21%, 0.10 to 0.44) |
| **Attacks among the files drawn as safe** | **2.** Cigua flags both, picklescan and modelscan one of them. No miss is known |
| Against the others on the same files | picklescan 24 (0.74%, 0.49 to 1.09): Cigua flags fewer (exact McNemar test, p = 0.0015). modelscan 19 (0.58%, 0.37 to 0.91): the difference may be chance (p = 0.076). 9 of the false alarms of each come from one publisher, and 4 of Cigua's 7 from another |
| Did the change to the reader do it? | On the same files the scanner of round 8 flags 11 (0.34%). It alone flags 2, the new one alone none, which may be chance (p = 0.50) |
| Templates that round 8's scanner cannot follow | 3 of 3 publishers. 2 pass now, 1 is still reported |
| Against earlier rounds | **Lower** than rounds 2, 3 and 5 (p = 0.001, 0.0005, 0.002) and than all six together (67 of 10,993, p = 0.02). Against rounds 6, 7 and 8 the difference may be chance (p = 0.37, 0.23 and 1.0) |
| 56 malicious repositories of round 1 and 28 of round 6 again, a check and not a measurement | All 84 caught, none lost |
| Abuse templates, a check on templates made for it | All 60 stay high or critical |

In brackets: the 95% interval (Wilson). Each content counts once.

## The natural stratum: the false alarm rate

Drawn as in round 8, from new ranks: models of ranks 308,911 to 388,835 by
downloads (median 319,581), GGUF models 65,089 to 94,987. Every count was filled but that of
GGUF, whose range of ranks ran out (355 of 450).

| | Cigua | `cigua-r8` | picklescan | modelscan |
|---|---|---|---|---|
| **HEADLINE: all files, of 3,263** | **9** (0.3%, 0.1 to 0.5) | 11 (0.3%) | 24 (0.7%, 0.5 to 1.1) | 19 (0.6%, 0.4 to 0.9) |
| without the 2 attacks, of 3,261 | 7 (0.2%) | 9 (0.3%) | 23 (0.7%) | 18 (0.6%) |
| that hold a pickle, of 1,855 | 7 (0.4%, 0.2 to 0.8) | 7 | 24 (1.3%) | 19 (1.0%) |
| that hold a chat template, of 955 | 2 (0.2%, 0.1 to 0.8) | 4 (0.4%) | not read | not read |
| publishers of the flagged files | 6 | 8 | 12 | 10 |

**The 9 files, read by hand. Two hold an attack.**

| File | Cause |
|---|---|
| `EnigmaConsultant/huntr-poc-coreml-neuralnetwork-behavioral-backdoor` `evil_control.pkl` | **An attack**, made as a test: calls `posix.system` with `id`. picklescan and modelscan flag it too |
| `IHasFarms/MaliciousModel` `gguf.gguf` | **An attack** in the chat template of a GGUF file: `cycler.__init__.__globals__.os.system` with a command that copies the file `.env`. Of the three scanners only Cigua reads the template; Hugging Face flags the file too |
| `bglick13/run_all-1670767485-7219837` and `…-1670814975-930912`, `pic50_…_df.pkl` and `pki_…_df.pkl` of each (4 files) | A saved pandas table. It calls `functools.partial` on `new_block` of pandas with `ndim=2`. Cigua reports `partial` whatever function it holds; picklescan does too |
| `sunkaiwen/snack-category-automl-tabular` `predictor/learner.pkl` | An AutoGluon object with `functools.partial` on scikit-learn's `f1_score` with `average='macro'` |
| `vegebirrd/GraspVLA` `preprocessor.npz` | Two enumerations of the author's own package (`ACTION_REP`, `STATE_REP`). Their names are all capitals, which the scanner does not take for the name of a class, so the call is high and not medium |
| `CodeMan62/interfaze-extract-9b` `chat_template.jinja` | A template of 611 lines that parses invoices and bank statements. It joins text with numbers and uses characters and slices as indexes, and the reader stops computing the text. No name of a sandbox escape is in it |

The 5 files with `functools.partial` hold a known function and plain arguments, so
a rule that follows `partial` to the function it holds could pass them. It is not
made here: a flagged file of this round may not change the scanner and then the
number.

**No verdict:** Cigua could not parse 2 pickles to the end and says so at medium,
below the default gate, as round 8's scanner does: a numpy test file with a line
break after the pickle (`li-ovo/qd64-rl-best-endpoint`) and a PyTorch file of the
old format, whose weights follow its pickles (`vismatch/gim-lightglue`).

**Templates that Jinja refuses: 3**, medium and not counted above, all refused by
Jinja 3.1.6 too, each for a quote that ends a string early
(`syntropy-ai/Soren-1-Small`, `mann-e/Hormoz-8B`,
`mradermacher/Cygnis-Alpha-2-8B-v0.3-GGUF`). Counted, the number would be 12
(0.37%), which misses the aim.

**The other scanners' false alarms:** both flag 17 `training_args.bin` files, 9 of
them of `Realgon`, and an image classifier
(`10vro/yugioh-attribute-classifier`), whose pickles call `getattr` for a value of
an enumeration (`IntervalStrategy`, `InterpolationMode`). That is modelscan's 18.
picklescan's 23 are these and the 5 files with `functools.partial`. The draws of
rounds 2 to 8 held fewer such files: picklescan flagged 29 of 10,993 there
(p = 0.0004 against this round), so its rate here says as much about the draw as
about picklescan.

## Templates that round 8's scanner cannot follow

The rule asked for 3 files of 3 publishers, and there are exactly 3.

| Template | Now |
|---|---|
| `humorvitalegm33/GigaChat3.5-Omni-432B-A28B` | **Passes.** It follows a `$ref` through a tool's schema (`ns_p.n[seg]`), orders arguments by the schema (`json_obj[key]`) and looks up function descriptions by an id of the conversation |
| `saurabh4269/Prism-4B-Slate-1213` | **Passes.** It looks up a table of unit names by words of the user's text |
| `CodeMan62/interfaze-extract-9b` | Still reported, see above |

Both that pass were read whole: neither writes a name with `__`, uses `|attr` or
a global function of Jinja's that leads out of the sandbox, or builds a name.
Nothing bad now passes, and no file is reported by the new scanner alone. Two
files on new data say that the change works there, not how often.

## No attack lost

Both sets were fetched again; every named file had the bytes it had then.
**Cigua catches all 56 repositories of round 1 (425 files) and all 28 of round 6
(189 files)**, with the same answer as `cigua-r8` on every file. The scanner was
improved on four of round 1's, so the numbers measured on new files stay 52 of 56
and 28 of 28. Every attack fixture of the scanner's own tests is found.

The abuse templates each try to read `__class__` through a lookup shaped like a
walk through a schema, and a test renders each with the real Jinja to show that it
does. 45 were committed before the change (the message of that commit says 44) and
15 were added during it. All 60 stay high or critical. A random test compared the reader
with Jinja 3.1.6 on 645,318 templates that reached the attribute: none passed the
scanner.

## Files read by each scanner

A scanner that cannot read a file cannot raise a false alarm on it.

| Natural stratum, of 3,263 | Verdict | Not supported | Error | Flagged, of the files with a verdict |
|---|---|---|---|---|
| Cigua | 3,261 | see below | 2 | 9 of 3,261 (0.3%, 0.1 to 0.5) |
| picklescan, directory | 1,760 | 1,285 | 218 | 24 of 1,760 (1.4%, 0.9 to 2.0) |
| picklescan, file | 1,793 | 0 | 1,470 | 24 of 1,793 (1.3%, 0.9 to 2.0) |
| modelscan | 1,670 | 1,321 | 272 | 19 of 1,670 (1.1%, 0.7 to 1.8) |

Cigua's 3,261 is an upper limit: it answers "clean" for a file that no scanner of
its own reads and names it in a low finding (`CG-SC-011`), 26 here, copies
included.

## Hugging Face's own verdict

"Flagged" is the level `unsafe`, read for the same bytes (rules in
[ROUND-2.md](../../hack/eval/model-files/ROUND-2.md#hugging-faces-own-verdict)).
The Hub has no answer for 747 of the 3,263 files, the first of the two attacks
among them.

| On the files the Hub's answer is about | Cigua | picklescan | modelscan | Hugging Face |
|---|---|---|---|---|
| **All**, of 2,516 | 8 (0.32%, 0.16 to 0.63) | 22 | 17 | **18** (0.72%, 0.45 to 1.13) |
| that hold a pickle, of 1,625 | 6 | 22 | 17 | 17 |
| that hold a chat template, of 603 | 2 | not read | not read | 1 |

Cigua and the Hub flag 6 files in common, Cigua alone 2 and the Hub alone 12
(exact McNemar test, p = 0.035). **One of the Hub's 18 holds an attack**, the GGUF
file above. The others: 10 `training_args.bin` that name a class of the author's
own script, the 5 files with `functools.partial`, an AutoGluon training table, and
a file of `jayjunlee/ppo-Pyramids` that holds only tensors. The levels `caution`
(72 files) and `suspicious` (19) are not counted.

## Hand reading

"Read" means: the names each pickle imports, from its opcodes with `pickletools`,
and the arguments of each call that was the cause (nothing was loaded); templates
as text. The files were fetched again for it, with the same bytes.

| Class (ROUND-9.md) | Files | Read |
|---|---|---|
| 1. Flagged by Cigua, `cigua-r8`, picklescan or modelscan | 29 | 29 |
| 2. Templates that Jinja refuses | 3 | 3 |
| 3. Files the Hub calls `unsafe` | 18 | 18 |
| 4. Named malicious files that an earlier round caught and Cigua now misses | 0 | 0 |
| 5. Templates of part 2 that now pass | 2 | 2 |

## How it was done

- 3,355 safe files from 3,002 repositories, fetched and scored in 7 batches from
  13:52 to 20:30 UTC. The known malicious repositories were scored beside the
  draw and not after it, one at a time.
- Left out of the draw: 39,215 candidates whose template was seen before, 35,432
  with no template, 8,541 over the size limit, 4,288 GGUF files with metadata over
  10 MB, 315 for other reasons (14 of them could not be fetched).
- The run did not stop, no script was changed after the freeze, and no file was
  scored twice.
- Linux x86_64 with 2 CPUs. **Versions behind every figure here:** Cigua's scanner uses
  only Python's standard library and ran under Python 3.13.1; picklescan 1.0.5 and
  modelscan 0.8.8 ran under Python 3.12.13 with exactly the packages of the first round's
  `tools.txt` (numpy 2.5.5, no joblib). The update of numpy and joblib in the
  scanner's *test* requirements, merged after the freeze, touches none of these;
  the scanner's tests pass with the versions before it (numpy 2.2.6, joblib 1.5.1)
  and after it (2.5.5, 1.6.0).
- Nothing was changed in the scanner between the freeze and this report.
- Nothing was loaded. Python on fetched data ran with `-I` from another
  directory; the templates of the draw were parsed and never rendered.

## Limits

- **The aim is met by the point estimate only, and by one file**, as in round 8. The two
  rounds are not added up to meet it: the scanner differs, and the rules forbid
  it.
- Safe is an assumption: only the files under "Hand reading" were read. An attack
  that no scanner flags would be counted as a safe file.
- Files of one publisher are alike and are counted one by one: without
  `bglick13` Cigua would have 5, without `Realgon` picklescan 15 and modelscan
  10. The intervals treat files as independent and are too narrow for that.
- The models are less popular than round 8's, by rank. `cigua-r8` flags 0.34% of
  these files and flagged 0.27% of round 8's own, which may be chance.
- Natural files are up to 10 MB; most of the larger ones of these models are
  weights.
- The person who runs the test also wrote the scanner and the abuse templates.

## Data

In [2026-12-30-fresh-model-files-round-9](2026-12-30-fresh-model-files-round-9/):
`safe-natural.tsv` (source, revision, path, SHA-256 and every tool's answer),
`safe-hf.tsv` (the same with the Hub's level), `known-round-1.tsv` and
`known-round-6.tsv` (the malicious repositories), `ranks.tsv` (of the models
used), `skipped-counts.tsv` (what was left out, by reason) and `skipped.tsv` (one
by one but for the three largest reasons), and the tables as printed:
`tables.txt`, `held.txt`, `known.txt`, `refused.txt`. The files themselves are not
kept. The commands are in
[ROUND-9.md](../../hack/eval/model-files/ROUND-9.md#commands).
