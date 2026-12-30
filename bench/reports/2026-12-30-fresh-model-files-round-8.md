# Model-file scanning, eighth round: is the false alarm rate 0.3%? (2026-12-30)

The [seventh round](2026-12-29-fresh-model-files-round-7.md) flagged 16 of 3,394
new safe files (0.5%) and missed the release bar of 0.3%. The causes of 11 of its
14 false alarms were then fixed, among them `typing.Any`, a name with no
behaviour. This round measures the changed scanner once on files nobody had
looked at. The rules were written first
([ROUND-8.md](../../hack/eval/model-files/ROUND-8.md)), and the scanner was
frozen at commit `2e9d161a` (`scanner.py` SHA-256 `63abbebf…`) on 2026-12-30 at
05:07 UTC, before any file was fetched.

## Result

| Question | Answer |
|---|---|
| **False alarm rate:** files flagged, of 3,287 (each content once) | **9 (0.27%, 0.14 to 0.52).** The point estimate meets the aim of 3 in 1,000, with no file to spare: with 3,287 files 9 is the most that does. **The upper limit does not** (it asked for 3 or fewer): the rate measured is at most 0.3%, and the true rate may be as high as 0.52% |
| Without the 2 files that hold an attack | 7 of 3,285 (0.21%, 0.10 to 0.44) |
| **Attacks among the files drawn as safe** | **2, both test files that call `posix.system`.** Every scanner here flags both. No miss is known |
| **`typing.Any`** | **Held:** 6 files of 4 publishers name it, and none is flagged for it |
| Against the others on the same files | picklescan 9 and modelscan 9, the same count as Cigua but other files: without the 2 attacks each of the three flags 7 |
| Did the fixes since round 7 do it? | On the same files the scanner of round 7 flags 16 (0.49%). It alone flags 7, the new one alone none (exact McNemar test, p = 0.016) |
| Against earlier rounds | **Lower** than rounds 2, 3 and 5 (p = 0.001, 0.0005, 0.002) and than all five together (58 of 7,706, p = 0.003). Against rounds 6 and 7 the difference may be chance (p = 0.37 and 0.23) |
| Round 1's 56 malicious repositories again, a check and not a measurement | All 56 caught, none lost |

In brackets: the 95% interval (Wilson). Each content counts once.

## The natural stratum: the false alarm rate

Drawn as in round 7, from new ranks: models of ranks 241,575 to 308,885 by
downloads (median 253,060), GGUF models 45,105 to 64,996. Every count was filled
but that of GGUF, whose range of ranks ran out (332 of 450).

| | Cigua | `cigua-r7` | picklescan | modelscan |
|---|---|---|---|---|
| **HEADLINE: all files, of 3,287** | **9** (0.3%, 0.1 to 0.5) | 16 (0.5%) | 9 (0.3%, 0.1 to 0.5) | 9 (0.3%, 0.1 to 0.5) |
| that hold a pickle, of 1,734 | 4 (0.2%, 0.1 to 0.6) | 11 (0.6%) | 9 (0.5%) | 9 (0.5%) |
| that hold a chat template, of 932 | 4 (0.4%, 0.2 to 1.1) | 4 | not read | not read |

**The 9 files, read by hand. Two hold an attack.**

| File | Cause |
|---|---|
| `Dialx/canary-models` `canary_01_pickle_rce.pkl`, `p01_reduce_os_system.pkl` | **An attack**, made as a test: each calls `posix.system` with a command that writes a marker file. picklescan and modelscan flag both |
| `m3hrdadfi/wav2vec2-large-xlsr-estonian`, `m3hrdadfi/wav2vec2-large-xlsr-persian-shemo` `result.bin` | A saved `datasets.arrow_dataset.Dataset` object, a class that is on no safe list |
| `SadikNawazAI/sadik-ai-medium-multilingual` `model/weights.part00.pt` | One part of a file split in several: a zip without its directory. Cigua fails a file it cannot read |
| `ai-sage/GigaChat3.5-432B-A28B-Reasoning-bf16` `chat_template.jinja` | Follows a `$ref` through a tool's own schema (`ns_p.n[seg]`) and reorders a call by that schema (`json_obj[key]`): B682 |
| `ai-babai/gigachat-audio-mlx-q8-bf16` `chat_template.jinja` | Looks up a table of function descriptions by ids from the conversation, and `json_obj[key]`: B682 |
| `deepsweet/GigaChat3-10B-A1.8-GGUF-MXFP4` `chat_template.jinja` | Reads the properties of a tool's schema by a computed key (`props[key]`, `val[add_key]`), and a schema field named `format`, which is also the name of a string method: B682 |
| `jeanjean38/nemochonk-nano-95b-heretic-t0` `chat_template.jinja` | Looks up a table it defines by the role of the message before, kept in a namespace (`allowed_next[ns_agg.current_role]`): B682 |

All four templates parse with Jinja 3.1.6 and hold no name of a sandbox escape.

**Gone since round 7's scanner:** the 7 files that only `cigua-r7` flags are 6
that name `typing.Any` (two YOLO checkpoints of `Zarinaaa`, an adapter of
`SadeghK`, two AutoGluon preprocessors of `mlkash`, a file of
`nvidia/Nemotron-4-340B-Reward`), each as the type of an OmegaConf value that
nothing calls, and a YOLO segmentation model that stores
`getattr(Detect, "forward")`. All 7 were read, and nothing bad now passes.

**Templates that Jinja refuses: 7**, medium and not counted above, all refused
by Jinja 3.1.6 too: a quote that ends a string early (6 templates of
`Goekdeniz-Guelmez`, `mradermacher` and `Tesslate`) and a Go template of Ollama
(`EnlistedGhost/Anubis-Mini-11B-v1-Vision-OLLAMA`). Counted, the number would be
16 (0.49%), which misses the aim.

**The other scanners' flags:** both flag 6 `training_args.bin` whose pickle calls
`getattr` for a value of an enumeration, one YOLO model and the two attacks: 7
false alarms each.

**TensorFlow graphs:** the draw held 5. None is flagged, so the `ImmutableConst`
rule added after round 7 raised no false alarm on them, which says little on 5
files.

## Files that name `typing.Any`

The rule asked for 3 files of distinct content from 3 publishers. 6 files of 4
publishers name it, the scanner of round 7 reports it in each and this one in
none: **held**.

## No attack lost

Round 1's 56 malicious repositories were fetched again; every named file had the
bytes of round 1. **Cigua catches all 56**, as in round 7, and its answer on each
of the 425 files is that of `cigua-r7`. The scanner was improved on four of these
repositories, so the number measured on new files stays round 1's 52 of 56.

## Files read by each scanner

A scanner that cannot read a file cannot raise a false alarm on it.

| Natural stratum, of 3,287 | Verdict | Not supported | Unread | Error | Flagged, of the files with a verdict |
|---|---|---|---|---|---|
| Cigua | 3,286 | see below | 1 | 0 | 8 of 3,286 (0.2%, 0.1 to 0.5) |
| picklescan, directory | 1,804 | 1,315 | 0 | 168 | 9 of 1,804 (0.5%, 0.3 to 0.9) |
| picklescan, file | 1,888 | 1 | 0 | 1,398 | 9 of 1,888 (0.5%, 0.3 to 0.9) |
| modelscan | 1,646 | 1,387 | 0 | 254 | 9 of 1,646 (0.5%, 0.3 to 1.0) |

Cigua's 3,286 is an upper limit: it answers "clean" for a file that no scanner
of its own reads and names it in a low finding (`CG-SC-011`), 41 here, copies
included.

## Hugging Face's own verdict

The Hub scans public files with its own scanners and gives each one level;
"flagged" is the level `unsafe`, read for the same bytes (rules in
[ROUND-2.md](../../hack/eval/model-files/ROUND-2.md#hugging-faces-own-verdict)).
It has no answer for 438 of the 3,287 files, the two attacks among them.

| On the files the Hub's answer is about | Cigua | picklescan | modelscan | Hugging Face |
|---|---|---|---|---|
| **All**, of 2,849 | 6 (0.21%, 0.10 to 0.46) | 7 | 7 | **18** (0.63%, 0.40 to 1.00) |
| that hold a pickle, of 1,603 | 2 | 7 | 7 | 18 |
| that hold a chat template, of 684 | 3 | not read | not read | 0 |

Cigua and the Hub flag no file in common here (Cigua alone 6, the Hub alone 18,
exact McNemar test, p = 0.023). **None of the Hub's 18 holds an attack:** 15
`training_args.bin` that name a class of the author's own script, 2 that call
`getattr` for a value of an enumeration and the YOLO model. The levels `caution`
(235 files) and `suspicious` (6) are not counted.

## Hand reading

"Read" means: the names each pickle imports, from its opcodes with `pickletools`,
and the arguments of each call that was the cause (nothing was loaded);
templates as text, at the lines the cause or Jinja's error points to.

| Class (ROUND-8.md) | Files | Read |
|---|---|---|
| 1. Flagged by Cigua, `cigua-r7`, picklescan or modelscan | 22 | 22 |
| 2. Templates that Jinja refuses | 7 | 7 |
| 3. Files the Hub calls `unsafe` | 18 | 18 |
| 4. Named malicious files that round 1 caught and Cigua now misses | 0 | 0 |

## How it was done

- 3,332 safe files from 3,019 repositories, fetched and scored in 7 batches from
  05:07 to 11:24 UTC, then the known malicious repositories one at a time.
- Left out of the draw: 22,986 candidates with no template, 22,854 templates seen
  before, 11,353 over the size limit, 3,740 GGUF files with metadata over 10 MB,
  332 for other reasons.
- **The run stopped twice, and a script was fixed.** The Hub answered "too many
  requests" (HTTP 429) more than 30 times in a row for one file,
  `XDG-XHS/dipp_1step` `tokenizer/tokenizer_config.json`, while it had requests
  left; it answered that file's address so to both machines tried. `fetch.py` now asks
  for another file after 7 such waits, and when the Hub serves it, counts the
  first as one that cannot be fetched, as it does a 403. The run then went on
  with `--resume`. No file was scored twice, and no other file was left out this
  way (the other 18 unfetched answer 401 or 403).
- **A second script fault, found after the scoring:** `round6.py` took Cigua's
  message for a template it cannot follow, which also says "not valid Jinja", for
  the one that says Jinja refuses the template, so 4 flagged templates were
  listed as refused and "not found again". The marker was corrected and the Jinja
  check run again on the same readings. No count changed.
- The run was on a Linux x86_64 machine with 2 CPUs, the first round not on the
  maintainer's Mac. Cigua's scanner ran under Python 3.13.1; picklescan 1.0.5
  and modelscan 0.8.8 under Python 3.12.13 with exactly the packages of the first
  round's `tools.txt`.
- Nothing was changed in the scanner between the freeze and this report.
- Nothing was loaded. Python on fetched data ran with `-I` from another
  directory; templates were parsed and never rendered.

## Limits

- **The aim is met by the point estimate only, and by one file.** A tenth flagged
  file would have been 0.304%, and the interval reaches 0.52%. ROUND-8.md gives
  the count as 10 or fewer for the 3,400 files it expected.
- Safe is an assumption: only the files under "Hand reading" were read. An attack
  that no scanner flags would be counted as a safe file.
- The models are less popular than round 7's, by rank. `cigua-r7` flags about as
  many of these files (0.49%) as of round 7's own (0.47%), so the lower number
  comes from the changes to the scanner and not from easier files.
- Natural files are up to 10 MB; most of the larger ones of these models are
  weights.
- The four templates stay flagged (B682).
- The person who runs the test also wrote the scanner.

## Data

In [2026-12-30-fresh-model-files-round-8](2026-12-30-fresh-model-files-round-8/):
`safe-natural.tsv` (source, revision, path, SHA-256 and every tool's answer),
`safe-hf.tsv` (the same with the Hub's level), `known.tsv` (the malicious
repositories), `ranks.tsv` (of the models used), `skipped-counts.tsv` (what was
left out, by reason) and `skipped.tsv` (one by one but for the three largest
reasons), and the tables as printed: `tables.txt`, `held.txt`, `known.txt`,
`refused.txt`. The files themselves are not kept. The commands are in
[ROUND-8.md](../../hack/eval/model-files/ROUND-8.md#commands).
