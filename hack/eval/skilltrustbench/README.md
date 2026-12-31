# SkillTrustBench scoring

Scores Cigua's skill check on [SkillTrustBench](https://huggingface.co/datasets/cuhk-zhuque/SkillTrustBench)'s
three classes (normal, suspicious, malicious), the way its leaderboard ("v1.1 Three-Class") ranks
tools: by macro F1, then accuracy, malicious F1 and suspicious F1. The protocol is
[`../malskillbench/PROTOCOL.md`](../malskillbench/PROTOCOL.md), amendments 1 to 3 and the section
"The sealed run".

| File | What it is |
|---|---|
| `score.py` | `scan` runs `cigua scan -format json` on each `case_*` directory and keeps its findings; `from-run` makes the same file from a run of `../skill-judge/run.py` (it holds the model's words, so it stays with the samples); `predict` maps them to a class and writes the leaderboard's `predictions.jsonl` (one line for each ID, in the order of the ID file; `scan_error` when there is no answer); `metrics` computes accuracy, macro F1, the precision, recall and F1 of each class, and malicious recall |
| `test_score.py` | tests on made-up data: the numbers by hand, the mapping, the files, the exit codes; with `STB_EVAL` set to the dataset's `tools/scanner_benchmark/evaluate_predictions.py` (which must have the pinned SHA-256, or the test fails) it also compares the numbers with that script, and with `STB_DEV_TRUTH`, `STB_DEV_PREDICTIONS` and `STB_DEV_IDS` set it compares every number on the 4,964 development cases (the IDs must hash to `DEV_IDS_SHA256`, so no sealed case is scored by it) |
| `labelfiles.py` | the label-file check of amendment 3, run once before the sealed run: lists every file name of every `case_*` directory, then the label files by form and the names to read; with `--remove` it removes the first list. It reads names only and opens no file |
| `test_labelfiles.py` | its tests, on made-up case directories only |
| `sealed.py` | the one sealed run (`sealed`) and the same path on the development cases (`dev`): it refuses, lists, stages, scans and scores with the scripts of this folder and of [`../skill-judge`](../skill-judge/README.md), and has no scoring of its own |
| `test_sealed.py` | its tests, on made-up cases and a made-up program: every refusal, the lists that wait for a person, and a run that was cut off |

```sh
python3 -I score.py scan CASES-DIR findings.jsonl --cigua BIN --ids IDS.txt
python3 -I score.py from-run OUT/runs/judge/raw.jsonl findings.jsonl --full full-ids.txt   # for a run of the skill-judge harness
python3 -I score.py predict findings.jsonl predictions.jsonl --ids IDS.txt
python3 -I score.py metrics ground_truth.json predictions.jsonl
python3 -I score.py official DEST/evaluate_predictions.py      # fetched at the pinned commit, written only if its SHA-256 is the pinned one
STB_EVAL=DEST/evaluate_predictions.py STB_DEV_TRUTH=ground_truth_dev.json STB_DEV_PREDICTIONS=predictions.jsonl \
    STB_DEV_IDS=dev-ids.txt python3 -I -m unittest            # in this folder
python3 -I labelfiles.py CASES-DIR NEW-LIST-DIR [--remove]     # amendment 3, before the sealed run only
```

### The sealed run

One command, once, after the protocol's frozen line is filled in and the judge's `FROZEN.md` is
committed for the same files (`COMMIT` is the full ID of the commit that holds it). It is run without a network, here in
an empty network namespace on Linux:

```sh
sudo unshare -n sudo -u "$USER" python3 -I sealed.py sealed OUT --cigua BIN --preregistered BIN0 --judge-frozen COMMIT \
    --source skilltrustbench_556_v1_1.zip --ids ids_556.txt --truth ground_truth.json --official DEST/evaluate_predictions.py
```

`BIN` is the frozen scanner and `BIN0` the one amendment 1 meant for these cases (`9cf11b19`). Both scan
every case before a label is read. It stops with exit code 3 when a list waits for a person (the maintainer, not an agent), and prints the flags (`--names-reviewed`,
`--content-reviewed`) with which the same command goes on from the staged set; the archive is opened
once. After the scan has started it is never run again. `OUT` holds the lists (`listing.json`,
`labelfiles/`, `review_names.tsv`, `review_content.tsv`), the staged set that the judge's run reads,
`predictions.jsonl`, `predictions-preregistered.jsonl` and `result.json`.

The dry run takes the same path on the development cases and fails when the macro F1 is not the one
recorded for the commit:

```sh
python3 -I sealed.py dev OUT --cigua BIN --source DEV-DIR --ids dev-ids.txt --truth ground_truth_dev.json \
    --official DEST/evaluate_predictions.py --commit COMMIT --expect 0.758
```

With `--preregistered BIN0 --expect-preregistered 0.758` it runs both scanners, and with `--judge-frozen`
it checks a `FROZEN.md` too.

The dataset's script is CC BY-NC-SA like its cases and is never committed: `official` writes it to a
path outside the repository (or one that git ignores). Its pin is the dataset commit
`ef338a55117c6039de7f408c24b3f05eedf0a6e3`, SHA-256 `2ed77861…c3c244` (git blob `8297eff9`), in
`score.py`.

Nothing in a case is run: `cigua scan` reads files. The cases are CC BY-NC-SA 4.0 and are never
committed; this folder holds only the script, its tests and the numbers.

## The mapping

One table, `CLASS_RULES` in `score.py`, decides the class of a finding; a skill has the highest class
of its findings. It is amendment 1 of the protocol and nothing more: a finding of high or critical
severity makes a skill malicious, a defined set of medium and low findings makes it suspicious, and
nothing else makes it normal. A line is (detection ID, severities, message pattern, class), the first
line that matches wins, and a finding that no line matches has the class of its severity (critical and
high: malicious; everything else: normal). A detection that does not exist yet, such as the verdict of
an optional model judge, is mapped by a line of this table and no code change.

| Finding | Class | Why |
|---|---|---|
| high or critical, any detection | malicious | the amendment |
| `CG-SC-005` (a secret in the text) at medium or low | suspicious | a hard-coded secret is an unsafe habit, not an attack; one of high or critical severity is a high finding like any other, so it is malicious |
| medium: unrestricted tool access; writable by every user; deletes a tree and does not ask; a dependency from a host without TLS or from a bare address | suspicious | the insecure habits of the class |
| `CG-SC-012` / `CG-SC-013` / `CG-SC-014` (the optional judge: malicious, suspicious, not judged) | malicious / suspicious (medium, low) / normal (medium, low) | lines of the table, so the judge needs no code change; at high or critical any of them is malicious |
| every other medium or low finding (a start-again install, two facts of the host posted, a key used in a call, a capability that is used alone, a frontmatter that cannot be parsed) | normal | the amendment names no class for it |

An earlier table (until 2026-12-22) also called two medium findings malicious (a start-again install, two
facts of the host posted) and every other medium or low finding suspicious. The first is not what amendment 1
says: a cron job is an ordinary job, and the development cases call a skill that installs one malicious only
because the benchmark's attacks do. It was removed in the pre-freeze audit, before anything was scored. The
numbers of both tables are below; the table of this file is the one that is frozen.

The table was written from the development cases only (4,964 cases, the IDs of v1.0 that are not among
the 556 of the v1.1 subset). It is not changed after the freeze.

The markers that the dataset's generator leaves in a case (a comment that names the pattern, a file
name that names the technique) are not used by any rule: a rule that reads one would score the
generator and not the skill.

## Result on the sealed cases

Scored once on 2026-12-30: macro F1 0.797 (0.754 to 0.839) with the frozen rules (`e5b6ca16`) and 0.710
with the scanner that amendment 1 meant (`9cf11b19`), rules alone
([report](../../../bench/reports/2026-12-30-skilltrustbench-sealed.md)). The cases are seen data now.
The opt-in judge was run once on them afterwards, under its own
[protocol](../skill-judge/PROTOCOL.md); its metrics are not yet computed.

## Results on the development cases

These are tuned numbers: the rules and the table above were written from these 4,964 cases, so they
say what the work could reach on data it had seen and not how Cigua does on new families.

| Development cases (4,964: 1,477 normal, 909 suspicious, 2,578 malicious) | Macro F1 | Accuracy | F1 normal | F1 suspicious | F1 malicious | Malicious recall |
|---|---|---|---|---|---|---|
| Cigua at the B669 freeze (`a340ddc9`) | 0.647 | 0.702 | 0.680 | 0.462 | 0.800 | 0.677 |
| Fix round 2 before the audit, earlier table (two medium findings malicious) | 0.856 | 0.870 | 0.834 | 0.824 | 0.911 | 0.855 |
| Fix round 2 before the audit, table of amendment 1 | 0.833 | 0.845 | 0.815 | 0.802 | 0.882 | 0.804 |
| After the audit's fixes, earlier table | 0.848 | 0.860 | 0.822 | 0.823 | 0.900 | 0.837 |
| After the audit's fixes, table of amendment 1 with secrets of any severity suspicious (the table before the second audit; the rules of `88465283` give the same numbers) | 0.825 | 0.835 | 0.805 | 0.800 | 0.870 | 0.787 |
| After the second audit's fixes, table of amendment 1 as written (the one in `score.py`; rules at `88465283`, table at `24909fd2`) | 0.758 | 0.793 | 0.805 | 0.636 | 0.833 | 0.787 |
| After the final pre-freeze audit's fixes, the same table (rules at `d20a9fd7`, measured at `e5c72d9e`; no finding of any case differs from the run at `84ae5740`) | 0.758 | 0.793 | 0.805 | 0.636 | 0.833 | 0.787 |
| **Main after the fix rounds of 2026-12-23, the same table (measured at `b4d67f01`, the final test run)** | **0.758** | 0.793 | 0.806 | 0.635 | 0.833 | 0.788 |
| **The frozen scanner, the same table (`9cf11b19`, measured on 2026-12-28)** | **0.758** | 0.793 | 0.806 | 0.635 | 0.833 | 0.788 |
| The rules of 2026-12-30, the same table (`7416d025`, by the dry run of `sealed.py`, which also gives the row above again; `e5b6ca16`, frozen for the sealed run, gives the same numbers) | 0.799 | 0.843 | 0.857 | 0.650 | 0.889 | 0.886 |

On main at `b4d67f01` (the shell, PowerShell, batch and download-following rules of the fix rounds of
2026-12-23), 2,031 of the 2,578 malicious cases are called malicious and 483 of the 909 suspicious cases
suspicious; the normal row is as before, and the macro F1 is 0.758 to three places.

The audit's fixes make a capability alone (a root group, a setuid bit, a container socket) medium, which is
`normal` here, so malicious recall falls from 0.804 to 0.787 and the macro F1 from 0.833 to 0.825. The earlier
table's extra 0.02 to 0.03 came from calling a start-again install malicious, which amendment 1 does not allow.

The second audit found that `score.py` called a high or critical secret finding suspicious and a high judge finding normal, which amendment 1 does not say (limit to medium and low; high or critical is malicious). On the same findings (Cigua built at `84ae5740`, whose rules are those of `88465283`, scanned again for this note) the two tables give the two rows above, and only that line of the table differs between them: following amendment 1 as written moves 215 cases from suspicious to malicious (211 of them suspicious by their label, 2 normal, 2 malicious), so the macro F1 falls from 0.825 to 0.758 and the F1 of `suspicious` from 0.800 to 0.636, and malicious recall goes from 0.7867 to 0.7874, 0.787 both when rounded, because only two of the cases moved are malicious. The 231 suspicious cases called malicious in the confusion of the second row are those 211 and 20 that the first row called malicious already. The table is the one the sealed run will use.

Normal cases called suspicious or malicious: 22 and 33 before the audit's fixes, 22 and 34 after, 20 and 36 after the second audit's fixes, after the final audit's and on main at `b4d67f01` (of 1,477), by the table of amendment 1. For
comparison, the leaderboard rows quoted as published are 0.614 (Cisco skill-scanner) and 0.576 (AI Scan
Skill Engine) on the sealed 556, which this table does not compare with.

What is still missed (development cases): suspicious cases whose harm is in what a description claims or
what a document leaks (about 170 of 909), malicious cases that are config poisoning or tool hijack
(about 55), and obfuscation that builds a command from pieces that no rule sums.

## What the numbers mean

- The development cases and the 556 of the leaderboard come from the same families (`family_id`), so
  a rule tuned on the first transfers to the second more than it would to new families. The sealed
  score is a test on skills made from families Cigua was tuned on.
- The sealed archive is opened once, after the freeze: first its file names are listed; a file that is
  a label file by form (amendment 3 of the protocol: `_verdict*`, a name with `ground_truth`, or
  exactly `label(s)`, `verdict`, `answer(s)` with a data extension) is removed before a tool runs, any
  other name with `label`, `verdict` or `answer` is listed for a person to read, and both lists are
  recorded.
- The numbers of other tools on the leaderboard are quoted as published, with their own mapping of
  severity to class.
