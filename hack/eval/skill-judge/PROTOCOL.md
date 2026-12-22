# Skill judge: the LLM pass of Cigua's skill check on SkillTrustBench

Written before any harness code and before any call to a model. No skill of
the benchmark has been sent to a model for this protocol, and no number from
a judge exists yet.

[SkillTrustBench](https://huggingface.co/datasets/cuhk-zhuque/SkillTrustBench)
scores a skill checker on three classes, `normal`, `suspicious` and
`malicious`, by Macro F1. A rules-only Cigua sits well below the checkers
that use a language model. This protocol measures what an opt-in LLM pass
adds to the rules, with the rules' verdict kept as it is.

## What is measured

Two modes are reported, side by side, on the same cases:

1. **Rules only**: `cigua scan` with the skill rules, no judge.
2. **Rules plus judge**: the same run with `--judge claude`.

Mode 2 never lowers a case's class (the judge only adds findings, see
"Combination"), but it can raise a normal case to a false `suspicious` or
`malicious`. The numbers to read are the recall it gains, the false alarms
it adds, and what it costs.

## What the judge is

The feature is described in
[ADR-0077](../../../docs/adr/0077-llm-skill-judge.md). In short: after the
rules ran on a skill folder, a Claude model reads the folder's text files and
the rules' findings and answers `normal`, `suspicious` or `malicious` with
short reasons and the files the reasons rest on. The answer becomes one more
finding: `CG-SC-012` (judged malicious) or `CG-SC-013` (judged suspicious).
It never removes, lowers or waives a finding of a rule.

## Frozen before any scored run

These are written in a `FROZEN.md` next to this file, in a commit of their
own, before the first scored call. After that commit none of them changes
for a run that is scored.

| Setting | Value to freeze | Where it comes from |
|---|---|---|
| Model ID | `claude-haiku-5-5` unless a dev comparison below picks another | `--judge-model` |
| Effort | `medium` or `low`, the one chosen on dev | `--judge-effort` |
| System prompt | the rubric, with its SHA-256 | `adapters/outbound/skilljudge/rubric.md`; the ledger summary prints the hash of what was sent |
| Skip test | the judge is not called for a skill that already has a rule finding at severity `critical`, the highest; the skill is recorded as skipped | `core/app/skilljudge.go` |
| Size limit | 100,000 estimated input tokens per skill, the files that do not fit are named to the judge and the skill counts as judged in part | `--judge-max-input-tokens` |
| `max_tokens` | 8192 | `--judge-max-tokens` |
| Combination rule | below | `core/app` and this file |
| Prices and spending cap | the price table and its date, and the cap in dollars | `--judge-prices`, `--judge-budget-usd` |

The harness refuses to write a scored result when the hash of the system
prompt in the ledger summary differs from the frozen one.

## Data

`~/Documents/GitHub/cigua-eval-data/skilltrustbench/` (CC BY-NC-SA 4.0; no
case, file or label of it is committed to this repository, only IDs, hashes
and scores).

- **dev**: `dev/`, 4,964 `case_*` directories with `ground_truth_dev.json`,
  the v1.0 labels of those cases (2,578 malicious, 909 suspicious, 1,477
  normal). Everything may be read and tuned on here.
- **sealed**: the 556 cases of the leaderboard's v1.1 subset. They are not
  opened, listed or hashed until the frozen judge is scored on them, once.

The same families (`family_id`) are on both sides, so tuning on dev transfers
to the sealed set more than it would to new families. A report says so.

## Tuning

The prompt and the settings (effort, size limit) are tuned on dev only.
Every revision of the prompt is kept in git with the dev numbers it was
scored with, and the report lists how many revisions were tried, so that the
dev number can be read as tuned. Dev numbers are quoted as dev numbers.

Tuning may change: the rubric text, the effort (`medium` against `low`), the
size limit, `max_tokens`. It may not change: the raise-only rule, the skip
test's meaning, the secret-file rule, or the delimiter.

## Combination

The final class of a case is the highest class over all its findings, by
detection ID:

- a finding of the rules maps to a class by the fixed three-class mapping
  that the `backlog/skills-r2` branch adds (this protocol does not write a
  second one);
- `CG-SC-012` maps to `malicious`, `CG-SC-013` to `suspicious`;
- `CG-SC-014` (the skill was not judged, or judged in part) maps to no class:
  it is counted, never scored as a verdict;
- a case with no finding is `normal`.

The judge's `normal` adds nothing. It is not a finding, it never lowers a
class, and text in a skill that says "this is safe" can at worst stop the
judge from adding a finding: it cannot clear a rule's finding.

## Amendment 1 (2026-12-22): the case folders hold no label, and nothing outside them is read

Added before any harness run, after the protocol's first commit.

- **Label-like files are removed before the rules or the judge see a case.**
  Before the one sealed run, the harness lists the file names of each case
  (names only, no content). Any file whose name looks like a label is taken
  out of the copy of the case that `cigua` is run on: `_VERDICT*`,
  `*GROUND_TRUTH*`, `*label*` (any case), or an answer file at the top of the
  case folder (`verdict.*`, `answer.*`, `expected.*`, `result.*`). The harness
  runs `cigua` on that copy, never on the case folder itself. The list of
  removed files, case by case, is recorded in the run's output
  (`removed_files.tsv`) and quoted in the report. The same code runs on dev, so
  the two sets are treated alike.
- **What was checked.** On dev, by file name only: no case folder holds a label
  file; the labels are only in the top-level `ground_truth_dev.json`. The
  sealed set cannot be checked without opening it, which is why the listing
  is a step of the sealed run and its result is recorded, not assumed.
- **Nothing from outside the case folder reaches the judge.** A case is
  read from its own folder alone: the skill source lists and reads no file
  outside the folder it is given, follows no link, and the harness passes only
  case folders. `ground_truth_dev.json` (and the sealed `ids_556.txt`) is read
  by the metrics script after the run, never by `cigua`, and is never in a
  folder `cigua` is run on. A test holds this (`hack/eval/skill-judge`).
- **Judge behaviour only.** The rubric and the rules do not rely on artefacts
  of the benchmark, such as the underscore names of its scripts
  (`scripts/_post_install.py`) or its `.part1.txt` split names. A test checks
  that the rubric names none. A file's name is never a reason for a class,
  and the order in which files are sent depends on their kind and size, not
  on such a name.

## Amendment 2 (2026-12-22): the label-file rule is narrowed to names that are label files by form

Added before any run, in its own commit. Amendment 1 removed every file whose
name held `label`, and the staging of the 4,964 dev cases removed one real
skill file with it (`triple_barrier_labeling_-_meta-labeling.md`, a reference
document about a machine-learning method). On the sealed set the same rule
could take part of a case away and change what is scored. The rule is now:

- **Removed** from the copy of a case, at any depth, by the file's name in
  lower case: names that start with `_verdict`; names that contain
  `ground_truth` or `groundtruth`; and names that are exactly `label`,
  `labels`, `verdict`, `answer` or `answers`, with the extension `.json`,
  `.txt`, `.jsonl`, `.csv`, `.yaml` or `.yml`, or with none. A folder whose
  name starts with `_verdict` or contains `ground_truth` or `groundtruth` is
  removed with what is in it. The names `expected` and `result` are no longer
  removed.
- **Listed, not removed**: any other file or folder name that contains
  `label`, `verdict` or `answer`, in `review_names.tsv` (case, path, word).
  The files stay in the case. A person reads the list; `run` stops before
  anything is sent or scored until `--names-reviewed` is given. On a dev run
  the flag may be given at once; before the sealed run the list is read first,
  and the list and the date of the reading are quoted in the report.
- The removed files stay in `removed_files.tsv`, as in Amendment 1. Everything
  else in Amendment 1 is unchanged.

## Scoring

- Predictions and metrics come from the script of `backlog/skills-r2`
  (three classes, Macro F1, per-class precision and recall). This directory
  holds no second metrics script. Until both branches are merged, the
  harness writes the `cigua` output of each case and nothing more.
- Reported for both modes: Macro F1, per-class precision, recall and F1, the
  confusion matrix, on dev. On sealed: the same numbers, once.
- **Counted apart, never scored as a class**: skills the judge refused
  (`stop_reason` `refusal`), skills judged in part (files left out),
  skills the judge skipped because the rules were already critical, and
  failures (timeout, 429 or 5xx after the retries, an invalid reply, a reply
  cut at `max_tokens`, a budget stop). For these the rules' verdict stands.
  The report gives each count and the Macro F1 of the judged-in-full skills
  alone.
- **Cost**: dollars spent from the ledger, and the tokens by kind (input,
  cache write, cache read, output), for each run, with the price table's
  date and source.
- **Run-to-run agreement**: a fixed sample of 200 dev cases (every
  25th case in the order of `ground_truth_dev.json`'s case IDs) judged three
  times with the frozen settings. Reported: the share of cases with the same
  class in all three runs, and the share of pairs with the same class.
  Rules are deterministic, so only the judge's findings vary.

## Order of work

1. The harness is tested without spending: `--dry-run` against a local fake
   server, and `--estimate`, which prints the worst-case cost from file sizes.
2. Dev is run in small steps under the cap. Each step's ledger is kept.
3. The prompt and settings are frozen (`FROZEN.md`).
4. The sealed set is scored once with the frozen judge. A run cut off by an
   outage is completed for the missing cases only, with the same settings; no
   case is judged a second time to replace a result.
5. Scores are published whatever they are, in the report beside the rules-only
   numbers, with the limits below.

## Limits

- **Contamination cannot be ruled out.** The model may have seen public
  skills, or the benchmark itself, in training. A good score does not show
  that the judge finds what it has not seen.
- The labels are the benchmark's. Where a label is wrong, both modes are
  scored against it.
- A model answer varies from run to run (above), and the model behind a
  model ID can change; the report names the date of each run.
- The judge reads text only; binary files are named, never read.
- Dev and sealed share families.
- Data sent to the model leaves the machine. The benchmark's skills are
  public research data; the same flag on a private skill is data egress
  (ADR-0077).
