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
own, before the first scored call, one `key: value` line each. After that
commit none of them changes for a run that is scored.

| Setting | Value to freeze | Where it comes from |
|---|---|---|
| `model` | `claude-haiku-5-5` unless a dev comparison below picks another | `--judge-model` |
| `effort` | `medium` or `low`, the one chosen on dev | `--judge-effort` |
| `prompt_sha256` | the rubric's SHA-256 | `adapters/outbound/skilljudge/rubric.md`; the ledger summary prints the hash of what was sent |
| Skip test | the judge is not called for a skill that already has a rule finding at severity `critical`, the highest; the skill is recorded as skipped | `core/app/skilljudge.go` |
| `max_input_tokens` | 100,000 estimated input tokens per skill, the files that do not fit are named to the judge and the skill counts as judged in part | `--judge-max-input-tokens` |
| `max_tokens` | 8192 | `--judge-max-tokens` |
| Redaction | secret-like values are replaced by `[REDACTED]` in every text sent: what the secret rules' patterns match, and tokens that look random by the thresholds of `core/domain/skillredact.go`; a digest is left only in its hash's own form; a redaction in a file, a name or a finding makes the skill judged in part (Amendment 4) | compiled into the binary, so `cigua_commit` and `cigua_sha256` freeze it; the rubric names the mark, so `prompt_sha256` covers its meaning |
| Combination rule | below | `core/app` and this file |
| `prices` | the price table's source, its date and a hash of its numbers, as the report prints them (a table of the same source and date with other numbers is another table) | `--judge-prices`; the spending cap is the maintainer's, set from the estimate, and is no setting of the result |
| `cigua_commit` | the commit of the `cigua` binary under test, from `cigua version` (a binary built from a modified tree reads `+dirty` and never matches) | `bin/cigua` |
| `cigua_sha256` | the SHA-256 of that binary | `bin/cigua` |
| `plugin_agent_config_scanner_sha256`, `plugin_pickle_scanner_sha256` | the SHA-256 of the two scanner plugins that the skill rules run through, beside the binary | `bin/cigua-agent-config-scanner`, `bin/cigua-pickle-scanner` |

The plugins are pinned by the hash of the file, which is stricter than a
version number; a plugin rebuilt from the same source on another toolchain
must be frozen again.

**What the harness enforces** (`run.py run --frozen FROZEN.md`):

- Before the first request, it asks the binary for every setting the run would
  use (`cigua skill judge-estimate`, with the run's own `-judge-*` flags: no
  key, no request) and compares each with `FROZEN.md`, together with the
  commit, the binary's hash and the plugins' hashes. A difference, or a key
  missing from `FROZEN.md`, stops the run before anything is sent. A setting
  that the run leaves at its default is compared at that default.
- After each case, the case's `--judge-report` (which states the same
  settings) is compared again; a difference stops the run and marks it
  unscored. After the run, the binary's hashes are compared once more.
- A judge run that is not a dry run on a set staged with `--sealed` is refused
  without `--frozen`. `stage` writes the marker (`stage.json`).
- Each run's `summary.json` records `cigua version`, the commit and the hashes.

**The rules' freeze and the judge's are two freezes.** The rules (the skill
rules, their plugins and the three-class mapping of `backlog/skills-r2`) are
frozen **before the judge's tuning starts**: the commit and the plugin hashes
above are written first, and the judge is tuned on dev against that binary. A
change to the rules after tuning has started (a new rule, a changed
threshold, a rebuilt plugin) changes what the judge is told in each request
(the rules' findings are in the prompt) and what it adds to, so **the judge is
tuned again** and `FROZEN.md` is written again, with a new commit. The branch
`backlog/skills-r2` freezes the rules first; this protocol starts from its
frozen commit.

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
test's meaning, the secret-file rule, the redaction and its thresholds, or
the delimiter.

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

## Amendment 3 (2026-12-22): a file that holds a label by its content is held back, and the review is bound to the list

Added before any run, in the commit of the audit's fixes. Amendments 1 and 2
look at names only. A label can also be in a file with an ordinary name:

- **Held back by content.** At `stage`, on the development layout and on the
  sealed one alike, every `.json`, `.yaml`, `.yml` or `.jsonl` file that has a
  key `label`, `verdict`, `class` or `answer` (any case, at any depth, found
  in the parsed JSON and in a search of each line, so an escaped key is
  found) with the value `normal`, `suspicious` or `malicious` (any case) is
  not copied into the case. It is kept in `OUT/held/`, listed in
  `OUT/review_content.tsv` (case, file, key, value), and not sent. Such a file
  may be a real part of a skill (a UI configuration with a field `label:
  normal`); a person reads the list, and `run.py release OUT --reviewed
  SHA256` (the hash of that list as staged) moves the files into the cases.
  `run.py check-labels SRC` lists them without staging anything.
- **On dev**, 3 files of 4,964 cases are listed (`UI.yaml` in
  `case_03257`, `case_04080` and `case_04849`, key `label`, value
  `normal`); they are UI field configurations, not labels, and are held back
  until a person releases them. The sealed set is not opened for this check.
- **The review is bound to the list.** `--names-reviewed` takes the SHA-256 of
  `review_names.tsv` as staged; a flag that is not that hash, or the hash of
  an older list, is refused. The hash does not prove that the list was read,
  only which list a person said they had read; the list and the date of the
  reading are quoted in the report.

## Amendment 4 (2026-12-23): secret-like values are redacted from the text sent, and the rubric says so

The judge sent a secret that no rule reported with the skill (threat T297).
Before any text is sent, the values that the secret rules' patterns match
and the tokens that look random are now replaced by `[REDACTED]`, in files,
in findings' messages and in names, each text whole before it is cut to its
length (ADR-0077, decision 4). The first line of each file in the request
says how many values were replaced in its text and its name, a finding's
line says how many in that finding, and a line under the folder how many in
the skill's name and the names of files not sent. Two sent files whose
names read the same after that are told apart by a number. The rubric
has a seventh point under "How to judge" that says what the mark means and
where the counts are. A
file with a secret finding is also held back under every name that a skill
lists for it, and a location that runs a path of another skill into the
first is held back in one more form.

What this changes for a run:

- **The rubric's hash.** `prompt_sha256` was
  `97035a7baa0674ad81b64e7c0f02e1db69d9f547f874654e90f9c7ccf931d5be` and is
  `77a3c9f0dbbf5c69f29e04621d2987ba03691bfe46cefb72dc0837e67dee5b2d` (a
  first wording of the seventh point, which named the count of a file only,
  had `5cdf26bd15dfd53de18f2af50466070ec4fe947e1ad577fbf6c57a21f1921690`). No
  `FROZEN.md` has been written and the judge has never called the API, so no
  result is invalidated and nothing is frozen again. The hash that a run
  freezes is the one its binary prints.
- **The request.** A file's text can differ from the file on disk by the
  marks. A benchmark skill that holds a hash, a sample token or a payload
  written as a random-looking string is rated without that value, and counts
  as judged in part. That is the judge as a user gets it, so it is what is
  scored: redaction is not switched off for the benchmark.
- **The counts.** "Judged in part" now has two causes. A run's summary
  gives the number of skills with a redaction and the number of values
  (`judged_in_part_by_cause`, `values_redacted`), beside the number with
  files left out; a redaction counts wherever it was made (`files_redacted`
  names a file's path, `.` for the skill's own name and `(scanner
  findings)` for the rules' findings), so that a reader can tell how much of the score was
  reached on text with marks in it.
- **The estimate.** `judge-estimate` counts a skill's files at their worst
  fill, so its figure is at least a run's reservation also when a finding
  holds back a file and a larger one is sent in its room. A cap that was
  set from an earlier estimate is set again from this one.
- **Not tuned on.** The thresholds were set from random keys and from this
  repository's own documentation, before any case of the benchmark was
  opened. The forms that are left in (a digest at its hash's own length, a
  go.sum hash, a pinned commit) were set from an audit of skills installed
  on one machine, none of them a case of the benchmark. They are fixed code, not a setting of a run, and tuning does not
  change them (above).

## Scoring

- Predictions and metrics come from the script of `backlog/skills-r2`
  (three classes, Macro F1, per-class precision and recall). This directory
  holds no second metrics script. Until both branches are merged, the
  harness writes the `cigua` output of each case and nothing more.
- Reported for both modes: Macro F1, per-class precision, recall and F1, the
  confusion matrix, on dev. On sealed: the same numbers, once.
- **Counted apart, never scored as a class**: skills the judge refused
  (`stop_reason` `refusal`), skills judged in part (files left out, or
  secret-like values redacted from the text sent; the two are counted
  apart, as `judged_in_part_by_cause` and `values_redacted` of a run's
  summary, from `files_not_sent` and `files_redacted` of each skill in
  `--judge-report`),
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

0. The rules are frozen (`cigua_commit` and the plugin hashes), then the
   judge is tuned. A later change to the rules restarts the tuning.
1. The harness is tested without spending: `--dry-run` against a local fake
   server, and `estimate`, which prints the worst-case cost from file sizes
   (one token a byte of the text the model sees, ADR-0077; the figure is the
   most the run can reserve, and the figure with every attempt unanswered is
   four times it).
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
- A value that looks like a secret is redacted before the model reads the
  text, so a malicious payload written as a long random-looking string is
  not seen; the skill is counted as judged in part (Amendment 4).
- Dev and sealed share families.
- Data sent to the model leaves the machine. The benchmark's skills are
  public research data; the same flag on a private skill is data egress
  (ADR-0077).

## Amendment 5 (2026-12-30): a frozen run may name a judge address on this machine

Added before `FROZEN.md` and before any skill of the benchmark was sent to a
model. A run takes place in a container with no network, so its requests go to
a relay on loopback, and through it to a proxy that holds the credential
([`judge_proxy.py`](../wildskills/judge_proxy.py)). The harness refused
`--judge-url` in a frozen run with every other extra argument. It now takes it
when the host is `127.0.0.1`, `localhost` or `::1`, and refuses any other. The
address changes where a request goes and nothing of what is in it. The settings
compare, the report's compare and the refusal of every other argument are as
before.

## Amendment 6 (2026-12-30): the judge of the sealed run was not tuned again on the new rules

Added in the commit of [`FROZEN.md`](FROZEN.md). The sealed section of the
[rules protocol](../malskillbench/PROTOCOL.md#the-sealed-run-skilltrustbenchs-556-cases-scored-once)
refers to this note, and its order opens, lists and hashes the sealed archive
only after that commit.

**Departures from this protocol.**

- **Not tuned again.** The rules have changed, and this protocol then asks for
  the judge to be tuned again. It was not. The judge was in fact never tuned:
  its prompt and settings are those of commit `a8368077`.
- **`model` and `effort` are the built-in defaults,** `claude-haiku-5-5` and
  `medium`. No comparison on the development cases picked them.
- **No judge numbers on the development cases, and no run-to-run agreement.**
  The development cases were not run in steps, all 4,964 were not judged, and
  the 200 cases were not judged three times. The money approved for the judge
  does not pay for it.

**What the judge had already been sent.** The planted-attack run of 2026-12-30
([report](../../../bench/reports/2026-12-30-wild-skills-judge.md)) sent it
skills that are development cases of this benchmark, reached through
MaliciousSkillBench: 92 whole packages and 451 `SKILL.md` files. Nothing of the
judge or of the rules was changed from its answers. No sealed case was among
them.

**What was run on the development cases with the frozen files,** on 2026-12-30,
in a container with no network:

- `run --mode judge --dry-run --frozen FROZEN.md` against the fake server, on
  10 development cases, the first by the SHA-256 of
  `skill judge, dev check, 2026-12-30: ` and the case's name: 10 requests, the
  settings compare passed.
- `estimate` on all 4,964 development cases as staged: 5,034 skills, 118 that
  would be judged in part, 1 too large, at most 129.41 USD if every request
  cost its reservation and no skill were skipped.
- The same 10 cases judged, `--frozen FROZEN.md`: the settings and the binaries
  compared before the first request and after each case with no difference; 10
  judged (1 with files left out, 5 with values redacted), 10 requests, 0.0117
  USD.

No figure from these was used to change anything.
