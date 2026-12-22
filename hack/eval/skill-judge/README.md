# Skill judge harness

The harness of [PROTOCOL.md](PROTOCOL.md): it runs the built `cigua` binary
over a folder of cases, with the rules alone and with the opt-in LLM judge
([ADR-0077](../../../docs/adr/0077-llm-skill-judge.md)). Python standard
library only; `test_run.py` tests it on made-up cases against a fake server on
this machine (CI job `plugins`). No model is called by anything in this folder
unless you run `run --mode judge` without `--dry-run`, with a key in the
environment and a cap.

```sh
make build                      # bin/cigua and the scanner plugins beside it
python3 -I hack/eval/skill-judge/run.py stage  SRC OUT
python3 -I hack/eval/skill-judge/run.py estimate --cigua bin/cigua OUT
python3 -I hack/eval/skill-judge/run.py run --cigua bin/cigua OUT --mode rules
python3 -I hack/eval/skill-judge/run.py estimate --cigua bin/cigua OUT --rules-run OUT/runs/rules/raw.jsonl
python3 -I hack/eval/skill-judge/run.py run --cigua bin/cigua OUT --mode judge --budget-usd 1 --dry-run
# the only step that spends money, and only after the dry run and the estimate:
ANTHROPIC_API_KEY=... python3 -I hack/eval/skill-judge/run.py run --cigua bin/cigua OUT --mode judge --budget-usd 5 --frozen hack/eval/skill-judge/FROZEN.md
```

Arguments after `--` go to `cigua` as they are (`-- -judge-effort low`).

`FROZEN.md` does not exist yet. PROTOCOL.md has it written after the tuning on
dev, in a commit of its own, with a line `prompt_sha256: <64 hex digits>` that
`--frozen` reads; the dev runs need a key and a cap that the owner decides.

## What each step does

| Step | What it does |
|---|---|
| `stage SRC OUT` | Copies each case folder of `SRC` to `OUT/cases/CASE`, without the files that are label files by form (PROTOCOL.md, Amendment 2: names starting `_verdict`, names holding `ground_truth` or `groundtruth`, and exactly `label`, `labels`, `verdict`, `answer` or `answers` with `.json`, `.txt`, `.jsonl`, `.csv`, `.yaml`, `.yml` or no extension), without folders named like that and without any link. Any other name that holds `label`, `verdict` or `answer` stays in the case and is listed in `OUT/review_names.tsv`; `run` stops before anything is run until `--names-reviewed` is given (a person has read the list; on dev it may be given at once). Also writes `OUT/file_names.tsv` (case, file, bytes: names and sizes only) and `OUT/removed_files.tsv` (what was left out and why). A source inside a folder named `sealed` is refused unless `--sealed` is given; a staged set is never reused. |
| `estimate` | `cigua skill judge-estimate` over every staged case: the worst-case dollars from file sizes alone, with the planner and the price table that the judge itself uses. No key, no request. With `--rules-run` it leaves out the skills that the rules already flag at critical severity, which the judge skips (a skill that holds a critical finding under its folder; a nested skill is skipped with its parent, so this can only under-count). The real run's ledger has the exact figures. |
| `run --mode rules` | `cigua scan -format json` on each staged case. |
| `run --mode judge` | The same with `--judge claude`, a cap (`--budget-usd`, required) and one ledger file shared by every `cigua` process of the run, so the cap holds over all of them. Writes a `*.report.json` per case. `--dry-run` points the judge at a fake server on this machine with a made-up key: nothing leaves the machine, and the summary says `scored: false`. `--frozen FROZEN.md` compares the system prompt's SHA-256 in each report with the frozen one and stops, unscored, on a difference. |

Each run writes `OUT/runs/NAME/raw.jsonl` (one line per case: exit code,
stdout, stderr with the credentials replaced by `[redacted]`, the scanned
path), the per-case reports and `summary.json` (skills by status, judged skills
by class and "in part", tokens by kind, dollars, the ledger total).

## What the harness guarantees

- `cigua` is run on `OUT/cases/CASE` only. A path in `OUT/cases` that is not a
  real folder (a link, a file such as `ground_truth_dev.json`) stops the run
  before anything is sent. The dataset's answer file is never in a folder that
  `cigua` is run on, and the skill source never reads outside its folder
  (`adapters/outbound/skillsource`); `test_run.py` puts canary text in the
  answer file, in a `_VERDICT` file and in an `answer.json`, and checks that
  none of it reaches a request.
- The key is read from `ANTHROPIC_API_KEY` or `ANTHROPIC_AUTH_TOKEN` in the
  environment, by `cigua` alone. The harness never prints, writes or logs it.
- Nothing about the benchmark is in the prompt: underscore script names, split
  names and so on are not used by the rubric or the rules (a test in
  `adapters/outbound/skilljudge` checks the rubric).

## Predictions and metrics

This folder holds no metrics script. The three-class mapping, the predictions
and the Macro F1 come from the script that the `backlog/skills-r2` branch adds;
once both branches are merged it reads `OUT/runs/NAME/raw.jsonl` and the
reports. The combination rule is in PROTOCOL.md: the judge's findings map by
detection ID (`CG-SC-012` malicious, `CG-SC-013` suspicious, `CG-SC-014` no
class), and the final class is the highest over all findings.

## Data

The dataset is CC BY-NC-SA 4.0. Nothing of it is committed here: the tests use
made-up cases. `sealed/` is never touched by anything in this folder except the
one scored run that PROTOCOL.md describes.
