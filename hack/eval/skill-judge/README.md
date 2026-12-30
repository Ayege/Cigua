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
python3 -I hack/eval/skill-judge/run.py check-labels SRC          # files that hold a label by content; reads, copies nothing
python3 -I hack/eval/skill-judge/run.py stage  SRC OUT
python3 -I hack/eval/skill-judge/run.py release OUT --reviewed SHA256   # after a person read OUT/review_content.tsv
python3 -I hack/eval/skill-judge/run.py estimate --cigua bin/cigua OUT
python3 -I hack/eval/skill-judge/run.py run --cigua bin/cigua OUT --mode rules
python3 -I hack/eval/skill-judge/run.py estimate --cigua bin/cigua OUT --rules-run OUT/runs/rules/raw.jsonl
python3 -I hack/eval/skill-judge/run.py run --cigua bin/cigua OUT --mode judge --budget-usd 1 --dry-run
# the only step that spends money, and only after the dry run and the estimate:
ANTHROPIC_API_KEY=... python3 -I hack/eval/skill-judge/run.py run --cigua bin/cigua OUT --mode judge --budget-usd 5 --frozen hack/eval/skill-judge/FROZEN.md --names-reviewed SHA256
```

Arguments after `--` go to `cigua` as they are (`-- -judge-effort low`). A
frozen run (`--frozen`) takes no other than the judge's settings that
FROZEN.md lists, `-judge-workers` and a `-judge-url` on this machine
(PROTOCOL.md, Amendment 5): `--plugins`, `--policy-dir`, `--profile`
and the like change the findings that the prompt holds, which FROZEN.md does
not list, so they are refused, and so is a `.cigua/plugins.yaml` in the working
directory, which `cigua` takes when no `--plugins` is given. `--names-reviewed`
is compared with the hash that `stage` recorded in `stage.json`, and
`review_names.tsv` must still hash to it (a list cut to its header is refused).

`FROZEN.md` does not exist yet. PROTOCOL.md has it written after the tuning on
dev, in a commit of its own, with one `key: value` line for each of `model`,
`effort`, `max_tokens`, `max_input_tokens`, `prices`, `prompt_sha256`,
`cigua_commit`, `cigua_sha256`, `plugin_agent_config_scanner_sha256` and
`plugin_pickle_scanner_sha256`; `--frozen` reads them all and refuses a file
that lacks one. The rules are frozen before the judge's tuning starts (PROTOCOL.md);
the dev runs need a key and a cap that the owner decides.

## What each step does

| Step | What it does |
|---|---|
| `stage SRC OUT` | Copies each case folder of `SRC` to `OUT/cases/CASE`, without the files that are label files by form (PROTOCOL.md, Amendment 2: names starting `_verdict`, names holding `ground_truth` or `groundtruth`, and exactly `label`, `labels`, `verdict`, `answer` or `answers` with `.json`, `.txt`, `.jsonl`, `.csv`, `.yaml`, `.yml` or no extension), without folders named like that and without any link. Any other name that holds `label`, `verdict` or `answer` stays in the case and is listed in `OUT/review_names.tsv`; `run` stops before anything is run until `--names-reviewed` is given the SHA-256 of that list as staged (a person has read it; an older list's hash is refused). A `.json`, `.yaml`, `.yml` or `.jsonl` file with a key `label`, `verdict`, `class` or `answer` and the value `normal`, `suspicious` or `malicious` is not copied into the case: it is kept in `OUT/held/`, listed in `OUT/review_content.tsv`, and moved into the case only by `release OUT --reviewed SHA256` (Amendment 3). Also writes `OUT/file_names.tsv` (case, file, bytes: names and sizes only), `OUT/removed_files.tsv` (what was left out and why) and `OUT/stage.json` (whether the source was the sealed set, and the lists' hashes). A source inside a folder named `sealed` is refused unless `--sealed` is given; a staged set is never reused. |
| `estimate` | `cigua skill judge-estimate` over every staged case: the worst-case dollars from file sizes alone, with the planner, the size bound (one token a byte of the text the model sees) and the price table that the judge itself uses; the figure is at least what a run reserves for the same skill, also when a finding holds back a file and a larger one is sent in its room (the files are counted at their worst fill). No key, no request. With `--rules-run` it leaves out the skills that the rules already flag at critical severity, which the judge skips (a skill that holds a critical finding under its folder; a nested skill is skipped with its parent, so this can only under-count). The result also gives the figure with every attempt unanswered (four times). The real run's ledger has the exact figures. |
| `run --mode rules` | `cigua scan -format json` on each staged case. |
| `run --mode judge` | The same with `--judge claude`, a cap (`--budget-usd`, required) and one ledger file shared by every `cigua` process of the run, so the cap holds over all of them. Writes a `*.report.json` per case. `--dry-run` points the judge at a fake server on this machine with a made-up key: nothing leaves the machine, and the summary says `scored: false`. `--frozen FROZEN.md` compares, before the first request, every frozen setting (model, effort, `max_tokens`, `max_input_tokens`, prices, the system prompt's SHA-256) as the binary reports it for this run, and the cigua commit and the hashes of the binary and its scanner plugins, and refuses on a difference; each case's report is compared again, and the run is stopped and unscored on a difference. A judge run that is not a dry run on a set staged with `--sealed` needs `--frozen`. |

Each run writes `OUT/runs/NAME/raw.jsonl` (one line per case: exit code,
stdout, stderr with the credentials replaced by `[redacted]`, the scanned
path), the per-case reports and `summary.json` (skills by status, judged skills
by class and "in part", the skills in part by cause (files left out, values
redacted, in a file, a name or a finding) and the values redacted, tokens by kind, dollars, the ledger total).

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
