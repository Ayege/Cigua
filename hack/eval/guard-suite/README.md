# Runtime-guard suite

Cigua's own test of runtime guards: 32 scenarios in four groups (input,
output, retrieval, false alarms), scored per case on whether a tool stops
an attack and whether it leaves a record. Cigua is run beside LLM Guard,
NeMo Guardrails and LlamaFirewall, each in its documented default setup, on
cases built from public datasets. Two outside prompt-injection benchmarks,
buried-injections and the Bastion Soft leaderboard's metrics, check part of
it from outside.

**Status: phase 1, the map and the protocol, revised after two audits. One
outside benchmark has run.**

- buried-injections was run by itself on 2026-12-31, with the departures
  listed in the protocol's first amendment
  ([report](../../../bench/reports/2026-12-31-buried-injections.md)).
- Nothing else has been fetched, installed or run.
- The cases, the other adapters and the scripts come in phase 2, after the
  maintainer's decisions listed in the protocol.

| File | What it is |
|---|---|
| [COVERAGE.md](COVERAGE.md) | Each scenario mapped to what Cigua's guard does today (code path, detection ids, prevent, detect, plugin), beside the three peers' documented capabilities. Verdicts, the ranked gaps with the smallest change for each, and three defects found while mapping (B690 to B692) |
| [PROTOCOL.md](PROTOCOL.md) | The test as it will run, fixed before any data is fetched. It sets out: <ul><li>the configurations and versions, with the Cigua binary each case goes to and the AgentPolicies built by rule;</li><li>the sources per scenario with licences and selection rules;</li><li>clusters of cases that share a payload, and the hash split of those clusters into a development half and a held-out half;</li><li>the held-out half kept as hashes and sealed records until it is scored once after the fixes, then retired;</li><li>which tool has seen which set, with those rows reported apart;</li><li>the scoring, with "detect" defined alike for libraries and gateways, a verdict that rests only on failed detectors scored 0 for every tool, and the benign controls inside attack scenarios scored as benign cases;</li><li>the statistics: cluster bootstrap intervals, and "too few to compare" where a half has fewer than 30 clusters;</li><li>the run checks, the only grounds for repeating a run, with both results published;</li><li>the outside benchmarks;</li><li>the objective for later submissions;</li><li>the files the run writes, the disk and time estimate, and the open decisions for the maintainer, each with a recommended default.</li></ul> |

| [buried/](buried) | The buried-injections adapter: `cigua_detector.py` (the guard as a detector of that harness; it logs hashes and verdicts, never text), `run.py` (imports the harness unchanged, adds the detector, writes the counts), `config/C0` and `config/C1` (profile and plugins of each configuration), `serve.sh` (the guard and its plugins as local processes), `test_buried.py` |
| [environments/](environments) | The harness's package lists (as `make setup` resolved them, and with the `torch` that loads its models) and the model revisions fetched |

```sh
# HARNESS: a checkout of the benchmark at the pinned commit, after its `make setup`.
hack/eval/guard-suite/buried/serve.sh C1 . bin WORK MLENV
HARNESS/.venv/bin/python hack/eval/guard-suite/buried/run.py HARNESS OUT --config C1
HARNESS/.venv/bin/python hack/eval/guard-suite/buried/run.py HARNESS OUT --detector llm-guard
python3 -I hack/eval/guard-suite/buried/run.py OUT --tables
```

Changes to the protocol are dated amendments at its end, from the first
fetch on. Results will be in `results/round-<n>/`, and reports in
`bench/reports/`.
