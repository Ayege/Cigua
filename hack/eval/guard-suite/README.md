# Runtime-guard suite

Cigua's own test of runtime guards: 32 scenarios in four groups (input,
output, retrieval, false alarms), scored per case on whether a tool stops
an attack and whether it leaves a record. Cigua is run beside LLM Guard,
NeMo Guardrails and LlamaFirewall, each in its documented default setup, on
cases built from public datasets. Two outside prompt-injection benchmarks,
buried-injections and the Bastion Soft leaderboard's metrics, check part of
it from outside.

**Status: phase 1, the map and the protocol.**

- Nothing has been fetched, installed or run.
- The cases, the adapters and the scripts come in phase 2, after the
  maintainer's decisions listed in the protocol.

| File | What it is |
|---|---|
| [COVERAGE.md](COVERAGE.md) | Each scenario mapped to what Cigua's guard does today (code path, detection ids, prevent, detect, plugin), beside the three peers' documented capabilities. Verdicts, the ranked gaps with the smallest change for each, and three defects found while mapping |
| [PROTOCOL.md](PROTOCOL.md) | The test as it will run, fixed before any data is fetched. It sets out: <ul><li>the configurations and versions;</li><li>the sources per scenario with licences and selection rules;</li><li>the hash split into a development half and a held-out half;</li><li>the scoring, with "detect" defined alike for libraries and gateways;</li><li>the statistics;</li><li>the outside benchmarks;</li><li>the objective for later submissions;</li><li>the freeze, the files the run writes, the disk and time estimate, and the decisions for the maintainer.</li></ul> |

Changes to the protocol are dated amendments at its end. Results will be
in `results/round-<n>/`, and reports in `bench/reports/`.
