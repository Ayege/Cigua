# hack

Build-time tools, never shipped. Both run in `make ci` and CI, and both are stdlib-only.

- `arch-lint/`: enforces the Clean Architecture dependency rule in `core/` (ADR-0003).
- `maturity-gate/`: checks go.mod, Helm chart dependencies and the plugin index against `allowlist.txt` (ADR-0001).
- `coverage-gate.sh`: coverage ratchet used by `make coverage` (floors in the Makefile).
- `bench/ci-gate.sh`: Thureon Bench regression gate for the Coraza plugin and the built-in scanners, used by `make bench-gate` and CI (ADR-0009).
- `bench/fetch-datasets.sh`: fetches the public Bench suites at pinned revisions (licenses checked) into `bench/datasets/external/`; `--check` only reports datasets whose upstream moved (exit 3), for the daily intel workflow.
- `bench/scanner_corpus.py`: generates the scanner corpus and suite in `bench/datasets/scanners/`.
