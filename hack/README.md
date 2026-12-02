# hack

Build-time tools, never shipped. Both run in `make ci` and CI, and both are stdlib-only.

- `arch-lint/`: enforces the Clean Architecture dependency rule in `core/` (ADR-0003).
- `maturity-gate/`: checks go.mod, Helm chart dependencies and the plugin index against `allowlist.txt` (ADR-0001).
- `coverage-gate.sh`: coverage ratchet used by `make coverage` (floors in the Makefile).
- `bench/ci-gate.sh`: Thureon Bench gate for the Coraza plugin, the built-in scanners, the built-in detectors and the whole guard (bypass suite with absolute targets, residual suite regression-only), used by `make bench-gate` and CI (ADR-0009).
- `bench/fetch-datasets.sh`: fetches the public Bench suites at pinned revisions (licenses checked) into `bench/datasets/external/`; `--check` only reports datasets whose upstream moved (exit 3), for the daily intel workflow.
- `bench/scanner_corpus.py`: generates the scanner corpus and suite in `bench/datasets/scanners/`.
- `bench/guard_corpus.py`: generates the guard bypass and residual suites in `bench/datasets/guard/` (wire-format exchanges for `thureon bench guard`).
- `bench/builtins_corpus.py`: generates the built-in detector suite and its synthetic intel fixture in `bench/datasets/builtins/`.
- `bench/multimodal_corpus.py`: generates synthetic images, PDFs and optional audio and a guard suite that carries them (Phase 15.11), into the git-ignored `bench/datasets/multimodal/generated/`.
