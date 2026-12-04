# hack

Build-time tools, never shipped. Both run in `make ci` and CI, and both are stdlib-only.

- `arch-lint/`: enforces the Clean Architecture dependency rule in `core/` (ADR-0003).
- `maturity-gate/`: checks go.mod, Helm chart dependencies and the plugin index against `allowlist.txt` (ADR-0001).
- `coverage-gate.sh`: coverage ratchet used by `make coverage` (floors in the Makefile).
- `e2e/phase18-session.sh`: session assessment with real binaries (ADR-0036): probing after blocks in a session and across sessions of one identity, slow exfiltration, and session ids in the decision log without content (14 checks).
- `crdversions/`: run by `make crds` after controller-gen; adds the deprecated `v1alpha1` copy (same schema, served, not stored) to each `v1beta1` CRD (ADR-0038). `TestChartCRDs` checks the chart is regenerated.
- `chart-crd-guard-test.sh`: the chart refuses an upgrade over CRDs that do not serve the version the operator reads (`cigua.crdServes` in `_helpers.tpl`, ADR-0038); 4 checks with `helm template`, run by the `helm` job in `ci.yml`.
- `e2e/upgrade.sh`: Helm upgrade from `BASE_REF` (default: latest `v*` tag) to the working tree on kind (`KIND_NODE_IMAGE`), CRD version checks, storage migration and rollback; the `compat` workflow runs it on Kubernetes 1.35–1.37.
- `e2e/siem.sh`: SIEM delivery (ADR-0037): runs the OTel Collector with `deploy/otel/siem/` against fakes of the Splunk, Elastic and Datadog intake APIs and checks one OCSF finding reaches all three. Needs `otelcol-contrib` or Docker; the `siem` job in `e2e.yml` runs it.
- `e2e/lifecycle.sh`: detector lifecycle without containers (ADR-0035): a shadow disagreement in the view and metric, `shadowPercent` sampling, `bench check` recording `bench_regression` in a local store, and feedback through a store-mode worker (masking, keys, review, export, gate).
- `bench/ci-gate.sh`: Cigua Bench gate for the Coraza plugin, the built-in scanners, the built-in detectors and the whole guard (bypass suite with absolute targets, residual suite regression-only), used by `make bench-gate` and CI (ADR-0009).
- `bench/fetch-datasets.sh`: fetches the public Bench suites at pinned revisions (licenses checked) into `bench/datasets/external/`; `--check` only reports datasets whose upstream moved (exit 3), for the daily intel workflow.
- `bench/scanner_corpus.py`: generates the scanner corpus and suite in `bench/datasets/scanners/`.
- `bench/guard_corpus.py`: generates the guard bypass and residual suites in `bench/datasets/guard/` (wire-format exchanges for `cigua bench guard`).
- `bench/builtins_corpus.py`: generates the built-in detector suite and its synthetic intel fixture in `bench/datasets/builtins/`.
- `bench/multimodal_corpus.py`: generates synthetic images, PDFs and optional audio and a guard suite that carries them (Phase 15.11), into the git-ignored `bench/datasets/multimodal/generated/`.
- `docs/guides/`: one test script per user guide in `docs/guides/`. Each runs the guide's commands in order and asserts the output the guide shows; `make docs-test` runs them all (`run-all.sh`). `tapes/` holds the `vhs` tapes that render the guide images into `docs/assets/guides/`.
- `docs/site/`: the documentation site build (ADR-0034). `hooks.py` is the MkDocs build hook that adapts GitHub Markdown; `requirements.in` lists the site tools and `requirements.txt` pins them with hashes (`make docs-deps`). `fetch-mermaid.sh` downloads a pinned, hash-checked Mermaid release so diagrams load nothing from a CDN. Used by `make docs-site` and `make docs-serve`.
- `eval/agentdojo/`: the AgentDojo harness for flow control (uv project, AgentDojo 0.1.35 pinned in `uv.lock`; not stdlib-only, not in `make ci`). `replay.py` replays ground truth through a fresh local guard with a worst-case scripted agent, on the dev split by default; `PREREGISTRATION.md` is the protocol. See its README.
- `sdkgen/`: generates the Scan API clients in `sdk/` from `api/openapi.yaml` (stdlib only). `make sdk` writes them, `make sdk-check` (part of `make ci`) fails when one is stale.
