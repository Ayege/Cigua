# hack

Build-time tools, never shipped. Both run in `make ci` and CI, and both are stdlib-only.

- `arch-lint/`: enforces the Clean Architecture dependency rule in `core/` (ADR-0003).
- `maturity-gate/`: checks go.mod, Helm chart dependencies and the plugin index against `allowlist.txt` (ADR-0001).
