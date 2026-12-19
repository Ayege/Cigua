# CLAUDE.md

Cigua's design rules live in `thureon.skill` (a zip; `thureon/SKILL.md` inside). The skill keeps
the project's former name, Thureon (renamed to Cigua in ADR-0026).
Follow them for all design, code, plugin, policy and build work.

## Always keep README and docs current

Every change that affects behavior, layout, commands, dependencies, contracts or
roadmap status must update, in the same change:

- `README.md` (status line, modules, quick start, layout)
- the matching file in `docs/`: `architecture.md`, `feature-map.md`,
  `roadmap.md` (phase status), `threat-model.md`, or a new ADR in `docs/adr/`
- `CHANGELOG.md` under `Unreleased`
- the `README.md` of any top-level folder you add to or change

A change without the doc update is not finished.

## Commands

- `make ci`: vet, arch-lint, maturity-gate, backlog-check, comment-lint, fuzz-gate, sdk-check, build, tests (same as CI)
- Backlog rows: `go run ./hack/backlog show B<n>...` or `batch <n>`; do not read `docs/backlog.md` whole
- `make test-changed`: vet, test and lint only the packages a change affects (changed packages and their dependents), plus the check that owns each changed path; `make ci` stays the full gate that CI runs
- `make lint`: golangci-lint with depguard layer rules
- New dependency: add it to `hack/maturity-gate/allowlist.txt` (with an ADR if
  it is CNCF Incubating) before adding it to `go.mod`.
