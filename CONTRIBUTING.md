# Contributing to Cigua

Thank you for helping. Design discussion in issues is as welcome as code.

## Where to start

- **Report a wrong scan result.** A false alarm on a file a real project
  ships, or an attack the scanner missed, is the most useful report. The
  [issue forms](.github/ISSUE_TEMPLATE/) ask for the file, the command and
  the output.
- **Write a plugin.** A detector or scanner is self-contained and lives out
  of process: [in Python](docs/guides/10-write-a-detector-plugin.md) (about
  30 minutes) or [in Go](docs/guides/14-write-a-go-detector-plugin.md).
  `cigua plugin verify` tells you when it conforms.
- **Add one rule.** [A detection id](docs/guides/15-add-a-detection-id.md),
  [a posture rule](docs/guides/16-write-a-posture-rule.md),
  [an LLM provider](docs/guides/17-add-an-llm-provider.md) or
  [an alert channel](docs/guides/20-add-an-alert-channel.md) each touch a
  few files and have a test to copy.
- **Pick an open defect.** `go run ./hack/backlog stats` counts them and
  [docs/backlog.md](docs/backlog.md) gives each a severity and a next step.

Security problems are not issues: report them privately, as
[SECURITY.md](SECURITY.md) describes.

## Ground rules

- **Developer Certificate of Origin.** Sign off every commit (`git commit -s`).
- **License of contributions.** You license your contribution to the project
  under Apache-2.0, the license Cigua itself is published under
  ([ADR-0095](docs/adr/0095-apache-license-with-attribution.md)). Do not
  contribute code you cannot license this way.
- **Architecture.** Read [docs/architecture.md](docs/architecture.md) and the
  [ADRs](docs/adr/) first. `core/` imports the Go standard library only;
  adapters depend on ports, never the reverse (enforced by `hack/arch-lint`
  and golangci-lint depguard).
- **Dependencies.** Only what passes the [maturity gate](docs/adr/0001-maturity-gate.md).
  Add the allowlist entry (and ADR, if needed) in the same PR as the `go.mod` change.
  Detector and scanner plugins live out of process behind the plugin contract.
- **Docs travel with code.** A PR that changes behavior, commands, layout,
  contracts or roadmap status updates `README.md`, the relevant `docs/` page and
  `CHANGELOG.md`. If it changes a command or output a user guide shows, it
  updates that guide and its test (`make docs-test`); see
  [docs/guides](docs/guides/README.md#update-or-add-a-guide). The docs site
  is built from `docs/`; preview it with `make docs-serve`. The English
  pages are the source: translations (`name.es.md` and the like) are not part
  of this rule, see [docs/README.md](docs/README.md#translations).

## Checklist for every change

1. Is the feature mapped in [docs/feature-map.md](docs/feature-map.md) (module, core component, plugin)?
2. Does every new dependency pass the maturity gate? Is an ADR written if it is CNCF Incubating?
3. Does `core/` stay free of framework imports? Is the logic in a use case, not an adapter?
4. DRY: does it reuse the catalog, `SecurityProfile`, Rego bundle, finding model and plugin runtime?
5. Shift-left: does the control also run in the CLI/CI with the same profile? If not, why?
6. Are contracts unchanged, or versioned with a migration note? Are conformance fixtures updated?
7. Inline path: are the latency budget and failure mode stated?
8. Do version or maturity claims look stale? Re-verify (cncf.io, schema.ocsf.io).
9. Are `README.md`, `docs/` and `CHANGELOG.md` updated?

## Security-critical code

Changes to the guard, tool-call authorization, Scan API authentication, MCP
authorization, credentials, the policy bundle, the audit log, shared state,
admission, the plugin runtime or normalization are security-critical. The
[security-critical code map](docs/security-critical-code.md) lists the
invariants each area must keep; review those pull requests with the
[review checklist](docs/review-checklist.md). Owners are in
[.github/CODEOWNERS](.github/CODEOWNERS).

## Development

```sh
make build           # build the binaries into bin/ (needs Go 1.21 or later; fetches the pinned toolchain)
make ci              # CI's gates job: vet, arch-lint, maturity-gate, backlog-check, comment-lint, fuzz-gate, sdk-check, reference-check, actions-test, build, tests
make lint            # golangci-lint v2 (depguard layer rules, gosec, dupl); rebuilt with go.mod's toolchain when stale
make policy-test     # Rego unit tests and the rule-coverage ratchet (POLICY_COVER)
make coverage        # coverage ratchet (core, adapters)
make fuzz            # fuzz parsers of untrusted input
make bench-gate      # Cigua Bench regression gate (Coraza + built-in scanners)
make perf-gate       # plugin runtime and guard overhead, as ratios to a bare gRPC call
make docs-test       # run every guide end to end and check its output
make e2e-install     # clean-machine install of this checkout: a GoReleaser snapshot, the real installer, fresh Debian and Alpine containers (Docker; hack/e2e/install-snapshot.sh)
make docs-serve      # preview the documentation site at http://127.0.0.1:8000 (MkDocs, via uv)
make generate        # protobuf stubs, deepcopy, CRDs, Scan API clients, reference pages
make reference       # regenerate docs/reference after changing a flag, CRD, catalog entry, chart value or metric
make unicode-check   # the normalizer's Unicode tables match the pinned Unicode data (downloads it; go generate ./core/app regenerates)
make proto           # regenerate gRPC stubs (buf)
make proto-breaking  # buf breaking against the base branch
make plugin-images   # build the modelscan and picklescan plugin images (Docker)
make plugin-deps     # regenerate the hash-locked requirements.txt of the garak, modelscan and picklescan images from their requirements.in (uv)
make vuln            # govulncheck on the shipped binaries
make build-fips      # FIPS 140-3 build; make test-fips and make test-fips-only run the tests with fips140=on and fips140=only
```

CI ([ci.yml](.github/workflows/ci.yml)) runs `make ci` in its `gates` job
and `coverage`, `policy-test`, `bench-gate`, `perf-gate` and `vuln`
in its `quality` job; other jobs run the linter, the FIPS build, the SDK and
plugin tests and the chart checks.
Two parts of that work run on runners of their own, so that no job takes much
longer than the others. The race tests of the scanner rules, which take as
long as all the other packages together, run in `race-rules`, and `gates`
gives `make ci` the other packages (`TEST_PKGS`). `make fuzz` runs in three
`fuzz` jobs, each with every third target
([hack/fuzz-shard.sh](hack/fuzz-shard.sh)). `make ci` and `make fuzz` on your
machine still run everything.
A change that touches documentation only (`docs/`, `mkdocs.yml`, root
Markdown, a folder's `README.md`), or only `console/`, `sdk/typescript/` and
`hack/docs/site/`, whose jobs always run, skips `race-rules`, `contracts`, `quality`,
`fuzz`, `lint`, `compliance` and `plugins`; `gates` always runs
([hack/ci-changes.sh](hack/ci-changes.sh)). A Go job in a workflow starts with
`uses: ./.github/actions/go` and a `cache-name`, not `actions/setup-go`: jobs
that share a cache key overwrite each other's cache.

- Comments: write one only when it explains why the code is the way it is
  and the code cannot show it. No backlog row number and no date of a
  change: that history is in git and [docs/backlog.md](docs/backlog.md).
  `make comment-lint` (part of `make ci`) fails on them, and
  `go run ./hack/commentlint -fix` removes the mechanical ones. ADR and
  threat numbers stay.
- Use cases: table-driven tests with fakes from `core/ports/fakes`.
- Adapters: contract tests. Plugins: `cigua plugin verify` (conformance kit).
  New Python detectors start from `cigua plugin new` ([guide 10](docs/guides/10-write-a-detector-plugin.md));
  Go detectors from [guide 14](docs/guides/14-write-a-go-detector-plugin.md).
- How-tos for common changes: [add a detection id](docs/guides/15-add-a-detection-id.md),
  [write a posture rule](docs/guides/16-write-a-posture-rule.md),
  [add an LLM provider](docs/guides/17-add-an-llm-provider.md),
  [add an alert channel](docs/guides/20-add-an-alert-channel.md),
  [cut a release](docs/guides/18-cut-a-release.md).
- End to end: the suites in `hack/e2e/` (some need Docker and kind); what
  each one proves is in [docs/test-suites.md](docs/test-suites.md).
- Timing: CI runs on loaded 2-vCPU runners, so a test must not depend on how
  fast the machine is. Run deadlines on `testing/synctest`'s fake clock,
  move an injected clock instead of waiting for a schedule
  (`GRPCDetectors.SetClock`), and check a complexity bound as growth across
  input sizes, not as a fixed time (B240).
- Shared helpers: before writing a small helper, check the standard library
  (`cmp.Or`, `slices.Contains`, `strings.Cut`) and `internal/` first. A helper
  two packages need goes in one place, not in both.
- README visuals: `hack/demo/start-stack.sh`, then `vhs hack/demo/tapes/<name>.tape`.

## Proposing a design change

Open an issue, then add an ADR in `docs/adr/` using
[the template](docs/adr/0000-template.md). Changes to a principle, the maturity
gate or a contract always need an ADR. The steps are in
[Write an ADR](docs/guides/19-write-an-adr.md).
