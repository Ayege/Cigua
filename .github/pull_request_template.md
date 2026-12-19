## What and why

<!-- One or two sentences. Link the issue or ADR. -->

## How it was checked

<!-- The commands you ran and their result, the test that fails without this change, and anything you could not verify. -->

## Checklist (see CONTRIBUTING.md)

- [ ] Feature is mapped in [docs/feature-map.md](../docs/feature-map.md) (module, core component, plugin)
- [ ] New dependencies pass the maturity gate (Tier A/B/C); ADR written for anything Incubating
- [ ] `core/` stays free of framework imports; logic is in a use case, not an adapter
- [ ] DRY: reuses the catalog, `SecurityProfile`, Rego bundle, finding model and plugin runtime
- [ ] Shift-left: the control also runs in CLI/CI with the same profile (or the PR says why not)
- [ ] Contracts unchanged, or versioned with a migration note; conformance fixtures updated
- [ ] Inline path: latency budget and failure mode stated
- [ ] Version/maturity claims re-verified (cncf.io, schema.ocsf.io)
- [ ] **README.md and docs/ updated** to match this change
- [ ] Security-critical paths ([map](../docs/security-critical-code.md)): reviewed with the [review checklist](../docs/review-checklist.md)
