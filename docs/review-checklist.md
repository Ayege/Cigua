# Review checklist

Use this for every pull request that touches a path in the
[security-critical code map](security-critical-code.md). The general
checklist in [CONTRIBUTING.md](../CONTRIBUTING.md) applies as well.

## Before reading the code

- [ ] Which areas of the map does the change touch? Read their invariants.
- [ ] Is there an ADR or threat-model entry for a new behavior or trust
      boundary? A new input, store, credential or network path needs one.

## Decisions and failure modes

- [ ] For every new error path: what happens to the request? Anything that
      can act (tool call, tool result, retrieval, credential, unknown content)
      must end in block, not allow (SEC-01).
- [ ] Is there a new way to skip inspection (a field, content type, encoding,
      size, protocol or streaming path that is not inspected)? Unknown input
      is inspected or blocked, never passed through (ADR-0015).
- [ ] Are new limits explicit, and does going over them apply the failure
      mode (SEC-04)?
- [ ] Does Go code add an allow path that the Rego policy does not decide?
- [ ] Single-use and counted state (approvals, grants): can two replicas or
      two concurrent requests both spend it?

## Secrets and data

- [ ] Can a credential, token, SVID, prompt or tool-argument value reach a
      log line, error message, span, finding, decision event, metric label or
      audit entry (SEC-06, SEC-08, SEC-09)?
- [ ] Is anything new stored? Stores are opt-in, minimized, redacted before
      the write and have a TTL (SEC-08).
- [ ] Does the change fetch a URL that came from content (SEC-05)?

## Identity and authorization

- [ ] Where does each identity in the change come from? Names from headers
      or bodies are not identities; keys, SVIDs and verified tokens are.
- [ ] Can an agent's own key approve, release or grant something for itself?

## Tests and evidence

- [ ] Is there a test that fails without the change and covers the attack,
      not only the happy path?
- [ ] Parsers of untrusted bytes: is there a fuzz target (SEC-03)?
- [ ] Detection changes: are Bench scorecards updated, and does coverage
      still show the honest status (ADR-0018)?
- [ ] Do `make ci`, `make lint` and `make policy-test` pass? For guard,
      agent or streaming changes, the matching `hack/e2e/` script too.

## Supply chain

- [ ] New dependency: allowlisted in `hack/maturity-gate/allowlist.txt`
      (with an ADR if CNCF Incubating) before `go.mod`?
- [ ] Workflow changes: actions pinned by commit SHA, least-privilege
      `permissions:`, no secrets exposed to pull requests from forks?
- [ ] Images: base pinned by digest, non-root, no new GPL components in
      shipped images?
