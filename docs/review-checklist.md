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
- [ ] Does a skip report "not inspected" rather than clean? This covers
      sampling, truncation, a size limit and an unreadable archive member
      (SEC-26, proposed).
- [ ] Rego: is every deny-relevant comparison safe when the field is
      undefined (`not x == true`, never `x != true`)? Does an unknown enum
      value fail closed, in Rego and in every loader?

## Parsers and wire formats

- [ ] Do replies get the same strictness as requests? A body that claims
      JSON or a stream and does not parse strictly is refused, never
      inspected as raw text (SEC-22, proposed).
- [ ] Does the parser agree with the consumer's parser on duplicate keys
      (including case variants and NUL), integers above 2^53, BOM, UTF-16,
      `NaN` and trailing bytes?
- [ ] SSE: are CR, LF and CRLF line ends and one leading BOM handled, in both
      the buffered and the windowed path?
- [ ] New tool-call or tool-result shape: is it authorized, streamed and not
      streamed, and labelled correctly in both directions? Provider-run tools
      return results in the response.
- [ ] URL or host parsing: does it match WHATWG for userinfo with `,` or
      `;`, backslashes, `//host`, bare IP addresses and IDN hosts, and fail
      closed otherwise? Is it the one shared function (SEC-23, proposed)?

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
- [ ] Can a client set or override a header the decision uses (`x-cigua-*`,
      XFCC, the identity header, `:authority`)? Does the value come from the
      gateway or from Envoy attributes (SEC-24, proposed)?
- [ ] Is a new port or listener reachable only by its intended caller,
      through a NetworkPolicy and mTLS (SEC-21, proposed)?
- [ ] Does a new Scan API route check every principal kind (application,
      approver, query), not only one?

## Plugins, scanners and the operator

- [ ] Is plugin output treated as input: ids checked against Describe,
      scores clamped, spans in UTF-8 bytes and bounded, and redacted text
      rebuilt or verified by the guard (SEC-25, proposed)?
- [ ] Scanners: does every skipped file or member produce a "not scanned"
      finding? Does a test assert the safe outcome, never the skip?
- [ ] Operator: does a namespaced object affect only what it may (List with
      a namespace, scoped cache, RBAC limited to the namespace)? Do new CRD
      fields have `maxLength`, `maxItems`, enums or CEL?

## Tests and evidence

- [ ] Is there a test that fails without the change and covers the attack,
      not only the happy path?
- [ ] Parsers of untrusted bytes: is there a fuzz target (SEC-03)?
- [ ] Is a new fuzz target listed in `make fuzz`?
- [ ] Does each security test fail when its control is removed? Look for
      helpers that do nothing, and for expected values built with the code
      under test (SEC-27, proposed).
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

The full checklist from the 2026-12-04 hardening review has 143 items, each
linked to its research finding and its spot-check result. It is in the
[session record](sessions/2026-12-04-hardening-review.md#3-manual-review-checklist-for-ciguas-high-risk-areas).
