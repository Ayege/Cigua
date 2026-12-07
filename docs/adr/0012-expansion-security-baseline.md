# ADR-0012: Strict security baseline for the expansion phases

- Status: Accepted
- Date: 2026-12-02

## Context

Phases 15–22 ([expansion plan](../expansion-plan.md)) add new attack
surfaces:

- parsers for hostile files, images and audio;
- stores of sensitive data (quarantine, session, sample, token vault);
- a credential broker;
- automated response actions;
- a browser extension and endpoint hooks;
- TLS interception for AI domains;
- a multi-cluster hub.

Each of these could become the weakest point of a security product. Without
one shared baseline, each phase would set its own rules, and they would
differ.

## Decision

1. The rules SEC-01 to SEC-20 in section 2 of the expansion plan are binding
   for Phase 10 additions and Phases 15–22. A work package is not done until
   the gate named for each applicable rule passes.
2. An exception needs its own ADR that names the rule, the reason, the
   residual risk and a threat-model row.
3. Planned threats are numbered T100 and up in the threat model. A planned row
   becomes a live row when its phase ships, with the test that verifies it.
4. These component notes extend the maturity gate (ADR-0001):
   - Tetragon is covered by the existing Cilium (Graduated) line. It ships as
     generated TracingPolicy resources, with no Go dependency.
   - containerd imgcrypt / ocicrypt is used through node configuration and
     admission (containerd is Graduated).
   - KServe, OpenFGA and Valkey each need their own ADR before they enter
     `go.mod` or the chart.
   - OpenBao, Confidential Containers, compliance-trestle, gVisor and Kata
     ship only as examples.
5. Defaults that are part of this decision:
   - **Kernel enforcement:** detection mode by default; enforcement is opt-in
     per namespace.
   - **Content egress:** none, unless a profile enables it explicitly.
   - **Stores:** opt-in, redacted by DLP before the write, encrypted, scoped
     to a tenant, with a TTL (30 days by default).
   - **Compliance reports:** they never state "compliant"; they report
     evidence and named gaps.

## Consequences

- Phases cost more up front: sandboxed plugins, fuzz targets, threat-model
  rows and e2e security assertions.
- Security reviews check against one list.
- Users get the same guarantees from every new feature.

## Amendment (2026-12-04, proposed): SEC-21 to SEC-27

The hardening review of 2026-12-04
([session record](../sessions/2026-12-04-hardening-review.md)) found that most
open gaps fall into seven classes that SEC-01 to SEC-20 do not name. Each class
showed up in this year's advisories for Envoy, gRPC, OPA-Envoy, the MCP SDKs,
Kyverno and model scanners:

- parser differentials;
- authorization inputs read from client headers;
- trusted plugin output;
- skips reported as clean;
- tests that cannot fail.

The proposed rules are in [expansion-plan.md §2](../expansion-plan.md#2-strict-security-baseline-sec-01sec-20):

- SEC-21: every inbound security port authenticates its caller.
- SEC-22: one strict parser per wire format, in both directions.
- SEC-23: destination and identity parsing match the consumer's parser.
- SEC-24: policy inputs come from the gateway, not the client.
- SEC-25: a plugin's output is untrusted input.
- SEC-26: "not inspected" is never "clean".
- SEC-27: a security test must fail without its control.

They become part of the baseline when this amendment is accepted. Until
then, the open gaps are tracked in
[backlog.md](../backlog.md#hardening-review-2026-12-04). The medium fixes of
2026-12-06 already apply SEC-22 to replies and streams (B144–B148), SEC-23 to
destinations (B156), SEC-25 except mTLS (B179, B180), and SEC-26 to the
model scanners (B197, B198).
