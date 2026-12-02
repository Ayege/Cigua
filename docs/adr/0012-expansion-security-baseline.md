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
