# ADR-0020: Standards posture: build on existing standards, contribute upstream

- Status: Accepted (supplements ADR-0002)
- Date: 2026-12-02

## Context

A unifying platform is tempted to invent its own format. That risks becoming
one more competing standard. Thureon already uses existing standards
(ADR-0002): OCSF and SARIF for findings, CycloneDX ML-BOM for inventory,
CloudEvents for transport, and OpenTelemetry GenAI conventions for telemetry.
Two things are Thureon-specific today:
- its OCSF profile (`contracts/ocsf-profile`);
- its gRPC plugin contract (`thureon.plugin.v1`).

## Decision

1. **No new interchange format.** Findings, inventory, telemetry and events
   use only the standards pinned in `contracts/VERSIONS`. Anything new must
   be an extension of one of them.
2. **Contribute the OCSF profile upstream.** Thureon proposes its
   AI-security attributes (detection ids, OWASP LLM and Agentic, MITRE ATLAS,
   agent and tool fields) to the OCSF project as an extension or profile, and
   tracks the proposal publicly. Until it is accepted, the attributes stay
   under `unmapped.thureon.*` so consumers are never broken.
3. **The plugin contract is an integration interface, not a standard.**
   - Docs and marketing never call `thureon.plugin.v1` a standard.
   - It changes only additively (`buf breaking` in CI).
   - Thureon offers to donate it to a neutral home if one starts a
     detector-API effort: OpenSSF, CoSAI, the OWASP GenAI project, or the AAIF.
4. **Prefer existing interfaces at the edges:**
   - KServe Open Inference Protocol for ML detector serving (ADR-0013);
   - Envoy `ext_proc` and `ext_authz` for enforcement;
   - MCP, A2A and Open Responses for agent traffic;
   - SARIF import for third-party scanners.
5. **Telemetry follows OTel GenAI semantic conventions.** Thureon-specific
   span attributes use the `thureon.` prefix and are proposed upstream when
   general.

## Consequences

- Users can consume Thureon output with their existing tools. Nothing is
  lost if they replace Thureon.
- Upstream proposals take time and may change field names (migration notes
  in CHANGELOG).
- The plugin contract's value comes from adoption, not from being called a
  standard.

## Alternatives considered

- **A "Thureon AI Security Format":** competes with OCSF and SARIF. Rejected.
- **No plugin contract (adapters per tool only):** more maintenance
  (ADR-0019). Rejected.
