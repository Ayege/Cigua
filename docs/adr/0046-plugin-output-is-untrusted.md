# ADR-0046: Plugin output is untrusted input

- Status: Proposed
- Date: 2026-12-04

## Context

Detector plugins see content and return detections, spans and optionally a
redacted body. The guard currently trusts what comes back
(B178–B180, B43, B185):

- gRPC to plugins is plaintext unless TLS is asked for, and the chart does
  not ask (`pluginrt.Dial`).
- Detection ids, scores and messages are used as sent. The Python SDK checks
  them, but a plugin written without the SDK, or an endpoint that is not the
  plugin, need not.
- The first detector's `redacted_content` is forwarded verbatim, so a
  detector can replace any reply.
- `Span` has no unit. The Python SDK sends code-point offsets, and the guard
  masks bytes, so PII that follows a multi-byte character is masked in the
  wrong place.
- An empty reply cannot be told apart from "clean" (B43). A plugin that
  samples long input (ml-detectors classifies at most 12 windows) reports
  clean for text it never read (B185).

Research in 2026 showed a compromised gateway forging tool calls and
scrubbing history (HiddenLayer, "Man-in-the-Model", 2026-10-22). A plugin on
the content path is in the same position.

## Decision

1. **mTLS to plugins by default.** The chart sets `plugins.tls: true` with
   SPIFFE or cert-manager certificates, and the guard pins each plugin's
   identity. Plaintext stays for loopback and Unix sockets. The guard gets a
   NetworkPolicy egress rule that allows only the plugin Services.
2. **The guard validates every reply.**
   - Ids are checked against the plugin's `Describe`; an undeclared id is a
     plugin failure.
   - Scores are clamped to [0, 1], with NaN read as 1.
   - Messages are capped at 512 bytes.
   - Spans are bounded by the content length.
3. **Redaction is the guard's.** The guard rebuilds the redacted body from
   spans. A plugin's `redacted_content` is accepted only if every fired
   detection's span text is absent from it and the rest of the body is
   unchanged. Otherwise the guard masks the spans itself, or blocks.
4. **Contract additions** to `cigua.plugin.v1`. These are new fields only,
   checked with `buf breaking`:
   - `Span` offsets are documented as UTF-8 byte offsets into the request
     content. The SDKs convert.
   - `DetectResponse.checked_ids` lists the ids the plugin actually
     evaluated (closes B43).
   - `DetectResponse.uninspected` reports ranges or a reason when the plugin
     skipped part of the input (sampling, truncation, a size limit). The
     guard applies the failure mode (SEC-26, proposed).

## Consequences

- A compromised or impersonated plugin can still miss content. It can no
  longer rewrite replies or invent detections.
- Plugins that sample must say so. ml-detectors either covers every window
  or reports `uninspected`, and Bench measures the latency cost.
- Existing third-party plugins keep working. Spans they send in code points
  are wrong today and stay wrong until they update, so the conformance kit
  (`cigua plugin verify`) gets a non-ASCII span case.

## Alternatives considered

- **Trust plugins and rely on the support tiers (ADR-0019).** Tiers judge
  code quality, not who answers on the wire.
- **Run detectors in-process.** That would break the sandbox boundary
  (SEC-02) and the plugin model.
