# ADR-0072: The strings of a structured value in one scan

- Status: Accepted
- Date: 2026-12-10

## Context

The Python SDK's framework hooks inspect a structured tool output (a dict or
list of JSON values) in its own shape, because some frameworks refuse a
replacement in another shape and hand the model the original (the Claude
Agent SDK, B117). They joined the output's strings and scanned them whole;
when that did not pass, they scanned each string on its own to single out
the ones to withhold or redact, then the strings again with those replaced,
and kept the rest only when that passed. An output with N strings that did
not pass was N + 2 scans, so the guard recorded the blocked string's
findings at least twice and N + 2 decisions for one tool output (B118).
Alert rules that count findings, the findings and decisions views and the
SIEM all saw the duplicates. Tool results already count toward neither
probing nor slow exfiltration (T166), so no session control was affected.

The duplicates cannot be suppressed by the client: a scan the client marks
as unrecorded is a detector oracle that leaves no trace.

## Decision

`POST /v1/scan` takes `parts`: the strings of one structured value, in
order, with `content` the parts joined by two newlines (400 otherwise). The
guard (`app.InspectContent.InspectParts`):

1. inspects and records the joined content once, as `/v1/scan` does
   without parts: its values for information-flow control, its findings,
   its decision and its session turn;
2. when that verdict does not pass and there are at most 256 parts
   (`app.MaxLocalizedParts`), inspects each part on its own (one part is
   the content itself), eight at a time, and puts in its place the part,
   its redacted text, or the notice `Blocked by Cigua security policy
   (<ids>): tool output withheld`;
3. inspects the parts again with those replacements and, only when that
   passes, returns them in the verdict's `parts`. Otherwise `parts` is
   empty and nothing of the value may be forwarded. The recorded decision
   keeps the verdict of the joined content, with a reason that says how
   many parts were replaced.

The inspections in steps 2 and 3 are partial (`app.PartialInspection`):
they run no shadow detectors, record no session turn, publish no finding
or decision and trigger no response playbook. They read nothing the recorded inspection did not
read, and they run only after it did not pass, so each use of them costs
the client a recorded verdict. Values whose flow state could not be
recorded are blocked whole, as before, and never singled out.

The Python SDK sends a structured output's strings as `parts` in one
request and puts the guard's `parts` in place (`integrations/_scan.py`
`inspected`). A verdict without `parts`, from a guard older than this,
withholds every string but the constants the output's shape depends on.

## Consequences

- A structured tool output is one request and one recorded decision, with
  its findings once.
- The guard does the per-part work the SDK did (up to 2 + N detector
  passes on a value that does not pass), bounded per request by the part
  limit and the request size limit (T254).
- The Go and TypeScript Scan API clients get the field from the OpenAPI
  description; only the Python hooks use it.
- An SDK paired with an older guard withholds the whole output where it
  used to single out strings.

## Alternatives considered

- **Per-path verdicts from `/v1/scan/message`.** The message path groups a
  message's strings by direction, role and part kind and inspects each
  group joined, which is what makes cross-string attacks visible. Adding
  per-string verdicts there changes every gateway message for the SDK's
  sake; a tool output is not a provider message.
- **Mapping the joined verdict's spans to strings in the SDK.** The Scan
  API returns no spans, and classifiers that block (prompt injection) give
  none.
- **Client-marked unrecorded scans.** An oracle (Context).
- **Withholding the whole output on any block.** One record, but a single
  poisoned string costs the agent the whole output.
