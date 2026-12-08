# cloud-guardrails

Detector plugin (Tier D, optional, ADR-0037) that asks cloud guardrail
services for a verdict and maps it onto catalog ids: AWS Bedrock Guardrails
(`bedrock`), Azure AI Content Safety (`azure`), Google Model Armor
(`modelarmor`) and OpenAI Moderation (`openai`).

**Content leaves the cluster.** The plugin refuses to start until
`CIGUA_CLOUD_GUARDRAILS` names the backends. Variables and ids per backend:
[integrations](../../docs/integrations.md#cloud-guardrail-apis-optional-tier-d).

## When a backend fails

A backend fails when its API is unreachable, answers with an error (401, 429,
5xx), cannot be read, or has not answered shortly before the caller's
deadline. `Detect` then answers as follows:

A guard that reads coverage (it sets `reads_coverage`, ADR-0046) gets the
ids a failed backend left uncovered as a gap:

| Situation | Answer |
|---|---|
| The failed backend is the only enabled one for at least one of its ids, and another backend answered | The detections found, and `checked_ids` listing the ids the answering backends cover: the guard applies the route's failure mode to the rest (B43); the failure is logged |
| No backend answered | An error naming the backends: the route's failure mode applies |
| Every id of the failed backend is also covered by a backend that answered | The detections found; the failure is logged |

An older guard reads no `checked_ids`, so it gets the previous answers:

| Situation | Answer |
|---|---|
| A detection was found by any backend | The detections; the failure is logged |
| No detection, and the failed backend is the only enabled one for at least one of its ids | An error naming the backend: the profile's failure mode decides |
| No detection, and every id of the failed backend is also covered by a backend that answered | No detections; the failure is logged |

The log line (`backend NAME degraded`) is written at most once per backend
every 30 seconds. A gRPC reply carries a reply or an error, never both, which
is why, for an older guard, a found detection wins over reporting the
failure.

Enable two backends for the same ids only if one of them alone is an
acceptable answer for those ids.

## Rate limits

A 429 or 503 opens a circuit for the quota that answered it, for the time the
service asked (`Retry-After-Ms` or `Retry-After`; 1 second without the header,
30 seconds at most). There is one circuit per quota:

- Azure: one for Prompt Shields and one for text analysis, which have
  separate rate limits ([query rates](https://learn.microsoft.com/en-us/azure/ai-services/content-safety/overview#query-rates)).
  A throttled Prompt Shields leaves text analysis running, and the reverse.
- Model Armor: one, because its quota (1,200 queries per minute per project)
  counts every method ([quotas](https://docs.cloud.google.com/model-armor/quotas)).
- Bedrock and OpenAI: one each (one endpoint).

While a circuit is open, the calls behind it fail at once without a request,
and the table above applies. The throttled request itself is sent once more after
that wait, only when the wait is at most 2 seconds and the caller's deadline
leaves 100 ms after it; with the default 200 ms deadline there is no retry.

## Deadline

The backends get the caller's deadline minus a headroom (one eighth of the
time left, between 16 ms and 400 ms). What they found by then is returned in
time; a backend that is still running counts as failed (table above). Cloud
round trips often take 100 ms or more: raise the profile's `detectorTimeoutMs`
above the 200 ms default for routes that use this plugin.

## How each service's answer is read

A reply the plugin cannot read as a full inspection is a backend failure
(table above), never a clean result.

**Google Model Armor.** Every filter result is read: prompt injection and
jailbreak, malicious URI, CSAM, responsible AI, and Sensitive Data Protection
(inspect, de-identify and redact results; the detection names the info types,
never the data). Prompt injection and jailbreak are one filter, reported as
`CG-PI-001` (`CG-PI-003` for tool results), so Model Armor does not claim
`CG-PI-002` and coverage does not count it for that id. The backend fails when `invocationResult` is not `SUCCESS`,
when a filter reports anything but `EXECUTION_SUCCESS` (for example "Detection
skipped as token limit exceeded", or a language a region does not support),
or when the reply says a filter matched that the plugin cannot map.
Detections from the filters that did run are kept.

**AWS Bedrock ApplyGuardrail.** Detections come from the assessment entries:
an entry counts when the guardrail acted on it (`BLOCKED`, `ANONYMIZED`) or
marked it `detected`, so a guardrail in detect mode (action `NONE`) is
reported too. The message says what the guardrail did (`(blocked)`,
`(detect only)`); the score does not depend on it. The backend fails when
`guardrailCoverage.textCharacters` reports fewer guarded than total
characters, or when the guardrail intervened without an assessment the plugin
can map (for example automated reasoning or image policies).

**Azure AI Content Safety.** One request holds at most 10,000 characters
(the documented limit of text analysis, of a Prompt Shields prompt and of its
documents together). Longer text is sent in chunks that overlap by 1,000
characters, so a payload up to that length is whole in one chunk; at most 8
requests are in flight. Text that needs more than 16 chunks (about 145,000
characters) is a backend failure, not a partial inspection. A detection found
in one chunk is kept when another request fails. Prompt Shields receives a
user prompt as `userPrompt`, and a tool result or text extracted from an
attachment (`part_kind` attribute) as a document. System instructions
(`role=system`) are trusted and skip Prompt Shields; text analysis still runs.

**OpenAI Moderation.** The input is chunked like Azure text (10,000
characters, 1,000 overlap, 16 chunks at most, 8 requests in flight); the
highest category score over the chunks counts. A reply without a result is a
backend failure.

## Shutdown

On SIGTERM or SIGINT the plugin:

1. reports `NOT_SERVING` on the gRPC health service;
2. keeps answering calls for `-drain-delay` (default 5s), while the pod's
   endpoint is removed and callers that read health move away. A call that
   reaches the pod in that window is answered, not refused with
   `Unavailable` (which a fail-open chat route would let through
   uninspected);
3. stops accepting calls, ends open health `Watch` streams (they never end on
   their own, and would otherwise hold the shutdown for the whole grace
   period), and lets the calls in flight finish for up to `-grace` (default
   10s) before it cuts them.

A second signal ends the process at once. Keep the pod's
`terminationGracePeriodSeconds` above `-drain-delay` plus `-grace` (15s with
the defaults; the Kubernetes default is 30s). `-drain-delay 0` refuses new
calls at once, as before.
