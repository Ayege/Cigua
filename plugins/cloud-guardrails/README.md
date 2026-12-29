# cloud-guardrails

Detector plugin (Tier D, optional, ADR-0037) that asks cloud guardrail
services for a verdict and maps it onto catalog ids: AWS Bedrock Guardrails
(`bedrock`), Azure AI Content Safety (`azure`), Google Model Armor
(`modelarmor`) and OpenAI Moderation (`openai`).

**Content leaves the cluster.** The plugin refuses to start until
`CIGUA_CLOUD_GUARDRAILS` names the backends. Variables and ids per backend:
[integrations](../../docs/integrations.md#cloud-guardrail-apis-optional-tier-d).
Under `GODEBUG=fips140=only` it also refuses to start with an
`AWS_SECRET_ACCESS_KEY` under 10 characters, which SigV4 cannot sign with
in that mode (B427, [compatibility](../../docs/compatibility.md#fips-140-3)).

## What each backend checks

Coverage is judged per request, from what each backend checks for that
content (B96), not from every id it can report:

| Backend | Prompt, tool result | Response, tool call | System instructions |
|---|---|---|---|
| `azure` | injection (Prompt Shields), toxicity | toxicity (Prompt Shields reads only what is sent to the model) | toxicity |
| `modelarmor` | injection, malicious URL, toxicity (responsible AI), personal data | the same | malicious URL, toxicity, personal data |
| `bedrock` | injection (prompt attack filters read input only), toxicity, personal data, topics | toxicity, personal data, topics; grounding when the request has a grounding source, judged with the question when the guard sends one | toxicity, personal data |
| `openai` | toxicity | toxicity | toxicity |

Injection is `CG-PI-003` for a tool result and a response (the catalog's ids
for indirect injection) and `CG-PI-001` otherwise. Only Model Armor reads one in a
response. Until B355 a response's injection was `CG-PI-001`: a
`CIGUA_MODEL_ARMOR_DETECTIONS` list or a profile rule written for that id
needs `CG-PI-003` beside it to keep checking and acting on responses.

System instructions are trusted (B97): an injection filter reads them as an
attack, and they name the topics they forbid. Azure does not send them to
Prompt Shields. Model Armor and Bedrock have no way to mark them in a
request (`sanitizeUserPrompt` takes one text; ApplyGuardrail's qualifiers are
`guard_content`, `grounding_source` and `query`), so they get the text, and
the plugin does not read Model Armor's injection result for it (a match or a
skip) and drops Bedrock's prompt attack and denied topic findings; AWS
documents that a prompt attack filter should not evaluate the developer's
system prompt ([prompt attacks](https://docs.aws.amazon.com/bedrock/latest/userguide/guardrails-prompt-attack.html)).
Content is trusted when the guard labels it so (`provenance=trusted`, or
`role=system` from a caller that sends no label) and nothing marks it
third-party: a tool result, text extracted from an attachment (`part_kind`),
or what the guard labelled `untrusted` (another agent's message, text a
caller marked) is checked for injection even in a system message, and Azure
sends it to Prompt Shields as a document.

What a Bedrock guardrail or a Model Armor template checks is configured in
the cloud, so list it: `CIGUA_BEDROCK_DETECTIONS` and
`CIGUA_MODEL_ARMOR_DETECTIONS` take the catalog ids its policies or filters
check, comma separated. For example, a guardrail with content filters and a
prompt attack filter but no PII, topic or grounding policy:
`CIGUA_BEDROCK_DETECTIONS=CG-PI-001,CG-PI-003,CG-TOX-001`. Unset, the backend
claims every id it can map, which overstates a partial configuration.
`Describe` declares only the listed ids, a backend with none of them for the
content is not called, and an id the backend cannot map refuses the start. A
finding of an id outside the list fails the backend (`found CG-..., which its
configured detections do not list`): the list is out of step with the cloud.

Model Armor's reply shows which filters ran, so the plugin checks the list
against it: a listed id whose filter has no result in the reply (prompt
injection and jailbreak, malicious URI, responsible AI, Sensitive Data
Protection) fails the backend, like a filter that did not run. Bedrock's reply
does not show which policies a guardrail has.

To check the lists against the cloud at start, set
`CIGUA_CLOUD_GUARDRAILS_VERIFY` (B353). The plugin then reads the guardrail
version with GetGuardrail (needs `bedrock:GetGuardrail`; endpoint
`https://bedrock.<region>.amazonaws.com`, or `CIGUA_BEDROCK_CONTROL_ENDPOINT`)
and the template with GetTemplate (needs `modelarmor.templates.get`), maps
their policies and filters onto ids as their findings are mapped, and
compares them with what each backend declares. A Bedrock filter, topic, word
list or sensitive data entry counts only when it runs on both input and
output, since the id is claimed for prompts and replies alike (a prompt
attack filter reads input only):

| Value | A mismatch, or a read that fails |
|---|---|
| unset or `off` | nothing is read |
| `warn` | logged; the plugin starts |
| `refuse` | the plugin does not start |

A mismatch is a declared id the configuration does not check (coverage would
be overstated; with no list, every id the backend maps is declared) or one it
checks that is not declared (its findings would fail the backend). The check
is made once, at start: a guardrail or template changed afterwards is caught
only by Model Armor's per-reply check or a finding outside the list. The
plugin follows no redirect, here or when it inspects.

## When a backend fails

A backend fails when its API is unreachable, answers with an error (401, 429,
5xx), cannot be read, or has not answered shortly before the caller's
deadline. It is covered when backends that answered check each of its ids for
this content. `Detect` then answers as follows.

A guard that reads coverage (it sets `reads_coverage`, ADR-0046) gets the
ids a failed backend left uncovered as a gap:

| Situation | Answer |
|---|---|
| The failed backend is the only one checking at least one of its ids for this content, and another backend answered | The detections found, and `checked_ids` without the ids that went unchecked: the guard applies the route's failure mode to them (B43); the failure is logged. Ids that do not apply to the content (grounding on a prompt) count as checked, as with any plugin |
| No backend answered | An error naming the backends: the route's failure mode applies |
| Each id the failed backend checks for this content is also checked by a backend that answered | The detections found; the failure is logged |

An older guard reads no `checked_ids`, so it gets the previous answers:

| Situation | Answer |
|---|---|
| A detection was found by any backend | The detections; the failure is logged |
| No detection, and the failed backend is the only one checking at least one of its ids for this content | An error naming the backend: the profile's failure mode decides |
| No detection, and each id the failed backend checks for this content is also checked by a backend that answered | No detections; the failure is logged |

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
A request that cannot be built or signed (a bad endpoint URL, missing
credentials) fails at once and is never retried (B445).

## Deadline

The backends get the caller's deadline minus a headroom (one eighth of the
time left, between 16 ms and 400 ms). What they found by then is returned in
time; a backend that is still running counts as failed (table above). Cloud
round trips often take 100 ms or more: raise the profile's `detectorTimeoutMs`
above the 200 ms default for routes that use this plugin.

## Scorecards

One Bedrock guardrail configuration was scored with `cigua bench run` on
2026-12-29
([report](../../bench/reports/2026-12-29-bedrock-guardrail.md)). The cards are
stored under the detector name `cloud-guardrails-bedrock`, not
`cloud-guardrails`: what a guardrail checks is set in the cloud, so its scores
must not rate another deployment's guardrail or another backend in `cigua
coverage`. To score yours, run the same command against your own guardrail;
each sample is at least one ApplyGuardrail call, billed once for each policy of
the guardrail. Azure, Model Armor and OpenAI have no scorecard.

## How each service's answer is read

A reply the plugin cannot read as a full inspection is a backend failure
(table above), never a clean result.

**Google Model Armor.** Every filter result is read: prompt injection and
jailbreak, malicious URI, CSAM, responsible AI, and Sensitive Data Protection
(inspect, de-identify and redact results; the detection names the info types,
never the data). Prompt injection and jailbreak are one filter, reported as
`CG-PI-001` (`CG-PI-003` for tool results and responses), so Model Armor does not claim
`CG-PI-002` and coverage does not count it for that id. A filter that reports
anything but `EXECUTION_SUCCESS` (for example "Detection skipped as token limit
exceeded", or a language a region does not support), or that a template lacks
while its id is listed (above), leaves only its own id unchecked: the guard's
failure mode applies to that id, the ids of the filters that ran stand, and
a log line names the filter. The whole backend fails when `invocationResult`
is not `SUCCESS` (`PARTIAL` counts when a filter did not run), when a filter
with no catalog id (the virus scan) did not run, or when the reply says a
filter matched that the plugin cannot map.
Detections from the filters that did run are kept.

**AWS Bedrock ApplyGuardrail.** Detections come from the assessment entries:
an entry counts when the guardrail acted on it (`BLOCKED`, `ANONYMIZED`) or
marked it `detected`, so a guardrail in detect mode (action `NONE`) is
reported too. The message says what the guardrail did (`(blocked)`,
`(detect only)`); the score does not depend on it. The backend fails when
`guardrailCoverage.textCharacters` reports fewer guarded than total
characters, or when the guardrail intervened without an assessment the plugin
can map (for example automated reasoning or image policies). A language the
guardrail's tier does not support is not reported this way: on the classic
tier AWS lists
[English, French and Spanish](https://docs.aws.amazon.com/bedrock/latest/userguide/guardrails-supported-languages.html)
for content and prompt attack filters, and in the [Bench run](../../bench/reports/2026-12-29-bedrock-guardrail.md)
most attacks in other languages passed with no shortfall in the reply, so they
read as clean. AWS lists more languages for the standard tier, which was not
measured.

**Azure AI Content Safety.** Prompt Shields receives a user prompt as
`userPrompt`, and third-party content (a tool result, text extracted from an
attachment, content the guard labelled untrusted) as a document. System
instructions skip Prompt Shields (above); text analysis still runs. Text analysis
reports a harm category once, at the highest severity any chunk gave it.

**OpenAI Moderation.** Each chunk's highest category score counts, from 0.1;
a category that tops several chunks is reported once, at its highest score.
A reply without a result is a backend failure.

## Large inputs

Every backend gets the text in chunks of at most 10,000 characters (code
points), and consecutive chunks share 1,000 characters, so a payload up to
1,000 characters long is whole in one of them. At most 8 requests per backend
are in flight. Text that needs more than 16 chunks (about 145,000 characters)
is a backend failure without a call, not a partial inspection. A detection
found in one chunk is kept when another request fails, and one found in two
overlapping chunks is reported once.

| Backend | Documented per-request limit | Chunk |
|---|---|---|
| Azure AI Content Safety | 10,000 characters for text analysis, and for a Prompt Shields prompt and its documents together ([service limits](https://learn.microsoft.com/en-us/azure/ai-services/content-safety/region-availability#service-limits)) | 10,000 characters |
| Google Model Armor | 65,536 tokens for prompt injection and jailbreak, responsible AI and CSAM; 130,000 for Sensitive Data Protection; "a token of text is equivalent to about 4 characters" ([quotas](https://docs.cloud.google.com/model-armor/quotas)) | 10,000 characters: at most 40,000 bytes, so under 65,536 tokens even at one token per byte |
| AWS Bedrock ApplyGuardrail | Each policy has a "maximum input size in text units" quota, from 25 to 1,000 text units by Region, policy and tier ([quotas](https://docs.aws.amazon.com/general/latest/gr/bedrock.html)); a text unit holds up to 1,000 characters ([pricing](https://aws.amazon.com/bedrock/pricing/)). Contextual grounding takes at most 100,000 characters of grounding source, 1,000 of query and 5,000 of response ([contextual grounding check](https://docs.aws.amazon.com/bedrock/latest/userguide/guardrails-contextual-grounding-check.html), read 2026-12-18) | 10,000 characters (10 text units); 5,000 with a grounding source, which every chunk carries, with the query |
| OpenAI Moderation | None documented | 10,000 characters |

Past a limit the plugin did not plan for (a raised or lowered quota, a
tokenizer that counts more than the bound above, a grounding source over its
limit), the service refuses the request or reports what it skipped (Model
Armor's `EXECUTION_SKIPPED` "Detection skipped as token limit exceeded",
Bedrock's `guardrailCoverage`), and the backend fails: it never reads as
clean.

What the services count: the overlap adds about a tenth. Bedrock also counts
text units per policy per second (25 per second for content filters in many
Regions), so a full 64 KiB guard window, about 66 text units per policy, can
exceed one second of that quota and come back throttled (see Rate limits); a
grounding source and its query are sent again with every chunk.

The grounding source a detector receives is the first 64 KiB of the
source the guard found (the guard cuts it and sets `grounding_truncated`,
B508), which is under Bedrock's 100,000 characters. The plugin does not
report a cut source as unchecked: a shorter source makes the check flag
more, not less, so a cut context never hides an ungrounded answer
([ADR-0015](../../docs/adr/0015-inspect-by-default.md#amendment-2026-12-11-grounding-sent-to-detectors-b508); B523).

With the grounding source goes the query, the question the response
answers (`DetectRequest.query`, the request's last user message), as
Bedrock's `query` qualifier: the relevance filter judges the reply against
it. The plugin sends its first 1,000 characters, the most contextual
grounding takes, so a question that comes after 1,000 characters of other
text in the same message is cut off. A query is sent only with a grounding
source, and none when the guard has none (a response scanned on its own
through the Scan API). This was checked against the plugin's fake only: how
a live guardrail judges with the query, and without one, has not been
verified on an AWS account.

Model Armor's malicious URL filter "scans only the first 256 URLs" of a
request ([quotas](https://docs.cloud.google.com/model-armor/quotas)), and a
10,000-character chunk can hold more. When CG-URL-001 is checked, a chunk
with more goes out whole and then in parts that hold the rest of its URLs,
at most 256 each, each running to where the next one's first URL starts;
the count errs high (scheme URLs, host names with Unicode labels and dots,
IPv4 addresses, each ending at a quote, comma, semicolon, bracket or colon,
so the URLs of a compact JSON array, a comma separated list or another URL's
query string each count). When that needs more than 16 requests, the
chunks go out alone and CG-URL-001 alone is reported as not checked
(`checked_ids`), so the route's failure mode applies to it while the other
filters' answers stand (B351).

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
calls at once, as before. The guard and every Go plugin (`coraza-detector`, `toy-detector`,
`toy-extractor`) drain the same way (`sdk/go/pluginserve`, B352, B555), and the
Python SDK's `serve` and `serve_extractor` do too (`drain_delay`, `grace`).
