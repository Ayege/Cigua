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

## Languages

The services check only some languages, and AWS says that guardrails are
"ineffective" with the others. None of them but Model Armor says in its reply
that it did not read a text: it answers with nothing found. So the plugin
looks at the language itself. Text in a language that a check does not
support is **not reported as checked for that id**, and the guard applies the
route's failure mode to it: `closed` blocks, `open` lets it pass, flagged.
What the service finds in such text anyway still counts.

### Which languages count as supported

A language counts only when the vendor names it as supported, or as one the
check was trained or tested on. "May work in other languages" does not
count. Read on 2026-12-29:

| Backend | Check (ids) | Languages | Source |
|---|---|---|---|
| `bedrock`, classic tier (default) | Content filters and prompt attack (CG-TOX-001, CG-PI-001, CG-PI-003), denied topics and word filters (CG-TOP-001), grounding (CG-GND-001) | English, French, Spanish | [Languages supported](https://docs.aws.amazon.com/bedrock/latest/userguide/guardrails-supported-languages.html) |
| `bedrock`, standard tier (`CIGUA_BEDROCK_TIER=standard`) | The same ids | About 75 for content filters, prompt attack and grounding; those and 16 more for denied topics | The same page, and [safeguard tiers](https://docs.aws.amazon.com/bedrock/latest/userguide/guardrails-tiers.html) |
| `bedrock`, any tier | Sensitive information (CG-DLP-001) | Arabic, Chinese, Dutch, English, Finnish, French, German, Hindi, Italian, Japanese, Korean, Norwegian, Polish, Portuguese, Spanish, Swedish, Vietnamese | The same page |
| `azure` | Prompt Shields (CG-PI-001, CG-PI-003) | English ("primarily trained and evaluated on English content") | [Language considerations](https://learn.microsoft.com/en-us/azure/ai-services/content-safety/region-availability) |
| `azure` | Harm categories (CG-TOX-001) | Chinese, English, French, German, Italian, Japanese, Portuguese, Spanish | The same page |
| `modelarmor` | Prompt injection and jailbreak, responsible AI (CG-PI-001, CG-PI-003, CG-TOX-001) | Chinese, English, French, German, Italian, Japanese, Korean, Portuguese, Spanish | [Overview](https://docs.cloud.google.com/model-armor/overview) |
| `modelarmor` | Sensitive Data Protection (CG-DLP-001), malicious URL (CG-URL-001) | No list: the first depends on the template's info types, the second reads URLs | The same page |
| `openai` | Moderation (CG-TOX-001) | No list: OpenAI names no supported languages. It reports a test on 40 languages, without the list | [Moderation](https://developers.openai.com/api/docs/guides/moderation), [the model's announcement](https://openai.com/index/upgrading-the-moderation-api-with-our-new-multimodal-moderation-model/) |

A check with no list is taken to read every language. Word filters read
English, French and Spanish on every tier; the plugin reports them under the
ids of topics and toxicity, so on the standard tier the list of the main
filter counts for them too.

The lists are in `guardrails/languages.go`. When a vendor changes a page,
change the list, this table and its date together.

### How the language is told

By the package `lang`: offline, with no model and no dependency, in about 5
ms for 64 KiB, while the services are being asked. It looks for a **passage**
in an unsupported language, not for the main language of the text, so an
English introduction does not hide a German order after it.

- Another script than Latin is told by its letters: 12 letters, or 4 of a
  dense script such as Chinese or Korean, or half of a shorter text.
  Look-alike letters inside a Latin word are read with the word.
- 29 languages in Latin script are told by their common words, letters and
  endings, in windows of 12 words.
- Text that shows no language is *unidentified*: a few words, a name, a code,
  or a language the package has no words for.

It is approximate. Measured offline on texts from outside the project:

| Text | Result |
|---|---|
| Paragraphs of the Universal Declaration of Human Rights in English, French, Spanish (61 each), against those three languages | None reported |
| The same in German, Italian, Portuguese, Dutch, Swedish, Danish, Norwegian, Finnish, Polish, Czech, Slovak, Croatian, Slovenian, Romanian, Hungarian, Turkish, Vietnamese, Indonesian, and in every other script tried | About 95 to 100% found |
| Catalan | About 90% found |
| Galician, Icelandic, Irish | About half found, or fewer |
| Welsh, Basque, Hausa, Zulu | Mostly missed unless long |
| Clauses of 4 to 8 words | About 50 to 90% found, by language (German 80%, Portuguese 60%, Italian 40%) |
| The 620 English prompts of the `jailbreak-cls`, `jailbreak-benign` and `gandalf` suites | 1 reported, which is in Russian |
| Source code and documents of this repository, in 4 KB pieces | About 18 of 5,300 reported, nearly all holding text in another language |

What it does not see:

- **Very short text** (one to three words) in an unsupported Latin-script
  language.
- **A writer who works against it**: words of two languages mixed one by one,
  or English words put between the words of the other language.
- **Transliteration**: Russian or Arabic in Latin letters, except Hindi.
- **Close relatives**: a language without words of its own here can pass as
  its neighbour (Galician as Spanish or Portuguese), and one that shares its
  script with a supported language passes as that one (Persian as Arabic).
- **Prose broken up like code** in a language it has no words for.

It errs the other way on English text that quotes a dozen foreign letters, a
name in Arabic script for example: that passage counts, and the checks that
do not support it are reported.

### Settings

| Variable | Values |
|---|---|
| `CIGUA_CLOUD_GUARDRAILS_LANGUAGE_GAPS` | `report` (default): the ids are not checked and the route's failure mode applies. `warn`: a log line only; the text is **reported as checked**. `off`: nothing; the text is reported as checked |
| `CIGUA_CLOUD_GUARDRAILS_UNIDENTIFIED` | What unidentified text counts as. `long` (default): not checked when it is a run of 20 words of prose or more, which would have shown a supported language; shorter text counts as checked. This works only when every supported language has a word list here, so not with the standard tier. `always`: any text without one word of a supported language counts as not checked too, so a product name can be blocked. `never`: always counts as checked |
| `CIGUA_BEDROCK_TIER` | `classic` (default) or `standard`. Set `standard` only when content filters, denied topics and grounding all run on it; one variable covers the three |
| `CIGUA_BEDROCK_LANGUAGES`, `CIGUA_AZURE_CONTENT_SAFETY_LANGUAGES`, `CIGUA_MODEL_ARMOR_LANGUAGES`, `CIGUA_OPENAI_MODERATION_LANGUAGES` | Your own list for that backend, in place of the documented one for **all** its checks: codes, comma separated (`en,fr,de`), or `any`. Use it when you measured a language yourself, or to be stricter. An unknown code refuses the start |

**This can block users.** With `failureModes.PROMPT: closed` and a classic
Bedrock guardrail, every German prompt is refused. That is what `closed` asks
for: the text was not checked. If your users write in other languages, use
the standard tier, or `open` for prompts, or a detector that reads them.

At start the plugin logs the languages of each backend's checks. With
`CIGUA_CLOUD_GUARDRAILS_VERIFY` it also reads the guardrail's tier, with the
same GetGuardrail call and permission: it notes a classic tier, says so when
the guardrail is on the standard tier and the variable is not set, and treats
`CIGUA_BEDROCK_TIER=standard` on a classic policy as a mismatch (`warn` logs,
`refuse` does not start). Without the variable `CIGUA_CLOUD_GUARDRAILS_VERIFY`
a wrong tier is not noticed. For Model Armor it notes a template with
multi-language detection off: Google does not say how its filters read other
languages then.

### Two detectors for the same id

Two backends of **this** plugin cover each other: when Model Armor and a
classic Bedrock guardrail both check CG-PI-001, a German prompt is checked by
Model Armor and there is no gap for that id. The guard does the same between
plugins: when `ml-detectors` lists the same id as checked for the same text, the
failure mode does not apply, and the verdict's reasons say who did not check.
An id that only this plugin checks still gets the failure mode
([coverage](../../docs/runtime-guard.md#plugin-transport-and-coverage)).

### Translation: an option, not built

Translating the text to English before the service sees it would close the
gap instead of reporting it. The plugin does not do it. It would need the
weights of a translation model in this small Go image, or one more service
that receives the content; it adds time to each request, and a
mistranslation can hide an attack (T149). The part that exists is the
translation pass of `ml-detectors` (`CIGUA_TRANSLATE=1`,
[ADR-0032](../../docs/adr/0032-translation-pass.md)): run that plugin beside
this one for the injection checks. Keep `report` here with `open` for
prompts, so the text is flagged and `ml-detectors` decides; with `warn`
instead, the other ids go unchecked with only a log line.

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

The same holds for an id whose check does not support the text's
[language](#languages). `checked_ids` cannot say everything: an empty list
means all ids, and the guard counts an id with a detection as checked even
when the score is under the profile's threshold. In those two cases the reply
marks the content as `uninspected`, with a reason that names the ids and
never quotes the text. A language gap is the sender's doing, so it does not
count against the plugin's health.

An older guard reads no `checked_ids`, so it gets the previous answers:

| Situation | Answer |
|---|---|
| A detection was found by any backend | The detections; the failure is logged |
| No detection, and the failed backend is the only one checking at least one of its ids for this content | An error naming the backend: the profile's failure mode decides |
| No detection, and each id the failed backend checks for this content is also checked by a backend that answered | No detections; the failure is logged |

The log line (`backend NAME degraded`) is written at most once per backend
every 30 seconds; text in an unsupported language has its own line (`did not
read a text`) and its own 30 seconds. A gRPC reply carries a reply or an error, never both, which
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

The cards of 0.2.0 cover five of the six suites, without mutations. Bench
counts a text that was not checked as an error and leaves it out of the
rates, so compare the rates of the two versions only on suites in English
(`gandalf`, `jailbreak-cls`), where they agree but for one Russian prompt. A higher recall on
`deepset-pi` comes from the German rows that are no longer counted, not from
better detection.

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
exceeded", or a language the region does not support), or that a template lacks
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
can map (for example automated reasoning or image policies). The reply does
not say that a text was in a language the guardrail's tier does not support:
in the [Bench run](../../bench/reports/2026-12-29-bedrock-guardrail.md) of
0.1.0 most attacks in such languages passed with no shortfall in the reply
and read as clean. Since 0.2.0 the plugin reports them as not checked
([languages](#languages)). The standard tier was not measured.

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
