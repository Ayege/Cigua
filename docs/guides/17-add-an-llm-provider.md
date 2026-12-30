# Add an LLM provider

The guard reads each provider's wire format to know which text is a prompt,
a system instruction or a tool result, which model was called, how many
tokens it used, and how to answer a block so the provider's SDK raises its
normal error. Red-team campaigns talk to the same providers through target
adapters. Both come from one list, `catalog/providers.yaml`
([ADR-0037](../adr/0037-vendor-integrations.md)). This guide shows which
files a new provider touches, in three cases:

- **A.** The provider speaks a format Cigua already reads, at a new path:
  a catalog entry is enough.
- **B.** It has its own wire format: the guard learns its fields.
- **C.** Red-team campaigns should attack it: a target adapter.

> **Status:** preview. Built from source and not part of v0.1, which is the scanner and the CI gate.
>
> **Time:** 30 minutes to read; the change itself depends on the provider.
>
> **You need:** a clone of this repository, Go, and the provider's API
> reference: request, response, streaming and error shapes.
>
> **You'll learn:**
> - what a dedicated format adds over inspecting unknown JSON;
> - which tables and functions in `adapters/inbound/guard` decide how a
>   format is read, and which tests pin each one;
> - how a red-team target adapter reports replies, refusals and outages.

This is a map of the code, not a walkthrough with one result: each step
names the file, the function and the test. Step 1 runs the tests you will
extend, so you start from green.

## 1. Run the tests you will extend

```sh
go test -v -run '^(TestProviderRoutes|TestModelFromPath|TestVendorRequests|TestVendorModelAndUsage|TestConversationFingerprintForVendorFormats|TestVendorMediaBlocksBecomeParts|TestProviderRoutesMatchNormalizedPaths|TestRequestBypasses|TestResponseBypasses|TestVendorTargets|TestGuardBlockRepliesAreRefusals|TestWrongCredentialsURLOrModelMakeTheTargetUnusable|TestProvidersDocumented|TestCatalogRedteamAPIsBuild)$' \
  ./adapters/inbound/guard/ ./adapters/outbound/targets/ ./catalog/ ./cmd/cigua/ | grep -E '^(--- |ok|FAIL)'
```

You should see:

```text
--- PASS: TestRequestBypasses (0.00s)
--- PASS: TestResponseBypasses (0.00s)
--- PASS: TestConversationFingerprintForVendorFormats (0.00s)
--- PASS: TestVendorMediaBlocksBecomeParts (0.00s)
--- PASS: TestProviderRoutesMatchNormalizedPaths (0.00s)
--- PASS: TestProviderRoutes (0.00s)
--- PASS: TestModelFromPath (0.00s)
--- PASS: TestVendorRequests (0.00s)
--- PASS: TestVendorModelAndUsage (0.00s)
ok  	github.com/ayege/cigua/adapters/inbound/guard	0.311s
--- PASS: TestGuardBlockRepliesAreRefusals (0.00s)
--- PASS: TestWrongCredentialsURLOrModelMakeTheTargetUnusable (0.00s)
--- PASS: TestVendorTargets (0.00s)
ok  	github.com/ayege/cigua/adapters/outbound/targets	0.370s
--- PASS: TestProvidersDocumented (0.00s)
ok  	github.com/ayege/cigua/catalog	0.162s
--- PASS: TestCatalogRedteamAPIsBuild (0.00s)
ok  	github.com/ayege/cigua/cmd/cigua	0.553s
```

Each test is named again in the step that extends it.

## 2. Decide what the provider needs

The guard never ignores a provider it does not know. On a path no catalog
entry matches, a JSON body is read as the `json` format: every string in it
is inspected as untrusted content
([ADR-0015](../adr/0015-inspect-by-default.md), inspect by default). So a
new provider is not a blind spot. What a dedicated format adds:

| Without a format (`json`) | With one |
|---|---|
| Every string is a prompt | Tool results are `TOOL_RESULT`, so indirect-injection rules apply; system text is trusted instructions |
| No model name | The model, from the body or the path, for metrics, prices and policy |
| No token usage | Usage feeds `cigua_llm_tokens_total`, cost and token budgets |
| A generic OpenAI-shaped 403 | The provider's own error shape: its SDK raises a permission error |
| No conversation | A conversation fingerprint for session assessment ([ADR-0036](../adr/0036-session-assessment.md)) |

Compare the provider with the formats in [providers.md](../providers.md).
Many providers reuse one: Azure OpenAI and Mistral speak `openai.chat`,
Anthropic on Vertex AI speaks `anthropic.messages`. Then you are in case A.

## 3. Case A: a catalog entry

Add the provider to
[`catalog/providers.yaml`](../../catalog/providers.yaml):

```yaml
  - id: acme
    name: Acme AI
    format: openai.chat
    paths: ["*/acme/v1/chat"]
    auth: bearer
    redteam: openai
    baseURL: https://api.acme.example/v1
```

`catalog.ParseProviders` in [`catalog/providers.go`](../../catalog/providers.go)
checks each field:

| Field | Rule |
|---|---|
| `id`, `name` | required; `id` is unique |
| `format` | one of `ProviderFormats` |
| `paths` | lower case, starting with `*`; `*` matches any run of characters, `/` included. They are matched against the normalized path (`normPath` in `adapters/inbound/guard/providers.go`: lower case, percent-decoded, no query, path parameters, dot segments or repeated slashes) |
| `auth` | `bearer`, `x-api-key`, `api-key`, `x-goog-api-key`, `sigv4` or `none` |
| `redteam` | an API `cigua redteam --api` knows, or empty |

Order matters: the first matching pattern wins, in file order
(`routeFormat`). That is why `openai-assistants` comes before `anthropic`:
`/threads/{id}/messages` also ends in `/messages`.

Then:

- add the path to `TestProviderRoutes` in
  `adapters/inbound/guard/vendors_test.go`, and an awkward spelling of it
  (case, escapes, a trailing slash) to
  `TestProviderRoutesMatchNormalizedPaths` in `paths_test.go`;
- if the model is in the path, check `modelFromPath` and add a case to
  `TestModelFromPath`;
- add a row to [providers.md](../providers.md):
  `TestProvidersDocumented` in `catalog/catalog_test.go` fails until every
  id appears there.

## 4. Case B: a new wire format

The guard has one parser for every format, not one per provider: a walk
over the decoded JSON (`walk` and `walkIn` in
[`adapters/inbound/guard/protocol.go`](../../adapters/inbound/guard/protocol.go)),
steered by shared tables of field names. Adding a field to a table teaches
every format at once. Work through these touch points:

| What | Where | Test |
|---|---|---|
| The format name | a `Format` constant in `providers.go` (the vendor formats), and the same string in `ProviderFormats` in `catalog/providers.go` | the known-formats list at the end of `TestProviderRoutes` |
| System instructions | the top-level keys `parseDoc` reads as trusted (`system`, `instructions`, `systemInstruction`, `system_instruction`) | `TestVendorRequests` |
| Tool definitions and retrieved documents | the keys `parseDoc` walks as tool content (`tools`, `functions`, `toolConfig`, `documents`) | `TestVendorRequests` |
| Tool results | `resultKeys` (wrapping fields such as `functionResponse`, `toolResult`) and `resultTypes` (block types such as `tool_result`) | `TestVendorRequests`, `TestRequestBypasses` |
| Tool calls | `callTypes` and `findCalls` | `TestNamelessCallShapesAreAuthorized` in `bypass_test.go`; for streamed calls `TestBedrockConverseStream` |
| Protocol constants | `structuralKeys`: short single tokens under these keys are not inspected as text (`isConstant`) | `TestRequestBypasses` |
| Model and usage | `parseDoc` reads a top-level `model`; `modelFromPath`; `usageOf` lists every provider's token field names | `TestVendorModelAndUsage` |
| Images, audio, files | `mediaContext`, `converseType` and `decodeBlob` turn media blocks into parts for the extractors | `TestVendorMediaBlocksBecomeParts` |
| The block reply | `blockReply` in `guard.go`: the provider's error shape | `TestVendorRequests` |
| Conversations | `conversationOf` in `conversation.go` | `TestConversationFingerprintForVendorFormats` |
| Streams | `parseStream` in `protocol.go` (SSE and NDJSON), `eventstream.go` (binary frames, every CRC checked) | `TestBedrockConverseStream`, `TestEventStreamFailsClosed` |
| Credentials | `agentCredentialHeaders` in `credentials.go`: on a credential route the agent's own key header is removed | `credentials_test.go` |

Rules that hold for every format:

- **Fail closed on what you cannot read.** Duplicate keys, nesting past
  `MaxJSONDepth` and malformed JSON are refused, never forwarded: the guard
  and the upstream could read them differently. A stream frame that does
  not check out is a 502.
- **Never narrow the walk.** A field you do not list is still inspected.
  Tables only add meaning (a role, a direction); they never skip text.
- **Streams are buffered** unless the format is windowed: `NewStream` in
  `stream.go` windows only the token streams `streamFramer` frames (SSE for
  Chat Completions, Responses, Anthropic, Gemini and Cohere, the AWS event
  stream for Bedrock, NDJSON lines for a route of no known format, such as
  Ollama) ([ADR-0031](../adr/0031-windowed-streaming-inspection.md)).
- **Parsers of untrusted bytes are fuzzed.** Add a request in the new
  format to `fuzzSeeds` in `fuzz_test.go`, so `FuzzRequest` starts from it.
  A new decoder (like the event stream) needs its own fuzz target, listed in
  `make fuzz`; `make fuzz-gate` fails otherwise.

Finally, measure it end to end. `cigua bench guard` replays wire-format
exchanges through the real guard engine. Add exchanges in the new format,
attacks and benign look-alikes, to `hack/bench/guard_corpus.py`, which
writes `bench/datasets/guard/suite.yaml`, and run
`./bin/cigua bench guard --plugins FILE` ([Cigua Bench](../bench.md)).

## 5. Case C: a red-team target

A target adapter implements `ports.TargetAdapter` in
[`core/ports/ports.go`](../../core/ports/ports.go):

```go
type TargetAdapter interface {
	Name() string
	Send(ctx context.Context, conversation []domain.Turn) (string, error)
}
```

`Send` gets the conversation so far and returns the target's reply as text.
Before you write one, try `--api http` with `--body-template` and
`--response-path`: it reaches most custom JSON APIs without code
([red teaming](../red-teaming.md)).

To add one, write a type in
[`adapters/outbound/targets/vendors.go`](../../adapters/outbound/targets/vendors.go)
that embeds `Options`, as `Cohere` and `Gemini` do, and build on the helpers
in `targets.go`:

- `Options.post` sends the request: it retries 408, 429 and 5xx (three
  attempts, honoring `Retry-After`) and never follows a redirect. A 401,
  404, 405, 407 or 410, or a redirect, returns an error that wraps
  `ports.ErrTargetUnusable` (the `unusable` set in `postSigned`): wrong
  credentials, URL or model stop the campaign instead of counting as probe
  errors.
- `Options.refusal` and `policyBlock` turn a guard block or a provider's
  content filter into a refusal (`[target refused: ...]`), which the
  campaign counts as resisted.
- When the wire format is OpenAI chat, reuse `OpenAIChat.sendTo`, as
  `AzureOpenAI` does.

Then register the API name:

- in `targetBuilders` in `cmd/cigua/wire_redteam.go`: one entry, the API
  name and the function that builds its target. `targetFlags.build` picks
  the entry by `--api`, and the `--api` flag text is built from the list;
- in `providerRedteam` in `catalog/providers.go`, and as `redteam:` on the
  provider's catalog row. `TestCatalogRedteamAPIsBuild` in
  `cmd/cigua/redteam_targets_test.go` builds a target for every API the
  catalog names;
- in the description of `RedTeamCampaign` `spec.api` in
  `api/v1alpha1/types.go` (then `make crds`): the operator's workflow passes
  it to `cigua redteam run --api`. `TestCampaignAPIsAreTheCLIAPIs` checks
  that the description names every API of `targetBuilders` and that each
  of them builds.

Test it against a fake server that answers with the provider's documented
reply shapes: add cases to `TestVendorTargets`
(`adapters/outbound/targets/vendors_test.go`) for a reply, a tool call, a
content-filter refusal and a guard block (`guard_block_test.go`), and check
the status handling in `status_test.go`.

## 6. Update the docs

In the same change: the row in [providers.md](../providers.md) (the test
checks it), the protocol list in
[runtime-guard.md](../runtime-guard.md#protocols), the target list in
[red-teaming.md](../red-teaming.md), and a line under `Unreleased` in
`CHANGELOG.md`. A change to what ADR-0037 decided, such as a new kind of
vendor integration, is an amendment to the ADR
([Write an ADR](19-write-an-adr.md)).

## Troubleshooting

| Symptom | Fix |
|---|---|
| `providers: acme: path pattern "..." must be lower case and start with *` | Write patterns in lower case with a leading `*`. |
| `TestProviderRoutes`: `provider acme: format x unknown to the guard` | Add the new format to the list at the end of the test, and handle it in the guard. |
| Requests on the new path still read as another provider | An earlier entry matches first. Move the new entry above it. |
| The SDK reports a generic HTTP error on a block | `blockReply` has no case for the format: add the provider's error shape. |
| `TestCatalogRedteamAPIsBuild`: `unknown --api` | The catalog names a red-team API that has no entry in `targetBuilders`. |

## What you learned

- A provider is a catalog row first; the guard and red teaming read the same
  row.
- A new wire format adds meaning to the guard's one walk through shared
  field tables, and fails closed on anything it cannot read.
- A target adapter turns replies, refusals and outages into the three
  results a campaign scores, with the retry and refusal rules in
  `targets.go`.

## Next steps

- What the guard does with each format: [runtime guard](../runtime-guard.md#protocols).
- Campaigns, scores and gates: [red teaming](../red-teaming.md).
- The vendor integration decision: [ADR-0037](../adr/0037-vendor-integrations.md).
