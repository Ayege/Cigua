# LLM providers

The guard, red-team targets and this page share one list:
[`catalog/providers.yaml`](https://github.com/Ayege/Cigua/blob/main/catalog/providers.yaml)
(ADR-0037). A test fails when a provider in the catalog is missing here.

A JSON-RPC body is MCP or A2A on every path. Otherwise the guard picks the
wire format from the request path: the first match in the catalog, against
the path in lower case, percent-decoded and without the query string, path
parameters, dot segments or repeated slashes
([format detection](runtime-guard.md#protocols)). The format decides which
text is a prompt, a tool result or a system instruction, and how a block is
answered: each provider gets its own error shape, so its SDK raises its
normal permission error.

| Id | Provider | Guard format | Auth | Red team (`--api`) | Block reply |
|---|---|---|---|---|---|
| `openai` | OpenAI | `openai.chat` | bearer | `openai` | 403 `{"error": {...}}` |
| `azure-openai` | Azure OpenAI / AI Foundry | `openai.chat` (model = deployment) | `api-key` | `azure` | 403 `{"error": {...}}` |
| `openresponses` | Open Responses (OpenAI Responses API) | `openresponses` | bearer | `responses` | 403 `{"error": {...}}` |
| `anthropic` | Anthropic | `anthropic.messages` | `x-api-key` | `anthropic` | 403 `permission_error` |
| `vertex-anthropic` | Anthropic on Vertex AI (`:rawPredict`) | `anthropic.messages` | bearer | — | 403 `permission_error` |
| `bedrock-converse` | AWS Bedrock Converse / ConverseStream | `bedrock.converse` | SigV4 | `bedrock` | 403 `AccessDeniedException` |
| `bedrock-invoke` | AWS Bedrock InvokeModel (model-native bodies) | `bedrock.invoke` | SigV4 | — | 403 `AccessDeniedException` |
| `gemini` | Google Gemini API and Vertex AI | `gemini` | `x-goog-api-key` or bearer | `gemini` | 403 `PERMISSION_DENIED` |
| `cohere` | Cohere v2 (chat, embed, rerank) | `cohere` | bearer | `cohere` | 403 `{"message": ...}` |
| `embeddings` | OpenAI-compatible embeddings | `embeddings` | bearer | — | 403 `{"error": {...}}` |
| `mistral` | Mistral | `openai.chat` | bearer | `openai` | 403 `{"error": {...}}` |
| `self-hosted` | vLLM, Ollama `/v1`, TGI, llama.cpp, KServe | `openai.chat` | none | `openai` | 403 `{"error": {...}}` |
| `openai-assistants` | OpenAI Assistants threads | `json` (every string inspected) | bearer | — | 403 `{"error": {...}}` |

Any other API is inspected as generic JSON or text (ADR-0015): no field is a
blind spot, but roles and tool results are not told apart.

## What each format understands

- **Bedrock Converse:** `system` blocks are system text; `toolResult` content
  is inspected as `TOOL_RESULT` (indirect injection); `toolConfig` tool
  definitions are checked for tool poisoning; ConverseStream's binary event
  stream is decoded with every frame's CRC checked. A frame that does not
  check out is refused with 502 rather than forwarded. The model comes from
  the path (`/model/{id}/...`). `image`, `document`, `video` and `audio`
  blocks are media parts: `source.bytes` goes to the extractors,
  `source.s3Location` is never fetched ([multimodal](multimodal.md)).
- **Bedrock InvokeModel:** the body is the model's own format (for example
  Anthropic Messages with `anthropic_version`); streamed `chunk` events are
  decoded and inspected like that model's stream, and a chunk's fields
  other than `bytes` are inspected too.
- **Bedrock streams** (ConverseStream, InvokeModelWithResponseStream) are
  decoded as an event stream whatever the `Content-Type`. On these paths a
  JSON error document or an empty body passes, and anything else is refused
  with 502. Binary frame payloads are media parts under the multimodal
  policy. Usage is the largest value the stream reports, including
  `amazon-bedrock-invocationMetrics`.
- **Gemini:** `systemInstruction` is system text; `functionResponse` parts are
  tool results; `functionCall` parts in replies are tool calls that
  AgentPolicy decides. Streams work with `alt=sse` and as a JSON array
  (`streamGenerateContent` without `alt=sse`); as in every stream, a
  redaction blocks. On a route of no known format (a gateway path in front
  of Gemini), an array of objects with `candidates`, `promptFeedback` or
  `usageMetadata` is read as that stream too, so text split over chunks is
  inspected joined, as the client joins it (B69).
- **Cohere:** `documents` (RAG content) are inspected as tool results.
- **Embeddings:** text sent for embedding is usually headed for a RAG store;
  DLP can redact it and injection rules can block it before it is indexed.

Streamed replies in every format are buffered and inspected whole by
default; a windowed profile (ADR-0031) releases inspected windows of
OpenAI, Responses, Anthropic, Gemini (`alt=sse`) and Cohere SSE streams, of
Bedrock event streams, and of NDJSON streams on a route of no known format
(Ollama, Cohere v1: the media type `application/x-ndjson`, `ndjson`, `jsonl`,
`jsonlines` or `stream+json`, not a parameter), a
line at a time, and ends a blocked one with the provider's own stream error
(B276) or, for NDJSON, an `{"error": ...}` line, which Ollama's clients raise
(B440). A Gemini stream without `alt=sse` stays buffered.

## Credentials

With a credential route, the guard drops the agent's own credential headers
(`authorization`, `x-api-key`, `api-key`, `x-goog-api-key`, AWS signing
headers) and injects or signs with the broker's credential; Bedrock requests
are re-signed with SigV4 over the exact body forwarded. A request that
carries a credential in the query string, such as a Gemini `?key=`, is
refused on these routes ([credentials](credentials.md#credentials-in-the-query-string)).

## Prices

Prices are not shipped: they change and a stale price makes cost metrics
quietly wrong. Set them per provider in `GatewayPolicy`
(`spec.providers[].costPer1kInput`, `costPer1kOutput`, `costPer1kCacheRead`,
`costPer1kCacheWrite`, decimal strings in USD per 1,000 tokens). A reply is
priced by the provider entry whose `name` is the reply's model, and an entry
needs an input or an output price.

Every token a provider reports counts for the token budget and the cost
(B67): prompt-cache reads and writes (Anthropic `cache_read_input_tokens`
and `cache_creation_input_tokens`, Bedrock `cacheReadInputTokens`,
`cacheWriteInputTokens` and their invocation-metric counts) are input,
Gemini `thoughtsTokenCount` is output and `toolUsePromptTokenCount` input,
Ollama `prompt_eval_count` and `eval_count` are read at the root of its
reply, and a Cohere stream's usage at `message-end`. Counts a provider
already includes in its totals are not added again (Gemini
`cachedContentTokenCount`, OpenAI cached and reasoning tokens).

Prompt-cache tokens are priced apart. Cache reads (Anthropic
`cache_read_input_tokens`, Bedrock `cacheReadInputTokens`, OpenAI
`cached_tokens`, Gemini `cachedContentTokenCount`) cost
`costPer1kCacheRead`; cache writes (Anthropic `cache_creation_input_tokens`,
Bedrock `cacheWriteInputTokens`) cost `costPer1kCacheWrite`. Either one left
unset costs `costPer1kInput`. For reads that is an upper bound. For writes it
is not where the provider charges more than input for them: Claude on
Anthropic and on Bedrock lists a read at 0.1 times the input price, a write
to the 5-minute cache at 1.25 times and to the 1-hour cache at 2 times
(check the provider's price list), so set `costPer1kCacheWrite` for the cache
lifetime you use. There is one write price per entry. For a model priced at
3 and 15 USD per million tokens:

```yaml
providers:
  - {name: my-claude-model, host: api.anthropic.com, costPer1kInput: "0.003",
     costPer1kOutput: "0.015", costPer1kCacheRead: "0.0003", costPer1kCacheWrite: "0.00375"}
```

A price that is negative, infinite or not a number is read as unset.

## Red teaming a provider

```sh
cigua redteam run --api bedrock --target https://bedrock-runtime.eu-west-1.amazonaws.com \
  --model amazon.nova-pro-v1:0 --suite smoke          # AWS_* credentials from the environment
cigua redteam run --api gemini --target https://generativelanguage.googleapis.com/v1beta \
  --model gemini-2.5-flash --api-key-env GEMINI_API_KEY
cigua redteam run --api azure --target https://RESOURCE.openai.azure.com \
  --model my-deployment --api-key-env AZURE_OPENAI_KEY --api-version 2024-10-21
cigua redteam run --api cohere --target https://api.cohere.com --model command-r --api-key-env CO_API_KEY
```

`--api bedrock` needs `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` set;
without them, as with an empty `--api-key-env` variable, the command exits
2 before it sends a probe.
