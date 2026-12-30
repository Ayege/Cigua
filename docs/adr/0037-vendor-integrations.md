# ADR-0037: Vendor integrations (Phase 11)

Status: Accepted (2026-12-03)

## Context

Through Phase 10 the guard understood OpenAI chat, Open Responses, Anthropic
Messages, MCP and A2A by name. Every other API was inspected as generic JSON:
every string was checked, but the guard could not tell a tool result from a
prompt, could not name the model, and answered a block in OpenAI's error shape.
Red-team campaigns could only target the same three APIs. Findings reached a
SIEM only through a CloudEvents receiver the operator built, and alerts had no
ticketing or on-call channels beyond PagerDuty.

The maturity plan (§11) asks for vendors as adapters and data, never as
changes to `core/`. On 2026-12-03 the user decided three open questions:
- Cloud guardrail APIs (§11.5) are **allowed as Tier D adapters**: optional and
  off by default, with an egress warning.
- **Non-commercial datasets** (for example ToxicChat) may be used for internal
  Bench runs. Their scores are never published.
- Phase 11 continues, then Phase 14.

## Decision

**One provider catalog.** `catalog/providers.yaml` lists each provider with:
- its guard wire format and the path patterns that select it;
- its auth scheme, red-team API and default base URL.

The guard's format detection reads the path table from it, in file order. The
red-team CLI accepts every API it names; a test builds a target for each one.
`docs/providers.md` must name every id, and a test checks that.

**Prices are not shipped.** The plan put prices in the catalog. They go stale
without notice, and a wrong price makes cost metrics wrong while still looking
precise. Operators keep setting them per provider in `GatewayPolicy`.

**New guard formats**, parsed by the same inspect-by-default walk:
- `bedrock.converse` (`/model/{id}/converse[-stream]`) and `bedrock.invoke`
  (`/model/{id}/invoke[-with-response-stream]`, model-native bodies).
- `gemini` (`:generateContent`, `:streamGenerateContent`, embeddings) for the
  Gemini API and Vertex AI.
- `cohere` (`/v2/chat`, `/v2/embed`, `/v2/rerank`).
- `embeddings` (OpenAI-compatible `/embeddings`): text headed for a RAG store
  is checked for personal data and injection before it is indexed.
- Azure OpenAI deployments and Anthropic on Vertex AI (`:rawPredict`) map onto
  the existing OpenAI and Anthropic formats.

What each format adds:
- **Tool results** are recognised by their wrapping field: Gemini
  `functionResponse`, Bedrock `toolResult`, and Cohere `documents` (retrieved
  content). They are inspected as `TOOL_RESULT`, so indirect-injection rules
  apply.
- **Tool definitions:** Bedrock `toolConfig` is inspected like `tools`.
- **Model and usage:** the model is read from the path when the body does not
  name it. Usage is read from `inputTokens`/`outputTokens` and Cohere's
  `usage.tokens`.
- **Block replies** use each provider's own error shape, so SDKs raise their
  normal permission error:
  - AWS: `AccessDeniedException`;
  - Google: `PERMISSION_DENIED` with an `ErrorInfo`;
  - Cohere: `{message}`;
  - Anthropic: `permission_error`.
- **Bedrock's binary event stream** (`application/vnd.amazon.eventstream`) is
  decoded:
  - every frame's prelude and message CRC is checked;
  - ConverseStream events and InvokeModel `chunk` payloads become stream
    events;
  - tool-use input fragments are reassembled per content block.

  A frame that does not check out is refused with 502. The guard never
  forwards a stream it could not read (SEC-01). The decoder is fuzzed
  (`FuzzEventStream`).
- **Credentials:** the guard strips the agent's `x-goog-api-key` header with
  the other credential headers when it injects a credential.

**Red-team targets:**
- Azure OpenAI (`api-key`, deployment path), reusing the OpenAI request and
  reply handling;
- Bedrock Converse, signed with the existing SigV4 signer, with credentials
  from the standard AWS variables;
- Gemini (`x-goog-api-key` header, never in the URL), where a
  `promptFeedback.blockReason` is reported as the target refusing;
- Cohere v2.

**Cloud guardrail adapters (Tier D):** a separate detector plugin,
`plugins/cloud-guardrails`, with its own image. It calls:
- AWS Bedrock ApplyGuardrail;
- Azure AI Content Safety (Prompt Shields, and text analysis);
- Google Model Armor;
- OpenAI Moderation.

The services' results are mapped onto catalog ids. Profiles, Rego, Bench and
coverage then treat them like any other detector, and Bench can compare them
with open detectors. Safeguards:
- The plugin refuses to start until `CIGUA_CLOUD_GUARDRAILS` names its
  backends, and a named backend must be fully configured.
- It logs an egress warning at start.
- It is listed as Tier D, `unpublished` and `community` in the plugin index.
- When every backend fails, it returns an error, so the profile's failure mode
  applies. When only some fail, the healthy backends still answer.
- Coverage is judged per request from what each backend checks for the
  content, and the operator lists what a Bedrock guardrail or a Model Armor
  template is configured to check (B96, ADR-0046 amendment 2026-12-08).

**SIEM delivery is configuration, not code.** Cigua already emits OCSF
CloudEvents. `deploy/otel/siem/` holds OpenTelemetry Collector (contrib)
pipelines that take those events on a `webhookevent` receiver. There is one
file per destination, merged with repeated `--config` flags:
- Splunk HEC;
- Elasticsearch;
- Datadog;
- Microsoft Sentinel, through a workspace-based Application Insights resource;
- Google SecOps, through Cloud Logging;
- AWS Security Lake: staging the OCSF JSON in S3 for AWS-side Parquet
  conversion.

`hack/e2e/siem.sh` runs the collector against fakes of the Splunk, Elastic and
Datadog intake APIs. CI runs it on every change to those files.

**Alert channels** (ADR-0030) add five types:
- `teams` (Adaptive Card);
- `opsgenie` (Alerts API, with the dedup key as alias);
- `jira` (REST v2 issue);
- `github` (issue);
- `servicenow` (Table API incident, with the dedup key as `correlation_id`).

Like the existing channels, they carry counts, the query and a link, never
content.

**Framework hooks (API intercept):**
- `cigua_sdk.scan.CiguaScan` is a stdlib Scan API client. It fails closed by
  default.
- Thin hooks in `cigua_sdk.integrations` adapt one framework's extension point
  each and hold no security logic:
  - LangChain/LangGraph callbacks;
  - OpenAI Agents SDK guardrails;
  - a LiteLLM guardrail;
  - Claude Agent SDK hooks (`UserPromptSubmit`, `PreToolUse`, `PostToolUse`,
    registered with `on_failure="block"`);
  - `guard_tool`, a decorator for any Python tool function.

**CI systems:**
- A GitLab CI component, an Azure DevOps template, a Jenkins shared-library
  step and a Bitbucket step all run the same `cigua ci`. The release image is
  distroless and has no shell, so they install a pinned release with
  `actions/install-cigua.sh`. The script checks `checksums.txt`, and its
  cosign signature when cosign is present.
- A Tekton Task runs the signed image directly.

## Consequences

- `core/` is unchanged. Each vendor is an adapter, catalog data, or
  configuration.
- **Not validated against live services:** every vendor path is tested against
  recorded or documented reply shapes (fakes), not live accounts.
  - Real Bedrock, Gemini, Azure, Cohere and guardrail calls need cloud
    accounts.
  - The Splunk, Elastic and Datadog pipelines run against fakes in CI, and
    ran locally in Docker on 2026-12-28 (`hack/e2e/siem.sh`). The run showed
    that the `datadog` exporter does not keep an event on disk until Datadog
    has it (`deploy/otel/siem/datadog.yaml`).
- Streamed replies in the new formats are buffered (inspected whole). Windowed
  release (ADR-0031) covers only the OpenAI, Responses and Anthropic formats.
  Since 2026-12-10 it covers Gemini and Cohere SSE and Bedrock event
  streams too (ADR-0031 amendment, B276).
- Gemini also accepts its key in the `?key=` query parameter. The guard strips
  credential headers but not query parameters, so since 2026-12-04 a request
  on a credential route that carries a credential query parameter is refused
  (threat T175).
- Cloud guardrail adapters send content outside the cluster. Threat T168
  covers the egress, a backend outage and quota exhaustion.

## Alternatives considered

- **A guard format per provider in Go code with hard-coded paths:** this
  repeats the path list for docs and red teaming. The catalog keeps one source.
- **Shipping provider prices:** rejected because they go stale (see above).
- **A Cigua exporter per SIEM:** this duplicates what the OTel Collector
  already maintains. Configuration keeps the vendor code upstream.
- **Generated SDKs from an OpenAPI spec now:** there is no spec yet. The client
  is small and stdlib only. Writing the spec, and generating clients for Python,
  TypeScript and Go, was backlog B31 (done, see the amendment below).

## Amendment (2026-12-03): installer checks

`actions/install-cigua.sh` now requires both the checksum and the cosign
signature of `checksums.txt` by the release workflow at the tag (this
replaces "its cosign signature when cosign is present");
`CIGUA_INSECURE_SKIP_SIGNATURE=1` installs on the checksum alone, with a
warning. Each shell template runs the installer only when its SHA-256
equals the one pinned in the template, and the Tekton Task's `image`
parameter has no default.

## Amendment (2026-12-04): Phase 11 completion

- **Generated clients.** `api/openapi.yaml` (OpenAPI 3.1) now describes the
  Scan API. `hack/sdkgen`, an in-repo stdlib generator, writes the Go,
  TypeScript and Python clients; no generator dependency was added. The
  hand-written `cigua_sdk.scan` client stays for the framework hooks.
- **Model registries** are one outbound adapter (`adapters/outbound/registries`)
  behind `ports.ArtifactFetcher`, stdlib only. No registry SDK was added: the
  Hugging Face, MLflow, Kubeflow and OCI distribution APIs are plain HTTPS.
- **Cloud AI-SPM** stays on Cloud Custodian (ADR-0007) for all three clouds.
  Posture rules read five provider-neutral facts, so a new cloud is a policy
  file and a mapping, not a new rule.
- **Sentinel and Security Lake** stay collector configuration; the cloud-side
  conversion (Data Collection Rule, Firehose) is shipped as templates.
- **Perses** is a CNCF Sandbox project, so its dashboard is an example
  outside the chart.
- All of this was tested against fakes. Live runs are backlog B30, B32, B33.

## Amendment (2026-12-08): CI templates and the SIEM path

- **CI templates run every default scanner** (B127). `install-cigua.sh`
  requires the checksum and the cosign signature (opt-out
  `CIGUA_INSECURE_SKIP_SIGNATURE=1`), and now also installs the pickle scanner
  from the archive as `cigua-pickle-scanner`. `cigua ci` runs it on every scan
  by default, so without it every scan failed closed. The GitLab and Bitbucket
  jobs install `python3`. The Tekton Task runs `cigua` from the signed
  `cigua-worker` image, because the distroless image has neither Python nor
  the pickle scanner.
- **Sink credentials come from a Secret** (B46). The guard, the worker and the
  Bench job send headers named in `CIGUA_SINK_HEADERS_ENV`, each value from
  its own variable, as an alert channel's `headersEnv` does
  (`wiring.SinkPublisher`); the chart fills them from `*.sinkHeaders`.
  Credentials in the sink URL still work, but a publisher refuses an
  `Authorization` header next to them.
- **The SIEM path is TLS by default on Kubernetes** (B128). `tls.yaml` serves
  the collector's receiver over TLS, and `kubectl apply -k deploy/otel/siem`
  runs the collector with it always on: the pod does not start without its
  TLS Secret, so there is no plaintext mode. The manifest also gives the
  queue a PersistentVolumeClaim and admits only Cigua's publishers through a
  NetworkPolicy. The publishers trust a private CA with `CIGUA_SINK_CA_FILE`
  (`*.sinkCA` in the chart), because the distroless images trust only public
  CAs; the bundle is re-read on every connection and the host name is
  checked. `base.yaml` alone stays plain HTTP for a collector on loopback.
  The collector side is still configuration: kustomize ships with kubectl,
  and no dependency was added. `hack/e2e/siem-k8s.sh` runs the manifest on kind.

## Amendment (2026-12-11): registry and framework gaps without a cloud account (B33)

- **OCI layers are unpacked** with `archive/tar` and `compress/gzip` from the
  standard library, so no dependency was added. A tar layer (container
  images such as KServe modelcars, KitOps ModelKits, ModelPack) is unpacked
  into one tree through the fetch directory's `os.Root`, under the existing
  limits, with links, devices and whiteouts never created (T264). A layer
  with an `org.opencontainers.image.title` stays one file, because ORAS
  gives files a tar media type whatever they hold; ORAS's packed directories
  (`io.deis.oras.content.unpack`) are unpacked. zstd and encrypted layers
  are refused: the standard library has no zstd decoder, and a compressed
  layer stored as it is would pass a scan without being read. (zstd layers are
  decoded since 2026-12-28, [ADR-0084](0084-zstd-layers-decode-only.md).)
- **Docker credential helpers** are run as Docker runs them
  (`docker-credential-NAME get`, server URL on stdin), without a shell and
  with a timeout, from the docker config file Cigua already read
  (`credHelpers`, then `credsStore`, then `auths`). A configured helper that
  cannot answer is an error, as a missing auth file already was (T265).
- **HTTPS proxies** are honoured (`HTTPS_PROXY`, `NO_PROXY`, parsed with
  `golang.org/x/net/http/httpproxy`, the code net/http uses; `golang.org/x/`
  is already Tier G, so the module moved from indirect to direct). The
  dialer's address check cannot see the address the proxy connects to, so
  each proxied request is checked first against the client's own DNS answer,
  and the proxy's address is trusted like a host the operator typed. This
  replaces the earlier "no proxy" rule, which made the fetcher unusable on
  networks where only a proxy reaches the internet; the residual (the proxy
  resolves again) is T265.
- **MLflow aliases** (`MODEL@ALIAS`) are resolved through
  `registered-models/alias` and the artifact is pinned to the version, so an
  attestation never names a mutable alias. Artifact stores the tracking
  server does not proxy stay refused: each is a cloud object store with its
  own credentials and listing API (S3, GCS, Azure Blob, DBFS), so following
  them would mean a cloud SDK or a hand-written signer per store, and the
  `--serve-artifacts` proxy already serves them under the server's access
  control.
- **AG2 1.x** (the `ag2` package) replaced `ConversableAgent` hooks with
  middleware: `on_llm_call` around each model call and `on_tool_execution`
  around each tool. `cigua_middleware` uses both, without importing `ag2`
  (classes are recognised by name; a denied call uses ag2's
  `ToolErrorEvent`). The events a model call reads are laid out as AG2's own
  OpenAI mapper lays them out, and the model reads a redacted copy, so the
  agent's history keeps what the user and tools sent, as the classic hooks
  do. A provider client publishes streamed chunks, and the reply's text, to
  the agent's stream during the call, before middleware sees the reply;
  holding them back would mean replacing the context ag2 passes, so stream
  observers stay a documented gap and the gateway covers them. Tested with a
  real `Agent` in `hack/e2e/sdk-frameworks.sh`.
- **Semantic Kernel streamed results** are held in the function filter:
  `kernel.invoke_stream` reads the filter's result after the filter
  returns, so the filter replaces it with a generator that reads the stream
  to its end, inspects it whole and then yields the chunks, as
  `guard_model_client` does for autogen-core. Splitting a redacted text back
  into chunks has no right answer, so it goes into the choice's first text
  chunk and the others are emptied. A chat service or agent streamed
  without a kernel function runs no function filter; `guard_chat_service`
  covers it (amendment of 2026-12-17).

## Amendment (2026-12-11): OCI whiteouts, identity tokens and the proxy (B544, B545, B546)

- **Whiteouts are applied in container image layers (B544).** The OCI image
  spec (layer.md) defines whiteouts for image layer changesets, which "are
  applied, rather than simply extracted": `.wh.NAME` removes NAME from the
  lower layers, `.wh..wh..opq` hides the children of its directory, and a
  whiteout never applies to its own layer. A layer with an OCI image or
  Docker layer media type (not an ORAS packed directory) is unpacked, and
  then its whiteouts remove the files earlier layers wrote; a directory goes
  with them, so a later layer may write a file of its name. The fetch log
  names every file removed. A whiteout that names nothing, `.` or `..` is
  refused. KitOps ModelKits, ModelPack and ORAS directories are extracted by
  their tools, not applied, so a `.wh.` name there stays an ordinary file
  and is scanned: applying it would hide a file the consumer writes.
  Before, whiteouts were dropped and nothing removed, which scanned files
  the running image does not have and skipped `.wh.` files the KitOps
  tools write. Tests: `TestOCIWhiteouts`, `TestOCIHostileLayers`,
  `FuzzUnpackTar` (two layers, the second applied).
- **Identity tokens are exchanged (B545).** A credential helper that
  answers the user name `<token>` (ACR's helper, `docker login` with an
  Azure AD account) and an `auths` entry's `identitytoken` hold an OAuth2
  refresh token, not a password. Cigua now does what the Docker registry
  token spec (OAuth2) and Docker's own client do: on a Bearer challenge it
  POSTs `grant_type=refresh_token`, the token, `service`, the pull scope and
  `client_id=cigua` to the challenge's realm and uses the `access_token` of
  the reply. The token is only in the form body. The client refuses to
  follow any redirect of a POST, since a 307 or 308 would send the form
  again to whatever host it names (a redirect of a GET only loses its
  Authorization header on a host change). A registry that answers with a
  Basic challenge gets no identity token. A refreshed token in the reply is
  not kept. Before, such helpers were an error and those registries needed
  `CIGUA_REGISTRY_*` credentials. Test: `TestOCIIdentityTokens`.
- **The proxy's second resolution stays the proxy's to check (B546).**
  Through `HTTPS_PROXY` the fetcher checks a name against its own DNS
  answer, and the proxy then resolves it again. Sending `CONNECT` to the
  checked address instead was considered and not built: Go's transport
  names the URL's host in `CONNECT` and verifies the certificate against
  it, so it would take a hand-written CONNECT and TLS dialer (proxy
  authentication, https proxies, HTTP/2 negotiation), and it would break
  proxies whose egress allowlist names domains, the common case. The
  integrations guide gives the proxy-side rules instead: deny CONNECT to
  ports other than 443 and to the ranges the fetcher refuses, after the
  proxy's own resolution, with a Squid example. `TestProxy` checks that the
  CONNECT names the host.

## Amendment (2026-12-17): Semantic Kernel chat services (B548)

`ChatCompletionAgent.invoke_stream` and a direct
`get_streaming_chat_message_contents` call run no kernel function, so no
filter. `guard_chat_service(cigua, service)` wraps the two methods every
connector implements (`_inner_get_chat_message_contents` and its streaming
form, or the text ones), as `guard_model_client` wraps autogen-core's
`create`: every public method, an agent, and each round of the service's own
function-calling loop go through them. The history is sent whole as a chat
completions request; the reply goes as the content of a chat completion with
the history's system prompt. A stream is held until the model's stream ends:
holding it is the only way a redaction or a block split across chunks is
seen before any chunk reaches the caller. The function calls of a reply are
left to the auto filter, which decides each with the plugin as its server;
the wrapper does not decide them a second time under another name. Since
nothing else decides them, the wrapper refuses (`CiguaBlocked`, before the
model is asked) a call whose function-calling loop would run them on a
kernel without the auto filter: function calling on with auto invoke, and
functions in the kernel. A redacted reply drops the connector's
`inner_content`, which holds the provider's unredacted reply.

