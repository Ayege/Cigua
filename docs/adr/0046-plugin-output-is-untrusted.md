# ADR-0046: Plugin output is untrusted input

- Status: Accepted (maintainer decision, 2026-12-07). Decisions 2 and 3 and the span unit of decision 4 were implemented on 2026-12-06, decision 1 and the rest of decision 4 on 2026-12-07; see the amendments.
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

## Amendment (2026-12-06): decisions 2 and 3 shipped, and the span unit

Shipped with the medium fixes of the hardening review (B179, B180):

- **Replies are validated (decision 2).** The ids come from the plugin's
  `Describe`, which the guard already calls at start and retries every 5 s
  (`DetectorRef.Detections`). A reply with an undeclared id, or a span with
  `start < 0`, `start > end` or `end` past the content in bytes, is a plugin
  error: the whole reply is dropped, the route's failure mode applies as for
  a timeout, and it counts toward the plugin's health. A plugin called before
  its `Describe` answers has no declared ids, so its detections fail until it
  does. Scores are clamped to [0, 1], with NaN read as 1, and messages are
  cut to 512 bytes on a UTF-8 boundary. Test:
  `TestDetectValidatesPluginReplies`.
- **Redaction is the guard's, stricter than decision 3.** The guard masks the
  spans of fired detections itself and never forwards a plugin's
  `redacted_content`. When a fired detection has no span, the content is
  blocked. Decision 3 would have accepted a plugin body that drops every
  span's text and keeps the rest unchanged. But when a detection has no span,
  the guard cannot tell where its match is, and a body that keeps everything
  outside the known spans still holds that match. In every other case the
  guard's own mask is equivalent, so accepting plugin text added only risk.
  Test: `TestRedactionDistrustsPluginText`. Feedback with a masking
  detector follows the same rule since 2026-12-07: it masks the spans
  itself, refuses a case with a match that has no span, and never stores the
  plugin's redacted body (B212, `TestFeedbackMaskingDetector`).
- **Spans are UTF-8 byte offsets (decision 4, first bullet).** `plugin.proto`
  documents `Span` as `[start, end)` byte offsets into
  `DetectRequest.content`. No wire change. The Python SDK keeps sending the
  spans it is given, which a bytes regex on `req.content` (the scaffold, the
  toy plugin and guide 10) already gets right. A plugin that matches on
  `req.text` converts with the new `Request.text_spans`, as ml-detectors now
  does; this is how "the SDKs convert" was read, because making `Span` a str
  index would have silently moved the spans of every plugin built from the
  scaffold or the guide. The SDK refuses a span outside the content.
  `cigua plugin verify` gets a `span.utf8.<id>` check: it resends a positive
  sample after 38 bytes (24 characters) of non-ASCII text and requires the
  span to move by 38 (`TestCodePointSpansFail`).

Still proposed on 2026-12-06: mTLS to plugins (decision 1, B178),
`checked_ids` (B43) and `uninspected` (B185). Until mTLS ships, an endpoint
that is not the plugin can still answer with valid-looking detections, but
it can no longer rewrite a reply. All three shipped on 2026-12-07 (next
amendment).

## Amendment (2026-12-07): mTLS to plugins and coverage

The maintainer accepted the ADR in full on 2026-12-07. Shipped with it:
decision 1 (B178), the rest of decision 4 (B43, B185), B223 and B226.

### Decision 1: mTLS to plugins

- **Plugins file.** `tls: {cert, key, bundle}` names the caller's
  certificate, its key and the bundle that signs the plugins' certificates.
  A plugin with `tls: true` lists `identity`: SPIFFE ids (a trailing `*` is
  allowed, `spiffe://*` and `*` are refused) or exact DNS names, for a
  certificate without a SPIFFE id. The guard checks the plugin's chain
  against the bundle and its identity in `VerifyConnection`, which also runs
  on resumed sessions. It presents its own certificate and requires
  TLS 1.3. It reads the files again on every handshake, so rotation needs
  no restart. A SPIFFE id must be valid by the standard (B192) to match.
- **Plaintext only where nobody else is on the wire.** That means `unix:`,
  `unix-abstract:`, a loopback IP and `localhost`. Any other endpoint needs
  `tls: true` or an explicit `plaintext: true`, or the plugins file does not
  load. The file is also refused for `tls` and `plaintext` together,
  `identity` without `tls`, or `tls` without the three files. Tests:
  `TestPluginMutualTLSPinsTheIdentity`, `TestPlaintextOnlyOnLoopback`,
  `TestLoadConfigTransport`.
- **Commands.** The other callers take the same settings:
  - `cigua plugin verify`, `cigua bench run` and `cigua feedback`: `--tls`,
    `--tls-cert`, `--tls-key`, `--tls-bundle`, `--identity` and
    `--plaintext` (`--mask-*` for the masking plugin);
  - the store (`cigua-worker`): `-feedback-mask-*`;
  - `cigua bench check` files: a `tls` block, and `identity` or `plaintext`
    on each check (`TestLoadBenchChecksTransport`).
- **Plugins serve TLS from files.** A plugin with `CIGUA_TLS_CERT`,
  `CIGUA_TLS_KEY` and `CIGUA_TLS_BUNDLE` set serves mTLS and always requires
  a client certificate. `CIGUA_TLS_CLIENTS` optionally names the callers it
  accepts. Go plugins use `sdk/go/pluginserve` (`TestOptionsServeTLSFromFiles`).
  Python plugins get it from `serve` and `serve_extractor`, which read the
  files again for each new connection and pin the client's SPIFFE id from
  gRPC's `peer_spiffe_id` (tests `test_serves_mtls_from_files_and_pins_its_clients`
  and `test_files_are_read_again_for_new_connections`). The TLS code is a
  leaf package, `adapters/outbound/credentials/mtls` (standard library and
  `core/domain` only), so the Coraza module, which has its own `go.mod`,
  builds without the credentials adapter's Kubernetes dependencies.
- **Chart.** `plugins.tls: true` is the default (`hack/chart-plugin-tls-test.sh`).
  - Each chart plugin runs as its own service account, so its SPIFFE id
    names it. Pods get an X.509-SVID from cert-manager's csi-driver-spiffe
    (`plugins.svid.volume`). `plugins.overrides` swaps in another volume and
    identity per service account, such as a cert-manager Certificate's
    Secret with a DNS name.
  - csi-driver-spiffe requires that "all pods using csi-driver-spiffe must
    have permission to create CertificateRequest resources"
    ([cert-manager docs, read 2026-12-07](https://cert-manager.io/docs/usage/csi-driver-spiffe/)).
    The chart grants only that (Role `cigua-svid`), to the service accounts
    that mount the volume, the broker's included. Before this, the broker's
    default volume had no such grant.
  - Readiness uses a TCP check: the kubelet's gRPC probes "connect over
    plaintext by default", and their TLS mode does no certificate
    verification
    ([Kubernetes docs, read 2026-12-07](https://kubernetes.io/docs/tasks/configure-pod-container/configure-liveness-readiness-startup-probes/)),
    so a probe presents no client certificate.
  - The guard gets egress rules: DNS, the API server with
    `state: kubernetes`, the plugin pods, the store and the broker when
    enabled, and `guard.networkPolicy.egressTo`.
  - The `cigua-plugins` policy now admits the Bench job, which it blocked
    before.
  - `plugins.tls=false` is the development opt-out. The kind end-to-end
    runs use it, since their clusters have no cert-manager, except
    `PLUGIN_TLS=true hack/e2e/phase8-helm.sh`, which installs cert-manager
    and csi-driver-spiffe and ran on 2026-12-28.

### Decision 4: `checked_ids` and `uninspected`

- **Contract**, new fields only, with `buf breaking` clean against `main`:
  - `DetectResponse.checked_ids`;
  - `DetectResponse.uninspected` (`Uninspected{spans, reason}`);
  - `PluginDescriptor.max_input_bytes` (B226);
  - `DetectRequest.reads_coverage`.
- **`reads_coverage` was not in the decision.** A guard from before these
  fields would read a reply carrying `uninspected` as complete and clean. So
  plugins send the new fields only when the caller sets `reads_coverage`,
  and fail the call otherwise, which older guards already treat as a
  failure. The guard sets it on every call.
- **The guard reads them.** An id in `checked_ids` that the plugin did not
  declare fails the reply. An empty list means every declared id, and a
  detection counts as checked. `uninspected` without spans means the whole
  content. Spans are bounds-checked, and the reason is cut to 512 bytes.
- **What a gap does.** A gap is any uninspected range, or an unchecked id
  that the profile enables. It adds the detector to the failed detectors, so
  the route's failure mode applies through Rego: content larger than one
  window is blocked whatever the mode. The detections still count. The
  verdict carries the gaps (`Verdict.Gaps`), and a reason names the detector
  and the ids or byte ranges. The same rule applies:
  - across windows, with ranges moved to body offsets;
  - to the normalized copy (B223, below);
  - to shadows, where a gap counts as the shadow failing;
  - to Bench, where a gap counts as an error for the sample;
  - to feedback masking, which refuses the case.

  Tests: `TestDetectReportsCoverageGaps`,
  `TestCoverageGapsApplyTheFailureMode`, `TestWindowedGapsMapToBodyOffsets`,
  `TestFeedbackMaskerGapRefusesTheCase`, `TestRunBenchCountsGapsAsErrors`.
- **Health.** An uninspected reply is the input's doing: it neither counts
  against the plugin nor resets its count (`TestUninspectedRepliesDoNotDegrade`).
  A reply that only leaves ids unchecked counts as a success, like any
  answer.
- **Plugins.** Each reports what it skips:
  - Coraza: arguments past SecArgumentsLimit
    (`TestArgumentsLimitReportsUninspected`);
  - ml-detectors: input over `CIGUA_MAX_INPUT_CHARS`, with byte spans
    (`test_oversized_input_is_not_inspected`, `test_not_inspected_reaches_the_guard`);
  - cloud-guardrails: the ids its answering backends cover, so a failed
    backend no longer hides behind another's detection (B43,
    `TestDetectReportsUncoveredIDsInCheckedIDs`).

  The Python SDK has `Result.checked_ids`, `Result.uninspected`
  (`Uninspected`) and `Detector.max_input_bytes`. An older guard gets
  RESOURCE_EXHAUSTED for content not inspected (an input matter for its
  health) and INTERNAL for ids not checked when nothing was found.
- **Conformance.** `cigua plugin verify` sets `reads_coverage` and checks
  the new fields (`TestCoverageFieldsAreChecked`):
  - `checked.<id>`: every id in `checked_ids` was declared;
  - `uninspected.bounds`: uninspected spans lie inside the content;
  - `describe.max_input_bytes`: the declared budget is not negative;
  - a fixture sample must be inspected whole;
  - `robust.large` also passes when the 768 KiB input is reported as not
    inspected;
  - in that case `coverage.legacy` requires the call to fail when
    `reads_coverage` is false.

### B223: the normalized copy

Before, a failed call on the normalized copy (decoded base64, HTML entities)
was ignored, so a plugin that failed on the decoded form passed it. Now a
failure, or a skipped part, on the normalized copy is a gap over the whole
original body (its offsets index the normalized text), with a reason that
starts "normalized copy:". Ids left unchecked on either copy are unchecked
(`TestNormalizedCopyGapsApplyTheFailureMode`).

### B226: the input budget

A plugin declares the largest content it answers within its deadline
(`max_input_bytes` in `Describe`, capped at 1 GiB). `maxInputBytes` in the
plugins file overrides it, and the guard's window (64 KiB) is the default. A
timeout on content past the budget is the input's doing and does not
degrade the plugin (B181). Test: `TestDescribeDeclaresTheInputBudget`.

### Not done

- The `CiguaPlugin` CRD has no transport fields. The operator does not
  render plugins from it; the chart does.
- The chart renders no spiffe-helper sidecar. With SPIRE but without
  csi-driver-spiffe, the sidecar has to be added outside the chart, and
  `plugins.overrides` points each pod at the volume it writes.

## Amendment (2026-12-08): coverage per content in cloud-guardrails (B96)

cloud-guardrails judged its `checked_ids` from every id each backend can
report. A failed backend could then count as covered by one that does not
check that id for the request (Azure runs no Prompt Shields on a response),
and a guardrail configured without a check still claimed it. Now:

- Each backend says which ids it checks for the content (direction and
  trust). A failed backend is covered only by backends that answered and
  check each of those ids. `checked_ids` leaves out only ids that apply to
  the content and went unchecked; an id that does not apply (grounding on a
  prompt) counts as checked. This matches every other plugin, which reports
  no gap for a check it skips because it does not apply.
- What a Bedrock guardrail or a Model Armor template checks is configured in
  the cloud, so the operator lists it (`CIGUA_BEDROCK_DETECTIONS`,
  `CIGUA_MODEL_ARMOR_DETECTIONS`). `Describe` declares only those ids. A
  finding outside the list fails that backend rather than the whole reply
  (the guard refuses an undeclared id). Model Armor's reply names the filters
  that ran, so a listed id without its filter's result fails the backend.
  Bedrock's reply does not name the policies, so its list is not checked
  there; `CIGUA_CLOUD_GUARDRAILS_VERIFY=warn|refuse` reads the guardrail
  (GetGuardrail) and the template (GetTemplate) at start instead and logs or
  refuses a list that does not match (B353, 2026-12-17).

Tests: `TestDetectCoverageFollowsWhatAppliesToTheContent`,
`TestOperatorConfiguredDetections`, `TestModelArmorFilterTheTemplateDoesNotRun`.

## Amendment (2026-12-29): coverage per language in cloud-guardrails

A cloud service answers "nothing found" for text in a language it does not
support, and the plugin passed that on as checked. Whether a check applies
now also depends on the language of the content:

- Each backend says in which languages it checks an id. An id whose check
  does not support a passage of the text is left out of `checked_ids`, unless
  another backend of the plugin that supports it answered.
- Two cases `checked_ids` cannot carry are sent as `uninspected`: no declared
  id was checked (an empty list means all), and an unchecked id has a
  detection (the guard counts any id with a detection as checked, whatever
  its score).
- The sender chooses the language, so such a gap is no plugin failure: a
  guard that does not read coverage gets `ResourceExhausted`, as for content
  over a detector's limit, not a plain error.
- `report` is the default. The other way, to log only, keeps every user of
  another language working and keeps the hole open for whoever looks for it.

Changed by the next amendment: a gap one plugin reports applied the failure
mode even when another plugin checked the same id.

Tests: `TestTextInAnUnsupportedLanguageIsNotReportedAsChecked`,
`TestAFindingDoesNotHideTheGap`, `TestNothingCheckedIsUninspectedAndNoFailure`.

## Amendment (2026-12-11): scanner plugins in the cluster run as sandboxed Jobs

Scanner plugins parse hostile artifacts. Locally they run as containers
with no network, a read-only root, a non-root user and limits (B177). In
the cluster the worker ran them in its own process: a command in its pod,
or `docker run`, which a pod cannot do, and the chart gave it no scanners
(B274). SEC-02 of the [expansion plan](../expansion-plan.md) asks for a
plugin or Job with no network, a read-only root filesystem, a non-root
user, `seccomp: RuntimeDefault`, no capabilities, and CPU, memory and time
limits. Now:

1. **The worker launches the Jobs.** Scan requests reach the worker
   (`dev.cigua.scan.requested.v1`) and `app.ScanArtifact` applies the CI
   gate there, so `pluginrt.JobScanners`, a `ports.ScannerRunner`, runs in
   the worker when `-scanner-namespace` names a namespace. The use case, the
   gate and the rule that a failed scanner fails the gate stay the same.
   The backlog row named the operator, but the operator consumes no events
   ([C4 model](../c4-model.md)): it would need an event path or a new
   request kind. The worker gets a Role in the scanner namespace with only
   `create`, `get` and `delete` on Jobs, `list` on pods and `get` on
   `pods/log`.
2. **The pod meets SEC-02.** It runs as the sandbox's uid and gid (default
   65532) with `runAsNonRoot`, a read-only root, no privilege escalation, no
   capabilities and `seccomp: RuntimeDefault`. It has no service account
   token (account `cigua-scanner`, which has no Role) and no service links.
   Memory and CPU limits come from the sandbox block (requests default to
   the limits), and `/tmp` is an `emptyDir` of `tmpSize`. The deadline is
   `activeDeadlineSeconds` set to the plugin's `timeoutSeconds`, with
   `backoffLimit: 0`. The Job is deleted when the scan ends, and a TTL of
   10 minutes removes it if the worker dies first. The PID limit is the
   node's (kubelet `podPidsLimit`).
3. **Two kinds of target.** An OCI artifact pinned by digest
   (`oci://name@sha256:<64 hex>`) is mounted read-only at `/target` as an
   image volume. That needs Kubernetes 1.35 or later (on by default in
   1.35, stable in 1.36) and containerd 2.1 or CRI-O 1.33 or later. An
   http(s) endpoint (a red-team target) is passed as the target. A path or
   any other scheme is refused, because it names a file on the worker's
   disk. Scanner images must be pinned by digest and may not be commands,
   which would run inside the worker's pod.
4. **The network is the chart's.** The pods carry
   `cigua.dev/scanner-network: none` or `endpoint`. The chart's
   `cigua-scanners` NetworkPolicy gives every scanner pod no ingress and no
   egress. `cigua-scanner-endpoints` lets endpoint scans reach DNS and
   `worker.scannerJobs.endpointEgressTo`, and is rendered only when that
   list has peers. The kubelet pulls the artifact, outside any
   NetworkPolicy.
5. **The output is untrusted.** The scanner writes JSON lines to stdout,
   as it does locally, and the runner reads the pod's log. There stdout and
   stderr are one stream, so a line that is a JSON object must be a finding
   (otherwise the scan fails), and any other line is the scanner's own
   message. The last such message goes into the error of a failed Job. A
   scanner must not write JSON objects to stderr. The runner reads at most
   16 MiB, and a longer log fails the scan, because findings past the cut
   would be lost. A location under `/target` names the artifact
   (`oci://name@sha256:.../model.pkl`). `K_SINK` is not set on a Job, which
   has no egress. The `dev.cigua.scanner.output.v1` path is unchanged.
6. **Bounded.** Each worker runs at most `-scanner-max-jobs` Jobs at once
   (default 4). Further scans wait for a slot until their event's
   15-minute context ends.

Consequences:

- Whoever can deliver a `scan.requested` event to the worker can start
  scanner Jobs of the configured images and make the kubelet pull any OCI
  artifact named by digest into the scanner namespace. The worker's
  NetworkPolicy admits events from the release namespace and
  `worker.allowFrom` only. Each KEDA replica applies its own cap (T256).
- Run on kind on 2026-12-28 with `hack/e2e/scanner-jobs.sh` (Kubernetes
  1.36.1, containerd 2.3.1): image volumes, the NetworkPolicies, findings
  from the pod log, failures and cleanup. Kubernetes asks a CNI to isolate a
  pod from its first instant; kind's (kindnet) does so about a second late,
  and in that second a scanner reached the network. Check your CNI.
- A `helm upgrade` that changes `worker.scanners` restarts the worker, which
  reads the list at start (`checksum/scanners`). Until 2026-12-28 it kept
  running the old scanner images.
- Tests: `TestJobScannersRunASandboxedJob`,
  `TestJobScannersEndpointAndSandbox`, `TestJobScannersRefuse`,
  `TestJobScannersFailures`, `TestJobScannersCapJobs`, `TestScannerRunner`,
  `hack/chart-scanner-jobs-test.sh`.

## Amendment (2026-12-11): a requested scan that fails is recorded (B519)

The worker answered a `scan.requested` event 202 whatever the scan's
report said, and logged nothing: a scanner whose binary was not on the
path, or whose Job failed, left an artifact that was never scanned looking
clean in search and alerts. Of the three ways to make the failure seen
(log it, record it, answer 5xx so the broker retries), the worker now does
the first two:

1. **Recorded.** `app.ScanArtifact` has an optional `Decisions` publisher
   and records a `scan_failed` decision event when a scanner failed or none
   handles the target's kind: action `block` (the gate's outcome; the
   shipped gate always fails a scan with a failed scanner), control
   `policy`, the profile, and reasons that name the target and repeat the
   gate's, which name the scanners. The scanners' errors are not in it: the
   last line a scanner writes may quote the artifact (decision 5 of the
   amendment above), and decision events hold no content. The worker sends
   it to the store and `K_SINK`; the shipped `scan-failures` view is there
   for alert rules. The CLI and CI print the report and set no publisher.
2. **Logged.** The receiver logs the event id, target, profile and each
   failed scanner with its error.
3. **Not retried.** The event is answered 202. A retry runs every scanner
   again: a missing binary, an unpinned image or an unhandled kind fails
   the same way each time, the scanners that succeeded publish their
   findings again under new ids, and each retry can start more Jobs (T256).
   Without a dead-letter sink the broker drops the event after its last
   retry, which keeps less than the record does. The record is the only
   sign the artifact was not scanned, so unlike a guard's decisions,
   which are best effort, a failure to publish it fails the request (5xx),
   as a failure to publish a finding does, and the broker retries.

A transient failure (no Job slot before the event's context ends, an API
server error) is recorded rather than retried; whoever reads the alert
sends the event again. Tests: `TestScanFailureIsRecorded`,
`TestScanArtifact` (T273).

## Amendment (2026-12-29): another detector can cover a gap

With `ml-detectors` beside `cloud-guardrails` and `failureModes.PROMPT: closed`,
every German prompt was refused: the cloud check did not read it, and nobody
asked whether the other detector had. A gap is about an id, so:

- **A gap for an id is covered when another detector lists that id as checked on
  the whole content.** The failure mode applies only when nobody checked it. An
  empty `checked_ids` still means every declared id. A detector that failed,
  answered late or skipped a part covers nothing, and neither does a built-in
  check, which reads only some content and says so nowhere.
- **Content a detector skipped is a gap for each of its enabled ids.** It is
  covered when others checked all of them. A detector that checked none of its
  ids can only say it this way, since an empty list means all.
- **A pinned id** is checked by its detector or by nobody. **An id with
  `minDetectors`** needs that many detectors left, else it could never fire.
- **The gap stays in the verdict** (`CoverageGap.CoveredBy`) and in the reasons,
  so in the decision record.
- **A detection no longer makes its id checked** when the plugin sends a list
  without it. A finding under the threshold fires nothing and would hide the
  gap. Plugins from before `checked_ids` send no list and are not affected.

What it costs: the detector that covers alone decides, and it may be the weaker
one in that language. `checked_ids` also holds ids that do not apply to the
content, so a plugin that lists an id it never evaluates in some direction covers
more than it should.

Tests: `TestAGapIsCoveredByAnotherDetectorThatCheckedTheID`,
`TestAPinnedIDIsNotCoveredByAnotherDetector`,
`TestCheckedMeansEveryWindowAndCopy`, `TestDetectReportsCoverageGaps`.
