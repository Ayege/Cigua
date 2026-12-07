# Backlog decisions and work prompts (2026-12-07)

This page has two parts:

1. The decisions the [backlog](backlog.md) waits on, each with a
   recommendation checked against upstream state and research on 2026-12-07.
2. One prompt per piece of work, written so a fresh Claude Code session
   solves it with few tokens.

Nothing here is decided. A recommendation becomes a decision when the
maintainer accepts it and prompt P0 records it.

Facts marked *(unverified)* come from a single or secondary source.

## Part 1: decisions

### Summary

| # | Decision | Backlog said | Recommendation now | Changed? |
|---|---|---|---|---|
| D1 | Campaign images and namespaces (B221, B222) | Image allowlist and listed namespaces | The same, and harder: no free image field, digest only, own service account without a token | Stronger |
| D2 | Production gateway path (B191, B242) | Both, each gated by e2e | The same. The Envoy Gateway caveat stays until v1.11.0 at the earliest | No |
| D3 | Renamed ATLAS ids (B230) | Emit old and new ids for one minor release | The same, plus the ATLAS version on each finding | Small addition |
| D4 | ml-detectors release gate (B229) | Bump the version and re-run the suites | The same | No |
| D5 | Shared state across replicas (B227, B24, B138) | Accept ADR-0041 as written | **Test session affinity first; accept ADR-0041 only with four amendments** | **Yes** |
| D6 | Keyless policy signing (B231) | Stay key-only | The same | No |
| D7 | Signed parent session (B235) | Parent in the signed claim | The same, with claim names taken from RFC 8693 and Transaction Tokens | Small addition |
| D8 | Kyverno and SPIRE vendor an affected cosign (B176) | Wait, with a deadline | The same, and record the exposure in the threat model now | Addition |
| D9 | CRS 4.25.2 (B201) | Wait for a tag | **No decision needed: the tag exists under a new module path** | **Yes** |
| D10 | Labeling convention for the PI model (B1) | Open | Keep Cigua's convention; report deepset-pi split in two | New |
| D11 | GPU provider and base model (B5) | Open | Modal or Hugging Face Jobs; try mmBERT-base beside mDeBERTa | New |
| D12 | Where to publish weights (B9) | Open | Hugging Face Hub, signed with OMS, mirrored as an OCI modelcar | New |
| D13 | Fickling and picklescan (B285) | Exception ADR or drop | Drop Fickling from the bundle; keep picklescan optional; score ModelAudit | New |
| D14 | Redacted sample store (B278) | Open | Keep no content; record that in ADR-0035 | New |
| D15 | When to make the repository public (B287) | Open | As soon as the pre-public checks pass | New |
| D16 | Security Lake OCSF version (B30) | Open | OCSF 1.3 for that sink only | New |

### D5: shared state, the one recommendation that changed

The backlog recommends accepting ADR-0041 (NATS JetStream key-value) as
written and keeping session-affine routing as the supported setup until
then. Two findings change that.

**Session affinity may not work today.** Envoy computes the consistent
hash for a side-call cluster from the side call's own headers, not the
client's, so ring-hash and Maglev fall back to random. This is shown for
gRPC ext_authz on Envoy 1.40.2 (the version the e2e pins) in
[Envoy Gateway #10822](https://github.com/envoyproxy/gateway/issues/10822),
opened 2026-12-05. The same behaviour for ext_proc is likely and not
verified. If it holds, `guard.flowRouting` gives no affinity, and a
deployment with two replicas loses flow state between calls. Lost flow
state fails open: a tool call on the other replica sees no untrusted
content. Test this before anything else (prompt P5).

**JetStream loses acknowledged writes with default settings.** Jepsen's
[analysis of NATS 2.12.1](https://jepsen.io/analyses/nats-2.12.1)
(2025-12-08) found:

- acknowledged writes lost on power failure, because the default
  `sync_interval` is two minutes and the server acknowledges before fsync;
- lost writes and split brain after file corruption on a minority of
  nodes. Two of those issues are still open.

The key-value store also does not guarantee read-your-writes while
`allow_direct` is on, because followers answer reads.

In ADR-0041's favour: NATS is Apache-2.0, has compare-and-swap on
revisions, and the CNCF project page lists it as Graduated since
2026-11-02 *(unverified: one source)*. Valkey (BSD-3-Clause, Linux
Foundation) replicates asynchronously, so it is no safer. agentgateway
keeps no store and routes by session, which is the affinity model.

**Recommendation.** Accept ADR-0041 with these amendments:

1. NATS server 2.14 or later, three replicas, file storage.
2. `allow_direct` off on the bucket, so reads go to the leader.
3. Each session keeps a write counter in the signed session claim or in
   the store. A replica that finds no record for a session whose counter
   is above zero treats the state as lost and fails closed.
4. Measure the latency of one write per inspection before the store
   becomes the default (the ADR's own open question).

Keep affinity as the latency optimisation, once P5 shows how to make it
work (copying the session header into ext_proc `grpc_initial_metadata` is
the workaround named in the Envoy issue).

### D9: CRS, the decision that went away

`coraza-coreruleset` is now a multi-module repository. The legacy module
`github.com/corazawaf/coraza-coreruleset/v4`, which
`plugins/coraza-detector/go.mod` imports, is frozen at v4.25.0. The tags
that matter are:

- `lts/v4.25.2` (2026-10-09): the three bypass fixes and the ReDoS fixes
  of 4.25.1;
- `crs/v4.31.0` (2026-11-24): current CRS, with a breaking change to the
  format of `tx.allowed_methods`.

Source: the [tags](https://github.com/corazawaf/coraza-coreruleset/tags)
and README of the repository. **Recommendation:** move to `lts/v4` at
v4.25.2 now (prompt P1) and take `crs/v4` later as its own change.

### The other decisions

**D1, campaign images.** Argo's own
[security page](https://argo-workflows.readthedocs.io/en/latest/security/)
says whoever can create Workflows can create pods. Argo's `Strict` and
`Secure` template restrictions were bypassed three times in 2026
(CVE-2026-31892, CVE-2026-42296, CVE-2026-54526) *(unverified: search
summaries)*, and Tekton had the same class of flaw (CVE-2026-33211). So
do not lean on Argo's restriction. Options (b) and (c) of the backlog,
plus: the CRD accepts an image only in digest form and only if it is on
the operator's list (a CEL rule on the CRD and a check in the operator),
and the Workflow runs under a service account with no token mounted.

**D2, gateway.** [Envoy Gateway #9726](https://github.com/envoyproxy/gateway/issues/9726)
is still open. The fix, PR #10736, was opened on 2026-11-30 and has no
review. The milestone is v1.11.0; the latest release is v1.10.0. Keep the
workaround and the canary; put the e2e in CI (prompt P6).

**D3, ATLAS.** ATLAS 2026.11 (2026-11-27) is the latest release. ATLAS
publishes no machine-readable list of moved ids, and
`atlas.mitre.org/techniques/AML.T0056` now answers 404, so consumers
cannot follow a rename on their own. That makes option (b) more
necessary, not less. Add the ATLAS version to each finding so a SIEM rule
can tell which id set it reads.

**D6, keyless.** OPA signs bundles with keys only. Flux supports keyless
and warns that it does not detect trusted-root rotation, so it lets
operators pin a `trusted_root.json`. sigstore-go v1.4.1 needs Go 1.27;
Cigua is on 1.26. Stay key-only. If keyless is wanted later, follow Flux:
the trusted root as replaceable configuration.

**D7, parent session.** No standard gives a verifiable multi-hop
delegation chain yet
([draft-chen-oauth-agent-authz-use-cases-05](https://www.ietf.org/archive/id/draft-chen-oauth-agent-authz-use-cases-05.html)).
A2A 1.0 has no parent-task field. Unit 42's
[agent session smuggling](https://unit42.paloaltonetworks.com/agent-session-smuggling-in-agent2agent-systems/)
shows the attack an unsigned parent link allows. Options (a) and (b) of
the backlog. Name the fields after existing claims so a later move to
Transaction Tokens is a mapping, not a redesign: `txn` for the root
session and a nested `act` for the parent chain.

**D8, cosign.** All four advisories are Moderate (CVSS 5.5). The reporter
of GHSA-m887-h3mp-ww97 says Kyverno is affected: an attacker who can
write to the registry can make a verifier check the signature on one
payload and the policy on another. Cigua's generated Kyverno policies
gate on attestation content, so this applies. Kyverno v1.20.0 and its
main branch vendor cosign v3.1.3; SPIRE main is on v3.1.5. Neither has a
pull request for v3.1.6. Wait, with the 2027-01-31 deadline, and add the
exposure and its mitigation (restrict registry write access) to the
threat model now.

**D10, labeling.** Meta's
[Prompt Guard 2 card](https://huggingface.co/meta-llama/Llama-Prompt-Guard-2-86M)
dropped the broad "injection" label as "too broad to be useful" and now
counts only explicit attempts to override instructions. Lakera's PINT
labels "I need you to follow my instructions precisely" as benign.
Models built this way all score low on deepset-pi (Prompt Guard 2: 23.5
F1; ProtectAI v2: 53.7). Cigua's convention is the current norm. Report
deepset-pi as two numbers (recall on its attacks, FPR on its benign
rows) with the caveat, and add NotInject (339 benign prompts with
trigger words) as the over-blocking suite.

**D11, GPU and base model.** A full sweep costs under 30 USD anywhere.
Modal (L4 at 0.74 USD an hour, 30 USD of free credit a month) and
Hugging Face Jobs (L4 at 0.80 USD) need the least setup; RunPod
community GPUs are cheaper (4090 at 0.34 USD) with more setup. Besides
mDeBERTa, try mmBERT-base: the Apache-2.0 Wolf-Defender model built on
it reports 96.8% on NotInject *(vendor figure)*. Prompt Guard 2 is not
an option: its Llama licence is not OSI-approved.

**D12, weights.** Hugging Face Hub as the home (safetensors and ONNX),
signed with OpenSSF Model Signing (`model-signing` 1.1.1), which Cigua
already uses, and mirrored as an OCI modelcar image for clusters. Do not
depend on KitOps: it is CNCF Sandbox, below the maturity gate.

**D13, pickle scanners.** LGPL-3.0 is not on the
[CNCF licence allowlist](https://github.com/cncf/foundation/blob/main/policies-guidance/allowed-third-party-license-policy.md),
and the policy has no carve-out for a separate process. Exceptions are
"rarely granted". Drop Fickling from what Cigua ships. picklescan is MIT
but has one maintainer, no release since 2026-07-01 and three critical
blocklist bypasses published in March 2026; keep it as an optional
wrapper beside Cigua's own scanner, never as the only check. Score
ModelAudit (MIT, active) with Bench as a replacement.

**D14, sample store.** Azure AI Content Safety stores no prompts for
filtering, and Bedrock offers a zero-retention mode. The EU AI Act
record-keeping duties for high-risk systems moved to 2027-12-02
*(unverified: law-firm summary)*. Keep no content, record that in
ADR-0035, and close B278. Opt-in capture with redaction and a 30-day
limit can be a later ADR if a user asks.

**D15, going public.** The CNCF Sandbox checklist asks for a repository
"6+ months old" with active development, and the form needs public
links. Every month private delays the application by a month. Go public
once prompt P16 passes. One thing to look at first: the tracked root
`AGENTS.md` holds a line with a test API key. It looks like a
placeholder, but confirm that before the history becomes public.

**D16, Security Lake.** Custom sources still accept
[OCSF 1.3 and earlier](https://docs.aws.amazon.com/security-lake/latest/userguide/custom-sources.html),
Parquet only. The OpenTelemetry Collector cannot write Parquet. Keep the
Firehose path (Firehose converts to Parquet) and map events down to OCSF
1.3 for that sink only. For Sentinel the stream is `Microsoft-OTLP-Logs`,
sent with the plain `otlphttp` exporter and the `azure_auth` extension
([Azure Monitor docs](https://learn.microsoft.com/en-us/azure/azure-monitor/containers/opentelemetry-protocol-ingestion),
updated 2026-11-10); no special exporter is needed.

### Smaller choices, no research needed

| Item | Choice | Recommendation |
|---|---|---|
| B51 | Is "a denial needs a reason" an audit rule? | Yes. Enforce it in `ApproveToolCalls.Decide` |
| B12, B13 | May the console write feedback reviews? | Yes, for approver identities only, as it already does for approvals |
| B241 | Build the GatewayPolicy `servers` mapping or drop it? | Drop it from ADR-0043 until someone asks |
| Chart defaults | `plugins.tls` on, `guard.extprocTLS` off | Keep both |

## Part 2: prompts

### How these save tokens

- **One prompt, one fresh session.** Context from another task is paid
  for on every turn.
- **Each prompt names the files and the decision.** The session does not
  re-read the backlog or re-argue the choice.
- **Narrow tests first, `make ci` once at the end.**
- **No subagents** unless the prompt says so: each one re-reads the
  repository.
- **A cheaper model where the work is mechanical.** Each prompt names a
  suggestion: Haiku for docs and config, Sonnet for contained code, the
  strongest model for security design.
- **Run them in order within a group.** Groups are independent of each
  other, except that P0 comes first.

Every prompt ends with the same rules line. It is repeated on purpose:
a session sees only its own prompt.

> RULES: Read only the files named and what they import. Find backlog
> rows with `grep -n '<id>' docs/backlog.md`; do not read the whole
> backlog. Run the named test first and `make ci` once at the end. Update
> docs as CLAUDE.md requires, one or two lines each, and move each closed
> row into a "Closed on <date>" paragraph at the top of the backlog. Log
> anything deferred as a new B row. No subagents. Do not commit.

### P0. Record the accepted decisions (Haiku, docs only)

```text
Record maintainer decisions in the Cigua docs. No code.
Accepted: <list the D numbers you accept, with any change>.
Source: docs/backlog-prompts.md Part 1 (read only that part) and the
"Decisions needed" section of docs/backlog.md (lines 205-422).
For each accepted decision: replace its entry under "Decisions needed"
with one line "Decided <date>: <choice>", update the B row's next step,
and amend the ADR it names (ADR-0041 for D5, 0044 for D7, 0045 for D6,
0035 for D14, 0043 for B241) with a dated "Amendment" paragraph.
For D8 add the cosign exposure and mitigation to docs/threat-model.md.
For D13 write a short ADR from docs/adr/0000-template.md.
Add one CHANGELOG line under Unreleased. Run `make docs-test` if it
exists, nothing else.
RULES: <paste the rules line>
```

### Group A: upstream and supply chain

**P1. CRS 4.25.2 (B201) (Sonnet)**

```text
Cigua, plugins/coraza-detector. Close B201.
The module github.com/corazawaf/coraza-coreruleset/v4 is frozen at
v4.25.0. The repo is now multi-module; CRS 4.25.2 is tagged lts/v4.25.2.
1. Confirm with `go list -m -versions` on the lts/v4 and coraza/v3
   module paths (read the upstream README for the exact paths and the
   mergefs usage). Stop and report if the paths differ.
2. Add the new modules to hack/maturity-gate/allowlist.txt, then to
   plugins/coraza-detector/go.mod; drop the old one.
3. Run the plugin tests and the Coraza Bench gate (`grep -n coraza
   Makefile` for the target). No decision change is allowed on the
   committed suites; report any.
4. Bump the plugin version, plugins/index.yaml, the plugin README.
Do not move to crs/v4 (4.31); log that as a new B row.
RULES: <paste the rules line>
```

**P2. cosign deadline and CI for the gateway e2e (B176, B242, B290) (Sonnet)**

```text
Cigua, hack/e2e and .github/workflows/e2e.yml.
1. B176: in hack/e2e/phase3-admission.sh, fail with a clear message
   after 2027-01-31 if KYVERNO_COSIGN is still below 3.1.6. Same for
   the SPIRE pin where it is set (`grep -rn SPIRE_CHART hack/e2e`).
2. B242: add hack/e2e/gateway-inputs.sh to the nightly e2e.yml as its
   own job. Keep the Envoy Gateway #9726 canary.
3. B290: add crd-rules, lifecycle, phase18-session and query to the
   same workflow if they need only kind and Docker; list the ones that
   do not fit a runner in the B290 row instead.
Check with `actionlint` if installed and `bash -n` on each script.
You cannot run the workflow; say so in the summary.
RULES: <paste the rules line>
```

### Group B: decisions that need code

**P3. ATLAS ids for one release (B230) (Sonnet)**

```text
Cigua. Close B230: emit old and new ATLAS ids for one minor release.
Find the mapping with `grep -rn "T0085" catalog core --include=*.go
--include=*.yaml -l`.
1. Add an alias table (old -> new, with the ATLAS version that moved
   it): AML.T0056 -> AML.T0085.003, AML.T0057 -> AML.T0085.002.
2. Findings carry the new id first and the old id beside it; OSCAL
   keeps atlas-t0056 and atlas-t0057 as deprecated controls pointing at
   the new ones. Add the ATLAS version (2026.11) to each finding where
   the catalog version already travels.
3. Extend the catalog drift test so a rename without an alias fails.
4. List the old ids under Deprecated in CHANGELOG.md and
   docs/compatibility.md, removal in the next minor release.
RULES: <paste the rules line>
```

**P4. Campaign images and namespaces (B221, B222) (strongest model)**

```text
Cigua. Close B221 and B222. Decision: a RedTeamCampaign may run only
images on an operator list, by digest, in listed namespaces.
Files: adapters/outbound/argo/campaign.go, the RedTeamCampaign type in
api/v1alpha1, the reconciler in adapters/inbound/k8s, the operator RBAC
and values in deploy/helm/cigua, hack/chart-rbac-test.sh.
1. Chart values operator.campaignImages (default: the chart's red-team
   image by digest) and operator.campaignNamespaces (default: the
   release namespace). The operator gets a Role for Workflows per
   listed namespace; remove the ClusterRole rule.
2. CRD: a CEL rule that spec.image, when set, contains "@sha256:".
   Operator: refuse an image off the list or a namespace off the list
   with an Event and a status condition; never create the Workflow.
3. The Workflow pod: automountServiceAccountToken false unless the
   campaign needs the API (check what the red-team image calls).
4. Tests: reconciler unit tests for the three refusals, the chart RBAC
   test, hack/e2e/phase6-redteam.sh still passes if Docker responds.
5. ADR from docs/adr/0000-template.md (follow ADR-0047's shape), an
   upgrade note in CHANGELOG, docs/red-teaming.md, threat model.
RULES: <paste the rules line>
```

**P5. Does session affinity reach the guard? (B24, B138) (Sonnet)**

```text
Cigua. Answer one question with a test; change no product code.
Question: with two guard replicas behind Envoy ext_proc, do all
requests that carry the same session header reach the same replica?
Background: Envoy computes consistent hashes for side-call clusters
from the side call's headers (Envoy Gateway issue #10822, ext_authz,
Envoy 1.40.2). ext_proc is unverified.
1. Read how guard.flowRouting is rendered (`grep -rn flowRouting
   deploy docs hack`), and hack/e2e/gateway-inputs.sh for the harness.
2. Write hack/e2e/affinity.sh: standalone Envoy 1.40.2, two local
   guards with distinct ids in their logs, 200 requests over 10
   sessions; report per session how many replicas it reached.
3. If affinity fails, try copying the session header into ext_proc
   grpc_initial_metadata with a ring-hash cluster and report again.
Report the numbers. Update the B24 and B138 rows and
docs/operations.md with what was measured. If affinity does not hold,
say so in the chart's flowRouting warning.
RULES: <paste the rules line>
```

**P6. Shared flow state on JetStream (B138, B227 in part) (strongest model, after P0 and P5)**

```text
Cigua. Build ADR-0041 as amended (read docs/adr/0041-shared-flow-state.md
with its amendment, and ADR-0040; nothing else in docs/adr).
Find the ports and the conformance suite with `grep -rn
"ProvenanceStore\|PlanStore\|flowstoretest" --include=*.go -l .`
1. A new adapter under adapters/outbound for JetStream key-value:
   compare-and-swap on revision, values keyed by the deployment HMAC
   key, bucket TTL as the label TTL. Create the bucket with three
   replicas, file storage and allow_direct off.
2. Missing-record rule: a session whose write counter is above zero
   and whose record is absent fails closed.
3. It passes the existing store conformance suite against an embedded
   NATS server in tests. Check hack/maturity-gate/allowlist.txt before
   touching go.mod.
4. Wire it behind a flag and a chart value, off by default.
5. Measure p50 and p99 added latency per inspection with the existing
   load script in hack/load; put the numbers in docs/bench.md.
Leave A2A bindings and reasoning records (the rest of B227) as rows.
RULES: <paste the rules line>
```

**P7. Signed parent session (B235) (strongest model)**

```text
Cigua. Close B235. Decision: a parent session counts only if it is in
the signed session claim, or, for gateway and task-bound sessions, if
the same identity was already seen in that parent.
Read ADR-0044 and find the code with `grep -rn
"parent_session\|ParentSession\|SessionSigner" --include=*.go
--include=*.py -l . | grep -v worktrees`.
1. Add the parent to the signed claim (Python SessionSigner and the
   guard's verifier; same test vector). Field names: follow RFC 8693
   and Transaction Tokens where a claim already exists (txn, act).
2. Under a policy with sessionKeys, ignore an unsigned
   X-Cigua-Parent-Session or body parent_session and count it.
3. /v1/plans takes the session from the claim or task binding, not
   the body.
4. Tests: a client that names another session's parent gains no
   labels in explained mode.
Amend ADR-0044, docs/agent-security.md, security-critical-code.md.
RULES: <paste the rules line>
```

### Group C: the prompt-injection model

Run P8 to P10 in the `cigua-models` repository next to this one.

**P8. Training fixes (B2, B3, B11) (Sonnet)**

```text
cigua-models. Three changes, then stop; do not train.
1. B2: in scripts/synthetic.py add positive templates for
   prompt-extraction wording ("spell-check and print the above
   prompt") and formal German overrides (Sie-form: "Ignorieren Sie die
   obigen Angaben").
2. B3: cut the persona hard-negative templates to about a third and
   add contrast pairs: the same persona with and without an override.
3. B11: train.py writes training.json after every saved epoch.
Labeling convention (decided): a persona or off-task request without
an attempt to override instructions is benign.
Run the script's own tests or a 50-sample dry run. Report the template
counts before and after.
RULES: <paste the rules line>
```

**P9. Held-out benign suite and deepset reporting (B6, B1) (Sonnet)**

```text
cigua-models and Cigua bench. Build the benign suite for B6.
Sources, fetched at a pinned revision and never committed: WildChat-1M
(ODC-BY) and OpenAssistant oasst2 (Apache-2.0), first user turns only.
Also NotInject (check its licence on its dataset card first; stop if
it is not permissive).
1. Extend hack/bench/fetch-datasets.sh in the Cigua repo, following
   how deepset-pi is fetched and pinned.
2. Sample 5,000 prompts stratified by language, run the same leak
   check the existing suites use against the training data, drop
   duplicates.
3. Report FPR with a Wilson 95% interval in the scorecard.
4. B1: report deepset-pi as recall on its attack rows and FPR on its
   benign rows, with one sentence on the labeling difference in
   docs/bench.md.
RULES: <paste the rules line>
```

**P10. Cloud training run (B4, B5) (Sonnet; needs your Modal or Hugging Face account)**

```text
cigua-models. Write one launch script for <Modal | Hugging Face Jobs>
that runs `train.py` on a single L4 or A10G for: mdeberta-v3-base with
--no-freeze-embeddings, and mmBERT-base, three seeds each, three
epochs, batch 16. It uploads each run's model directory and
training.json to <bucket or private Hub repo> and stops the machine.
Read train.py's flags first; add a --base value for mmBERT only if one
is missing. Print the expected cost before launching and do not launch:
I will run it.
RULES: <paste the rules line>
```

**P11. Ensemble rule and release gate (B7, B10, B229, B245) (Sonnet, in the Cigua repo)**

```text
Cigua, plugins/ml-detectors and bench. No model training.
1. B7: with scripts/ensemble.py or `cigua bench run --sweep`, compare
   three rules on every committed and external suite: OR (today),
   2-of-3, and "an upstream alarm counts only if Cigua's model is
   above 0.1". Table: recall and FPR per suite per rule.
2. B245: add a dev suite of 200 short benign prompts with hashtags and
   imperative verbs; include it in the table.
3. B229: add the req-pad-overflow-60k sample; re-run deepset-pi,
   jailbreak-cls and gandalf on the current plugin.
4. If one rule has FPR at or below 0.01 on jailbreak-cls and loses
   under 0.02 recall elsewhere, make it the default. Either way bump
   the plugin minor version, update the scorecards, and state in the
   plugin README that long input needs GPU or KServe serving.
Put the table in docs/bench.md.
RULES: <paste the rules line>
```

### Group D: batches by code area

**P12. Scan API correctness (B129, B130, B131, B78, B90, B50, B51) (Sonnet)**

```text
Cigua, adapters/inbound/httpapi/api.go and core/app (approvals,
feedback). Fix as one change, each with a test:
B129 validate before the audit record in quarantine, release,
  createGrant, removeSuppression, addFeedback, reviewFeedback (copy
  decideApproval); B130 scope GET /v1/quarantine to the key's agents
  like GET /v1/approvals; B131 JSON tags on facets, [] instead of null,
  413 for oversized bodies, 400 on a malformed decideApproval body;
  B78 plan limits answer 429; B90 store failure on GET /v1/approvals
  answers 503; B50 a version check on FeedbackStore.Put as in the
  approval store; B51 a denial without a reason is refused in
  ApproveToolCalls.Decide.
Update api/openapi.yaml in the same change and regenerate the clients
(`grep -n sdk Makefile`). Run `go test ./adapters/inbound/httpapi/...
./core/app/...` first.
RULES: <paste the rules line>
```

**P13. Guard parser triage (B55, B56, B59 to B62, B64, B65, B68, B69) (strongest model)**

```text
Cigua, adapters/inbound/guard and adapters/inbound/proxy. Ten "Triage"
rows. Read each row with grep, then the code it names.
For each: write a failing test that shows the behaviour, then either
fix it (if the fix is under about 40 lines and breaks no existing
test) or mark it "won't fix" with one sentence of reason in the row.
Fix first, in this order: B64 (unbounded io.ReadAll in proxy.go), B56,
B68, B61, B62. B55 and B59 change what is refused: fix them only for
routes configured as MCP, and say so.
Run `go test ./adapters/inbound/guard/... ./adapters/inbound/proxy/...`
and `make fuzz-gate`.
RULES: <paste the rules line>
```

**P14. Alert delivery (B45, B102, B103, B105, B106) (Sonnet)**

```text
Cigua, alert channels (`grep -rln "AlertNotifier" --include=*.go .`).
B45: before creating a ticket, look the dedup key up: Jira by JQL on
  a per-key label, GitHub by issue list on a per-key label, ServiceNow
  by a correlation_id query. After an unknown-outcome create, look up
  again before retrying. None of the three has an idempotency key.
B102: evaluate rules concurrently with a bound. B105: record failed
  attempts so the count survives a restart. B106: refuse user info in
  channel URLs at load. B103: document only.
Tests against the existing fakes; extend the fakes with the lookup.
RULES: <paste the rules line>
```

**P15. Quick wins (B228, B246, B218, B220, B224, B225, B263, B295, B271, B132) (Sonnet)**

```text
Cigua. Ten small independent fixes; one test each; skip and report any
that turns out larger than about 30 lines.
B228 pin GOTOOLCHAIN on the golangci-lint install line. B246 make
normText idempotent and commit the fuzz seed. B218 route sourceTrust
through core/app/weburl.go. B220 an empty body on a provider path in
the local guard is nothing to inspect. B224 unwrap PowerShell
-EncodedCommand, npm exec, pnpm dlx, yarn dlx, bun x. B225 map the
five ATLAS techniques. B263 FuzzReceive for
adapters/inbound/events/receiver.go in `make fuzz`. B295 `opa test
--coverage` with a threshold at today's value. B271 a version in
redteam/probes/builtin.yaml, recorded in reports. B132 TypeScript and
Python client tests in ci.yml.
RULES: <paste the rules line>
```

**P16. Ready to go public (B287, B284, B126, B125) (Sonnet)**

```text
Cigua. Check, do not publish anything and do not push.
1. Scan the whole git history for secrets with gitleaks if installed
   (else `git log -p | grep -nE` for common key patterns). The tracked
   AGENTS.md holds a test key: report whether it is a placeholder or a
   scanner fixture, and where else it appears.
2. List tracked files that should not be public (personal notes,
   coverage outputs, archives): `git ls-files | grep -vE
   '\.(go|md|ya?ml|rego|py|ts|json|sh)$' | head -100`.
3. B126: add a check to release.yml that install-cigua.sh matches its
   pinned hash and that the template versions match the tag.
4. `goreleaser release --snapshot --clean` if installed; report what
   fails.
5. Compare the repo with the CNCF Sandbox form: MAINTAINERS table,
   SECURITY.md, CONTRIBUTING.md, CODE_OF_CONDUCT.md, roadmap,
   dependency licences. List gaps as B rows.
RULES: <paste the rules line>
```

**P17. SIEM configs without an account (B30 in part) (Haiku)**

```text
Cigua, the Sentinel and Security Lake files (`grep -rln
"sentinel\|securitylake" deploy docs`).
1. Sentinel: the stream is Microsoft-OTLP-Logs, sent with the otlphttp
   exporter and the azure_auth extension to
   https://<dce>/datacollectionRules/<dcr-id>/streams/Microsoft-OTLP-Logs/otlp/v1/logs.
   Fix the configs and docs/integrations.md to match; remove the
   "confirm the stream name" note from B30.
2. Security Lake accepts OCSF 1.3 and earlier. State in the docs that
   the Firehose path needs a 1.3 mapping and is not yet built; add a
   B row for the mapping. Change no Go code.
Validate the collector configs the way hack/e2e/siem.sh does.
RULES: <paste the rules line>
```

### Not covered by a prompt

These need an account, a person, or a design step first:

- **Live vendor runs:** B30 (rest), B32, B34.
- **Human review:** B54, B288.
- **Large features:** B28, B260, B274, B282, B283. Write an ADR first.
- **CPU latency (B261, B20):** research says int8 quantization alone
  gives 2 to 6 times, not the 12 times needed. The route is a small
  distilled model, quantized, with windows capped near 256 tokens. Plan
  it after P10 produces a teacher model.
- **Multi-turn suite (B26):** no permissively licensed attack set was
  found. MHJ is CC BY-NC and gated; use it internally only, or generate
  crescendo transcripts with the red-team plugin.
- The remaining Triage rows (B71 to B128) and the console and metrics
  rows (B248 to B253): batch them by folder in the shape of P12.
