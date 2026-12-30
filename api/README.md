# api

The field reference of every CRD is generated from the CRDs `make crds`
writes from these types: [custom resources](../docs/reference/crds.md)
(`make reference`). The Go doc comments become its descriptions.

- `openapi.yaml`: the OpenAPI 3.1 description of the Scan API
  (`adapters/inbound/httpapi`): every route, its request and reply, the key
  kinds it admits (`application`, `approver`, `query`) and its status codes.
  The Go, TypeScript and Python clients are generated from it (`make sdk`,
  [`hack/sdkgen`](../hack/sdkgen/README.md)). `TestOpenAPIMatchesRoutes` fails
  when it and the registered routes differ; `make sdk-check` (in `make ci`)
  fails when a generated client is stale. Its "Sessions" section says where
  the guard takes a request's session id from (ADR-0044).
- `v1alpha1/`: the CRD types, below.

CRD types for `cigua.dev/v1beta1` (kubebuilder markers): `CiguaPlugin`, `SecurityProfile`, `ScanPolicy`, `GatewayPolicy`, `AgentPolicy`, `RedTeamCampaign`, `AIAsset`, `SkillTrust`, `AgentQuarantine` (kill switch), `ResponsePlaybook` (Phase 18.6: quarantine and ticket on a detection, dry run until `enforce`, bounded and rate limited; `playbook_types.go`). A `CiguaPlugin` Detector may run in shadow mode (`shadow`, `replaces`; ADR-0035) and declares its size budget with `maxInputBytes` (a timeout on larger content never degrades it, B181).
- `agent_types.go`: Phase 17 types: tool classes (with `writesTo`, the
  arguments a tool writes to, ADR-0016 amendment 5, and `programArguments`, the
  arguments that hold a program it runs, ADR-0089), information-flow control
  (`flow.mode`, `flow.match: taint|explained`, `flow.trustedValues`,
  `flow.egressDestinations` with plain host entries and entries scoped to a
  path and query, amendment 4;
  argument constraints take `explain: exempt` for prose and `explain: required` for an argument taint mode must see explained), task grants, containment, `AgentQuarantine`, and the `GatewayPolicy`
  `mcpAuth` (with `requireAtJwt`, the opt-in RFC 9068 token type check) and
  `credentialAudience` fields. A grant's `maxCalls` counts the agent's calls
  across its sessions, or in the grant's `session` when set; `AgentGrant`
  and `GrantUsage` count the same way (ADR-0044).
- `types.go`: `AgentPolicy.spec.sessionSource` (`verified`, the default, or
  `client`) and `spec.sessionKeys` (at most 8 key ids, each a Secret data
  key name) say which session ids the guard accepts for the agent
  (ADR-0044). `spec.a2aBinding` (`identity`, the default, or `session`)
  says whether the agent's A2A contexts and tasks belong to its identity
  or to its verified session (ADR-0048 amendment 2, B236).
  `spec.a2a.delegates` (at most 256 SPIFFE ids or patterns within one
  trust domain; `convert.go` refuses `*`, `spiffe://*` and trust-domain
  globs as the CRD's pattern does) lists the identities that may use those
  contexts and tasks as delegates, one hop (ADR-0048 amendment 3, B227).
  `spec.a2a.delegateTTL` (1m to 720h from the id's first use) and
  `spec.a2a.requireActorClaim` limit them (amendment 5).

- `convert.go`: SecurityProfile/AgentPolicy to domain types (defaults from `domain.DefaultProfile`). `spec.detectors.source` is `any` (default) or `admitted`, which refuses detectors Cigua does not admit (ADR-0079). `SecurityProfile.WithThresholds` returns a copy with new thresholds per id, the rules it changed, and their flow-style lines (`cigua bench calibrate`, B279). A detection rule's `detector` must be `auto`, and not with `minDetectors` above 1, as the CRD's enum and CEL rule refuse them (B260). A `failureModes` key that is not `PROMPT`, `RESPONSE`, `TOOL_CALL` or `TOOL_RESULT` (upper case), or a value other than `open` or `closed`, is refused, as the CRD's CEL rules refuse it (B426). `agents` and `allowedPeers` must be SPIFFE ids or end-glob patterns (`domain.ValidateSPIFFEPattern`), and `agents` must not be empty (B192). `sessionSource`, `sessionKeys` and `a2aBinding` are checked as the CRD checks them. A scoped `flow.egressDestinations` entry that could be read two ways (a scheme, a port, a `%` escape, a dot segment, a repeated query key) is refused as `flow.egressDestinations[i]` (B206).
- `load.go`: read the same YAML locally (CLI/CI) that the operator reads in-cluster. `LoadDir` collects `Bundle.Warnings`: deprecated fields the files set (`AgentPolicy.Warnings`; today `spec.profile`, B307), which the guard logs, the CLI prints and the operator turns into `DeprecatedField` events. They never stop a load.
- `meta.go`: `ManagedByLabelKey` and `ManagedByValue`, the label on the resources the operator writes (AIAssets, rendered ConfigMaps); the operator and the AIAsset store (`adapters/outbound/inventory`) share it (B214).
- `tenancy.go`: the policy namespaces (ADR-0047): `PolicyNamespaces` parses `-policy-namespaces`, and `ListInNamespaces` lists a kind in each of them. The operator, the console and the inventory share it (B217).
- Bounds (B195): every field people write has a `maxLength`, `maxItems` or `maxProperties` marker. AIAsset and the guard state kinds are left unbounded, because Cigua writes them. `agents`, `allowedPeers` and `AgentQuarantine.spec.agent` carry SPIFFE patterns, and `agents` needs at least one item. CEL rules make a ScanPolicy enforce something and name a signer, keep session `minTurns` at or below `window`, and keep a RedTeamCampaign's `refusalStatuses` to the 4xx statuses the CLI's `--refusal-status` accepts (`maxProbeErrors` is 0 to 10000; B41), and allow `baselineLibrary` only with `baseline` (B324). `crd_bounds_test.go` checks this against the generated CRDs and every example in the repo.
- `crd_cel_test.go`: every CEL rule of the CRDs, run with the API server's own schema and CEL validators (`k8s.io/apiextensions-apiserver`; `k8s.io/apiserver` and `cel-go` come with it and are in tests only). A new rule needs a case in `celCases`: one accepted and one refused object. A rule reads an optional field through `has()`, or a client that leaves it out gets `no such key` instead of the rule's message.
- `zz_generated.deepcopy.go` and `deploy/helm/cigua/crds/` are generated by `make crds` (controller-gen, then `hack/crdversions`).

Versions (ADR-0038): Cigua writes and stores `v1beta1`. `v1alpha1` has the
same schema and is still served (deprecated) and accepted by the loaders
(`Accepted`). Only `v1beta1` is registered in the scheme, because
controller-runtime refuses a type under two versions. The package keeps the
name `v1alpha1` until the rename (B35). `v1` is planned with the same schema
and strategy None, after B35 ([ADR-0066](../docs/adr/0066-v1-crds.md)).
