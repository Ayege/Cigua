# ADR-0080: Asset labels, groups, classification, scoped compliance and the asset query language

- Status: Proposed
- Date: 2026-12-22

## Context

Cigua finds models, endpoints, datasets, agents, MCP servers, skills,
`AGENTS.md` files, prompts and AI packages (`domain.Asset`). It can say
little about who an asset belongs to or what it is for. People want to tag
assets with team, app or environment, group them, have Cigua classify them
from evidence, and use these labels to choose which controls and which
compliance frameworks apply.

**What exists.**

- **Assets.** An asset has an id, kind, name, location, digest, source and a
  map of discovered `Properties` (`core/domain/asset.go`). Assets have no
  labels.
- **AIAsset resources.** In a cluster the operator writes one `AIAsset` per
  asset (`adapters/outbound/inventory/aiassets.go`). It gives each one two
  labels, `app.kubernetes.io/managed-by=cigua` and `cigua.dev/asset-kind`.
  Until B693 each inventory run erased every other label on the resource.
  Now it keeps them, and phase 1 needs that.
- **Discovery labels.** Discovery reads three `cigua.dev/` labels
  (`cigua.dev/asset-kind`, `cigua.dev/agent` and `cigua.dev/mcp-server`) and
  a few annotations on workloads to classify them and to fill properties
  (`adapters/outbound/inventory/k8s.go`). One annotation is `cigua.dev/auth`,
  which the workload's owner sets and which CG-POS-001 reads.
- **The register.** `spec.register` on an AIAsset is the reviewed governance
  record: owner, purpose, risk tier, data categories, approval and controls.
  It is flattened into properties for posture (CG-POS-017,
  `api/v1alpha1/register.go`). On the CLI it comes from AIAsset manifests
  passed with `cigua compliance --register`.
- **Compliance.** The built-in frameworks and controls come from
  `catalog/controls.yaml`, which `catalog.ParseControls` validates.
  `cigua compliance report --framework ID` gathers evidence for the whole
  deployment and writes OSCAL 1.1.3 assessment results, signed if asked
  ([ADR-0021](0021-oscal-compliance-evidence.md)). The scope is the list of
  register names. Users cannot write their own framework or apply one to a
  subset of assets.
- **One query grammar.** Findings and decisions share one grammar
  ([ADR-0028](0028-findings-store-and-query.md), [query.md](../query.md)).
  The CLI, the Scan API, the console, saved views and alert rules
  ([ADR-0030](0030-alerting-and-suppression.md)) all accept it. It has a
  field registry, postings indexes and cost bounds (T153).
- **One policy language.** Posture, admission, runtime and tool-call
  decisions are Rego. Policy directories are signed
  ([ADR-0045](0045-signed-policy-bundles.md)).
- **One YAML loader.** `v1alpha1.LoadDir` reads the same documents on the CLI
  (`--config DIR`) that the cluster applies as CRDs. In the cluster only the
  policy namespaces count ([ADR-0047](0047-policy-namespaces.md)).

**Constraints.**

- **Clean architecture:** a selector type lives in `core/domain` with no
  Kubernetes import.
- **DRY:** one loader, one query grammar, one policy language, one matcher.
- **Shift-left:** the same files work on the laptop, in CI and in the
  cluster.
- **Maturity gate:** the core takes no new dependency without an allowlist
  line.
- **Security:** a label must never widen access or skip a control.

**Peers** (public documentation, read 2026-12-22).

- **Wiz:**
  - Inventories AI services and SDKs in an AI-BOM
    ([AI-SPM](https://www.wiz.io/solutions/ai-spm)).
  - Groups cloud accounts into Projects that also bound access, and groups
    resources by tag in a Service Catalog
    ([service catalog](https://www.wiz.io/blog/cost-attribution-with-the-wiz-service-catalog)).
  - Lets users create a framework from scratch or from a built-in one
    ([compliance](https://www.wiz.io/solutions/compliance)).
  - Customises rules with Rego ([CSPM](https://www.wiz.io/solutions/cspm)).
- **Microsoft Defender for Cloud:**
  - Lists an AI bill of materials in Defender CSPM
    ([AI-SPM](https://learn.microsoft.com/en-us/azure/defender-for-cloud/ai-security-posture)).
  - Assigns owners by resource tag
    ([governance rules](https://learn.microsoft.com/en-us/azure/defender-for-cloud/governance-rules)).
  - Its cloud scopes are explicit lists with no dynamic inclusion rules yet
    ([cloud scopes](https://learn.microsoft.com/en-us/azure/defender-for-cloud/cloud-scopes-unified-rbac)).
- **Palo Alto Networks:**
  - Prisma AIRS inventories models, endpoints, datasets and agents
    ([AI inventory](https://docs.paloaltonetworks.com/prisma-airs/ai-inventory/agent-discovery/ai-agent-discovery-with-cortex-cloud)).
  - Prisma Cloud scopes access by resource lists of tags
    ([resource lists](https://docs.prismacloud.io/content-collections/administration/add-a-resource-list-on-prisma-cloud)).
  - Its successor Cortex Cloud has dynamic asset groups, defined by a
    membership predicate
    ([asset groups](https://cortex-docs.paloaltonetworks.com/cortex-cloud-api/cortex-platform/asset-groups)).
    Its assessment profiles bind a custom standard to asset groups
    ([assessment profiles](https://cortex-docs.paloaltonetworks.com/cortex-cloud-runtime-security/compliance/monitor-and-track-compliance-adherence/use-an-assessment-profile-to-run-compliance-checks-on-your-assets/configuring-assessments-for-custom-compliance-standards-based-on-custom-cloud-security-rules)).
    That is the closest published shape to this ADR.
  - Protect AI, which Palo Alto Networks acquired in 2025
    ([press release](https://www.paloaltonetworks.com/company/press/2025/palo-alto-networks-completes-acquisition-of-protect-ai)),
    now ships as Prisma AIRS AI Model Security. It applies rules per
    security group
    ([rules](https://docs.paloaltonetworks.com/ai-runtime-security/ai-model-security/model-security-to-secure-your-ai-models/understanding-ai-model-security-rules)).

**Query languages and custom frameworks at the peers.**

- **Wiz** queries its security graph in its own query language, written as
  JSON ([graph query](https://wiz.io/blog/askai-text-to-security-graph-query)).
- **Defender** writes custom recommendations in KQL and assigns them to
  custom standards
  ([custom recommendations](https://learn.microsoft.com/en-us/azure/defender-for-cloud/create-custom-recommendations)).
  Its Cloud Security Explorer is a graph query builder
  ([attack paths](https://learn.microsoft.com/en-us/azure/defender-for-cloud/concept-attack-path)).
- **Prisma Cloud** builds custom compliance standards from requirements,
  sections and policies
  ([custom standards](https://docs.prismacloud.io/content-collections/compliance/custom-compliance-standard)).
  Its policies are written in RQL
  ([policies](https://docs.prismacloud.io/content-collections/governance/create-a-policy)).
  Cortex Cloud is moving its built-in rules from RQL to XQL
  ([release notes](https://cortex-docs.paloaltonetworks.com/cloud-posture-management-rn/cortex-cloud-posture-management-release-information/features-introduced-in-2026-cloud/november-2026/feature-enhancements)).

These languages are proprietary. This ADR takes the shape the peers share:
labels, groups defined by a predicate, and frameworks bound to groups. It
does not copy their syntax, and it uses open formats: Kubernetes labels and
selectors, OSCAL and Rego. None of this is new, and nothing here claims to
be first.

## Decision

The rule that holds over every section: **labels select; they never grant.**
A label or a group can add a control to an asset, raise a severity or put an
asset in a framework's scope. It cannot widen an agent's access, choose a
more lenient runtime profile, or take a finding out of a gate. The one
exception is a protected label used under the rules of section 5.

### 1. Labels and tags

1. **The Kubernetes model, unchanged.**
   - **Syntax.** A label is a key and a value with Kubernetes syntax and
     limits. The key is an optional DNS-subdomain prefix of at most 253
     characters and a name of at most 63. The value is at most 63
     characters of `[A-Za-z0-9_.-]`, starting and ending alphanumeric.
   - **"Tag" is not a second concept.** A tag is a label whose value is
     `"true"`.
   - **Matching.** Selectors are `metav1.LabelSelector` in YAML
     (`matchLabels`, `matchExpressions` with `In`, `NotIn`, `Exists`,
     `DoesNotExist`) and the string form `kubectl -l` takes on the command
     line. Both mean what they mean in Kubernetes, so `kubectl get aiassets
     -l team=payments` and `cigua inventory --selector team=payments` list
     the same assets.
2. **One domain type.**
   - **In core.** `domain.Asset` gains `Labels` (key to value) and a
     provenance per key: `discovery`, `user` or `rule`, with the object or
     rule that set it. `domain.Selector` holds requirements (key, operator,
     values), and one matcher in `core/app` evaluates them.
   - **Conversions.** `api/v1alpha1` converts a `metav1.LabelSelector` into
     a `domain.Selector`. The CLI adapter parses the string form with
     `k8s.io/apimachinery/pkg/labels`, which Cigua already links, and
     converts it the same way. Core imports neither.
3. **Reserved prefixes, written only by Cigua.**
   - `cigua.dev/` holds facts Cigua derives: kind, source, namespace.
   - `class.cigua.dev/` holds the output of classification rules (section
     3).
   - `register.cigua.dev/` holds read-only copies of register fields that
     fit a label value: `registered`, `risk-tier`, and one
     `data-<category>=true` per data category.
   - **Ignored when set by someone else.** Cigua ignores a value under these
     prefixes that it did not compute, wherever it comes from, and reports
     it. One exemption: the workload input labels that discovery reads to
     classify a workload (`cigua.dev/asset-kind`, `cigua.dev/agent` and
     `cigua.dev/mcp-server`, `k8s.go` `classify`) are set by the workload's
     owner and are taken as input, not ignored. Cigua writes its own
     computed `cigua.dev/` labels on the AIAsset, not on the workload. From phase 2 the operator also removes such values from the
     AIAssets it writes. Every other label on an AIAsset stays (B693).
4. **Where labels come from.**
   - **Discovery** (`discovery`):
     - From a workload's labels, only the keys on an allowlist. The
       default allowlist is the Kubernetes recommended labels
       `app.kubernetes.io/name`, `instance`, `part-of` and `component`,
       plus the keys the operator's `-label-keys` flag or the Helm value
       `inventory.labelKeys` adds.
     - Labels of the workload's Namespace, on the same allowlist.
     - Cloud resource tags read from Cloud Custodian output, off by default.
       A tag that is not a valid label is dropped and counted, never
       rewritten into another key.
   - **People** (`user`):
     - In a cluster, with `kubectl label aiasset`.
     - On the CLI and in Git, with an `AssetLabels` document. It is a list
       of rules, each with a match and the labels to set. A match can use
       kind, a location glob (`services/payments/**` for files,
       `payments/deployment/*` for cluster objects) and discovered labels.
       Setting labels by path is one such rule; there is no separate
       inference. `v1alpha1.LoadDir` reads the document from `--config
       DIR`, as it reads a `SecurityProfile`, and the cluster takes the
       same YAML as a CRD in the policy namespaces.
   - **Rules** (`rule`): the classification rules of section 3.
5. **Why not the register.** The register is a reviewed record per AI
   system, with an approval. An AIAsset's name is generated, so a manifest
   cannot be written per asset in advance. Labels are set in bulk, by rules,
   and are used for selection. The register stays where it is and is not
   copied into labels; section 3.4 says how the two meet.
6. **Order and bounds.**
   - **One pass, in this order:** discovery labels, `AssetLabels` rules
     (which match on discovered facts only, so no rule can trigger
     another), classification rules, group membership, then bindings. The
     pass has no fixpoint and no cycles, and it runs once per inventory
     snapshot.
   - **Limits:** at most 64 labels per asset. Documents that break the
     limits or the syntax are refused at load with the file and line. They
     are never applied in part.

### 2. Asset groups

1. **Options weighed.**
   - **A plain selector in every consumer.** It needs no new kind. A
     selector copied into a profile, an alert and a binding drifts apart,
     and a report or a metric has no name to show.
   - **A field in an existing CRD**, such as a `groups:` list in
     `SecurityProfile`. It ties grouping to one consumer and does not serve
     the AI-BOM, the console or compliance.
   - **A named `AssetGroup`.** It is one definition with a name and an
     owner, which reports, the AI-BOM, the console and metrics can show.
2. **Decision: a named `AssetGroup`, with inline selectors also accepted.**
   - **The document:** `spec.description`, `spec.owner` (free text, for
     roll-up) and `spec.selector` (`metav1.LabelSelector`).
   - **One loader for both forms.** It is a file read by `LoadDir` and a CRD
     in the policy namespaces.
   - **References.** A consumer names groups (`groups: [payments-prod]`) or
     carries an inline `selector`. Both go through the same matcher.
   - **Membership is computed, not stored.** It is evaluated once per
     inventory snapshot and cached with it.
   - **No nesting.** A group cannot select by another group's membership,
     so there are no cycles.
3. **What groups are for.**
   - **Views:** console filters, saved views and the `group:` query field
     (section 8).
   - **Ownership roll-up:** per-group counts of assets, open findings,
     unregistered systems and compliance gaps, with the group's owner.
   - **The AI-BOM per group:** `cigua bom --group NAME` lists the members
     and what they depend on.
   - **Posture:** a profile can raise a posture rule's severity for a group.
     Severity only rises, as a profile's per-detection `severity` does
     today.
   - **Alerts:** an alert rule's query can name `group:`.
   - **Compliance scope:** section 7.
   - **Suppressions and exceptions:** allowed only on protected keys (section
     5).
   - **Runtime, later:** a gateway route can add a stricter profile for a
     group, and the most strict action wins. A group never chooses a more
     lenient profile. The guard's request path does no label lookups in
     these phases.

### 3. Classification by labels

1. **Rules set labels from evidence.** Examples:
   - `class.cigua.dev/data-personal=true` when DLP detections fire on
     traffic through an endpoint;
   - `class.cigua.dev/internet-facing=true` from routes, Ingresses and the
     `exposure` property;
   - `class.cigua.dev/executes-code=true` from the `executes_code` property;
   - `class.cigua.dev/risk-hint=high` from kind and properties, for example
     an agent with write or egress tools that executes code.
2. **Rego, not Go.**
   - **The package:** `cigua.classify`, in the signed bundle. Its input is
     the assets with their properties and a summary of findings per asset.
     Its output is `labels contains {asset_id, key, value, reason}`. Keys
     outside `class.cigua.dev/` are refused.
   - **Why Rego:** users can add a rule without a rebuild (posture has the
     same need, B410), rules are tested with `opa test`, and posture
     already runs this way.
   - **What Go would give, and why it loses:** Go would be faster and
     typed, but adding a rule would mean a release. The cost must be
     bounded by an input cap and a deadline of its own. Posture has
     neither today: `EvaluatePosture` passes its caller's context to the
     OPA adapter, which sets no timeout, and the operator's posture run
     sets none either. So phase 3 adds both, for classification and for
     posture.
3. **When a person and a rule disagree.**
   - **Ordered keys** are data categories (a set), the risk tier
     (`prohibited` > `high` > `limited` > `minimal`) and internet-facing
     (`true` > `false`). For these the stricter value drives selection: the
     union for sets and the maximum for tiers. The person's lower value is
     kept, shown beside the rule's, and reported as a posture finding (a
     new id) that names the rule and its reason.
   - **Other keys:** the person's value wins over a rule's, and a rule's
     wins over discovery.
   - **Never silent.** Every override is visible in the asset's label
     provenance.
4. **The register stays the governance record.**
   - **Exposed, not copied.** Register fields show up only as derived,
     read-only `register.cigua.dev/` labels, computed when read.
   - **Rules never write the register.** When the evidence says more than
     the register (personal data seen, `dataCategories` without `personal`),
     posture reports it. This extends CG-POS-017, or is a new id, and a
     person updates the register.
   - **One question, one source.** Labels feed the register only as
     findings to review. So "what tier is this system in" has one answer,
     the reviewed one, and "what does the evidence suggest" has another,
     labelled as such.

### 4. Where labels show up

- **CLI.**
  - `cigua inventory --selector` takes the `kubectl -l` string form, and
    `--group NAME` names a group.
  - The table gains a labels column; JSON output carries labels with their
    provenance.
- **Console.**
  - The inventory page gains a labels column, `?selector=` and `?group=`
    filters, and facets on label keys.
  - The asset page shows each label with its provenance.
- **SARIF.** A result's `properties` gains `cigua.labels` and `cigua.groups`
  for the asset it is about.
- **AI-BOM.** A CycloneDX component gains `cigua:label:<key>` properties and
  one `cigua:group` property per group, next to the `cigua:<property>` ones
  it has today.
- **What leaves the system.** SARIF, the AI-BOM and alerts carry only the
  label keys on an export allowlist: by default the reserved prefixes and
  `app.kubernetes.io/*`. Labels can name customers or people, and these
  files leave the system.
- **Posture and compliance.**
  - A PolicyReport result names the asset's groups in its `properties`.
  - Compliance reports are written per binding (section 7).
- **Findings store.**
  - A finding records the groups its asset belonged to when it was stored,
    as the indexed field `group:`. Alerts, saved views and protected
    suppressions can then scope by group, and the record shows the
    membership of its time.
  - Label values are not stamped on findings, because they are unbounded.
- **Metrics.**
  - No label value ever becomes a Prometheus label.
  - Group names may, opt-in, capped at 32 groups; the rest count as
    `other`.

### 5. Security

1. **Two directions.**
   - Each consumer of a selector is **tightening** or **loosening**.
     Tightening consumers are a stricter profile, a higher severity, a
     framework binding and an alert. Loosening consumers are a suppression,
     an exception and a `not-applicable` scope.
   - The selector's match is exact Kubernetes matching, so views and search
     agree with `kubectl`.
   - What a consumer does with a requirement it cannot trust depends on its
     direction:
     - **in a tightening consumer**, a requirement on a key that is missing
       on the asset, or that is not protected, counts as met;
     - **in a loosening consumer**, the same requirement counts as not met.
   - So only protected labels can take an asset out of a stricter rule or
     put it under a looser one. A forged or missing label fails closed both
     ways.
   - **Warnings at load.** The loader warns when a tightening consumer
     selects on unprotected keys, since it then matches more assets. It
     refuses a loosening consumer that selects on unprotected keys.
2. **Protected keys and their writers.**
   - **The list.** A key is protected when the configuration lists it
     (`protectedLabelKeys`) and its value comes from a source trusted for
     protected keys.
   - **In a cluster** the trusted sources are:
     - the labels of the workload's Namespace, which only cluster-scoped
       rights can change, as Pod Security Admission relies on;
     - `AssetLabels` documents in the policy namespaces;
     - `kubectl label` on an AIAsset, only when the chart's
       `ValidatingAdmissionPolicy` is installed. It lets only the listed
       groups change protected keys on AIAssets. Kubernetes 1.30 and later
       evaluate it in the API server (the chart's `kubeVersion` is already
       `>=1.30.0-0`), so Cigua links no CEL library.
   - **On the CLI and in CI** the trusted source is the `AssetLabels`
     documents of the config directory, guarded by CODEOWNERS. Under `cigua
     ci --new-since`, the documents that decide a protected key are read as
     of the base commit, as gate files are
     ([ADR-0076](0076-ci-baseline-exceptions-new-only.md)). So a pull
     request cannot relabel its own assets out of a stricter scope.
   - **Never trusted for protected keys:** workload labels, cloud tags and
     rule output. Whoever edits a Deployment sets its labels. The
     `cigua.dev/auth` annotation is the same kind of self-declaration, and
     posture treats it as declared, not verified.
3. **RBAC.**
   - Kubernetes RBAC cannot restrict a label key, hence the admission
     policy above.
   - `AssetGroup`, `AssetLabels` and the binding kind of section 7 count
     only in the policy namespaces (ADR-0047). The generated RBAC gives the
     operator `get`, `list` and `watch` on them, and nothing more.
4. **Classification and custom controls run in the signed bundle**
   (ADR-0045). An unsigned bundle shows as a coverage gap, as today.
5. **Threat-model rows:** T300 to T305, in the planned table of
   [threat-model.md](../threat-model.md).

### 6. Custom compliance frameworks

1. **OSCAL as the open format.** A user writes a framework as a NIST OSCAL
   catalog, and tailors one as an OSCAL profile, in YAML or JSON. Cigua
   already writes OSCAL assessment results, so a framework comes in and a
   report goes out in the same standard.
2. **Built-in frameworks stay in `catalog/controls.yaml`.** It stays the
   single source. `cigua compliance catalog --framework ID` writes a
   framework as an OSCAL catalog, generated and never edited by hand, so a
   profile can import it.
3. **Mapping controls to Cigua's evidence.**
   - **OSCAL props in a Cigua namespace.** A control carries the mapping as
     OSCAL `props` with `ns="https://cigua.dev/ns/oscal"`:
     - `evidence` names an evidence kind (`detection`, `scorecard`,
       `redteam`, `aibom`, `register`, `posture`, `audit`, `policy`,
       `signing`);
     - `detection` names a catalog id;
     - `match` names a catalog tag, as `match` does in `controls.yaml`;
     - `tag` and `applies-to` (a risk tier) work as in `controls.yaml`;
     - `rule` names a Rego rule in `cigua.compliance` for a condition the
       evidence kinds cannot state.
   - **Checked at load.** The loader checks every kind, id and rule. An
     unknown one stops the load, as `ParseControls` does today.
   - **A control with no mapping is a gap.** The reason is "manual: no
     evidence Cigua collects", and it is never shown as evidence. The
     statuses stay evidence, gap and not-applicable (T121).
4. **Tailoring with a profile.**
   - **The subset Cigua resolves:** `imports` with `include-all`,
     `include-controls` or `exclude-controls` by `with-ids`;
     `modify/set-parameters`; and `modify/alters` that add or remove Cigua
     props.
   - **Anything else is refused** with an error that names it. Examples are
     `matching` patterns and a custom `merge`. A user can resolve such a
     profile with another tool and pass the resolved catalog.
     compliance-trestle resolves profiles, but it is Python and part of
     OSCAL Compass, a CNCF Sandbox project, so the core cannot use it.
   - **Excluded controls are reported.** The report lists every control a
     profile excluded, with the profile's digest. A tailoring is visible,
     not silent.
5. **The same files everywhere, versioned and signed.**
   - **Policy content, not a CRD.** Catalogs and profiles are files in the
     policy directory: `--policy-dir` on the CLI and the bundle ConfigMap in
     a cluster. The DSSE manifest of ADR-0045 signs them with the Rego. An
     OSCAL catalog can exceed what a CRD should hold, and a framework is
     policy content.
   - **What a report names:** each framework's OSCAL `uuid`, its
     `metadata.version` and the file's digest.
   - **Schemas.** The OSCAL catalog and profile schemas are vendored beside
     the assessment-results schema.
   - **The OSCAL pin.** Cigua pins OSCAL 1.1.3 (`contracts/VERSIONS`). NIST's
     latest is 1.2.3 (2026-08-07). The pin moves for every model in one
     contracts change, before phase 5.

### 7. Applying frameworks to assets

1. **A binding is data.**
   - **The document:** a `ComplianceScope` names a framework (a built-in id
     or a custom catalog), optionally a profile, and the groups or an
     inline selector it applies to.
   - **One document, every surface.** It is a file for `LoadDir` and a CRD
     in the policy namespaces. It drives `cigua compliance report`, the
     console's compliance page and the operator.
   - **Direction.** A binding is a tightening consumer (section 5).
2. **Evidence per asset.**
   - **Kinds that are already per asset:** register, posture, signing,
     AI-BOM, and red team by its target. They are filtered to the members.
   - **Kinds that cover the deployment:** detection, scorecard, policy and
     audit. They count for a member through what covers it: the route and
     `SecurityProfile` in front of an endpoint, or the `AgentPolicy` of an
     agent.
   - **Never counted silently.** Evidence that cannot be tied to a member is
     labelled "deployment-wide, not attributed to an asset" in the result.
   - **Risk tier per member.** `applies-to` reads each member's register
     tier.
3. **An asset that no binding matches** is listed under "outside every
   compliance scope" in every report, and posture reports it as a new
   finding. It is low by default, and a profile can raise it. It is never
   passed silently. Cigua ships no catch-all binding; a user who wants one
   writes a binding whose selector is `{}`.
4. **An asset that several bindings match** is assessed under each, and the
   results are not merged.
   - If one framework is bound twice with different profiles, a control
     that one profile excludes is still assessed under the other.
   - A tailoring cannot remove a control from an asset that another binding
     covers.
5. **A binding that matches no asset** is a gap ("the scope is empty"). It is
   not a report with zero gaps.
6. **Per-group reports.**
   - **Commands:** `cigua compliance report --scope NAME` writes one OSCAL
     assessment result per binding. `--group G --framework F` does the same
     without a binding document.
   - **What each result records:** the member assets as subjects of its
     observations, the selector, and a digest of the membership it resolved.
     The report then shows which assets were in scope at the time.
   - **Signing:** as today.

### 8. The query language

**What it must do.**

- **Scope:** which assets a group, binding or rule covers.
- **Search:** interactive questions in the CLI and the console.
- **Conditions:** what is true of an asset, or of a path between assets.
- **Correlation** (the design that follows this ADR:
  [ADR-0081](0081-correlation.md), Accepted, not built) needs two more things from the same languages:
  - **graph reachability**, for attack paths such as "internet-facing route
    → agent → MCP server that holds secrets";
  - **time windows over events.**
- **Every language must be** deterministic, bounded in cost, testable, and
  either pass the maturity gate or already be in Cigua. There is one
  language per concern and no second policy language.

**The options.**

| Option | Licence | Steward | Maturity | Fit |
|---|---|---|---|---|
| Kubernetes label selectors ([docs](https://kubernetes.io/docs/concepts/overview/working-with-objects/labels/)) | Apache-2.0 | Kubernetes (CNCF) | Graduated; core API | Matching only, and AND only. This is the form users, kubectl and GitOps tools already write. Already linked (`k8s.io/apimachinery`) |
| CEL, cel-go ([cel-go](https://github.com/cel-expr/cel-go), [governance](https://github.com/cel-expr/cel-spec/blob/master/GOVERNANCE.md)) | Apache-2.0 | Developed at Google, governed by a CEL Language Council; in no foundation | Production: Kubernetes ValidatingAdmissionPolicy (stable since 1.30), CRD validation rules, Kyverno's CEL policy types (since 1.14), Envoy RBAC conditions; cel-go v0.33.5 (2026-12-16) | Typed and not Turing-complete, with static cost estimates and runtime cost limits. It would be a second condition language beside Rego, and it is not on the allowlist |
| Rego, OPA ([OPA](https://www.cncf.io/projects/open-policy-agent-opa/)) | Apache-2.0 | OPA (CNCF) | Graduated (2021); v1.23.3 is linked today | Already Cigua's one policy language, tested with `opa test`. Has graph built-ins (below). No static cost estimate: cost is bounded by input size and a deadline |
| Cigua's query grammar ([ADR-0028](0028-findings-store-and-query.md)) | Apache-2.0 (Cigua) | Cigua | Shipped: CLI, Scan API, console, views, alerts | Search with `since:`/`until:` time bounds, postings indexes and cost limits. Extending it needs no dependency |
| osquery ([repo](https://github.com/osquery/osquery)) | Apache-2.0 or GPL-2.0 | Linux Foundation | Mature (5.24.1) | SQL over the state of a host, which is the wrong domain |
| Steampipe ([repo](https://github.com/turbot/steampipe)) | AGPL-3.0 CLI, Apache-2.0 plugins | Turbot | Mature (v2.6.0) | SQL over cloud APIs. The AGPL CLI and a single-company steward fail the core's bar, and SQL needs a store that ADR-0028 kept out of core |
| openCypher ([site](https://opencypher.org/)) | Apache-2.0 (repository) | Neo4j and the openCypher implementers | Moving toward GQL | Graph patterns. No mature Go engine, and it needs a graph database |
| ISO/IEC 39075 GQL | ISO standard (paid) | ISO/IEC JTC 1 | Published 2024 | The same, and no mature open-source Go implementation was found |

**Decision: three layers, each in a language Cigua already has.**

1. **Scope: Kubernetes label selectors.** They are structured YAML in
   documents and the `kubectl -l` string form on the command line. One core
   matcher evaluates them.
2. **Search: the ADR-0028 grammar**, with a new field registry,
   `app.AssetFields`.
   - **Its fields:** `kind`, `name`, `source`, `location`, `namespace`,
     `label.<key>`, `group`, register fields (`owner`, `risk_tier`,
     `registered`) and `prop.<key>` for listed properties.
   - **Example:** `kind:agent label.team:payments prop.exposure:public`.
   - **One set of requirements.** Selector requirements and `label.` terms
     compile to the same `domain.Selector` requirements.
   - **Fields, not labels, where values do not fit.** Owners and other
     register values are often e-mail addresses or names, which a label
     value cannot hold, so they are query fields.
   - **Time windows.** Its `since:`/`until:` terms and the windows of alert
     rules (ADR-0030) are how Cigua selects events in a time window today.
     Correlation uses them to choose the bounded set of events it reasons
     over.
3. **Conditions and graph questions: Rego.**
   - **Custom controls** whose condition the evidence kinds cannot state
     are rules in `cigua.compliance`
     (`violations contains {asset_id, control_id, message}`), next to
     posture.
   - **Reachability.** The inventory gives Rego an adjacency object per
     edge kind:
     - agent → MCP server, from `AgentPolicy` allowlists and observed
       traffic;
     - route → endpoint;
     - endpoint → model;
     - workload → secret reference.

     OPA has `graph.reachable` for "can reach" and `graph.reachable_paths`
     for paths. Neither needs a new dependency, and neither is safe to use
     on these graphs with the OPA Cigua links today.
   - **What OPA v1.23.3's code shows** (`v1/topdown/reachable.go`):
     - `graph.reachable` is a breadth-first search that marks a node as
       reached only when it leaves the queue, and does not skip a node that
       is already reached when it leaves the queue again. On a graph whose
       paths share nodes, a node is queued once per path that leads to it,
       so the work grows exponentially with the number of such paths
       ([OPA issue #9702](https://github.com/open-policy-agent/opa/issues/9702)).
       The fix ([#9704](https://github.com/open-policy-agent/opa/pull/9704),
       merged on 2026-12-05) is not in v1.23.3, which was released later
       from a branch without it. With the fix it is about O(V + E). It
       returns the set of nodes reached, without paths or edge kinds; for
       edge kinds, use one adjacency object per kind, or node ids that carry
       their kind.
     - `graph.reachable_paths` lists every simple path from the start nodes
       by depth-first search. It copies the set of visited nodes at each
       step and has no depth or count limit. On a dense graph the number of
       paths grows exponentially.
   - **So, for correlation:**
     - Until Cigua pins an OPA release that holds #9704, reachability is
       computed in Go, in `core/app`, by a breadth-first search with a
       visited set over the bounded graph, and Rego decides over the
       result. `graph.reachable` is used only after that pin.
     - `graph.reachable_paths` is not used. Attack paths come from a
       bounded path search in `core/app`, with a depth limit and the k
       shortest paths. The bounds belong to the correlation design,
       [ADR-0081](0081-correlation.md) (Accepted, not built), which reached
       the same conclusion.
4. **Not adopted, and why.**
   - **CEL** is the strongest of these for small typed predicates with a
     static cost bound. Adopting it would give Cigua two condition
     languages. Cigua uses CEL only where Kubernetes or Kyverno evaluate it:
     the admission policy for protected keys and the Kyverno policies it
     renders. If a per-request asset predicate ever enters the guard's
     inline path, where a static cost bound matters, CEL is the first
     candidate. It would need its own ADR and an allowlist line.
   - **SQL** (osquery, Steampipe) and **graph languages** (openCypher, GQL):
     the reasons are in the table above.
5. **How it is kept fast.**
   - **Compiled once.** Selectors become matchers when the documents load,
     Rego compiles with the bundle, and a query is parsed once per request.
   - **A label index.** Each inventory snapshot builds postings from
     key=value to asset ids, as the findings store does (ADR-0028). Selector
     requirements and `label.` terms are answered from the postings.
     Membership of groups and bindings is computed once per snapshot (but
     see decision 21: under section 5 membership may depend on the
     consumer's direction).
   - **Bounded.** A selector has at most 16 requirements of at most 64 values
     each (`MaxFilterValues`). There are at most 256 groups and 256
     bindings. Rego runs under an input cap and a deadline of its own (posture has
     neither today; phase 3 adds them), and the query bounds of ADR-0028
     (T153) apply.
6. **How it is tested.**
   - **Rego:** classification rules, custom controls and graph rules have
     `*_test.rego` tests, run by `cigua policy test` (which wraps `opa test`)
     and by the Rego coverage ratchet.
   - **Documents:** groups, `AssetLabels` and bindings have fixtures. A
     `*_test.yaml` beside the documents lists assets with labels and the
     members each group and binding must and must not have.
     `cigua policy test` runs these fixtures too.
7. **How it is exposed.**
   - `cigua inventory --selector`, `--group` and `--query`.
   - `cigua compliance report --scope` and `--group`.
   - The console's inventory search, which uses the query bar the findings
     page already has.
   - Saved views and alert rules over assets.

**Where the correlation design picks up.** This ADR owns:

- labels, provenance and reserved prefixes;
- groups;
- classification;
- scoped compliance;
- the three languages, and the `AssetFields` registry.

The correlation design owns:

- the entity graph: its node and edge kinds and how edges are built;
- correlation rules, incidents and attack paths;
- the bound on path search.

It uses this ADR's selectors to scope correlation rules, Rego for their
conditions over the graph and the windowed events, and the ADR-0028 grammar
to select events. It defines no other language. One thing sits beside the
grammar: ADR-0081 decision 4 writes a rule's window and grouping in the Sigma
correlation-rule schema, and the rule's events are still selected with the
ADR-0028 grammar, so the schema is a file format for a rule and not a second
query language.

### 9. Phases

1. **Phase 1: labels kept and shown, `--selector` on inventory and the
   console.** Keeping labels on AIAssets is done (B693). This phase is
   everything else.
   - **Code:**
     - `core/domain/asset.go`: `Labels` and their provenance.
     - `core/domain/selector.go`: new, `Selector`, with a table-driven
       matcher test covering each operator and missing keys.
     - `api/v1alpha1/register.go`: `ToAsset` copies the AIAsset's labels,
       and a new conversion from `metav1.LabelSelector`, with a test.
     - `adapters/outbound/inventory/k8s.go`: allowlisted workload and
       Namespace labels, with a test.
     - `cmd/cigua/wire_inventory.go`: `--selector`, parsed with
       `k8s.io/apimachinery/pkg/labels`, with a golden test. The table and
       JSON presenters gain a labels column.
     - `adapters/inbound/console/views.go` (`BuildInventory`) and the
       inventory template: the labels column and the `?selector=` filter,
       with a test in `views_test.go`.
   - **Docs:** the inventory guide (`docs/guides/06-inventory-and-posture.md`
     and its test script), `docs/reference/cli.md` and
     `docs/reference/crds.md`.
2. **Phase 2: declared labels, groups and protection.**
   - **Code:**
     - `AssetLabels` and `AssetGroup` in `api/v1alpha1/types.go`,
       `bundle.go` (`LoadDir`) and the generated CRDs and RBAC.
     - The label pass, `app.LabelAssets`.
     - Reserved prefixes enforced by the operator.
     - `protectedLabelKeys` and the chart's `ValidatingAdmissionPolicy`.
     - `--group` on inventory, and `cigua bom --group`.
     - Groups in the console.
     - The export allowlist in `adapters/present/sarif` and
       `adapters/present/cyclonedx`.
     - The `group:` field on findings (`core/app/fields.go`).
   - **Tests:** a contract test of the label pass; the two-direction rule as
     a table of tightening and loosening consumers against missing,
     unprotected and protected keys; the admission policy on kind; and
     fixture tests through `cigua policy test`.
   - **Threat rows:** T300 to T303 become live.
3. **Phase 3: classification.**
   - **Code:** `policies/rego/cigua/classify.rego` and its `_test.rego`;
     the provenance and conflict rule; and the posture findings for a
     person's lower value and for a register that says less than the
     evidence; an input cap and a deadline on each Rego evaluation of
     classification and of posture, with a test that a rule past either
     fails closed in the direction of its consumer.
   - **Threat row:** T302 is tested end to end.
4. **Phase 4: asset query.**
   - **Code:** `app.AssetFields`, `cigua inventory --query`, the console
     search, saved views over assets, and the edge input for Rego graph
     rules.
   - **Tests:** registry and parser tests, as for findings, and a cost test
     at the bounds.
   - **Threat row:** T305 becomes live.
5. **Phase 5: custom frameworks and scoped compliance.**
   - **Code:**
     - The OSCAL pin raised.
     - `cigua compliance catalog`.
     - Reading catalogs and profiles, and resolving the profile subset.
     - `ComplianceScope`.
     - Evidence attributed per asset.
     - Per-binding reports and the console's compliance page by scope.
   - **Tests:** OSCAL schema validation of both directions; a round trip of
     a built-in framework through its generated catalog; a refused profile
     feature; and an unbound asset, an empty scope and two bindings in
     `core/app/compliance_test.go` and the phase-20 e2e.
   - **Threat row:** T304 becomes live.
6. **Phase 6, later: group-scoped runtime additions.**
   - A route adds a stricter profile for a group. Posture severities and
     suppressions can be set by group, the latter on protected keys only.
   - Each needs its own test that a label cannot lower what the route
     enforces.

### 10. Decisions for the maintainer

Each has a recommended default.

1. **Where CLI users put labels:** `AssetLabels` documents in the config
   directory, which the cluster also takes as a CRD. *Default: yes.* The
   alternatives were the register's manifests and path inference alone.
2. **Which workload labels discovery copies:** the four
   `app.kubernetes.io/` recommended keys, plus keys the operator is
   configured with, read from workloads and Namespaces. Cloud tags are off.
   *Default: yes.*
3. **Groups:** a named `AssetGroup`, with inline selectors also accepted;
   no nesting. *Default: yes.*
4. **Static member lists in a group** (asset ids). *Default: no.* Lists go
   stale, and selectors cover the need.
5. **When a person and a rule disagree:** the stricter value wins for
   ordered keys and the person's value for other keys, and the disagreement
   is always reported. *Default: yes.*
6. **The register:** it stays the governance record. Its fields appear as
   derived, read-only labels, and rules never write it. *Default: yes.*
7. **The classification engine:** Rego, in the signed bundle. *Default:
   yes.*
8. **Fail closed by direction:** in tightening consumers, unprotected or
   missing keys count as met; in loosening consumers, as not met.
   *Default: yes.*
9. **Protected keys in a cluster:** Namespace labels, `AssetLabels` in the
   policy namespaces, and AIAsset labels only under the chart's
   `ValidatingAdmissionPolicy`. *Default: yes.* The alternative was a
   Kyverno policy.
10. **What leaves the system:** an export allowlist for SARIF, the AI-BOM and
    alerts, by default the reserved prefixes and `app.kubernetes.io/*`.
    *Default: yes.*
11. **Metrics:** group names only, opt-in, capped at 32. *Default: yes.*
12. **The custom framework format:** OSCAL catalog and profile, with the
    mapping as OSCAL props in the Cigua namespace; `controls.yaml` stays the
    source of the built-in frameworks. *Default: yes.*
13. **Profile resolution:** the subset in 6.4, refusing the rest. *Default:
    yes.*
14. **The OSCAL pin:** raise it to 1.2.x for every model, in one contracts
    change, before phase 5. *Default: yes.*
15. **Where frameworks live:** files in the signed policy bundle, not a CRD.
    *Default: yes.*
16. **Assets in no binding:** reported in every report and as a low posture
    finding, with no catch-all binding shipped. *Default: yes.*
17. **Assets in several bindings:** assessed under each, with no merging.
    *Default: yes.*
18. **The languages:** selectors for scope, the ADR-0028 grammar for search
    and time windows, and Rego for conditions. Graph reachability is
    computed in Go until the OPA pin holds the fix for OPA issue #9702
    (section 8, ADR-0081 §3.2); `graph.reachable` comes after that pin, and
    `graph.reachable_paths` is never used. CEL, SQL and graph query
    languages are not adopted. *Default: yes.*
19. **Tests of groups and bindings:** `*_test.yaml` fixtures run by `cigua
    policy test`. *Default: yes.*
20. **The names of the kinds:** `AssetLabels`, `AssetGroup` and
    `ComplianceScope`. *Default: these.*
21. **Open question: is group membership one set or one per direction?**
    Section 2 computes membership once per snapshot and stamps it as `group:`
    on findings. Section 5 counts an unprotected or missing key as met in a
    tightening consumer and as not met in a loosening one, so the same
    selector can match an asset in one consumer and not in the other. Two
    readings exist:
    - **One set per snapshot, computed with one rule.** Membership is
      stored once and the `group:` stamp is exact. Then section 5's
      direction rule must be applied by each consumer on top of the stored
      set, or the group is defined by protected keys only.
    - **A set per direction.** Membership is computed for tightening and for
      loosening consumers, and a finding's `group:` stamp names which one it
      came from. This costs two sets per snapshot and a larger stamp.

    *No default; the maintainer decides before phase 2.*

## Consequences

- **What users gain.** They can tag assets the way they already tag
  workloads, and group them by app, team or environment. They can see
  classification with its reasons, and apply a framework of their own,
  written in an open standard, to the assets it is meant for. The same
  files serve the laptop, CI and the cluster.
- **What Cigua must keep up:** three new kinds, a label pass, an admission
  policy in the chart, a subset of OSCAL profile resolution, and evidence
  attributed per asset. Evidence per asset is the largest of these, and the
  reason compliance comes last.
- **The fail-closed rule has a cost.** A tightening consumer that selects on
  unprotected keys covers more assets than its selector says. The loader
  warns, and users who want narrow strict scopes protect the keys they
  scope by.
- **Not every OSCAL profile works.** Profiles that use features outside the
  subset are refused. Users of such profiles resolve them with their own
  tools first.

## Alternatives considered

- **A Cigua-only label syntax or framework format.** It would be easier to
  build, but users would learn a format no other tool reads. Rejected for
  Kubernetes labels and OSCAL.
- **Labels inside the register.** The register is reviewed per system and
  carries an approval. Bulk, rule-set labels would weaken that review.
  Rejected.
- **Classification in Go.** Faster, but adding a rule would need a release.
  Rejected for Rego, as posture chose.
- **CEL for conditions.** Section 8: a second condition language. Kept as the
  candidate for an inline predicate.
- **A graph database and openCypher or GQL for attack paths.** No mature Go
  engine, and a new service. Rejected. Reachability is computed in Go over a
  bounded graph until the OPA pin holds the fix for OPA issue #9702, and the
  correlation design (ADR-0081) owns path search; Rego's `graph.reachable`
  comes only after that pin and `graph.reachable_paths` is never used
  (section 8).
- **Exact Kubernetes matching for every consumer.** Then a missing or forged
  label would take an asset out of a stricter rule. Rejected for the rule in
  section 5.
