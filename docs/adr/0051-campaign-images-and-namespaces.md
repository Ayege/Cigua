# ADR-0051: Campaign images and namespaces

- Status: Accepted
- Date: 2026-12-07

## Context

The operator renders each `RedTeamCampaign` into an Argo Workflow or
CronWorkflow in the campaign's namespace. `spec.image` set the Workflow's
image, and the operator could create Workflows in every namespace. So
anyone who could create a campaign could make the operator run any image
in that namespace, as the `cigua-redteam` service account, without the
right to create pods there. This is a confused deputy (B221, threat T200).
For the same reason the operator's ClusterRole granted Argo Workflows
cluster-wide (B222, still open in [ADR-0047](0047-policy-namespaces.md)).

Argo's own [security page](https://argo-workflows.readthedocs.io/en/latest/security/)
says that whoever can create Workflows can create pods. Its template
restrictions are not a boundary to lean on.

## Decision

Maintainer decision D1, 2026-12-07: a campaign runs only images on an
operator list, by digest, and only in listed namespaces.

1. **Campaigns run only in the campaign namespaces.** These are the
   namespaces in `-campaign-namespaces` (comma-separated). The default is
   the operator's own namespace (`-namespace`). The chart value is
   `operator.campaignNamespaces`; an empty list means the release
   namespace.
2. **Workflows are a Role per campaign namespace.** In each campaign
   namespace the chart creates the Role and RoleBinding
   `cigua-operator-campaigns` (Argo `workflows` and `cronworkflows`). No
   ClusterRole grants Argo objects any more. The operator reads Workflows
   uncached (they are unstructured) and watches them through a cache of
   its own, scoped to the campaign namespaces (amendment below), so the
   Roles are enough. The
   operator still reads `RedTeamCampaign` objects everywhere, so that it
   can refuse one outside the list visibly.
3. **`spec.image` is a digest.** A CEL rule on the CRD refuses a
   `spec.image` that is not `name@sha256:<64 lowercase hex>`. The operator
   checks the same form again, because Helm never upgrades `crds/`.
4. **`spec.image` must be on the operator's list.** The list is
   `-campaign-images` (chart value `operator.campaignImages`). An entry is
   one image by digest (`repository@sha256:...`), or a repository, which
   allows any digest of it. A tag is not an entry. By default the list
   holds the chart's image by digest (`image.repository@image.digest`).
   The chart sets no `image.digest` by default, so then the entry is
   `image.repository`, and `spec.image` must still name it by digest.
   A campaign without `spec.image` runs `-campaign-default-image`, which
   the chart sets to its own image.
5. **A refusal is reported like an invalid policy object.** A campaign
   outside the campaign namespaces, or with an image that is not allowed,
   gets a Warning event `InvalidConfig` and `Ready=False` (reason
   `NamespaceNotAllowed` or `ImageNotAllowed`). The operator never creates
   its Workflow. For an image refusal it also deletes a CronWorkflow the
   campaign owns, so a schedule from an earlier spec stops.
6. **The campaign container has no token.** `cigua redteam run` calls the
   target, the judge plugins and nothing else. The API key (and, since B464,
   the AWS credentials of `api: bedrock`) comes from a
   Secret through environment variables, and the judges' plugins file
   comes from a ConfigMap volume. Since B558 a campaign that reaches a
   plugin over mTLS also mounts its client certificate (`spec.pluginTLSSecret`:
   `tls.crt`, `tls.key` and `ca.crt` of a Secret of its namespace, read-only
   at `/etc/cigua/plugin-tls`). The kubelet provides all of them, so the
   container never calls the Kubernetes API. The Workflow sets
   `automountServiceAccountToken: false` and runs as `cigua-redteam`, an
   account with no token and no Role. Argo requires an executor service
   account when the token is off. That account is `cigua-redteam-executor`.
   Argo mounts its token only into its own init and wait containers,
   reading it from the Secret `cigua-redteam-executor.service-account-token`.
   Its Role allows only `create` and `patch` on `workflowtaskresults`, the
   minimum in Argo's [workflow RBAC](https://argo-workflows.readthedocs.io/en/latest/workflow-rbac/).
   The chart creates both accounts, the Secret and the Role in each
   campaign namespace.

## Consequences

- Upgrade: campaigns outside the release namespace, or with any other
  `spec.image`, stop running until you move them, list their namespace in
  `operator.campaignNamespaces`, or list their image in
  `operator.campaignImages`. A tag in `spec.image` must become a digest.
  The operator loses its rights on Argo objects in namespaces that are not
  listed, so it cannot delete a CronWorkflow it created there earlier.
  Delete those campaigns before the upgrade (garbage collection removes
  their CronWorkflows), or delete the CronWorkflows.
- Each campaign namespace must exist before the install, as for the policy
  namespaces.
- Whoever may write a campaign in a campaign namespace may still run every
  listed image there, with targets and arguments of their choice. List a
  namespace only for people you would let run red-team jobs.
- The executor token Secret is a long-lived token. It can only write task
  results in its namespace.
- Tests: `TestCampaignRefusesAnImageWithoutDigest`,
  `TestCampaignRefusesAnImageOffTheList`,
  `TestCampaignRefusesANamespaceOffTheList`,
  `TestCampaignAllowedImagesRunWithoutAToken`, `TestParseImages`,
  `TestCRDCampaignImageIsPinnedByDigest`, `hack/chart-rbac-test.sh`, and
  the CEL cases in `hack/e2e/crd-rules.sh`.
- A one-shot campaign ran on a live Argo Workflows (v4.1.7, Kubernetes
  1.36.1) on 2026-12-28 with `hack/e2e/campaign-argo.sh`: only Argo's init
  and wait containers mount a token, the executor's, and the report still
  reaches status (B299).

## Amendment (2026-12-08): who can post a campaign result

The reconciler finds a campaign's runs by the label `cigua.dev/campaign`
and the generation annotation, and reads the `report` output of the
newest finished one. It does not check who made the Workflow, and that is
decided, not missed (B111, threat T216):
- Anyone who may create Workflows in a campaign namespace can post a
  result for any campaign there. An ownerReference check would not stop
  them: they write the ownerReference as they write the label. Argo's
  Workflow has no status subresource either, so whoever may patch a
  Workflow can edit the outputs of a real run, and the executor token
  writes any task result of its namespace.
- The boundary is RBAC on `workflows` and `workflowtaskresults` in the
  campaign namespaces. The chart grants Workflow writes there only to the
  operator's Role and task-result writes only to the executor
  (`hack/chart-rbac-test.sh`). Grant them to people only as you would let
  them report campaign results, and do not list a namespace where teams
  run their own Argo Workflows as a campaign namespace.
- A forged result changes the campaign's status and what the console
  shows. Admission never reads status: it requires a red-team attestation
  signed with the attestation key, which the campaign Workflow does not
  hold. Treat campaign status as a report, not as evidence.

## Amendment (2026-12-08): a finished run reaches status when it ends

Until now the reconciler read a campaign's runs on each reconcile, and
nothing woke it when a run finished: the result waited for the 5-minute
resync. The operator now watches the campaigns' Workflows (B112):
- A Workflow wakes the campaign its `cigua.dev/campaign` label names when
  it appears, changes phase (starts or finishes) or is removed, not on
  each step of a run. The reconciler then reads the runs uncached, as
  before, so status still comes from the API server.
- The watch has its own cache, scoped to the campaign namespaces and to
  Workflows with the campaign label. The manager's cache would list
  Workflows in every namespace, which the chart does not grant. Each
  cached Workflow keeps only its metadata and phase. The Role already
  grants `watch`: the watch needs no new rights.
- The operator starts the watch only when it has campaign namespaces and
  the Argo CRDs are installed. Otherwise, and when discovery fails, it logs
  why and runs without the watch: the resync still reads every run, and
  the other reconcilers are not stopped. Argo installed after the operator
  started is read by the resync until the operator restarts.
- A labelled Workflow that someone else made only wakes the campaign. What
  it may post is the boundary of the amendment above (T216).

## Amendment (2026-12-10): Argo installed later is watched without a restart

The watch above started only if Argo was installed when the operator
started; Argo installed later was read at the resync until the operator
restarted (B358). Now the operator creates the scoped cache at start, which
reads nothing yet, and a campaign's reconcile adds the Workflow watch to the
running controller once the API server serves the kind. While Argo is
missing, campaigns report `ArgoNotInstalled` and are retried every minute,
so the watch starts within a minute of the install. A failed discovery is
retried at the next reconcile instead of leaving the operator without the
watch until it restarts. Kyverno's policies are watched the same way
([ADR-0005](0005-kyverno-imagevalidatingpolicy.md) amendment, B359).

## Amendment (2026-12-10): Argo removed while the operator runs

After the Argo CRDs are removed the RESTMapper still maps Workflow and
CronWorkflow, so the API server answers NotFound instead of the no-match
error the reconciler reported as `ArgoNotInstalled`: the create and the
list of runs failed as plain errors, retried with back-off, and the
campaign never said why (B385). A create in the campaign's own namespace
and a list find no resource only when the kind is not served, so the
reconciler now turns those NotFound answers into `ArgoNotInstalled`, as the
ScanPolicy reconciler does for Kyverno (one helper, `notFoundAsNoMatch`).
A get that finds nothing still means the object is gone: a started one-shot
run is then `RunLost`, which is what happened to it.

## Alternatives considered

- **Allow only the chart's image:** this is the default, but a fixed rule
  would block a site that builds its own red-team image with extra probe
  files. A list keeps the default narrow and lets operators widen it.
- **Require a digest and nothing more:** a digest pins the bytes, not who
  built them. Any public image can be named by digest.
- **Rely on Argo's template restrictions:** Argo does not treat them as a
  boundary (Context).
- **Keep the token, with an account that has no rights:** a token that
  grants nothing today grants whatever a later RoleBinding adds. With no
  token, the campaign container has nothing to steal.
