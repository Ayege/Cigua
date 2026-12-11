# ADR-0007: Cloud Custodian for multi-cloud AI inventory

- Status: Accepted
- Date: 2026-12-01

## Context

AI-SPM needs AI resources in AWS, Azure and GCP (SageMaker, Bedrock, Azure
OpenAI, Vertex AI). Writing cloud SDK collectors would put three cloud SDKs in
Cigua's dependency tree and duplicate a mature tool.

## Decision

Use **Cloud Custodian** (CNCF Incubating; allowed with this ADR per ADR-0001)
out of process: Cigua ships policies (`deploy/custodian/`), Custodian runs
them with the customer's credentials, and Cigua ingests the output directory
(`metadata.json` + `resources.json` per policy) through the `Custodian`
InventorySource (`cigua inventory --custodian DIR`). No cloud SDK enters
Cigua's go.mod. Resource types were checked against `custodian schema aws`
and the policy file passes `custodian validate`.

## Consequences

- Cloud coverage follows Custodian's resource catalog (Bedrock agents, custom
  models, knowledge bases, SageMaker endpoints/models/notebooks, S3, Azure
  Cognitive Services / ML, GCP).
- Azure and GCP policies need the c7n_azure / c7n_gcp plugins (not yet
  validated in CI: open item).

## Update (2026-12-04): Azure, GCP and account-level facts

- `deploy/custodian/` has one policy file per cloud. Azure and GCP resource
  types and filters were checked against the Custodian source at release
  0.9.53.0, not with `custodian validate` (Custodian was not installed).
- Inventory policies return resources unfiltered; the adapter reads the
  misconfiguration from the fields the cloud API returns. A fact only a
  Custodian filter can establish (diagnostic settings, IAM bindings, a missing
  guardrail, invocation logging) has its own policy, which declares the fact
  under `metadata.cigua` (Custodian copies the policy into `metadata.json`).
  The adapter accepts a fixed list of such facts and merges policies per
  resource id.
- The facts are the same for the three clouds (`network_access`, `local_auth`,
  `cmk`, `logging`, `guardrails`, `excessive_permissions`) and map to
  CG-POS-022..026 and CG-POS-006.
- The output directory is read as untrusted input: bounded file sizes, regular
  files only, bounded and sanitised values, fuzzed (`FuzzCustodianIngest`).
- Not covered because Custodian has no resource type: Vertex AI Agent Engine
  (reasoning engines); Vector Search index endpoints are not in a release yet.

## Update (2026-12-11): Databricks and Snowflake Cortex stay uncovered (B275)

Re-checked on 2026-12-10 and 2026-12-11 for a mature collector whose output
Cigua could read as it reads Custodian's:

- Cloud Custodian has no Databricks or Snowflake provider (none in its
  `tools/`). `azure.databricks` covers the Azure Databricks workspace as an
  ARM resource, nothing inside it. A Snowflake provider is an open
  work-in-progress pull request (cloud-custodian#10311, last updated
  2025-08-25).
- Prowler has neither provider (a Snowflake provider is an open pull
  request, prowler#12653); its Azure checks cover only the Databricks
  workspace, as Custodian's resource does.
- Databricks' Security Analysis Tool is under the Databricks License, not an
  open-source license (GitHub reports no SPDX license), and its checks are
  moving into a Databricks product in private preview.
- Steampipe's Databricks and Snowflake plugins are Apache-2.0 but kept by one
  company (Turbot), the Steampipe CLI that runs them is AGPL-3.0, and the
  Snowflake plugin has no Cortex tables.
- Snowflake's Trust Center, which has checks for Cortex, is built into
  Snowflake and proprietary; Snowflake-Labs/Sentry is a set of queries, not a
  posture scanner.
- Writing Cigua's own collector would put two vendor SDKs in `go.mod`
  (databricks-sdk-go, Apache-2.0 and beta; gosnowflake, a SQL driver), which
  this ADR avoided for the clouds, and it could be neither built nor tested
  without a live account.

Decision: no collector. Databricks (inside the workspace: clusters, tokens,
Unity Catalog, model serving) and Snowflake Cortex are listed as not covered
in `docs/inventory-posture.md`. Revisit when Custodian or Prowler ships a
Databricks or Snowflake provider, or a CNCF or foundation project covers
them. The one step that needs no new tool, Azure Databricks workspace facts
through `azure.databricks` (public network access, customer-managed keys),
needs that resource's output from a real account to map without guessing, so
it stays a backlog item.

## Update (2026-12-11): AWS and Azure identities with broad roles (B33)

- `CG-POS-006` covered only Google Cloud service accounts. Two new files
  cover the other clouds, kept apart from the inventory files so that they
  can be run, or left out, on their own:
  - `aws-ai-iam.yaml` reads `aws.iam-role`. A role is kept only when its
    trust policy names `sagemaker.amazonaws.com`, `bedrock.amazonaws.com` or
    `bedrock-agentcore.amazonaws.com` as a service principal, so a broad role
    no AI service can assume is not reported. One policy matches broad
    managed policies by name (`has-specific-managed-policy`, annotated as
    `c7n:MatchedPolicies`); the other simulates IAM write actions
    (`check-permissions` with `match-operator: or`, annotated as
    `c7n:perm-matches`). The adapter lists both annotations as the role's
    roles.
  - `azure-ai-iam.yaml` reads `azure.roleassignment`: service principals with
    a broad built-in role at subscription or management-group scope. The
    role is matched by its built-in id, which is the same in every tenant
    (the `role` filter would need a lookup per assignment and leaves no
    annotation). Like the GCP bindings, assignments become one identity per
    principal and subscription that lists the role names. A Go test checks
    that the ids in the file are the ones the adapter names.
- The remediation text of `CG-POS-006` now depends on the provider.
- A Go test parses every file in `deploy/custodian/` and checks resource
  types, declared facts and policy names against the adapter. It does not
  replace `custodian validate`, which CI does not run because Custodian is
  not installed there; the new files were checked against the 0.9.53.0
  source only.
