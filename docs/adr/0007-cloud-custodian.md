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
