# ADR-0007: Cloud Custodian for multi-cloud AI inventory

- Status: Accepted
- Date: 2026-12-01

## Context

AI-SPM needs AI resources in AWS, Azure and GCP (SageMaker, Bedrock, Azure
OpenAI, Vertex AI). Writing cloud SDK collectors would put three cloud SDKs in
Thureon's dependency tree and duplicate a mature tool.

## Decision

Use **Cloud Custodian** (CNCF Incubating; allowed with this ADR per ADR-0001)
out of process: Thureon ships policies (`deploy/custodian/`), Custodian runs
them with the customer's credentials, and Thureon ingests the output directory
(`metadata.json` + `resources.json` per policy) through the `Custodian`
InventorySource (`thureon inventory --custodian DIR`). No cloud SDK enters
Thureon's go.mod. Resource types were checked against `custodian schema aws`
and the policy file passes `custodian validate`.

## Consequences

- Cloud coverage follows Custodian's resource catalog (Bedrock agents, custom
  models, knowledge bases, SageMaker endpoints/models/notebooks, S3, Azure
  Cognitive Services / ML, GCP).
- Azure and GCP policies need the c7n_azure / c7n_gcp plugins (not yet
  validated in CI: open item).
