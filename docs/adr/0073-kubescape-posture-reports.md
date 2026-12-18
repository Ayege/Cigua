# ADR-0073: Kubescape reports as a Kubernetes hardening posture source

- Status: Accepted
- Date: 2026-12-11

## Context

Cigua's posture rules check a few Kubernetes facts about AI workloads:
privileged containers, cluster-admin, exposure without auth, unpinned
images, literal secrets, a missing sandbox runtime (`CG-POS-001` to `016`).
Hardening beyond those (resource limits, non-root, read-only root
filesystems, service account tokens, the NSA/CISA, MITRE and CIS controls)
has no source (B273). Writing those controls again would copy a mature
tool.

Kubescape scans a cluster or manifests against those frameworks. Checked on
2026-12-11 from official sources:

- **CNCF level:** Incubating. cncf.io/projects/kubescape: "accepted to CNCF on
  December 13, 2022 and moved to the Incubating maturity level on January 13,
  2025" (TOC issue cncf/toc#1291, closed 2025-01-24).
- **License:** Apache-2.0 (github.com/kubescape/kubescape, GitHub license
  API).
- **Activity and governance:** v4.0.21 released 2026-11-13, and the
  repository was pushed to on 2026-12-11; SECURITY.md and the maintainer list are in
  kubescape/project-governance (5 core maintainers from 2 organizations, read
  2026-12-10).

ADR-0001 lets a CNCF Incubating project in only with an ADR; this is that
ADR. Kubescape's SARIF output does not help: its printer leaves out every
resource that has no file path (`printer/v2/sarifprinter.go` at v4.0.21), so
the SARIF of a cluster scan holds none of its findings, and
`cigua import sarif` would read nothing from it.

## Decision

1. **Out of process, as Cloud Custodian (ADR-0007).** The user runs
   Kubescape with their own credentials (`kubescape scan --format json
   --output report.json`); Cigua reads the JSON report. No Kubescape package
   enters Cigua's `go.mod` (its module brings ARMO's API and OPA utility
   modules), and no Kubescape image or chart is shipped, so the maturity gate
   has nothing to check and the allowlist gets no line. Kubescape is added
   to ADR-0001's list of approved Incubating projects.
2. **A finding importer.** `adapters/present/kubescape.Importer` is a
   `ports.FindingImporter`: one finding per control whose status is
   `failed` (passed, skipped and excepted controls are left out). The control
   id is the rule id (`rule_id`) and starts the title; the severity is the
   report's, or the one the control's score factor gives in a report written
   before Kubescape added it; the object's location is the one Cigua's
   inventory gives it (`namespace/kind/name`). Only ids, names, statuses,
   severities and the paths and fixes Kubescape names are read: no value from
   the scanned objects (`evidence`, `resources`) reaches a finding.
   `app.ImportFindings` gives every finding the source `import/kubescape`, the
   catalog id `CG-EXT-002` (a Kubescape control id is never a Cigua id; B530,
   see Consequences) and
   capped texts, as for SARIF (T248).
3. **Two entry points, both off by default.** `cigua import kubescape FILE`
   lists every failed control. `cigua posture --kubescape FILE` keeps the
   failed controls on objects the inventory holds (`app.FindingsOnAssets`:
   the location matches an asset's) and adds them to the posture findings, so
   the hardening of the AI workloads Cigua found reaches the same table,
   PolicyReports and `--fail-on` gate; it says how many it left out. Nothing
   reads a report unless one of the two is given.
4. **Untrusted input (T257).** A report is at most 128 MiB with at most
   100,000 failed controls (the limits of `cigua import sarif`), must be one
   JSON document with `summaryDetails`, and is refused whole otherwise.

## Consequences

- Hardening controls for AI workloads come from a CNCF project, maintained
  there; Cigua's own posture rules stay for the AI-specific facts.
- Kubescape's JSON is not a versioned contract. The reader takes only the
  fields named above and refuses a document that is not a report; the
  fixture is written from the v4.0.21 source and must be checked again when
  a Kubescape major version changes the printer.
- Posture keeps only controls on inventoried objects: run it with `--cluster`
  (or k8s-aibom BOMs, `--aibom`). Without an inventory of Kubernetes objects
  every Kubescape finding is left out and the run says so.
- Imported hardening findings take `CG-EXT-002`, a posture id whose catalog
  class is OCSF 2003 (compliance finding), so they reach a SIEM beside
  Cigua's own posture findings and not among vulnerabilities. This amends
  the first version of this decision, which gave them `CG-EXT-001` (OCSF
  2002, vulnerability finding) (B530). `app.ImportFindings` picks the id
  from the posture category the Kubescape reader sets, whatever the control
  id says: a hostile report whose control id is a Cigua id (`CG-PI-001`)
  still gives `CG-EXT-002`, with that id in `rule_id`, so it cannot forge a
  native detection in the SIEM, a PolicyReport or anything keyed on the id.
  SARIF results are `CG-EXT-001` whatever id a log names, unless `--trust-ids` (T248, B617).
- The operator does not read Kubescape reports: in the cluster, Kubescape's
  own operator reports its results.

## Alternatives considered

- **Import the Kubescape Go module and scan in process:** a large dependency
  tree outside the CNCF, and Cigua would run a cluster scanner it does not
  maintain.
- **Kubescape's SARIF through `cigua import sarif`:** has no cluster
  findings (above).
- **Write the controls as Cigua Rego rules:** copies a mature tool and its
  framework mappings, which Cigua would then have to keep current.
- **Every Kubescape finding in posture:** the `cigua-ai-posture` reports
  would fill with findings on workloads that are not AI workloads, which
  Kubescape already reports; `cigua import kubescape` gives the whole report.
