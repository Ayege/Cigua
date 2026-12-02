# CNCF Sandbox application (draft)

Draft answers for the CNCF Sandbox application form. Not submitted; requires
the maintainers' decisions listed in the session record.

- **Project name:** Thureon
- **Description:** Open-source AI security platform: gateway guard (Envoy
  ext_proc), agent security (SPIFFE identity, tool-call policy, approvals),
  AI supply chain (model/skill/MCP scanning, signing, Kyverno admission), red
  teaming, and AI posture management, built only on CNCF Graduated projects
  (Incubating with ADRs) and AAIF protocols (MCP, A2A, Agent Skills, AGENTS.md,
  Open Responses).
- **Why CNCF:** It composes Envoy, OPA, Kyverno, SPIFFE/SPIRE, Argo,
  OpenTelemetry, Falco, Prometheus, CloudEvents, in-toto and TUF into one
  cloud-native control plane for AI workloads, and produces Kubernetes-native
  outputs (CRDs, PolicyReports).
- **Alignment with TAGs:** TAG Security (AI supply chain, policy), TAG Runtime
  (agent workloads), TAG App Delivery (shift-left gates).
- **Similar projects:** commercial AI security platforms; OSS point tools it
  integrates as plugins (garak, Presidio, ModelScan, Coraza/CRS).
- **License:** Apache-2.0. **Code of conduct:** CNCF CoC.
- **Maintainers:** to be added (target ≥ 3 from ≥ 2 organizations).
- **Repository / website:** pending the GitHub organization decision.
- **Security:** SECURITY.md, threat model, self-assessment, signed releases.
- **Roadmap:** docs/roadmap.md (all 8 phases implemented; see open items).
- **Adopters:** none yet (ADOPTERS.md).
