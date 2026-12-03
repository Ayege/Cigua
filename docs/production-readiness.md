# Production readiness

Status of every gap found in the 2026-12-02 production review. Each row names
its exit test. "Done" means the test passed in this repository, not that the
code merely exists.

| # | Gap | Status | Exit test / evidence |
|---|---|---|---|
| 1 | State in process memory: approvals, runtime grants, grant counters and runtime quarantines split across guard replicas | **Done** ([ADR-0027](adr/0027-shared-guard-state.md)) | `hack/e2e/state-shared.sh` on kind. Two replicas: approval requested on A, decided on B, used once; quarantine on A blocks at B within 5 s; `maxCalls 2` holds across both. Race tests in `adapters/outbound/kubestate` (8 concurrent consumers: 1 use; 10 racing claims on `maxCalls 3`: 3) |
| 2 | Token budgets per replica | Documented | Use Envoy Gateway global rate limiting for a fleet-wide ceiling ([operations](operations.md#high-availability)) |
| 3 | Never built or tested on GitHub CI | **Blocked on the maintainer** | Push the branch and choose the GitHub org. CI is ready (`.github/workflows/ci.yml`, now with `make vuln`) |
| 4 | Images not pinned by digest | **Done in release** | `release.yml` attaches `<image>.digest` and `values-digests.yaml` (digests plus `image.requireDigest: true`) to each release |
| 5 | Dependency vulnerabilities never scanned | **Done** | `make vuln`: govulncheck in binary mode on all five binaries, no known vulnerabilities (2026-12-02); runs in CI |
| 6 | No load test | **Harness done; baseline measured** | `hack/load`. Baseline numbers are in the [load baseline](#load-baseline) section below |
| 7 | ML detector blocked startup on the Hugging Face Hub | **Done** | Starts offline from cache; bounded Hub timeouts; phase4 e2e 19/19 |
| 8 | High availability in Helm | **Done** | PodDisruptionBudgets and topology spread (guard, detectors, broker); optional guard HPA; chart refuses memory state with more than one replica |
| 9 | Runbooks, SLOs, key rotation, backups, air-gapped install | **Done** | [operations.md](operations.md) |
| 10 | Responses buffered in full before the client sees them | **Open** | Design: hold-back window for SSE, tool calls released only when complete. Needs Envoy `ext_proc` STREAMED mode. Tracked in the expansion plan (Phase 18 / guard) |
| 11 | Detection quality: PI recall 0.37 on deepset-pi; ROT13, translated and multi-turn injections | **Open, mitigated** | Information-flow control holds without detectors (`TestFlowControlHoldsWhenDetectionMisses`); coverage shows `below-target`. Next: stronger model, ensembles, multilingual (ADR-0017) |
| 12 | Phase 15 and 17 end-to-end tests on kind | **Open** | `hack/e2e/phase15-multimodal.sh`, `hack/e2e/phase17-containment.sh` (owned by the other session) |
| 13 | CRDs at `v1alpha1`, no conversion | **Done in code; e2e not yet run** ([ADR-0038](adr/0038-api-versions-and-compatibility.md)) | CRDs serve `v1beta1` (stored) and deprecated `v1alpha1` with the same schema (conversion None; `TestChartCRDs`). `hack/e2e/upgrade.sh` upgrades N-1 → N, migrates storage and rolls back, on Kubernetes 1.35–1.37 in the `compat` workflow |
| 16 | Failure modes under detector chaos | **Done** | `TestChaosDetectorFailureModesHold`: a real gRPC detector that is slow, failing, killed and restarted; tool calls block, chat does not, every call ends within 2 s, detection resumes |
| 17 | FIPS 140-3 | **Done (`fips140=on`)** | `make build-fips test-fips` in CI; strict `fips140=only` not supported (B37). [compatibility](compatibility.md#fips-140-3) |
| 14a | Expired state objects accumulate | **Done** | Every guard runs `kubestate.Collect` every 10 min: expired approvals and runtime grants, plus counters of runtime grants that are gone; policy-grant counters are kept so budgets never reset (`TestCollect`) |
| 14b | Audit log per pod | **Open** | Ship audit logs to WORM storage (S3 Object Lock binding, Phase 20 leftover) |
| 15 | Third-party audit, OSS-Fuzz, OpenSSF Scorecard ≥ 8 | **Open** | Needs a public repository (row 3) |

## Load baseline

Measured on 2026-12-02 with `hack/load`, on one laptop (Apple M2 Pro, 10
cores). The guard is `cigua guard --local` with `examples/guard/config`, in
front of the mock LLM; the detectors run on the same machine. These numbers
are a baseline, not a capacity guarantee. Re-run on your own nodes.

| Setup | Message | Clients | Throughput | p50 | p95 | p99 |
|---|---|---|---|---|---|---|
| Mock LLM directly (no guard), reference | 200 B | 16 | 63,267 req/s | 0.2 ms | 0.6 ms | 0.9 ms |
| Guard + Coraza/CRS | 200 B | 16 | 1,657 req/s | 8.5 ms | 17.0 ms | 25.2 ms |
| Guard + Coraza/CRS | 16 KB | 16 | 39.5 req/s | 384 ms | 569 ms | 644 ms |
| Guard + Coraza/CRS + ML detectors (CPU) | 200 B | 4 | 9.1 req/s | 440 ms | 595 ms | 724 ms |

What this means:
- **Small chat messages:** with Coraza alone, the guard adds about 17 ms at
  p95 at 1,600+ req/s on one process. That is well within the SLO.
- **Large bodies are expensive with Coraza** (16 KB: about 0.5 s at p95 with
  16 concurrent clients). Set per-direction size limits, scale Coraza
  horizontally, and keep large-document traffic on routes with lighter
  profiles.
- **ML detectors on CPU are the bottleneck** (about 9 req/s). Serve them on
  GPU or with quantized models through KServe (ADR-0013) for production
  throughput. Per-detector p95 ≤ 50 ms needs GPU.
- In the ML run, 99 of 183 responses were blocks. That was the example
  profile's finance-topic guardrail matching the filler text, not
  infrastructure errors. The generator now uses neutral text.
