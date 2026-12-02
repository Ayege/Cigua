# ADR-0013: KServe as the optional serving layer for heavy ML plugins

- Status: Accepted
- Date: 2026-12-02

## Context

Phase 15 brings in plugins that run larger models:
- a vision-language model for image captions;
- Whisper-class models for audio;
- later, the Granite Guardian and NeMo detectors from Phase 10.

Today every plugin runs as a plain Deployment or a local process. Large models
need GPU scheduling, autoscaling to zero, canary rollouts and model storage
that admission can verify. ADR-0001 requires an ADR for CNCF Incubating
projects. KServe has been CNCF Incubating since 2025-09-29, and it was donated
from LF AI & Data.

## Decision

1. KServe is an **optional** serving layer for ML plugins, and is never
   required. The default is still a plain Deployment, which is right for
   small CPU models such as the current HF classifiers, Tesseract and Whisper
   `small` int8.
2. **Plugin contract unchanged.** The gRPC plugin contract (`Detector`,
   `Extractor`) does not change. A plugin served by KServe is a thin gRPC
   wrapper that calls its InferenceService inside the cluster. The guard
   never talks to KServe directly. Plugins stay replaceable, and the core has
   no KServe dependency.
3. **Models are pulled as signed OCI modelcars**
   (`storageUri: oci://...@sha256:`). Thureon's own admission (ADR-0005)
   verifies their signature and scan attestation. Thureon protects its own
   model supply chain with the same controls it sells.
4. **InferenceServices follow ADR-0012:** no egress (NetworkPolicy), Pod
   Security `restricted`, read-only root filesystem, resource limits, and no
   model downloads at runtime.
5. **Helm:** KServe is not a chart dependency. `values.yaml`
   `plugins.<name>.serving: deployment|kserve` renders either a Deployment or
   an `InferenceService`. The KServe CRDs must already be installed.
6. `hack/maturity-gate/allowlist.txt` gets the KServe API module (tier
   `A-adr`, this ADR) only when the operator needs its Go types. Until then
   the manifests are YAML only.

## Consequences

- GPU, scale-to-zero and canaries for heavy plugins come with no core change.
- Model images go through Thureon's own signing and admission path.
- Two serving modes must be tested: the phase 15 e2e uses `deployment`, and a
  nightly kind job uses `kserve`.
- KServe upgrades are the user's responsibility. We document the tested
  range.

## Alternatives considered

- **Ray Serve:** not foundation-governed under CNCF, and Python-centric.
- **NVIDIA Triton:** vendor-governed, and heavier than we need.
- **Plain Deployments only:** fine for CPU models, but no scale-to-zero or
  GPU sharing. Kept as the default.
- **Calling hosted model APIs:** content would leave the cluster (SEC-14).
  Allowed only as off-by-default Tier D adapters (maturity plan §11.5).
