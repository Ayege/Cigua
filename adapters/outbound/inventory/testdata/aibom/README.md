# AI-BOM fixtures

CycloneDX AI-BOMs written by hand from the producers' documented output, for
`TestAIBOM` (B272). Neither tool is vendored or run.

- `cisco-aibom.cdx.json`: the shape `cisco-aibom` 1.10.1 writes, from its
  CycloneDX reporter (`reporters/cyclonedx_reporter.py` in
  github.com/cisco-ai-defense/aibom at tag 1.10.1): CycloneDX 1.6, the
  component type per AI-BOM type (`machine-learning-model`, `application`
  with a `cisco-aibom:type` property, `data`, `file` for skills, `library`),
  `cisco-aibom:*` properties, `bom-ref` as `<name>_<file>_<line>`, and
  secrets as `vulnerabilities` with id `aibom-secret-<bom-ref>`. The project
  publishes no sample output, so the names and values are invented.
- `k8s-aibom-chat.cdx.json`: trimmed from
  `docs/integrations/fixtures/llama-cpp-chat.cdx.json` in
  github.com/GoogleCloudPlatform/k8s-aibom at tag v1.7.0 (one BOM per
  workload, `bom-ref` `workload:<namespace>/<Kind>/<name>`,
  `k8s-aibom:*` properties); digests and ids are placeholders.
