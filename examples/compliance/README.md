# Compliance evidence example (Phase 20)

`register.yaml` is a small AI system register: two `AIAsset` manifests with
`spec.register`. The `support-bot` entry is deliberately missing the
`accuracy_robustness` control its high risk tier requires, so posture rule
`TH-POS-017` reports it and the evidence report shows a named gap.

```sh
thureon keygen --out signer
thureon compliance report --framework eu-ai-act \
  --register examples/compliance/register.yaml \
  --config examples/guard/config --plugins examples/guard/plugins.yaml \
  --bench bench/scorecards --key signer.key -o out/eu-ai-act
thureon compliance verify out/eu-ai-act --key signer.pub
thureon compliance cards --register examples/compliance/register.yaml --bench bench/scorecards -o out/cards
```

`hack/e2e/phase20-compliance.sh` runs the whole exit criterion. See
[docs/compliance.md](../../docs/compliance.md).
