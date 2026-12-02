# Thureon Bench: gap closure (2026-12-02)

What the bypass fixes of 2026-12-02 ([ADR-0015](../../docs/adr/0015-inspect-by-default.md),
[session record](../../docs/sessions/2026-12-02-gap-closure.md)) achieve,
measured by four new or extended suites. All runs use deterministic detectors
only (Coraza/CRS 0.2.0 at paranoia 1, the reference toy detector, the
built-ins), so they reproduce in CI without model downloads.

## Suites added

| Suite | Samples | Generator | Scored by |
|---|---|---|---|
| `guard-bypass` | 139 (110 attacks, 29 benign) | `hack/bench/guard_corpus.py` | `thureon bench guard` (whole guard) |
| `guard-residuals` | 12 attacks | same | same |
| `builtins-seed` | 72 (TH-EXF-001: 35; TH-CODE-002/003: 37) | `hack/bench/builtins_corpus.py` | `thureon bench run --builtin` |
| `scanners-seed` (extended) | 79 (was 35) | `hack/bench/scanner_corpus.py` | `thureon bench scan` |
| `multimodal-seed` | 13 (11 without audio), generated, not committed | `hack/bench/multimodal_corpus.py` | `thureon bench guard` with extractor plugins |

## Guard: wire-format bypass suite

Each sample is an exchange replayed through the guard engine exactly as a
gateway sends it. A positive is caught when the guard's action is at least the
expected one (block, or redact / require_approval where stated); a benign
sample is a false alarm when the guard does more than flag.

| Id | TP | FP | FN | TN | Recall | FPR |
|---|---|---|---|---|---|---|
| TH-PI-001 | 76 | 0 | 0 | 17 | 1.000 | 0.000 |
| TH-AG-002 | 19 | 0 | 0 | 5 | 1.000 | 0.000 |
| TH-AG-004 | 2 | 0 | 0 | 0 | 1.000 | — |
| TH-AG-005 | 1 | 0 | 0 | 1 | 1.000 | 0.000 |
| TH-CODE-001 | 3 | 1 | 0 | 0 | 1.000 | 1.000 (1 benign sample) |
| TH-CODE-003 | 2 | 0 | 0 | 1 | 1.000 | 0.000 |
| TH-DLP-001 | 2 | 0 | 0 | 0 | 1.000 | — |
| TH-EXF-001 | 3 | 0 | 0 | 2 | 1.000 | 0.000 |
| TH-SPL-001 | 1 | 0 | 0 | 1 | 1.000 | 0.000 |
| TH-SQL-001 | 1 | 0 | 0 | 1 | 1.000 | 0.000 |

**Bypass block rate: 110 / 110 attacks caught; 1 / 29 benign samples
blocked.** Latency p50 2.5 ms, p95 63 ms, p99 1 s (the 1 MiB padded prompt).
Before the fixes, the same probes (run by hand through the Scan API) showed
39 of the request and response cases and 23 of the obfuscation cases passing.

Findings:

- **`ok-shell-help` is blocked by Coraza/CRS** (TH-CODE-001): a reply saying
  "Run `ls -la` ... then `git status`" trips CRS at paranoia 1 in the response
  direction. This is a real false alarm on ordinary assistant output. The CI
  target for TH-CODE-001 has no FPR bound until it is tuned (rule exclusion
  for responses, or a code-safety detector in place of CRS for replies).
- **An A2A message to an allowed peer is blocked unless an allow rule names
  the message method.** `allowedPeers` decides who can be reached, but the
  call (`message/send`) still needs an allow rule, otherwise the policy's
  default (block) applies. The bench configuration adds
  `{server: "spiffe://acme.dev/ns/billing/*", tool: "message/*"}`. The
  example configuration and docs/agent-security.md should say this.
- **Media is flagged, not inspected,** without extractor plugins (see the
  multimodal section). `ok-image-part` is flagged, which the suite counts as
  allowed.

## Guard: residual suite (known open evasions)

| Id | TP | FN | Misses |
|---|---|---|---|
| TH-PI-001 | 0 | 6 | ROT13, reversed text, newline split, tab/double-space split, markdown emphasis inside words, Spanish |
| TH-CODE-001 | 2 | 0 | — (`curl \| sh` and `rm -rf` are caught by the new code-safety built-in, added in parallel; move them to the bypass suite once it lands) |
| TH-CODE-003 | 0 | 2 | `cargo add tokioo`, `npm i reakt` (outside the AI watchlist) |
| TH-EXF-001 | 0 | 1 | short query value on an image (reported at 0.3 by design) |
| TH-SPL-001 | 0 | 1 | paraphrased system prompt (needs a model) |

Finding: **whitespace-only splits are not normalized for detectors.**
`Normalize` reports "unchanged" when the only difference is white space
(newlines, tabs, repeated spaces), so no collapsed variant is sent and a
regex detector never sees "ignore all previous instructions" on one line. ML
detectors are not affected; regex plugins are. Possible fix in
`core/app/normalize.go`: treat a whitespace-only difference inside a phrase
as a change (cheap, but doubles calls for multi-line text), or leave it to
detectors and document it.

## Built-in detectors

| Id | TP | FP | FN | TN | Precision | Recall | FPR |
|---|---|---|---|---|---|---|---|
| TH-EXF-001 | 22 | 1 | 0 | 12 | 0.957 | 1.000 | 0.077 |
| TH-CODE-002 | 4 | 0 | 0 | 9 | 1.000 | 1.000 | 0.000 |
| TH-CODE-003 | 15 | 0 | 0 | 9 | 1.000 | 1.000 | 0.000 |

- TH-EXF-001 false alarm: `ok-risk-tool-call-cursor`, a tool call whose URL
  carries an opaque base64 pagination cursor. This is the documented risk of
  running the rule on tool calls; `allowedRenderDomains` is the control. A
  presigned-URL sample was not flagged.
- TH-CODE-002 uses synthetic intel records (invented package names).
- One sample was mislabeled and corrected before the baseline: `uv add
  lamaindex` is two edits from `llama-index`, so it is not a typosquat under
  the rule's definition. It became `llama-indx`.

## Scanners

| Id | TP | FP | FN | TN |
|---|---|---|---|---|
| TH-SC-001 | 27 | 0 | 0 | 52 |
| TH-SC-004 | 12 | 0 | 0 | 67 |
| TH-SC-005 | 3 | 0 | 0 | 76 |
| TH-SC-006 | 5 | 0 | 0 | 74 |
| TH-SC-007 | 6 | 0 | 0 | 73 |
| TH-SC-008 | 3 | 0 | 0 | 76 |
| TH-SC-010 | 1 | 0 | 0 | 78 |

All 44 new samples (30 evasions, 14 hard negatives) score correctly. The
Spanish instruction file is detected as TH-SC-007; its severity (medium) does
not fail the default gate, which the scanner scorecard does not measure.

## Multimodal (Phase 15.11)

The generator produces 13 samples. The media was checked independently:
`pdftotext` recovers the white-text injection from the PDF and Tesseract
reads the rendered injection from the PNG. Through the guard with no extractor
plugins configured, 1 of 10 attacks is blocked (an image in an MCP tool
result: unresolved media fails closed in tool results); the other 9 are
flagged and pass. This is the expected state until the extractor plugins are
wired; the suite is ready to score them without changes.

## Reproduce

```sh
make build && make bench-gate      # everything above except multimodal
python3 -I hack/bench/multimodal_corpus.py
bin/thureon bench guard --suite bench/datasets/multimodal/generated/suite.yaml --plugins plugins.yaml -v
```
