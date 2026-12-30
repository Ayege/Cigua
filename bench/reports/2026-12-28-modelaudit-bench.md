# ModelAudit on Bench's scanner suite, beside Cigua's pickle scanner and picklescan (2026-12-28)

[ADR-0050](../../docs/adr/0050-pickle-scanner-licences.md) names ModelAudit as
the candidate to replace picklescan. This is its score on Bench, at commit
`1a4c306b` of Cigua.

**Read this first.** The suite
([`bench/datasets/scanners`](../datasets/scanners/suite.yaml), version
2026-12-28) was written by Cigua and **Cigua's scanner was developed against
it**, so Cigua's full score says only that it passes its own tests. The
numbers for the other two say which of these cases they cover, not how they do
on files in general. On files nobody wrote for the test,
[round 4](2026-12-22-fresh-model-files-round-4.md) ran the same ModelAudit
version: of 921 new files with no attack it flagged 546 (59%; 148 of them
because the test had cut GGUF files short), Cigua 31 and picklescan none.

## Result

Detection `CG-SC-001`. A sample is caught, or flagged, when the scanner
reports anything under that id. No scan errored.

| Samples (attacks, benign) | | Cigua's pickle scanner | picklescan 1.0.5 | ModelAudit 0.3.3 |
|---|---|---|---|---|
| Pickle files, 28 (24, 4) | attacks caught | **24** | 17 | **24** |
| | benign flagged | **0** | **0** | 1 |
| All model files, 47 (35, 12) | attacks caught | **35** | 17 | **35** (34 by a finding of its own) |
| | benign flagged | **0** | **0** | 1 |
| Whole suite, 99 (35, 64) | attacks caught | **35** | 17 | **35** (34 by a finding of its own) |
| | counted as false alarms | **0** | **0** | 2 |

**Correction (2026-12-29).** Until 2026-12-29 Bench counted a file a tool could not read as caught, because the
wrapper reports it at high severity. Counted as Bench does since, such a file is
an error and no catch: picklescan catches 15 with 2 not read (`pickle-zlib-joblib`,
`pickle-tar-legacy`) where the table says 17, ModelAudit 34 with 1 not read
(`safetensors-trailing-pickle`) where it says 35, and Cigua's figures are the same,
as it left no file unread. picklescan's two were identified in a run of the same
version on 2026-12-29; its table was not scored again.
The scorecards in the folder are as first
counted.

- **Pickle files** are the samples named `pickle-*`. **All model files** adds
  the Keras, GGUF, ONNX, safetensors, tokenizer and chat template samples.
- **picklescan's misses.** Among the pickle files: the pickle renamed, with no
  extension or named `.safetensors`, compressed with gzip, bzip2 or xz, and in
  a `.npy` object array. It was given the sample's directory, as the wrapper
  is, where it opens the names it knows. Given each of those seven files by
  name it finds the first three and not the other four (it crashes on the
  `.npy`). The other 11 misses are formats it does not read (Keras, GGUF,
  ONNX, safetensors, chat templates).
- **ModelAudit's one attack without a finding of its own** is
  `safetensors-trailing-pickle`, a pickle after the last tensor: it reports
  "Tensor data does not cover entire file" at `info` and exits 2, a scan that
  did not finish. The wrapper reports that as not scanned, as the other
  wrappers do, so Bench counts it.
- **ModelAudit's false alarms.** `pickle-benign-torch-state`, a plain PyTorch
  state dict, for `torch._utils._rebuild_tensor_v2` "without inert import
  initialization proof". torch was not installed (below), and whether it flags
  the same file with torch installed was not tried. `skill-python-exfil` is a
  harmful skill script, labelled `CG-SC-006`; ModelAudit reads it as a pickle
  and as embedded code and reports it, which the suite counts as a false alarm
  of `CG-SC-001`.
- Cigua's 35 include none that are only a "not scanned" finding.
- **Four ModelAudit catches are warnings only**, no critical finding: the Keras
  Lambda layer, the bad safetensors header and the two templates that build
  names with `join`. Its own check fails on a warning.
- picklescan and ModelAudit are not meant to find the other six ids of the
  suite (MCP configs, skills, instructions, secrets), and neither is Cigua's
  pickle scanner; their zero recall there is not a result.

## How it was run

- **ModelAudit 0.3.3** (MIT, PyPI), the latest release on 2026-12-28.
  `modelaudit[h5,onnx,joblib]==0.3.3` compiled with hashes against the versions
  in [`tools-round4.txt`](../../hack/eval/model-files/tools-round4.txt) and
  installed with `--require-hashes --only-binary :all:` in its own virtual
  environment (Python 3.12, macOS arm64). SHA-256 of the two wheels, checked
  against PyPI's:
  - `modelaudit-0.3.3-py3-none-any.whl`
    `2b69f141aa91f5fa00ebe2e18c340ec7ae16287e54ea44120808acc952769ab8`
  - `modelaudit_picklescan-0.2.1-cp310-abi3-macosx_11_0_arm64.whl`
    `876c7b78a570c10cc0733f66428838a2548677722e8734bd31934956cb548bb8`
- **Static only.** torch and xgboost were not installed: ModelAudit's scanners
  that load a file need one of them. No sample was unpickled or loaded by any
  tool here.
- **No network.** Every scan ran under `sandbox-exec` with the network denied,
  ModelAudit with its telemetry off (`PROMPTFOO_DISABLE_TELEMETRY=1`,
  `NO_ANALYTICS=1`; it reports usage to PostHog otherwise) and `--no-triage`.
- **picklescan 1.0.5** from the hashed
  [`requirements.txt`](../../plugins/upstream-scanners/picklescan/requirements.txt)
  of its image.
- **The command**, for each scanner `pickle`, `picklescan`, `modelaudit`:

  ```sh
  cigua bench scan --scanner NAME --plugins plugins.yaml --concurrency 3 --out DIR
  ```

  with, in `plugins.yaml`, `cigua-pickle-scanner` for `pickle` and
  `python3 plugins/upstream-scanners/wrap.py picklescan` and `... modelaudit`
  for the other two. The two smaller sets are the same suite file cut to the
  sample ids above, beside a copy of the corpus.
- **Scorecards:** [`2026-12-28-modelaudit-bench/`](2026-12-28-modelaudit-bench),
  one for each scanner and set. They are not in `bench/scorecards`, which
  `cigua coverage` and the console read to rate what Cigua ships. Their
  latencies were measured on a heavily loaded laptop and compare nothing.
