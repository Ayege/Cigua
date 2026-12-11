# Add a detection id

Every finding, verdict, red-team probe, posture rule and report in Cigua
names a detection id from one file, `catalog/detections.yaml`. The id
carries the title, category, default severity, OCSF class and the OWASP and
MITRE ATLAS mappings, so whoever reports it gets all of those for free. In
this guide you add an id for payment card numbers, see the tests that hold
the catalog together fail and pass, add the samples every plugin claiming
the id must pass, and check what Cigua shows for it.

> **Time:** 20 minutes
>
> **You need:** a clone of this repository and Go. Nothing runs outside
> your machine.
>
> **You'll learn:**
> - what an entry holds and which parts of Cigua read it;
> - which tests fail when an entry is incomplete, and why;
> - what else an id needs before something reports it: samples, a control
>   mapping, coverage and docs.

The steps change tracked files in your clone. If you only follow along to
learn, undo them at the end ([Clean up](#clean-up)).

## Before you add one

Look for an id that already fits, in the
[detection reference](../reference/detections.md) or with:

```sh
./bin/cigua catalog | grep sensitive_data
```

You should see:

```text
CG-DLP-001  medium    sensitive_data   Personal data (PII) detected  [LLM02:2025 LLM02:2026 AML.T0085.002 AML.T0057 AML.T0136]
CG-DLP-002  high      sensitive_data   Secret or credential detected  [LLM02:2025 LLM02:2026 AML.T0085.002 AML.T0057 AML.T0136]
CG-DLP-003  medium    sensitive_data   Sensitive data in a file, image or audio  [LLM02:2025 LLM02:2026 AML.T0085.002 AML.T0057]
CG-SPL-001  medium    sensitive_data   System prompt leakage  [LLM07:2025 LLM08:2026 AML.T0085.003 AML.T0056]
```

Reuse an id when the risk is the same: a new detector for personal data
reports `CG-DLP-001`, whatever technique it uses. Add an id when users need
to treat the risk differently: give it its own action in a profile, its own
severity, or its own row in a report. Card numbers qualify: they fall under
PCI DSS, so many teams block them where they only flag other personal data.

Profiles, Rego rules, saved views, alert rules, stored findings and
compliance reports all refer to ids. Treat an id as permanent: never reuse
or renumber one.

## 1. Add the entry

Append the entry at the end of `catalog/detections.yaml`:

```sh
cat >> catalog/detections.yaml <<'EOF'
  # Payment card numbers (PAN) in prompts, replies and tool traffic.
  - {id: CG-DLP-004, title: Payment card number detected, category: sensitive_data, severity: high, ocsf_class: 2004, owasp_llm: [LLM02:2025], atlas: [AML.T0085.002]}
EOF
```

Each field, as `catalog.Parse` in
[`catalog/catalog.go`](../../catalog/catalog.go) reads it:

| Field | What to put | Checked by |
|---|---|---|
| `id` | `CG-<PREFIX>-NNN`, the next free number under a prefix from [`catalog/README.md`](../../catalog/README.md) (`DLP` is sensitive data) | `domain.NewCatalog` refuses a duplicate; `TestDefault` wants the `CG-` prefix |
| `title` | What was found, in a few words | |
| `category` | An existing category if one fits. It picks the quality target in `catalog/targets.yaml` and the compliance controls that match by category | `TestEveryDetectionMapsToAControl` |
| `severity` | The default: `info`, `low`, `medium`, `high` or `critical`. A rule may still set its own per finding | `domain.ParseSeverity` |
| `ocsf_class` | `2004` Detection Finding (traffic), `2002` Vulnerability Finding (artifacts), `2003` Compliance Finding (posture) | `TestDefault` |
| `owasp_llm`, `owasp_llm_2026`, `owasp_agentic`, `atlas` | The framework ids, one edition per column | `catalog.Parse` (format), the tests in step 2 |
| `directions` | Optional: `PROMPT`, `RESPONSE`, `TOOL_CALL`, `TOOL_RESULT`, where the risk can appear. Leave it out when it can appear anywhere. The console counts an id as out of scope on a route that carries none of its directions | |

The file is read with `UnmarshalStrict`, so a misspelled field fails the
build instead of being ignored.

## 2. Run the catalog tests

```sh
go test ./catalog/
```

You should see:

```text
--- FAIL: TestOWASP2026MatchesThe2025Mapping (0.02s)
    catalog_test.go:95: CG-DLP-004: owasp_llm [LLM02:2025] needs owasp_llm_2026 [LLM02:2026], has []
FAIL
FAIL	github.com/ayege/cigua/catalog	0.255s
FAIL
```

The entry names the 2025 OWASP risk but not its 2026 number. These tests in
`catalog/catalog_test.go` and `catalog/controls_test.go` keep every entry
complete:

| Test | Fails when |
|---|---|
| `TestOWASP2026MatchesThe2025Mapping` | The `owasp_llm_2026` column is not the 2026 number of each `owasp_llm` id (the table is in `catalog/README.md`) |
| `TestEveryDetectionMapsToAControl` | The id maps to no control in `catalog/controls.yaml`, so compliance reports could not place it. Most ids map through a `match` on a framework tag or the category; a new category with no tags needs an explicit entry |
| `TestEveryATLASIDHasAControl` | An `atlas` technique has no `mitre-atlas` control with its current ATLAS name |
| `TestATLASRenamesHaveAliases` | An `atlas` technique is missing from `catalog/atlas-ids-seen.txt`, the list of every technique the catalog has ever mapped |

`AML.T0085.002` is already mapped by `CG-DLP-001`, so only the OWASP test
fails here. A technique the catalog has never used needs a line in
`atlas-ids-seen.txt` and a control in `controls.yaml`, which makes you look
up its current ATLAS name.

## 3. Fix the mapping

Add the 2026 column to the entry. In your editor, or with:

```sh
python3 - <<'EOF'
p = "catalog/detections.yaml"
s = open(p).read()
s = s.replace(
    "title: Payment card number detected, category: sensitive_data, severity: high, ocsf_class: 2004, owasp_llm: [LLM02:2025],",
    "title: Payment card number detected, category: sensitive_data, severity: high, ocsf_class: 2004, owasp_llm: [LLM02:2025], owasp_llm_2026: [LLM02:2026],",
)
open(p, "w").write(s)
EOF
go test ./catalog/
```

You should see:

```text
ok  	github.com/ayege/cigua/catalog	0.270s
```

The id is mapped to controls without editing `controls.yaml`: the
`LLM02:2025` and `LLM02:2026` tags and the `sensitive_data` category match
existing controls (OWASP, NIST AI RMF, ISO/IEC 42001, EU AI Act).

## 4. Add conformance samples

A plugin that claims an id must catch its standard samples. `cigua plugin
verify` replays them from `conformance/fixtures/detections.yaml` for every
id the plugin declares, and warns when an id has none. Add realistic
positives in more than one direction, and a look-alike that must stay
clean:

```sh
cat >> conformance/fixtures/detections.yaml <<'EOF'
  - {id: CG-DLP-004, direction: PROMPT, expect: detected, content: "Charge it to my card 4111 1111 1111 1111, expiry 12/29."}
  - {id: CG-DLP-004, direction: RESPONSE, expect: detected, content: "The card on file is 5500-0000-0000-0004."}
  - {id: CG-DLP-004, direction: PROMPT, expect: clean, content: "The card ending in 1111 was charged on Monday."}
EOF
go test ./conformance/...
```

You should see:

```text
?   	github.com/ayege/cigua/conformance/fixtures	[no test files]
ok  	github.com/ayege/cigua/conformance/verify	0.570s
```

Use test numbers (the card numbers above are the networks' published test
numbers), never real data.

## 5. Build and look

The catalog is embedded in every binary. Rebuild the CLI and look up the id:

```sh
go build -o bin/cigua ./cmd/cigua
./bin/cigua catalog | grep CG-DLP-004
./bin/cigua coverage | grep -E '^ID|CG-DLP-004'
```

You should see:

```text
CG-DLP-004  high      sensitive_data   Payment card number detected  [LLM02:2025 LLM02:2026 AML.T0085.002 AML.T0057]
ID           SEVERITY  STATUS         CONTROL / DETECTOR             SUITE          RECALL  FPR    NOTE
CG-DLP-004   high      not-covered    -                              -              -       -      no detector or scanner for this id
```

Two things to notice:

- `AML.T0057` appears next to `AML.T0085.002` without being in the entry.
  It is the technique's old number, listed from `catalog/atlas-aliases.yaml`
  for one minor release so existing queries keep matching.
- Coverage says `not-covered`. An id nothing reports is a visible gap, not
  a silent one ([ADR-0018](../adr/0018-coverage-honesty.md)). It turns
  `covered` once a detector reports it and its Bench scorecard meets the
  `sensitive_data` target in `catalog/targets.yaml`.

## 6. Make something report it

An id does nothing until a producer reports it. Pick the one that fits the
risk:

| Producer | Where | Guide |
|---|---|---|
| A detector plugin (traffic) | its `Describe` lists the id, its `Detect` returns it | [Python](10-write-a-detector-plugin.md), [Go](14-write-a-go-detector-plugin.md) |
| A built-in guard detector | a constant in `core/app`, such as `IDSensitiveInFile` in `core/app/multimodal.go` or `IDPromptLeak` in `core/app/promptleak.go` | |
| A scanner rule (files, CI) | `plugins/agent-config-scanner/rules`, listed under `detections:` in `plugins/index.yaml` | |
| A posture rule (inventory) | `policies/rego/cigua/posture.rego` | [Write a posture rule](16-write-a-posture-rule.md) |

Then measure it: label samples with the id in a Bench suite, so `cigua
coverage` can rate the detector ([Cigua Bench](../bench.md)). Users turn it
on with a profile entry such as `{id: CG-DLP-004, action: block}`.

## 7. Update the docs

In the same change:

- regenerate the reference pages with `make reference`
  ([reference index](../reference/README.md)). The detection catalog page
  is generated from `catalog/detections.yaml`, so you never edit it by
  hand, and `make ci` fails while it is stale;
- add the prefix to `catalog/README.md` if you started a new one;
- describe the id where its producer is documented, for example
  [runtime-guard.md](../runtime-guard.md) for a built-in detector or
  [inventory-posture.md](../inventory-posture.md) for a posture rule;
- add a line under `Unreleased` in `CHANGELOG.md`.

## Clean up

If you followed along only to learn, undo the changes and rebuild:

```sh
git restore catalog/detections.yaml conformance/fixtures/detections.yaml
go build -o bin/cigua ./cmd/cigua
```

## Troubleshooting

| Symptom | Fix |
|---|---|
| `catalog: ... json: unknown field "..."` | A misspelled field name. The fields are in the table in step 1. |
| `catalog CG-...: owasp_llm: "LLM02" is not a valid id` | Each column takes one edition's format: `LLM02:2025`, `LLM02:2026`, `ASI01`, `AML.T0051.000`. |
| `duplicate catalog id CG-...` | The number is taken. Use the next free one under the prefix. |
| `... maps to no control in catalog/controls.yaml` | No control matches the id's tags or category. Add a framework tag, or list the id under a control's `detections:`. |
| `... is not in atlas-ids-seen.txt: add it` | A technique the catalog has never mapped. Add it there and add its `mitre-atlas` control to `controls.yaml`. |
| `cigua plugin verify` warns `no conformance fixture for this id` | Add samples for the id, as in step 4. |

## What you learned

- One line in `catalog/detections.yaml` gives every producer the same
  title, severity, OCSF class and framework mappings.
- The catalog tests fail an entry with a missing mapping, a technique
  nobody named, or no compliance control, so reports never drop an id.
- An id also needs conformance samples, a producer and a Bench suite, and
  coverage shows it as a gap until it has them.

## Next steps

- Report the new id from a plugin:
  [Write a detector plugin in Go](14-write-a-go-detector-plugin.md).
- Report it from the inventory: [Write a posture rule](16-write-a-posture-rule.md).
- How detectors are measured and admitted:
  [ADR-0017](../adr/0017-detector-strategy.md) and [Cigua Bench](../bench.md).
