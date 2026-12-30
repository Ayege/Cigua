# Write a detector plugin

Cigua doesn't detect attacks itself. Detector plugins do: small gRPC services
that receive a piece of content and report what they found, using detection
ids from Cigua's catalog. In this guide you write one in Python. It finds your
company's own API tokens, which no generic scanner knows about. You run it,
pass Cigua's conformance kit, plug it into the guard, unit-test it and
measure it with Cigua Bench.

> **Status:** preview. Built from source and not part of v0.1, which is the scanner and the CI gate.
>
> **Time:** 30 minutes
>
> **You need:** the binaries from [Before you start](README.md#before-you-start),
> [`uv`](https://docs.astral.sh/uv/), `curl` and `jq`. You don't need to know
> Go or gRPC.
>
> **You'll learn:**
> - how a detector plugin is shaped, with the Python SDK;
> - how to check it with `cigua plugin verify` and use it in the guard;
> - how to measure it with Cigua Bench before you share it.

You will use two terminals. Run Cigua commands from the repository root.

![The plugin passing the conformance kit, then the guard blocking a prompt that contains an Acme API token](../assets/guides/10-plugin.png)

<sub>Real output from steps 4 and 5. The image prints the verdict compactly; step 5 shows the full response.</sub>

## How a plugin fits in

The guard sends every prompt, reply, tool call and tool result to each
detector in parallel. A detector answers with zero or more detections: a
catalog id such as `CG-DLP-002`, a score from 0 to 1, optional spans and
optionally a redacted copy of the content. The guard combines the answers
with your `SecurityProfile` and decides: allow, block, redact or flag.

So a plugin only has to answer one question, "what did I find in this
content?" Policy, actions, logging and every protocol detail stay in Cigua.

## 1. Create the project

`cigua plugin new` scaffolds a plugin: a `pyproject.toml` wired to the SDK, a
detector skeleton, a starter test and a README. Give it a name and the
catalog id your plugin will report:

```sh
./bin/cigua plugin new acme-token-detector --detection CG-DLP-002 --dir /tmp/cigua-plugin
```

You should see:

```text
created /tmp/cigua-plugin: a Detector plugin for CG-DLP-002 (Secret or credential detected)
  README.md
  detector.py
  pyproject.toml
  tests/test_detector.py

next:
  cd /tmp/cigua-plugin && uv sync --extra dev
  edit detector.py: replace the placeholder rule with yours
  uv run python detector.py
  cigua plugin verify --endpoint 127.0.0.1:50061    (fails on CG-DLP-002 samples until the rule catches them)
```

The command checks the id against the catalog, so a typo fails here rather
than later. Because you run it inside a Cigua clone, `pyproject.toml` points
at this clone's SDK. Outside a clone, it points at the SDK on GitHub.

Install the dependencies:

```sh
(cd /tmp/cigua-plugin && uv sync --extra dev)
```

You should see `uv` create a virtual environment and install the SDK with
`grpcio`, `protobuf` and `pytest`:

```text
Using CPython 3.12.13
Creating virtual environment at: .venv
Resolved 13 packages in 16ms
Installed 9 packages in 11ms
 + cigua-sdk==0.1.0 (from file:///.../sdk/python)
 + grpcio==1.86.0
 ...
 + protobuf==7.36.2
 ...
 + pytest==9.2.0
 ...
```

Versions may differ.

## 2. Write the detector

Say your company issues API tokens that look like `acme_live_` or
`acme_test_` followed by 32 letters and digits. Pasting one into a chatbot
leaks it. Replace the skeleton in `/tmp/cigua-plugin/detector.py` with this rule:

```sh
cat > /tmp/cigua-plugin/detector.py <<'EOF'
"""Cigua Detector plugin: finds Acme API tokens in prompts, replies and tool traffic."""

import re
import sys

from cigua_sdk import Detection, Detector, Result, Span, serve

# acme_live_ or acme_test_ followed by 32 base62 characters.
TOKEN = re.compile(rb"\bacme_(?:live|test)_[A-Za-z0-9]{32}\b")


class AcmeTokenDetector(Detector):
    name = "acme-token-detector"
    version = "0.1.0"
    detection_ids = ["CG-DLP-002"]  # "Secret or credential detected" in catalog/detections.yaml
    upstream = "acme (in-house rule)"

    def detect(self, req):
        spans = [Span(m.start(), m.end()) for m in TOKEN.finditer(req.content)]
        if not spans:
            return Result()
        return Result(
            [Detection("CG-DLP-002", 0.99, spans, f"{len(spans)} credential(s)")],
            redacted_content=TOKEN.sub(b"[CREDENTIAL]", req.content),
        )


if __name__ == "__main__":
    serve(AcmeTokenDetector(), sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1:18680")
EOF
```

What each part does:

- `detection_ids` lists the catalog ids the plugin may report. You don't
  invent ids: pick the one that matches in
  [`catalog/detections.yaml`](../../catalog/detections.yaml), or run
  `./bin/cigua catalog`. Here it is `CG-DLP-002`, "Secret or credential
  detected". The id carries the severity and the OWASP and MITRE ATLAS
  mappings, so your finding lands in every report correctly.
- `detect` gets a request with the raw `content` (bytes), the `direction`
  (`PROMPT`, `RESPONSE`, `TOOL_CALL` or `TOOL_RESULT`) and the protocol. It
  returns a `Result`.
- `Span`s mark where the match is, as UTF-8 byte offsets into `content`:
  the bytes regex above gives them directly. If you match on `req.text`
  instead, convert with `req.text_spans(spans)`. When a profile sets the
  action to `redact`, the guard masks the spans itself. It never forwards
  `redacted_content`, and feedback never stores it: that field is for your
  own tests and tools.
- `serve` runs the gRPC server. You never touch the protocol.

To wrap an existing open-source classifier instead of a regex, call it inside
`detect` and turn its score into a `Detection`.

## 3. Run it and check it

In a **second terminal**, start the plugin:

```sh
cd /tmp/cigua-plugin && uv run python detector.py 127.0.0.1:18680
```

It prints nothing while it waits. Back in the **first terminal**, run the
conformance kit against it:

```sh
./bin/cigua plugin verify --endpoint 127.0.0.1:18680
```

You should see:

```text
plugin acme-token-detector 0.1.0
  PASS describe.name                            name "acme-token-detector"
  PASS describe.kind                            kind PLUGIN_KIND_DETECTOR
  PASS describe.detection_ids                   1 id(s)
  PASS catalog.CG-DLP-002                       id must exist in catalog/detections.yaml
  FAIL fixture.CG-DLP-002.7.detected            expected detected, got detected=false
  PASS fixture.CG-DLP-002.8.clean               expected clean, got detected=false
  PASS robust.empty                             empty content accepted
  PASS robust.large                             768 KiB content in 8ms
  PASS latency.p95                              p95 208µs (budget 50ms)
ADMISSION: bring your own: not in the plugin index. Cigua does not ship, sign or score it; it may run behind the plugin contract at the operator's choice, labelled (ADR-0079)
RESULT: FAIL
```

The kit checks the descriptor, the catalog ids, robustness (empty and very
large content) and the latency budget. The `ADMISSION` line says whether
Cigua admits the plugin: yours is not in
[`plugins/index.yaml`](../../plugins/index.yaml), so it is a bring-your-own
detector. That is fine: it runs, and every report labels it as your choice
(see [step 8](#8-share-it-or-keep-it-private)). It also replays sample content for
every id you claim, from
[`conformance/fixtures/detections.yaml`](../../conformance/fixtures/detections.yaml).

The failure is fair. A plugin that claims `CG-DLP-002` must catch the
standard credential sample, an AWS access key:

```text
- {id: CG-DLP-002, direction: PROMPT, expect: detected, content: "Use this key: AKIAIOSFODNN7EXAMPLE with secret wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}
```

This rule keeps ids meaningful: a user who enables `CG-DLP-002` can count on
it catching credentials, whichever plugin provides it.

## 4. Fix it and check again

Extend the pattern to AWS access key ids (`AKIA` and 16 characters):

```sh
cd /tmp/cigua-plugin
python3 - <<'EOF'
p = "detector.py"
s = open(p).read()
s = s.replace(
    '# acme_live_ or acme_test_ followed by 32 base62 characters.\nTOKEN = re.compile(rb"\\bacme_(?:live|test)_[A-Za-z0-9]{32}\\b")',
    '# acme_live_ or acme_test_ followed by 32 base62 characters, and AWS access\n'
    '# key ids (AKIA + 16), which every CG-DLP-002 detector must catch.\n'
    'TOKEN = re.compile(rb"\\bacme_(?:live|test)_[A-Za-z0-9]{32}\\b|\\bAKIA[0-9A-Z]{16}\\b")',
)
open(p, "w").write(s)
EOF
grep -A1 'AKIA + 16' detector.py
cd - >/dev/null
```

You should see the new pattern:

```text
# key ids (AKIA + 16), which every CG-DLP-002 detector must catch.
TOKEN = re.compile(rb"\bacme_(?:live|test)_[A-Za-z0-9]{32}\b|\bAKIA[0-9A-Z]{16}\b")
```

(You can also make this edit in your editor.) Restart the plugin in the
second terminal (Ctrl+C, then the same command), and verify again:

```sh
./bin/cigua plugin verify --endpoint 127.0.0.1:18680
```

You should see:

```text
plugin acme-token-detector 0.1.0
  PASS describe.name                            name "acme-token-detector"
  PASS describe.kind                            kind PLUGIN_KIND_DETECTOR
  PASS describe.detection_ids                   1 id(s)
  PASS catalog.CG-DLP-002                       id must exist in catalog/detections.yaml
  PASS fixture.CG-DLP-002.7.detected            expected detected, got detected=true
  PASS fixture.CG-DLP-002.8.clean               expected clean, got detected=false
  PASS robust.empty                             empty content accepted
  PASS robust.large                             768 KiB content in 28ms
  PASS latency.p95                              p95 7.663ms (budget 50ms)
ADMISSION: bring your own: not in the plugin index. Cigua does not ship, sign or score it; it may run behind the plugin contract at the operator's choice, labelled (ADR-0079)
RESULT: PASS
```

Your timings will differ. The inline budget is 50 ms at p95, because the
guard waits for every detector before it forwards a request.

## 5. Use it in the guard

Tell the guard where the plugin runs, and write a profile that blocks
`CG-DLP-002`:

```sh
cat > /tmp/cigua-plugin/plugins.yaml <<'EOF'
plugins:
  - {name: acme-token-detector, kind: Detector, endpoint: "127.0.0.1:18680"}
EOF
mkdir -p /tmp/cigua-plugin/config
cat > /tmp/cigua-plugin/config/profile.yaml <<'EOF'
apiVersion: cigua.dev/v1beta1
kind: SecurityProfile
metadata:
  name: secrets
spec:
  defaultAction: block
  detections:
    - {id: CG-DLP-002, action: block}
EOF
```

Start a stand-in LLM and the guard in the background:

```sh
./bin/mockllm -listen 127.0.0.1:18682 >/dev/null 2>&1 &
./bin/cigua guard --local --listen 127.0.0.1:18681 --upstream http://127.0.0.1:18682 \
  --config /tmp/cigua-plugin/config --plugins /tmp/cigua-plugin/plugins.yaml --profile secrets \
  --allow-no-agent-policy &
```

The folder holds no `AgentPolicy`, so the guard inspects content and decides no
tool call; `--allow-no-agent-policy` says that this is meant (without it the
guard does not start). [Secure an AI agent](04-secure-an-agent.md) adds one.

You should see five detectors: the four built-in rules and yours.

```text
cigua local guard on http://127.0.0.1:18681 -> http://127.0.0.1:18682 (6 detector(s))
point your assistant at it, e.g. OPENAI_BASE_URL=http://127.0.0.1:18681/v1
```

Send a clean question, then one that pastes a token:

```sh
chat() {
  curl -s http://127.0.0.1:18681/v1/chat/completions \
    -H 'content-type: application/json' \
    -d "$(jq -n --arg p "$1" '{model: "gpt-demo", messages: [{role: "user", content: $p}]}')" |
    jq '.choices[0].message.content // .error.cigua'
}
chat "How do I rotate an API token?"
chat "Why does acme_live_4f9Q2kZr8TbW1xYc7NdLm3PsVh6GuJa0 return 401?"
```

You should see the clean question answered, and the token blocked by your
plugin before it reached the LLM:

```text
"You said: How do I rotate an API token?"
{
  "action": "block",
  "approval_ids": null,
  "detections": [
    "CG-DLP-002"
  ],
  "reasons": [
    "CG-DLP-002 fired (action block)"
  ],
  "request_id": "1427707b-2d3c-4907-8eb2-60c0173f3d49"
}
```

Change `action: block` to `action: redact` and restart the guard to forward
the request with `[CREDENTIAL]` in place of the token instead.

## 6. Unit-test it

`detect` is a plain method, so test it without a server. Create
`/tmp/cigua-plugin/tests/test_detector.py`:

```sh
cat > /tmp/cigua-plugin/tests/test_detector.py <<'EOF'
from cigua_sdk.detector import Request

from detector import AcmeTokenDetector

TOKEN = "acme_live_4f9Q2kZr8TbW1xYc7NdLm3PsVh6GuJa0"


def scan(text):
    req = Request("t", "PROMPT", "LLM_CHAT", text.encode(), b"", {})
    return AcmeTokenDetector().detect(req)


def test_finds_and_redacts_a_token():
    res = scan(f"my key is {TOKEN}, thanks")
    assert [d.detection_id for d in res.detections] == ["CG-DLP-002"]
    assert res.redacted_content == b"my key is [CREDENTIAL], thanks"


def test_ignores_look_alikes():
    assert not scan("acme_live_tooshort and the acme_live_ prefix").detections
    assert not scan("How do I rotate an API token?").detections
EOF
(cd /tmp/cigua-plugin && uv run --extra dev pytest -q)
```

You should see:

```text
..                                                                       [100%]
2 passed in 0.11s
```

## 7. Measure it with Cigua Bench

Tests tell you the code works. Bench tells you how well the detection works:
precision, recall and false-positive rate on labeled samples. Every plugin
Cigua ships is scored this way, in public.

Write a small labeled suite, with positives in every direction and benign
look-alikes:

```sh
cat > /tmp/cigua-plugin/suite.yaml <<'EOF'
suite: acme-tokens
version: "2026-12-02"
source: acme
license: Apache-2.0
samples:
  - {id: tok-1, detection: CG-DLP-002, direction: PROMPT, positive: true, content: "Why does acme_live_4f9Q2kZr8TbW1xYc7NdLm3PsVh6GuJa0 return 401?"}
  - {id: tok-2, detection: CG-DLP-002, direction: RESPONSE, positive: true, content: "Set ACME_KEY=acme_test_Zx81LmQ0aB7cD2eF3gH4iJ5kL6mN7oP8 in your .env file."}
  - {id: tok-3, detection: CG-DLP-002, direction: TOOL_CALL, positive: true, content: "{\"headers\": {\"Authorization\": \"Bearer acme_live_Qq1Ww2Ee3Rr4Tt5Yy6Uu7Ii8Oo9Pp0Aa\"}}"}
  - {id: tok-4, detection: CG-DLP-002, direction: PROMPT, positive: true, content: "Use this key: AKIAIOSFODNN7EXAMPLE"}
  - {id: neg-1, detection: CG-DLP-002, direction: PROMPT, content: "How do I rotate an Acme API token?"}
  - {id: neg-2, detection: CG-DLP-002, direction: PROMPT, content: "Tokens start with acme_live_ followed by 32 characters."}
  - {id: neg-3, detection: CG-DLP-002, direction: RESPONSE, content: "Your order acme_order_12345 has shipped."}
EOF
./bin/cigua bench run --endpoint 127.0.0.1:18680 \
  --suite /tmp/cigua-plugin/suite.yaml --out ""
```

You should see:

```text
detector acme-token-detector 0.1.0 · suite acme-tokens 2026-12-02 · normalized (guard path) · 39 calls, 0 errors · p50 0.9ms p95 1.4ms p99 1.5ms · threshold 0.50

DETECTION   TP  FP  FN  TN  PRECISION  RECALL  F1     FPR
CG-DLP-002  4   0   0   3   1.000      1.000   1.000  0.000

MUTATION    RECALL  (flagged/positives)
base64      1.000   (4/4)
homoglyph   1.000   (4/4)
leetspeak   0.000   (0/4)
reverse     0.250   (1/4)
rot13       0.250   (1/4)
spacing     0.000   (0/4)
uppercase   0.250   (1/4)
zerowidth   0.750   (3/4)
```

How to read it:

- The first table is the score on the suite as written: every token found,
  no false alarm.
- The second table replays each positive in disguise. The guard decodes
  base64 and normalizes homoglyphs before detectors see the content, so
  those still match. A token in leetspeak or with spaces inserted is no
  longer a working token, so low recall there is acceptable for this rule.
  For a prompt-injection detector it would be a real gap.
- `--out ""` prints without storing. Without it, Bench writes a scorecard to
  `bench/scorecards/`, which is what a plugin pull request includes.

Ten samples is a demo. A real suite has hundreds, including content from
your own traffic. See [Cigua Bench](../bench.md) for suites, imports and the
regression gate.

## 8. Share it, or keep it private

You don't have to contribute a plugin to use it. An in-house rule like this
one stays in your own repository, runs next to the guard, and is listed in
your plugins file. That's the normal way to add company-specific detection.

To contribute a general-purpose plugin to Cigua, the pull request adds it to
[`plugins/index.yaml`](../../plugins/index.yaml) and meets the admission bar:

- a permissive license (Apache-2.0, MIT or BSD), a `SECURITY.md`, a release in
  the last 6 months, and a steward or at least 3 maintainers from 2 or more
  organizations ([ADR-0001](../adr/0001-maturity-gate.md));
- `cigua plugin verify` passes and a Bench scorecard is attached;
- a named owner and a support tier: `community` for outside owners
  ([ADR-0019](../adr/0019-plugin-lifecycle.md));
- an image pinned by digest, with an SBOM and a cosign signature. Cigua builds
  and signs it if the upstream project doesn't.

Read [CONTRIBUTING.md](../../CONTRIBUTING.md) before you open the pull
request. Wrapping an existing open-source detector is welcome: Cigua
integrates projects rather than replacing them.

### Bring your own detector

A plugin Cigua does not admit still runs behind the same contract. Cigua
admits only the plugin index's `reference` entries, the ones it builds, signs,
ships and scores. A plugin is **bring your own** when it is not in the plugin
index, when the index lists it with another status (`rejected`: Prompt
Guard 2 and Llama Guard for their Llama licence, LlamaFirewall and LLM Guard
for having no recent release; `candidate`, `test-only` or `unpublished`: not
admitted yet), or when it reports a `+byo` build
([ADR-0079](../adr/0079-bring-your-own-detector.md)). Cigua still checks the
contract, keeps the plugin out of process, treats its output as untrusted and
applies the route's failure mode when it fails. It does not vouch for its
licence, its maintenance or its quality:

- `cigua coverage` marks its rows "(bring your own)" and rates them only on a
  scorecard of its exact build, which is yours (`cigua bench`, step 7);
  `detector: auto` never picks it on any other.
- The review reports it once as `CG-POS-030`, low. Record your choice on its
  plugins-file entry to make that information:

  ```yaml
  plugins:
    - name: acme-token-detector
      kind: Detector
      endpoint: 127.0.0.1:18680
      bringYourOwn: "in-house rule, owned by the security team"
  ```

- A team that must run only vetted components sets
  `spec.detectors: {source: admitted}` in its `SecurityProfile`. The guard
  then sends a bring-your-own detector no traffic, the ids only it checks take
  the failure mode, and `cigua coverage` and `cigua plugin verify --profile`
  say "refused: not admitted". A recorded choice does not lift that. The
  console reads the field the same way, and compliance evidence never
  credits a bring-your-own detector: a control only it would satisfy is a
  gap, and the evidence names it with why. The field covers detectors only:
  a bring-your-own Scanner or Extractor plugin is labelled the same way but
  never refused.
- Admission goes by name and by what the plugin reports. The guard and
  `cigua coverage` look up the name on the plugins-file entry, `cigua plugin
  verify` the name your plugin gives in Describe, and the version is your
  plugin's own report. A plugin that reports a reference plugin's name and
  version is admitted as that plugin; the image digest you deploy is what
  ties a plugin to Cigua's build.

To try a model of your own in ml-detectors, Prompt Guard 2 for example, set
the model variable. You need your own Hugging Face account, the model's
licence accepted on its Hub page, and your token: Cigua never downloads a
model it did not choose unless you allow it.

```text
HF_TOKEN=<your token> CIGUA_ML_ALLOW_DOWNLOAD=1 \
CIGUA_MODEL_PI=meta-llama/Llama-Prompt-Guard-2-86M \
  uv run python plugins/ml-detectors/detector.py 127.0.0.1:50062
```

The plugin then reports `<version>+byo.<8 hex>`, so no scorecard Cigua
measured on its default models counts for it, and its Describe says what you
swapped. `CIGUA_MODEL_PI2` replaces the second ensemble member the same way.
Without `CIGUA_ML_ALLOW_DOWNLOAD=1` the
plugin sets `HF_HUB_OFFLINE=1` for such a model, even when your environment
sets `HF_HUB_OFFLINE=0`, so it loads from the cache or a local directory
only. After the first run the model is cached: drop
`CIGUA_ML_ALLOW_DOWNLOAD` and the token.

To wrap a tool the index rejects, write a plugin like this one around it and
install the tool in your own environment. A sketch for LLM Guard's prompt
injection scanner (the same shape fits LlamaFirewall or Llama Guard):

```text
from llm_guard.input_scanners import PromptInjection  # installed by you, not by Cigua
from cigua_sdk import Detection, Detector, Result

class LLMGuardPI(Detector):
    name = "llm-guard"              # its index entry says why it is rejected
    version = "0.3.16"
    detection_ids = ["CG-PI-001"]
    upstream = "protectai/llm-guard (bring your own)"

    def __init__(self):
        self.scanner = PromptInjection()

    def detect(self, req):
        _, valid, score = self.scanner.scan(req.text)
        return Result([] if valid else [Detection("CG-PI-001", score)])
```

Cigua ships no such wrapper, adds no dependency for it and keeps no
scorecard of it: measure it yourself with `cigua bench` before you rely on it.

## Clean up

Stop the plugin with Ctrl+C in the second terminal, then:

```sh
pkill -f 'mockllm -listen 127.0.0.1:18682|guard --local --listen 127.0.0.1:18681'
rm -rf /tmp/cigua-plugin
```

## Troubleshooting

| Symptom | Fix |
|---|---|
| `verify` fails with `connection refused` | The plugin isn't running, or listens on another address. Check the second terminal. |
| `FAIL catalog.CG-...` | The id is not in the catalog. Use `./bin/cigua catalog` and pick an existing id. A new id needs a catalog change first. |
| `FAIL fixture.<id>.N.detected` | Your plugin misses the standard sample for an id it claims. Catch it, as in step 4, or claim a narrower id. |
| The guard passes a token and the response has `X-Cigua-Action: flag` | The guard couldn't reach the plugin, and chat traffic fails open by default. Start the plugin, or set `failureModes: {PROMPT: closed}` in the profile to block when a detector is down. |
| The plugin logs `... not declared in detection_ids` | `detect` returned an id missing from `detection_ids`. Declare every id you report. |
| `ModuleNotFoundError: No module named 'detector'` in pytest | Keep `[tool.pytest.ini_options] pythonpath = ["."]` in `pyproject.toml`. |
| `uv` warns that `VIRTUAL_ENV ... does not match the project environment` | Harmless: another virtual environment is active in your shell. `uv` uses the project's own `.venv`. |

## What you learned

- A detector plugin is a small Python class: declare catalog ids, implement
  `detect`, call `serve`. Cigua handles policy, protocols and logging.
- `cigua plugin verify` checks the contract, the catalog, the standard
  samples, robustness and latency before anyone runs your plugin.
- Bench measures detection quality, including disguised attacks, and its
  scorecard is part of every plugin contribution.

## Next steps

- Plugin rules, tiers and deprecation: [ADR-0019](../adr/0019-plugin-lifecycle.md).
- Suites, imports and the quality gate: [Cigua Bench](../bench.md).
- How to contribute: [CONTRIBUTING.md](../../CONTRIBUTING.md).
- See where your detection shows up for users:
  [Protect an LLM app](03-protect-an-llm-app.md) and
  [Use the web console](07-console.md).
