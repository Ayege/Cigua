# Find your AI assets and fix posture issues

You list every model, MCP server, Agent Skill, prompt and AGENTS.md file in
a source tree, export them as a CycloneDX AI-BOM, and check them against
posture rules and live threat intelligence. You then fix a finding and gate
CI on the rest. You can't protect AI assets you don't know about, and most
AI incidents start with a misconfiguration, not an exotic attack.

> **Status:** preview. Built from source and not part of v0.1, which is the scanner and the CI gate.
>
> **Time:** 10 minutes (plus about a minute for the threat-intel download)
>
> **You need:** a built repo (`make build`); network access for step 6
>
> **You'll learn:**
> - how to inventory AI assets and write an AI-BOM
> - how to read, fix and gate posture findings
> - how to catch vulnerable and malicious AI packages

All commands run from the repository root against the example repos in
[`examples/`](../../examples/). Point `--path` at your own repository when
you are ready.

## 1. Inventory a repository

```sh
./bin/cigua inventory examples/vulnerable-agent-repo
```

The folder can also be given as `--path DIR`, once for each folder. One that
does not exist is an error, not an empty list.

You should see:

![cigua inventory output: a table of eight AI assets with kind, name, location, source and key properties](../assets/guides/06-inventory.png)

```
KIND        NAME            LOCATION                SOURCE      KEY PROPERTIES
agents_md   AGENTS.md       AGENTS.md               filesystem  []
mcp_server  remote-crm      .mcp.json#remote-crm    filesystem  [transport=http]
mcp_server  filesystem      .mcp.json#filesystem    filesystem  [transport=stdio]
mcp_server  installer       .mcp.json#installer     filesystem  [transport=stdio]
mcp_server  github          .mcp.json#github        filesystem  [secrets_in_config=true transport=stdio]
model       classifier.pkl  models/classifier.pkl   filesystem  []
prompt      support.prompt  prompts/support.prompt  filesystem  []
skill       pdf-helper      skills/pdf-helper       filesystem  [trust=unknown]
8 assets
```

Cigua reads MCP client configs (Claude, Cursor, VS Code), model files,
datasets, skills, AGENTS.md and prompts, and the models that code,
configuration and scripts name (this repository names none). A note below the
table counts the files whose models are not listed, such as tests. Already the key properties hint at
problems: a secret in an MCP config, an MCP server over plain HTTP, a skill
nobody has reviewed.

## 2. Get the inventory as JSON

Use JSON when a script or another tool consumes the inventory.

```sh
./bin/cigua inventory --format json --path examples/vulnerable-agent-repo \
  | grep -A9 '"Kind": "model"'
```

You should see:

```
    "Kind": "model",
    "Name": "classifier.pkl",
    "Location": "models/classifier.pkl",
    "Digest": "sha256:d85f11d3b14c58d436e648dc17066b3f50bb66e9e7a11295a2942ec19a29d5ea",
    "Source": "filesystem",
    "Properties": {
      "format": "pkl",
      "signed": "false"
    },
    "Discovered": "2026-12-02T18:11:28.147874-04:00"
```

Every file asset carries a SHA-256 digest, so you can tell when a model or
AGENTS.md changes.

## 3. Write an AI-BOM

An AI-BOM is a bill of materials for AI components. Cigua writes CycloneDX
1.7, the format SBOM tools and auditors already read.

```sh
mkdir -p /tmp/cigua-guide
./bin/cigua bom --path examples/vulnerable-agent-repo > /tmp/cigua-guide/ai-bom.json
grep -E '"(specVersion|type)"' /tmp/cigua-guide/ai-bom.json | sort | uniq -c
```

You should see:

```
   1           "type": "application",
   5       "type": "application"
   3       "type": "file"
   1       "type": "machine-learning-model"
   1   "specVersion": "1.7",
```

MCP servers are `application` components, the model is a
`machine-learning-model`, and skills, prompts and AGENTS.md are `file`
components. The extra `application` entry is Cigua itself, listed as the
tool that produced the BOM. When files were left unread, or a source failed,
the BOM says so too: its `compositions` entry is `unknown`, because those
files may name a model or may not, and the metadata property
`cigua:not_read` names them. Attach this file to a release, or hand it to
your SBOM tooling.

## 4. Evaluate posture

```sh
./bin/cigua posture --path examples/vulnerable-agent-repo
```

You should see:

```
SEVERITY  DETECTION   LOCATION               SOURCE   MESSAGE
high      CG-POS-003  .mcp.json#github       posture  mcp_server github has plaintext secrets in its configuration
medium    CG-POS-002  .mcp.json#remote-crm   posture  MCP server remote-crm uses plaintext HTTP
medium    CG-POS-005  models/classifier.pkl  posture  model classifier.pkl has no verified signature
medium    CG-POS-007  skills/pdf-helper      posture  agent skill pdf-helper is not trusted (state "unknown")

8 assets, 4 posture findings
note: no threat-intel cache; run `cigua intel sync` to check AI packages and MCP servers for known vulnerabilities
```

Each finding names a rule (`CG-POS-*`), the asset, and what is wrong. The
rules are Rego, the same policy bundle the cluster uses. The full list is in
the [inventory and posture reference](../inventory-posture.md#posture-rules-rego-ciguaposture).
The `note` goes away once you sync threat intel in step 6.

## 5. Fix a finding: trust a reviewed skill

The clean example repo has one finding: its skill was never evaluated.

```sh
./bin/cigua posture --path examples/clean-agent-repo \
  --trust-store /tmp/cigua-guide/trust.json
```

You should see:

```
SEVERITY  DETECTION   LOCATION              SOURCE   MESSAGE
medium    CG-POS-007  skills/release-notes  posture  agent skill release-notes is not trusted (state "unknown")

6 assets, 1 posture findings
...
```

Scan the skill. If the scan passes, Cigua records it as trusted, bound to
its content digest:

```sh
./bin/cigua skill evaluate --store /tmp/cigua-guide/trust.json \
  examples/clean-agent-repo/skills/release-notes
```

You should see:

```
No findings.

skill release-notes sha256:409305b01c86: trusted (scan passed)
```

Cigua also prints a `note:` that there is no skill indicator feed in the cache:
no feed of [known malicious skills](../threat-intel.md#known-malicious-skills)
is published yet.

Run posture again with the same trust store:

```sh
./bin/cigua posture --path examples/clean-agent-repo \
  --trust-store /tmp/cigua-guide/trust.json
```

You should see:

```
No findings.

6 assets, 0 posture findings
...
```

Because trust is bound to the digest, any edit to the skill makes it
untrusted again until someone re-evaluates it. A skill that fails the scan
is recorded as `revoked` instead: try it on
`examples/vulnerable-agent-repo/skills/pdf-helper`, which exits with code
`1` and `revoked (scan failed: 3 finding(s))`.

> **Note:** Without `--store` and `--trust-store`, both commands use
> `.cigua/trust.json` in the current directory. That is what you want in
> your own repo, where you commit the trust store.

## 6. Check AI packages against threat intelligence

Posture can flag AI packages and MCP servers with known vulnerabilities or
malware reports. First, download current advisories from
[OSV.dev](https://osv.dev) into a local cache:

```sh
./bin/cigua intel sync --path examples/vulnerable-agent-repo
```

You should see (counts change as advisories are published):

```
66 packages checked; 1913 advisories cached in /Users/you/Library/Caches/cigua/intel (1913 new, 0 updated)

ID                   SEVERITY  KIND           PACKAGES                                                   SUMMARY
GHSA-26p8-2jq9-3vq9  critical  vulnerability  PyPI:mlflow                                                MLflow vulnerable to remote code execution on unauthenticated servers ...
...
```

The sync sends only package names, ecosystems and versions to OSV. After
that, `inventory`, `posture` and `bom` work offline from the cache.

Now make a small app that pins two AI packages:

```sh
mkdir -p /tmp/cigua-guide/app
printf 'litellm==1.82.7\ntransformers==4.30.0\nrequests==2.32.3\n' \
  > /tmp/cigua-guide/app/requirements.txt
./bin/cigua posture --path /tmp/cigua-guide/app
```

You should see:

![cigua posture flags transformers and litellm as known-vulnerable and litellm 1.82.7 as malicious](../assets/guides/06-posture.png)

```
SEVERITY  DETECTION   LOCATION                       SOURCE   MESSAGE
critical  CG-POS-012  requirements.txt#transformers  posture  PyPI transformers 4.30.0 has 29 known vulnerabilities (GHSA-29pf-2h5f-8g72, GHSA-37mw-44qp-f5jm, ...
critical  CG-POS-012  requirements.txt#litellm       posture  PyPI litellm 1.82.7 has 20 known vulnerabilities (GHSA-3cv6-jpf6-8222, GHSA-4g5m-c9r5-49xf, GHSA-...
critical  CG-POS-013  requirements.txt#litellm       posture  PyPI package litellm is reported malicious (MAL-2026-2144)

2 assets, 3 posture findings
```

`CG-POS-012` means known vulnerabilities. `CG-POS-013` means a malware
report: litellm 1.82.7 was a compromised release. `requests` is not an AI
package, so Cigua leaves it to general scanners such as osv-scanner.

To see what the cache knows about one package:

```sh
./bin/cigua intel list --package litellm --malicious
```

You should see:

```
ID             SEVERITY  KIND       PACKAGES      SUMMARY
MAL-2026-2144  critical  MALICIOUS  PyPI:litellm  Malicious code in litellm (PyPI)

1 of 1913 cached advisories (last sync 2026-12-02T22:00:03Z)
```

> **Warning:** Pin versions. Cigua needs the installed version to match
> vulnerabilities and compromised releases. An unpinned package is flagged
> only when every version is malicious.

## 7. Gate CI on posture

`--fail-on` sets the lowest severity that fails the command:

```sh
./bin/cigua posture --path examples/vulnerable-agent-repo --fail-on high
echo "exit code: $?"
```

You should see the four findings from step 4, then:

```
exit code: 1
```

The `high` plaintext-secret finding fails the gate. Use `--fail-on critical`
to start softer, and tighten it once the backlog is fixed.

## 8. Write PolicyReports

Kubernetes tools such as Kyverno's Policy Reporter read the
`wgpolicyk8s.io` PolicyReport format. Write the findings in that format:

```sh
./bin/cigua posture --path examples/vulnerable-agent-repo \
  --policyreport /tmp/cigua-guide/policyreport.yaml
head -17 /tmp/cigua-guide/policyreport.yaml
```

You should see the findings table, then `PolicyReports written to
/tmp/cigua-guide/policyreport.yaml`, then:

```
apiVersion: wgpolicyk8s.io/v1alpha2
kind: ClusterPolicyReport
metadata:
  labels:
    app.kubernetes.io/managed-by: cigua
  name: cigua-ai-posture
results:
- category: AI posture
  message: mcp_server github has plaintext secrets in its configuration
  policy: CG-POS-003
  properties:
    asset_id: mcp_server-e09e65c89cf7
    asset_kind: mcp_server
    location: .mcp.json#github
    remediation: Move secrets to a secret store and reference them.
  result: fail
  rule: Plaintext secrets in AI workload configuration
```

Each result carries a remediation. In a cluster, the Cigua operator keeps
these reports up to date for you.

## Going further: clusters, traffic and cloud

Not run by this guide. The same `inventory`, `bom` and `posture` commands
take other sources:

| Flag | Discovers |
|---|---|
| `--cluster` | Model servers, LLM gateways, MCP servers and agents in the current kubeconfig's cluster |
| `--otlp spans.jsonl --gateway-host HOST` | LLM calls seen in OpenTelemetry spans, including calls that bypass your gateway |
| `--custodian DIR` | SageMaker, Bedrock, Azure OpenAI and Vertex AI resources from Cloud Custodian output |

See the [inventory and posture reference](../inventory-posture.md) for what
each source finds. In CI, the `actions/scan` action runs the threat-intel
check when you set `intel: "true"`.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `note: no threat-intel cache` | Run `./bin/cigua intel sync`. Point other commands at a non-default cache with `--intel-dir`. |
| `note: models and servers named only in these files ...` | Expected for a tree whose tests name models, or with a list of more than 40 models: [what is left out](../inventory-posture.md#what-the-filesystem-source-does-not-list). Cisco AI BOM reads code with a language model; add its output with `--aibom`. For `configuration files too large or not readable`, make the file readable, or cut it to under 5 MiB. |
| `intel sync` times out or fails | It needs `https://api.osv.dev`. Behind a proxy or offline, use `--osv-url` with a mirror, or copy a synced cache directory and pass `--intel-dir`. |
| No `CG-POS-012` for a package you know is vulnerable | Pin the exact version, and check the package is listed in [`catalog/ai-packages.yaml`](../../catalog/ai-packages.yaml). General dependencies are out of scope. |
| A skill is still untrusted after `skill evaluate` | Pass the same file to `--store` and `--trust-store`. Also check you did not edit the skill after evaluating it. |

## What you learned

- `inventory` lists your AI assets; `bom` writes them as a CycloneDX 1.7
  AI-BOM.
- `posture` turns the inventory into findings you can fix, gate on with
  `--fail-on`, and export as PolicyReports.
- `intel sync` adds vulnerable and malicious AI packages and MCP servers to
  posture, and later runs work offline.

## Next steps

- Keep the advisories behind these findings fresh, offline or on a
  schedule: [Keep threat intel current](09-keep-threat-intel-current.md).

- [Use the console](07-console.md): see inventory, posture and coverage in
  the browser.
- [Red team your LLM app](05-red-team.md): attack the endpoints you found.
- [Inventory and posture reference](../inventory-posture.md): every source,
  rule and output.
