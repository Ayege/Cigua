# Inventory and posture: AI-SPM (M6)

## Discovery sources

| Source | What it finds | Command |
|---|---|---|
| Kubernetes | Model servers (vLLM, TGI, Ollama, Triton, SGLang, llama.cpp, KServe), LLM gateways, MCP servers, agents (image patterns or `cigua.dev/*` labels); exposure, auth, privileged, literal secrets, cluster-admin, SPIFFE id, AgentPolicy coverage, modelcar signing enforcement. AgentPolicy coverage counts only AgentPolicies in `--policy-namespaces` (default `cigua-system`, as the operator's `-policy-namespaces`; ADR-0047, B217), so an AgentPolicy elsewhere, which no guard enforces, does not hide `CG-POS-010`. An agent is covered only when its SPIFFE id is valid and a policy pattern matches it (B192) | `cigua inventory --cluster [--policy-namespaces NS[,NS]]` (also `cigua posture`) |
| Filesystem | Models (with digests, signatures), datasets, MCP servers in client configs (read as the agent-config scanner reads them: every client's layout, JSON with comments, per-project servers in `~/.claude.json`, while an OpenTelemetry Collector's `extensions`, the key goose also uses, are not taken for servers; picked by the scanner's file names, and under any other name by content, so a JSON or JSONC file with a server map, a Codex TOML `[mcp_servers.NAME]` table or goose YAML counts, B328; in the [Go module cache](#dependency-trees) by file name only), Agent Skills (trust state), AGENTS.md, prompts. Models that code, notebooks, Dockerfiles, Compose files, Kubernetes manifests, configuration, CI and scripts name, and the images that serve models ([how](#models-named-in-code), and [what is left out](#what-the-filesystem-source-does-not-list)) | `cigua inventory --path DIR` |
| Traffic (zero-code) | LLM provider calls per service from OBI / OTel spans (GenAI semconv when present), gateway bypass | `cigua inventory --otlp spans.jsonl --gateway-host HOST` |
| Hugging Face Hub | One model per reference with its provenance (B268): `author`, `author_trusted` (on `--hf-trusted-author`, compared without case), `gated` (`false`, `auto`, `manual`, or `unknown` when the reply does not say), `last_modified`, `pickle_files` (files a pickle loader reads: `.pkl`, `.pickle`, `.joblib`, `.dill`, `.npy`, `.pt`, `.pth`, `.ckpt`, `.bin`, under the reference's path), `revision` (the commit). Reads the Hub's model-info reply with the fetcher's client, limits and network rules (`HF_ENDPOINT`, `HF_TOKEN`); downloads no file. The asset's location is the reference as given, so its id stays the same from commit to commit | `cigua inventory --hf-model hf://ORG/REPO[@REVISION][/PATH] [--hf-trusted-author NAME]` (also `cigua posture`, `cigua bom`) |
| Cloud | AWS (SageMaker, Bedrock agents, custom models, knowledge bases, guardrails, invocation logging, S3 training data, IAM roles AI services assume with broad policies), Azure (Azure OpenAI, AI Foundry, Content Safety, AI Search, Machine Learning, service principals with broad roles) and Google Cloud (Vertex AI endpoints, models, datasets, Workbench, service accounts with broad roles) via Cloud Custodian output (ADR-0007) | `cigua inventory --custodian DIR` |
| AI-BOM files | What [Cisco AI BOM](https://github.com/cisco-ai-defense/aibom) (`cisco-aibom`: models, agents, MCP servers, datasets and skills in code, containers and IaC; the secrets it reports) and [k8s-aibom](https://github.com/GoogleCloudPlatform/k8s-aibom) (the models each Kubernetes workload serves) wrote as CycloneDX. Neither tool is run or bundled (B272) | `cigua inventory --aibom PATH` (a BOM file, or a directory of `.json` BOMs; repeatable) |

The filesystem source reads every JSON, JSONC, TOML and YAML file up to
5 MiB (the agent-config scanner's limit; symlinks and other non-regular
files are skipped) to find MCP configs under any name, but decodes only those
whose bytes hold a server map key or a key letter written as a `\u` escape.
It reads eight files at a time, and lists what it finds in the order of the
tree, a file's servers by name, on every run. Most of its time on a large tree
is reading: the code it reads for the models it names costs the most.

### Dependency trees

What a dependency brings with it is not the project's configuration.

- `node_modules`, `vendor`, `.venv`, `venv`, `__pycache__` and `.git` are
  skipped whole: the source does not enter them, so nothing in them is listed
  or counted, an MCP config under its own name (`.mcp.json`) included.
- In the Go module cache (`go/pkg/mod`) an MCP client config is found **by its
  file name alone** (the agent-config scanner's names, `.claude.json` and
  Codex's `.codex/config.toml`): a JSON, TOML or YAML file of any other name
  there is not looked at for a server map. Models, datasets, skills, prompts
  and the models code names are listed as anywhere else.

A tree that `--path` names is read like any other, by name and by content:
`cigua inventory --path node_modules` finds what is in it.

### Models named in code

The filesystem source lists each model that code, a notebook, a container
file, configuration, CI or a script names, at `FILE#NAME` with its `line`:

- a name where a model is expected: an argument, field, constant or flag
  called `model` or the like (`model="gpt-4o"`, `EMBEDDING_MODEL=...`,
  `--model acme/tiny`), also as the default of a setting;
- what a client or a loader is given (`ChatOpenAI("gpt-4o")`,
  `from_pretrained("acme/tiny")`, `ollama pull qwen3`), a Hugging Face address
  and the model constants of the OpenAI and Anthropic SDKs;
- a Hugging Face address (`org/name`) given as the default of a setting
  called `model` (or `checkpoint`, `weights`, `lora`, `adapter`, `vae`,
  `tokenizer`, `encoder`) and `path` or `dir`, such as `model_path='acme/tiny'`,
  `MODEL_PATH=${MODEL_PATH:-acme/tiny}`, `--model-path`, `lora_path` or a Go
  flag (`flag.String("model-path", "acme/tiny", ...)`). Only a value shaped
  like an address counts: `data/train`, `pretrained_models/bert`, `./x/y`,
  `s3://b/k`, `app/models`, `run1/best`, a template or a name with more than
  two parts is a path, and so is the value of `model_output_path`, `data_path`
  or `models_path`. The folders are a list: a project's own folder that is not
  on it, such as `exp42/bert`, is listed as a model;
- not a dataset or a Space: an address given with `repo_type="dataset"` (or
  `type`, `repoType`), to `load_dataset` and anything else with "dataset" in
  its name (also under another name: `import load_dataset as fetch`), as the
  default of a parameter of a function about datasets or one that takes a
  `dataset`, to a function of the file that hands it on to such a call, or
  `hf download --repo-type dataset` in a script, is left out. A `repo_type`
  that a name holds is read where the name is given one string, and only that
  one (`kind = "dataset"`); a keyword of a call gives it to that call only, and
  one that a parameter holds is not known, so the address stays listed. A name
  that says `model` (`model="acme/tiny"` given to `build_dataset`) is still a
  model, and so is a name that a model is also loaded from where it is used
  (`from_pretrained(repo_id)`, `pipeline(model=repo_id)`), whatever the
  function is called or else takes. A name is followed through at most three
  calls, and the following reads about 20 tokens for each token of the file;
- the setting itself when the name comes from one, as `${APP_MODEL}` with
  `unresolved: "true"`: which model it is, only the deployment knows;
- the image of a model server (vLLM, Ollama and the others the Kubernetes
  source knows), with `serves_models: "true"`.

Such a model is an endpoint, not a model with files: there is no signature
that `CG-POS-005` could check, so naming one raises no finding. The AI-BOM
has it as a `machine-learning-model` all the same (`named_model`). Nothing is
run or downloaded, and Cigua needs no language's parser: one reader splits
every language into names, strings and signs, and looks back from a string to
what it is given to. A value shaped like an API key, or given to a name with
`key`, `token`, `secret`, `password`, `pass`, `auth` or `credential` in it, is
not listed. A key without a known prefix that nothing names as one, such as the
second value of a pair `("gpt-4o", "...")`, cannot be told from a name.

How well it works is measured by the protocol in
[`hack/eval/model-names`](../hack/eval/model-names/PROTOCOL.md). On six
repositories it had not seen it lists 203 of the 522 models their code
names (39%), and 66 of the 269 names it lists outside catalogues have no
label, 53 of them Hugging Face datasets
([report](../bench/reports/2026-12-20-models-named-in-code.md)). These are the
numbers of the reader before it read the default of a `model_path`-like name,
which it had taken for a file path, the most it missed, and before it left
datasets out. Both were fitted on these six repositories and on the ten of the
development set: on them it now lists 357 of the 522 models with 51 names
without a label, 2 of them datasets, and 51 of the development set's 52. Those
numbers say how well the rules were fitted, not how well they work; the
protocol scores them once on a third set.

On a third set of six repositories, scored on 2026-12-28, the reader lists 183
of 228 models (80%), and 2 of its 202 names have no label
([report](../bench/reports/2026-12-28-models-named-in-code-third-set.md)). Neither
of the two changes had anything to act on there: the reader before them lists
the same names, so the higher share comes from the repositories. It misses
most the value of a header match in a gateway's YAML and a setting named for a
role (`default_embedder`).

### What the filesystem source does not list

`cigua inventory`, `cigua bom` and `cigua posture` count, by kind, the files
whose models they did not list, and name them in a note on stderr, so json,
sarif and bom output stays pure:

- **lists of many models**: a file with more than 40 names is a provider's
  catalogue or a price table, not what the application uses;
- **tests that name a model**: test files, fixtures and snapshots, by their
  path (`tests/`, `testdata/`, `test_x.py`, `x.test.ts`);
- **files too large or not readable**: over 5 MiB (a `~/.claude.json` with a
  long history can be, and then its MCP servers are missing too). JSON and
  TOML that size is data and counted only under an MCP client's name.

The AI-BOM carries the same statement, because it travels without the terminal:
its `compositions` entry is `unknown` for the BOM's subject, and the metadata
property `cigua:not_read` names the files. A source that failed, for example
on a path that does not exist, is named there too. `cigua compliance report
--bom` repeats the statement in the OSCAL results (`assessment-results.json`).
A BOM without that entry makes no statement; it does not claim to be complete.

A directory that cannot be read does not stop the source: the rest of the tree
is listed, and the source reports the error.

Not counted, although they can name a model:

- [dependency trees](#dependency-trees) (`node_modules`, `vendor`, virtual
  environments), which are skipped, an MCP config under another name in the Go
  module cache, and symbolic links, which are not followed;
- prose (Markdown, comments, docstrings, help texts), package manifests, lock
  files and interface texts in one language (`i18n/messages/de.json`);
- a name the code computes or passes on (`model=args.model`), and a name
  without a digit or a dash that stands alone (`whisper.load_model("tiny")`);
- scripts without an extension, and template files such as `.tpl`.

A file under two `--path` values is counted twice. The inventory page of
`cigua ui` does not show the note. Cisco AI BOM reads code with a language
model; its output adds to the list with `--aibom`, and a model that both find
under the same name is one asset. One that Cisco AI BOM gives a storage address
(`cisco-aibom:storage_uri`) is a model with files, and is listed beside the name.

### AI-BOM files and merging sources

`--aibom` reads BOMs whose `metadata.tools` names `cisco-aibom` or
`k8s-aibom`; a BOM from any other tool is refused, not guessed at. Each
asset gets the location Cigua's own source gives the same thing, so the
sources describe one asset rather than two:

- `cisco-aibom`: an MCP server or agent found in a file is `FILE#NAME`, as
  the filesystem source locates MCP servers, and a skill is its directory.
  A model with a `cisco-aibom:storage_uri` is a model; one the code calls by
  name only (a hosted API model such as `gpt-4o`) is an endpoint, as there
  is no artifact whose signature `CG-POS-005` could check. A secret the tool
  reports (`aibom-secret-*`) sets `secrets_in_config` on its component
  (`CG-POS-003`). Libraries and ML platform pieces are not assets.
- `k8s-aibom` writes one BOM per workload (`bom-ref`
  `workload:NAMESPACE/Kind/NAME`); the operator keeps it in the `AIBOM`
  resource's `status.bomDocument.inline.data`, so export that to a file
  first. Each model is `NAMESPACE/model/NAME`, with `used_by`, confidence
  and evidence; an inference workload is `NAMESPACE/kind/NAME`, as the
  Kubernetes source locates it, with the `models` it serves.

`app.DiscoverAssets` merges every report of one asset id, from one source
or several: the properties add up, the source listed first wins a conflict
(in `cigua inventory`: filesystem, Kubernetes, traffic, Custodian, Hugging Face, then AI-BOM files), and the
merged asset lists its sources in the `sources` property. A risk flag's
`true` (`secrets_in_config`, `privileged`, `executes_code`,
`cluster_admin`, `excessive_permissions`, `public`, `malicious`) wins
whatever the order, so one source cannot hide a risk another saw, and a
later `true` of any other property (`signed`, `via_gateway`, `cmk`) never
clears a finding. Before B272 only the first report was kept. The BOM files
are read as untrusted input (32 MiB per file, at most 10,000 files per
directory and 100,000 components per BOM, regular files only, every value
cut and cleaned; T257).

## Posture rules (Rego `cigua.posture`)

CG-POS-001 public endpoint without auth · 002 MCP over plain HTTP · 003
plaintext secrets · 004 privileged workload · 005 unsigned model (signed or
admission-enforced passes) · 006 cluster-admin · 007 untrusted skill · 008
public dataset · 009 unpinned image · 010 agent without AgentPolicy · 011 LLM
calls bypassing the gateway · 012 known-vulnerable AI package or MCP server ·
013 known-malicious AI package or MCP server · 029 Hugging Face model with
risky provenance: pickle files, not gated (or gating unknown) and an author
not on `--hf-trusted-author` (medium; B268).

### Cloud AI services (CG-POS-022 to 026)

Run the policy file for your cloud from `deploy/custodian/` with Cloud
Custodian, then `cigua posture --custodian out`. Each cloud asset carries
its provider, account (subscription or project), region and resource id.
The same five facts are read for all three clouds:

| Rule | Severity | Finding |
|---|---|---|
| `CG-POS-022` | medium | A cloud AI service is reachable from public networks (the message says when a private endpoint is missing) |
| `CG-POS-023` | medium | It accepts API keys (local authentication) |
| `CG-POS-024` | low | It is not encrypted with a customer-managed key |
| `CG-POS-025` | medium | It has no audit or invocation logging |
| `CG-POS-026` | medium | A service or agent has no guardrail |

Identities an AI workload can run as that hold broad roles are reported as
`CG-POS-006`, with a remediation for their cloud (B33):

- Google Cloud: service accounts with owner, editor or admin roles
  (`gcp-ai-inventory.yaml`).
- AWS: IAM roles whose trust policy lets SageMaker, Bedrock or Bedrock
  AgentCore assume them and that hold `AdministratorAccess`,
  `PowerUserAccess`, `IAMFullAccess` or the SageMaker or Bedrock full-access
  policy, or whose policies allow IAM writes (attaching or putting role
  policies, new policy versions, trust-policy changes, new users or access
  keys) (`aws-ai-iam.yaml`). The roles listed are the matched policy names
  and IAM actions. A role trusted by no AI service is not reported.
- Azure: service principals and managed identities with Owner, Contributor,
  User Access Administrator, Role Based Access Control Administrator, Azure
  AI Administrator or Cognitive Services Contributor at subscription or
  management-group scope (`azure-ai-iam.yaml`). Azure gives no link from an
  assignment to the AI resource that uses the identity, so, as on Google
  Cloud, every service principal with such a role is reported; one asset per
  principal and subscription lists all its broad roles.

Azure OpenAI with public network access is reported as 022 and
023, no longer as `CG-POS-001`: it is authenticated, so "public, no auth"
was wrong.

The Azure and Google Cloud policies, and the AWS and Azure IAM policies
(`aws-ai-iam.yaml`, `azure-ai-iam.yaml`), were checked against the Custodian
0.9.53.0 source, not run: run `custodian validate` on them before first
use. A Go test parses every file in `deploy/custodian/` and checks that each
resource type and fact it uses is one Cigua reads. Run the IAM file with the
inventory file for the same cloud into one output directory:
`custodian run -s out deploy/custodian/aws-ai-inventory.yaml deploy/custodian/aws-ai-iam.yaml`.
Not covered, because Custodian has no resource type: Vertex AI Agent
Engine and Vector Search index endpoints. Databricks and Snowflake Cortex are
not covered either: no mature open-source collector reads them (Custodian
and Prowler have no Databricks or Snowflake provider, Databricks' Security
Analysis Tool is not open source, Steampipe's CLI is AGPL-3.0), and a Cigua
collector would add vendor SDKs and need a live account to build
([ADR-0007](adr/0007-cloud-custodian.md) update 2026-12-11, B275). The Custodian output directory is
read as untrusted input (size bounds, regular files only, sanitized values).

### Kubernetes hardening: Kubescape reports (off by default)

[Kubescape](https://kubescape.io) (CNCF Incubating,
[ADR-0073](adr/0073-kubescape-posture-reports.md)) checks workloads against
the NSA/CISA, MITRE and CIS controls. Run it yourself, then give Cigua the
JSON report; Cigua neither runs nor bundles it (B273):

```sh
kubescape scan --format json --output report.json
cigua posture --cluster --kubescape report.json   # its findings on the AI workloads Cigua found
cigua import kubescape report.json                # every failed control
```

Each control that failed on an object is a finding: `CG-EXT-002` (OCSF 2003), source
`import/kubescape`, the control id as `rule_id` and at the start of the title
(`C-0017 Immutable container filesystem`), Kubescape's severity, and a
message naming the paths and the fix Kubescape gives. Passed, skipped and
excepted controls are left out, and no value from the scanned objects is
copied. `posture` keeps the findings on objects the inventory holds (the
object's `namespace/kind/name` is an asset's location), attaches them to
that asset, and adds them to the table, the PolicyReports and `--fail-on`;
it prints how many it left out. Without `--cluster` (or k8s-aibom BOMs) the
inventory holds no Kubernetes objects and every Kubescape finding is left
out. The report is read as untrusted input (128 MiB, 100,000 failed
controls, refused whole otherwise; T257). Kubescape's SARIF is no
substitute: it holds no findings for a cluster scan.

## Threat intel (CG-POS-012 / 013)

Cigua checks the packages your agents and assistants actually run against
current advisories from [OSV.dev](https://osv.dev) (GitHub advisories, PyPA,
npm, CVE and the OpenSSF malicious-packages feed), without waiting for a
Cigua release ([ADR-0011](adr/0011-threat-intel-feed.md)).

```sh
cigua intel sync --path .          # refresh the local cache (watchlist + packages found here)
cigua posture --path . --fail-on high
cigua intel list --malicious       # what the cache knows
```

- **What is checked:** every package an MCP server config launches (`npx`,
  `bunx`, `npm exec`, `pnpm dlx`, `yarn dlx`, `bun x`, the `create-` package of
  `npm init`/`create`, `pnpm create`, `yarn create` and `bun create` (B416;
  for `yarn create` the Yarn 1 name, which always adds `create-`),
  `uvx`, `uv tool run`,
  `pipx run`, also behind `cmd /c`, a shell, `env`, PowerShell or `npx -c`,
  after the runner's own value flags (`npx --loglevel L X`, B419; when a
  flag the table lacks may or may not take a value, both readings: the one
  without a value is the asset's `package`, the others are listed in
  `also_packages` as `ecosystem:name@version` and matched against the
  advisories too, as are the packages of the line `npx -c` runs, B419
  audit; and a launch behind a reserved word, an assignment, a command that
  runs the one after it (`exec`, `time`, `nohup`, `timeout`, cmd's `call`)
  or a command substitution of a shell line, B561; a shell's options and
  `--` after `-c`, B641; a runner among the arguments of any other command
  (`stdbuf`, `eval`, `xargs`, `start`, `iex`), which the scanner reports at
  `low` as found behind a command the reader does not unwrap, B642; a line with more than
  32 commands or 4 launchers deep is read as far as that, and the server is marked
  `launch_unread: "true"`, the agent-config scanner reports it as
  `CG-SC-004` (high); and the packages it installs beside the one it runs: `uvx --with`,
  `uv run --with`, the `-p` of a create command, B415); read by the
  agent-config scanner's launch reader,
  `core/app.Launches`, B333;
  Claude, Cursor and VS Code formats), and the AI packages in
  [`catalog/ai-packages.yaml`](../catalog/ai-packages.yaml) found in
  requirements, pyproject, `uv.lock`, `poetry.lock`, `go.mod`, `package.json` and
  `package-lock.json`. General dependencies are left to osv-scanner, Trivy
  or Grype.
- **Offline:** the cache (`$CIGUA_INTEL_DIR`, default
  `~/.cache/cigua/intel` or the OS equivalent) is read by `inventory`,
  `posture` and `bom`. A re-sync downloads only new or changed records.
  `--osv-url` points at a mirror.
- **Pin your versions.** Vulnerabilities and reports on specific
  compromised releases need the installed version. An unpinned package is
  flagged only when it is malicious in every version.
- **Privacy:** only package names, ecosystems and versions are sent to OSV.
- **Continuous:** `.github/workflows/intel.yml` syncs daily and opens an
  issue listing new advisories, Bench datasets with new upstream samples,
  and what a new MITRE ATLAS release changes for the catalog's mappings.
  In your own pipelines, set `intel: "true"` on the `actions/scan` action.

## Outputs

- `AIAsset` resources and `wgpolicyk8s.io/v1alpha2` PolicyReports
  (`cigua-ai-posture` per namespace, ClusterPolicyReport for cloud/files),
  maintained by the operator's inventory loop (`--inventory-interval`). A
  result carries `properties.asset_id` when its finding names an asset; the
  console's [finding graph](console.md#pages) joins on it.
  The loop keeps the AIAssets through `app.DiscoverAssets` and its
  `ports.AssetStore` (`inventory.AIAssets`): each run creates and updates
  them, keeps the `register` people wrote and hands it to posture, and
  removes the operator's AIAssets that were not found again (B214). A run
  in which a source failed (listing deployments was refused, say) removes
  none: what that source would have found is unknown, not gone, and the
  operator logs the source's error. The Kubernetes source fails when any
  list it reads fails (Deployments, StatefulSets, Services, Ingresses,
  ClusterRoleBindings, AgentPolicies, ScanPolicies, KServe
  InferenceServices; KServe that is not installed is not an error), and
  still returns what the other lists found. A property read from a list
  that failed is `unknown` rather than a guess (`exposure` without
  Services or Ingresses, `cluster_admin` without ClusterRoleBindings,
  `agent_policy` without AgentPolicies), and no posture rule fires on
  `unknown` (B485).
  The same reports carry the coverage gaps of each SecurityProfile in the
  policy namespaces (`CG-POS-020`, `CG-POS-021`) and the settings that
  weaken protection (`CG-POS-028`), rated as `cigua coverage` rates them,
  each on the object it is about; the built-in profile's go to the
  ClusterPolicyReport ([ADR-0018](adr/0018-coverage-honesty.md) amendment,
  B308). A review that fails is logged and sets the gauge
  `cigua_policy_review_failed` to 1 (alert `CiguaPolicyReviewFailing`,
  B510), and the run still publishes the posture findings with the last
  review's findings (B456). A report whose
  namespace has no finding left is emptied, so a fixed weakness stops
  showing as fail; until a review has run since the operator started, no
  report is emptied (B449). The PolicyReport CRDs ship with Kyverno. Without them the loop still
  writes the AIAssets, counts the findings it could not publish in
  `cigua_posture_findings_unpublished` and logs that once
  ([operations](operations.md#posture-policyreports-are-missing), B383).
- CycloneDX 1.7 AI-BOM (`cigua bom`, or `cigua inventory --format bom`),
  validated against the official schema.
- `cigua posture` prints the findings (`--format table|json|ocsf|sarif`)
  on stdout and its "N assets, M posture findings" line on stderr, so
  json, ocsf and sarif output is pure (B461), writes them as PolicyReports with `--policyreport FILE`, and exits 1 at
  or above `--fail-on SEVERITY`. Every flag is listed by `-h` and in the
  [CLI reference](reference/cli.md#cigua-posture) (B409).
- Falco runtime rules for AI workloads (`deploy/falco/cigua-ai-rules.yaml`):
  shells in model servers, pickle-exploit process trees, credential reads,
  runtime model tampering, agents launching network tools.

```sh
hack/e2e/phase7-posture.sh   # kind: AIAssets + PolicyReports + AI-BOM + Falco validation
```
