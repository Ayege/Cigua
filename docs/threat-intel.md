# How Cigua stays current

New vulnerabilities, hijacked package releases and attack techniques appear
every week. This page explains how that knowledge reaches Cigua, and how Cigua
uses it to detect threats in your code, your CI and your live AI traffic.

To do it hands-on, follow [Keep threat intel current](guides/09-keep-threat-intel-current.md).

## Two kinds of knowledge

Cigua keeps two kinds of knowledge apart, because they change at different
speeds and carry different risks.

| | Threat data | Detection logic |
|---|---|---|
| **What** | Advisories for AI packages and MCP servers; registry name lists; indicators of known malicious skills (built, no feed published yet) | Detector plugins, rules, scanners, attack probes, the AI package watchlist |
| **Changes** | Daily | Weekly to monthly |
| **How it reaches you** | `cigua intel sync` writes a local cache. No Cigua upgrade | A new Cigua or plugin release, after a quality gate |
| **Example** | A new malicious release of `litellm` is reported on Monday. Your next sync knows about it | The OWASP Core Rule Set adds a SQL-injection rule. A Cigua release ships it once Bench shows no loss in quality |

Threat data is facts, so Cigua takes it as soon as it is published. Detection
logic can make things worse as well as better, so it goes through a measured
gate before it ships.

## How threat data flows

```mermaid
flowchart LR
  subgraph sources["Public sources"]
    OSV["OSV.dev<br/>GitHub advisories · PyPA · npm · CVE<br/>OpenSSF malicious packages"]
    REG["Registry name lists<br/>PyPI Simple API · npm"]
    FEED["Skill indicator feed, signed<br/>(none published yet)"]
  end
  SYNC["cigua intel sync<br/>(daily, or on demand)"]
  CACHE[("Local cache<br/>advisories.json · names/<br/>skill-indicators.json")]
  subgraph uses["Read offline by"]
    POS["cigua posture · scan action<br/>CG-POS-012 / 013"]
    GRD["guard (local and in-cluster)<br/>CG-CODE-002 / 004"]
    INV["inventory · AI-BOM"]
    SCN["cigua scan · cigua ci<br/>CG-SC-016"]
  end
  OSV --> SYNC
  REG --> SYNC
  FEED -->|"signature checked"| SYNC
  SYNC --> CACHE
  CACHE --> POS
  CACHE --> GRD
  CACHE --> INV
  CACHE --> SCN
```

### Sources

- **[OSV.dev](https://osv.dev)**, run by the OpenSSF. It combines GitHub
  security advisories, the Python Packaging Advisory database, npm advisories,
  CVE records and the
  [OpenSSF malicious-packages](https://github.com/ossf/malicious-packages)
  feed (`MAL-*` records).
- **Registry name lists** for the hallucinated-package check: the PyPI Simple
  API and the npm `all-the-package-names` package. They are downloaded only
  when you ask for them (`--names`), because they are large: about 40 MB and
  25 MB.

- **The skill indicator feed**: digests, near-copy signatures and addresses of
  known malicious skills, with `--indicators`. See
  [Known malicious skills](#known-malicious-skills).

You can point each source at a mirror (`--osv-url`, `--pypi-names-url`,
`--npm-names-url`) or give Cigua a name list you produce yourself
(`--names-list`).

### What Cigua asks about

Cigua is not a general dependency scanner. It tracks what is specific to AI
applications:

- the AI packages on its watchlist,
  [`catalog/ai-packages.yaml`](../catalog/ai-packages.yaml): LLM and agent
  frameworks, MCP SDKs, provider SDKs and routers, model serving and ML
  libraries (65 today);
- every package an MCP client config launches (`npx`, `uvx`, `pipx` and
  similar), watchlisted or not, when you sync with `--path`;
- the watchlisted packages your repository pins in requirements files,
  `pyproject.toml`, uv and Poetry locks, `go.mod`, `package.json` and
  `package-lock.json`.

For your other dependencies, use a general scanner such as osv-scanner, Trivy
or Grype, and import its SARIF.

Only package names, ecosystems and versions are sent to OSV. Nothing about
your code, prompts or traffic leaves your network.

### The local cache

`cigua intel sync` writes everything to one directory: `CIGUA_INTEL_DIR`, or
`<user cache dir>/cigua/intel` by default.

- `advisories.json` holds the advisories, written atomically, so a reader
  never sees half a file.
- `names/` holds the registry name snapshots.
- `skill-indicators.json` holds the last good skill indicator feed, who signed
  it, and the newest version seen from each signer.
- Later syncs download only new or changed records. A daily sync takes
  seconds.
- `--report FILE` writes what is new as Markdown, for a ticket or a channel.
- A name list that is implausibly small, or that shrank by more than 20%
  since the last sync, is refused and the previous snapshot is kept. A broken
  upstream download can't switch the check off.

Every command reads the cache offline. CI jobs and air-gapped clusters work
between syncs, and nothing is fetched while a request waits.

## How Cigua detects threats with it

The same cache drives detections at two stages: before you ship (posture) and
while the system runs (the guard).

### Before you ship: posture

`cigua posture` and the scan action's `intel` input match the packages in your
repository against the cache:

| Detection | Fires on | Severity |
|---|---|---|
| `CG-POS-012` | A known-vulnerable version of a tracked AI package or MCP server. The finding names the advisory and the version to upgrade to | From the advisory (medium when the advisory has none) |
| `CG-POS-013` | A package or version with a malicious-package report | Critical |

How matching works:

- **The version decides.** A vulnerability applies only if the version you
  use is affected, so Cigua needs the version from a pin or a lock file.
- **Unpinned names match only reports that cover every version.** If two
  releases of `litellm` were hijacked, an unpinned `litellm` is not flagged;
  `litellm==1.82.7` is. Otherwise every mention of a popular package would
  fail your build.
- **One flaw, one finding.** The same flaw published as GHSA, PYSEC and CVE
  is reported once, under the GHSA id.
- Version comparison covers SemVer and the common PEP 440 forms. OSV's
  explicit version lists are used first.

With an empty cache, `posture` prints a note and skips these two checks
instead of failing.

### While it runs: the guard

An AI assistant or agent that installs packages is a supply-chain risk. The
guard checks every model reply (`RESPONSE`) and every tool call (`TOOL_CALL`)
for install commands and dependency lists:

| Detection | Fires on | Needs |
|---|---|---|
| `CG-CODE-002` | Install of a package version with a malicious-package report | Advisories in the cache |
| `CG-CODE-003` | Install of a name one edit away from a watchlisted package (a typosquat), or from an untrusted source: a plaintext or bare-IP index, or a direct URL | Nothing: the watchlist ships with Cigua |
| `CG-CODE-004` | Install of a PyPI or npm name that does not exist in the registry: a hallucinated name an attacker may register ("slopsquatting") | A name snapshot (`--names`). Scores 0.45, so a profile must lower the threshold to act on it |

The guard recognizes `pip`, `uv`, `poetry`, `pipx`, `conda`, `mamba`, `npm`,
`yarn`, `pnpm`, `bun`, `cargo`, `go get` and `go install`, `gem` and `bundle`,
and package runners such as `npx`, `uvx`, `pnpm dlx` and `npm exec`. It also
reads dependency lists in replies: requirements blocks, `package.json`
objects, `pyproject` and `setup.py` arrays, and Poetry tables.
The full rules are in the [runtime guard reference](runtime-guard.md#built-in-detectors).

How the guard keeps current:

- It re-reads the cache at most every 5 minutes, so a sync reaches a running
  guard without a restart.
- If the cache becomes unreadable, it keeps the last good copy. A broken
  cache can't disable detection.
- It never looks a package up in a registry on the request path. That would
  add latency and leak the package names your users install.

## Known malicious skills

> **No feed is published yet.** The format, the checks and the matching are
> built and tested with made-up skills. The first real indicators wait until
> the [wild-skill test](../hack/eval/wildskills/PROTOCOL.md) is scored without
> them, so nobody can say yet how much this catches. You can build and sign a
> feed of your own today.

Malicious skills in the wild are mostly copies of each other. A feed of
indicators finds a copy, a slightly changed copy, and code that contacts an
address of a known campaign. It says nothing of a new campaign: that is the
work of the rules ([ADR-0086](adr/0086-skill-indicator-feed.md)).

Every match is `CG-SC-016` and names the campaign and the source:

| What matched | Severity |
|---|---|
| The whole skill, or one of its files (SHA-256 after line endings and trailing spaces are evened out) | Critical |
| A text file with almost the same wording | High |
| An address of the campaign, in code that opens a connection. An address that is only mentioned is not reported | High |

Every command that scans files compares with the cached feed, offline, and
prints one line that says which feed was used. With no feed, or one past its
last day, the line says that the skills were checked by the rules alone. The
line is a `note:` on stderr, once per run however many skills there are. It is
never on stdout, in a report or in the step summary, it is no finding, and it
does not change the exit code. `--no-indicators` on `cigua scan` and `cigua ci`
leaves out the comparison and the line. `cigua attest scan` and `cigua skill
evaluate` have no such flag, because others trust what they record.

### Which feed is accepted

`cigua intel sync --indicators` fetches the feed and its signature. It refuses
a feed that is not signed by the expected signer, or that is expired, dated in the
future, older than the last one, changed under the same version number, or
suddenly more than a fifth smaller. Then it exits with `2` and the last good
feed stays.

| Whose feed | Flags | Needs |
|---|---|---|
| The project's (the default) | `--indicators` | `cosign` 3.1.6 or later on PATH |
| A fork's, or an organisation's, signed by its own workflow | `--indicators-url`, `--indicators-identity`, `--indicators-issuer` | The same |
| Your own, signed with a key | `--indicators-url`, `--indicators-key` | A key from `cigua keygen` |

### Your own feed

```sh
go run ./hack/skill-feed record -campaign internal-0001 -date 2026-12-29 \
  -source "security team" -source-url https://git.example.org/security/reports \
  -licence computed-by-cigua -own SKILL.md -o records/internal-0001.json path/to/bad-skill
go run ./hack/skill-feed build -records records -benign path/to/good-skills -o feed.json
cigua keygen --out feed
go run ./hack/skill-feed sign -key feed.key feed.json
cigua intel sync --no-watchlist --indicators --indicators-url feed.json --indicators-key feed.pub
```

A record holds digests and no text of the skill. `-own` is for files the
campaign wrote itself. `-benign` leaves out, and names, whatever a harmless
skill has too. The cache holds one feed, so add your records to the project's
in one build if you want both.

### Publishing the project's feed

This part is for the maintainer of the project, or of a fork that publishes its
own feed. The maintainer reviews every record and issues every feed. The
workflow `skill-feed` signs only in the GitHub environment `skill-feed`, where
each run waits for a required reviewer.

**Once, before the first feed** (needs administrator rights on the repository):

1. Make the repository public first. On the Free, Pro and Team plans GitHub
   offers required reviewers on public repositories only.
2. Open **Settings**, **Environments**, **New environment**, and name it
   `skill-feed`.
3. Tick **Required reviewers**, add the maintainer, and save the protection
   rules. Leave **Prevent self-review** off while one person both starts and
   approves the runs; turn it on when there is a second reviewer.
4. Untick **Allow administrators to bypass configured protection rules**.
5. Under **Deployment branches and tags** choose **Selected branches and
   tags** and add the branch `main`.

Steps 2, 3 and 5 as a command. GitHub documents no field for step 4, so do that
one on the page:

```sh
gh api --method PUT repos/Ayege/Cigua/environments/skill-feed --input - <<JSON
{
  "reviewers": [{"type": "User", "id": $(gh api users/Ayege --jq .id)}],
  "prevent_self_review": false,
  "deployment_branch_policy": {"protected_branches": false, "custom_branch_policies": true}
}
JSON
gh api --method POST repos/Ayege/Cigua/environments/skill-feed/deployment-branch-policies \
  -f name=main -f type=branch
```

**Check it**, at any time:

```sh
sh hack/skill-feed-protection.sh            # or: ... OWNER/REPO
```

It exits `0` when a reviewer is required and administrators cannot bypass it,
`1` when not, with the reason, and `2` when it cannot tell. It needs `jq` and a
signed-in `gh` with read access to the repository, not administrator rights. On
a public repository anybody can read the same answer without an account, at
`https://api.github.com/repos/Ayege/Cigua/environments/skill-feed`.

**For each feed:**

1. Merge the records, reviewed as
   [the list for reviewers](../hack/skill-feed/records/README.md) says.
2. Start the workflow: `gh workflow run skill-feed.yml --ref main -f days=90`.
3. Open the run, check that its commit is the one you reviewed, and approve it
   under **Review deployments**.
4. Start it again before the last day of the feed. Clients stop using a feed
   that is past it.

The first step of the run makes the same check and stops the run when the job is
not in the environment `skill-feed`, or no reviewer is required. That matters
because GitHub creates an environment that a workflow names and nobody set up,
with no protection at all. With one maintainer the approval is a second look by
the same person, not by a second one.

## Keeping the cache fresh

A cache is only as current as its last sync. `cigua intel list` shows the
last sync time, and the skill indicator feed when there is one.

| Where Cigua runs | What refreshes it |
|---|---|
| Laptop or VM | You: run `cigua intel sync` daily, for example from cron |
| CI | The scan action with `intel: true` syncs on each run, before the gate |
| Kubernetes (Helm, `intel.enabled=true`) | The worker refreshes advisories (`intel.syncAdvisories`, on by default) and the registry name lists (`intel.syncNames`) in a shared volume every `intel.interval` (24 hours). The guard and the console read that volume. Add packages beyond the watchlist, such as the ones your MCP servers launch, with `intel.advisoryPackages` (`ECOSYSTEM:NAME`). The worker needs egress to `api.osv.dev`, `pypi.org` and `registry.npmjs.org`, or mirrors |
| The Cigua project | A daily workflow syncs, checks the Bench datasets for new samples, compares the catalog's MITRE ATLAS mappings with the latest ATLAS release, and opens one GitHub issue listing what is new. A canary step that fails (names, Bench pins, ATLAS) does not stop the issue: it is listed there and the job ends red. An `@name` in the quoted advisory text notifies nobody, and a body past GitHub's limit is cut at 60,000 bytes |

## How detection logic stays current

Detection logic changes through releases, each one measured before it ships.

- **Upstream detectors and scanners.** Dependabot opens a pull request every
  week for each upstream project Cigua wraps: Coraza and the OWASP Core Rule
  Set, garak, ModelScan, picklescan, Betterleaks (its upstream image), and
  the ML detectors (Presidio, transformers). Upstream releases often add
  rules, signatures and probes.
  Each pull request runs the [Cigua Bench](bench.md) gate, so an upgrade
  merges only if detection quality holds.
- **The AI package watchlist.** Adding a package is a one-line change to
  `catalog/ai-packages.yaml`. It widens what `intel sync` tracks and what the
  typosquat check protects.
- **Benchmark data.** The daily workflow checks whether the public datasets
  Bench pins have new samples. New samples become new test cases, and a
  detector that misses them shows up in the scorecards.
- **Your own traffic.** A guard started with `--retain-blocked-prompts FILE`
  writes each blocked prompt as a red-team probe. Replaying that file
  (`cigua redteam run --suite regression --probes FILE`) makes sure today's
  attack stays blocked after every upgrade ([red teaming](red-teaming.md)).
- **Coverage stays honest.** `cigua coverage` and the console show, for every
  detection, whether a deterministic control or a measured detector covers
  it, or nothing does ([ADR-0018](adr/0018-coverage-honesty.md)).
- **Framework mappings.** Each detection maps to OWASP and MITRE ATLAS ids
  (`catalog/detections.yaml`). See [Framework mappings](#framework-mappings).

### Framework mappings

| Framework | How a new edition is noticed |
|---|---|
| MITRE ATLAS | The daily workflow compares the catalog with the latest release (`hack/catalog-diff`). It lists the mapped techniques the release moved or removed, renamed ones, ones whose description changed, and new techniques. Each line names the detections that map the technique and what to edit |
| OWASP LLM and Agentic Top 10 | Not compared. OWASP publishes these lists as documents, with no machine-readable list or release feed. A new edition is added by hand, as a new column ([catalog](../catalog/README.md)) |
| AVID | Not compared. The catalog maps no AVID ids, and its database has had no update since March 2026 |

The workflow only reports. A person changes the catalog in a reviewed pull
request, because whether a detection still fits a technique is a judgement.
The workflow needs only read access to do this.

A job that opened that pull request itself would need `contents: write` and
`pull-requests: write`. It could apply only the mechanical edits: the new
`atlas_version`, a renamed technique's control title in
`catalog/controls.yaml`, and an alias line for a moved id. A removed or
moved technique still needs a person to choose the new mapping. Cigua does
not ship that job.

## Vulnerabilities in Cigua itself

Cigua follows the same practice for its own code:

- CI runs `govulncheck` on every shipped binary (`make vuln`) and fails on a
  reachable known vulnerability.
- Dependabot updates Go modules, GitHub Actions (the workflows and the
  composite actions in `actions/`), the npm packages
  (`sdk/typescript`, `console/backstage-plugin-cigua`), the uv and pip
  projects and the Dockerfiles weekly; a maturity-gate test fails on a
  `go.mod`, lockfile, requirements file, Dockerfile or `action.yml` whose
  directory has no entry.
- Releases are signed with cosign and carry SLSA provenance and SBOMs.

Report a vulnerability in Cigua privately, as described in
[SECURITY.md](../SECURITY.md).

## Limits

- Cigua tracks AI packages and MCP servers, not every dependency. Use a
  general scanner for the rest.
- Vulnerabilities need a version. Unpinned packages are checked only against
  reports that cover every version.
- The hallucinated-package check covers PyPI and npm, or any ecosystem you
  give a name list for. It skips direct URLs, custom indexes, conda and npm
  scopes.
- In Kubernetes, the worker tracks the watchlist plus
  `intel.advisoryPackages`. It does not read your repositories, so list the
  packages your MCP servers launch there, or run `cigua intel sync --path`
  in CI.
- An advisory reaches you only after it is published to OSV. A zero-day is
  caught only if a behavior rule also catches it, such as the
  code-execution rules (`CG-CODE-001`) or information-flow control for agents.

## Related

- Hands-on: [Keep threat intel current](guides/09-keep-threat-intel-current.md) ·
  [Inventory and posture](guides/06-inventory-and-posture.md)
- Decision record: [ADR-0011, threat-intel feed](adr/0011-threat-intel-feed.md)
- Reference: [runtime guard](runtime-guard.md) ·
  [inventory and posture](inventory-posture.md) · [Cigua Bench](bench.md)
