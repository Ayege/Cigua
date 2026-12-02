# ADR-0011: Threat-intel feed for AI packages and MCP servers

- Status: Accepted
- Date: 2026-12-02

## Context

New vulnerabilities and malicious releases of AI frameworks and MCP servers
appear every week: remote code execution in mlflow, vLLM and llama-index,
the mcp-remote command injection, and hijacked releases of litellm,
guardrails-ai and @mastra/core published with credential stealers. Thureon
scanned configurations and model files, but nothing told a user that the MCP
server their assistant launches, or the agent framework they pin, has a
published advisory. Detection rules that only change with a Thureon release
go stale.

General dependency scanning is already done well by osv-scanner, Trivy and
Grype. Thureon must not compete with them (integrator principle). What they
do not see is AI-specific: packages launched from MCP client configs
(`npx`, `uvx`, `pipx`), which are not dependency manifests, and the AI-BOM
and posture context.

## Decision

1. **Data source: OSV.dev** (OpenSSF), which aggregates GitHub advisories,
   PyPA, npm, CVE and the OpenSSF malicious-packages feed (`MAL-*`). It is
   accessed through a new `AdvisorySource` port; the adapter is
   `adapters/outbound/intel`. Only package names, ecosystems and versions are
   sent.
2. **Local cache** behind an `AdvisoryStore` port (`advisories.json`,
   written atomically). `thureon intel sync` refreshes it and downloads only
   new or changed records; scans and posture read it offline, so CI and
   air-gapped clusters work between syncs.
3. **Scope:** every package an MCP server config launches, plus a watchlist
   of AI packages (`catalog/ai-packages.yaml`, a DRY single source) found in
   requirements, pyproject, uv/poetry locks, package.json and
   package-lock.json. Other dependencies are left to SCA tools.
4. **Matching is core domain logic** (`Advisory.Affects`, `CompareVersions`,
   `app.MatchAdvisories`): pure, stdlib-only and table-tested. Assets get
   annotations; the posture Rego bundle turns them into findings:
   `TH-POS-012` (known-vulnerable, severity from the advisory, upgrade target
   in the remediation) and `TH-POS-013` (known-malicious, critical).
5. **Unpinned packages** match only malicious reports that cover every
   version. Vulnerabilities and reports on specific compromised releases need
   the installed version, from a pin or a lock file. This avoids flagging
   every unpinned `litellm` because two releases were hijacked.
6. **Continuous updates:**
   - a daily workflow (`.github/workflows/intel.yml`) syncs, checks the Bench
     dataset pins for new upstream samples, and opens one issue with what is
     new;
   - Dependabot watches the upstream detectors and scanners Thureon wraps
     (Coraza/CRS, garak, modelscan, picklescan, ML detectors); each upgrade
     PR runs the Bench gate, so new signatures land only if quality holds;
   - the GitHub Action has an opt-in `intel` input for pull requests.

## Consequences

- A PR that adds a malicious MCP server or pins a vulnerable AI framework
  fails CI (e2e test `TestIntelExitCriterion`).
- `thureon intel sync` needs network access to OSV (or a mirror via
  `--osv-url`). With an empty cache, posture prints a hint and skips
  TH-POS-012/013 instead of failing.
- Version comparison covers SemVer and common PEP 440 forms, not every
  PEP 440 edge case. OSV's explicit version lists are used first.
- Advisories without a GHSA severity default to medium. The same flaw
  published as GHSA, PYSEC and CVE is reported once (GHSA preferred).
- The watchlist must be maintained; additions are one line in the catalog.

## Alternatives considered

- **Wrap osv-scanner as a scanner plugin.** Planned for general dependency
  findings (import its SARIF), but it does not read MCP client configs and
  would not feed AI-BOM and posture.
- **Ship advisories inside Thureon releases.** Stale between releases.
- **Query OSV at scan time without a cache.** Breaks offline CI and
  air-gapped clusters, and repeats the same downloads on every run.
