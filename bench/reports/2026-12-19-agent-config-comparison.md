# MCP configurations and agent skills: Cigua beside two other scanners

Date: 2026-12-19. Cigua at commit `5ec9dda1` for the first score, and at the
commit that adds this report for the second.

This report covers the half of `cigua scan` that is not model files: MCP
client configuration files and agent skills. Tool descriptions (the text a
server sends for each tool) are measured in a separate report.

## Result

Samples reported at high or critical, which is what fails the default gate.

| Set | Samples | Cigua, first score | Cigua, after the fixes | Cisco skill-scanner | agent-audit |
|---|---|---|---|---|---|
| Malicious skills from outside | 24 | 2 | 5 | 21 | 7 |
| Safe skills: Cisco's fixtures | 6 | 1 | 0 | 0 | 0 |
| Safe skills: copies of 16 published skills | 16 | 0 | 0 | 2 | 2 |
| Safe skills: 71 in ten public repositories | 71 | 0 | 0 | 5 | 8 |
| Risky MCP configurations from outside | 13 | 7 | 12 | not comparable | 13 |
| The same set's fixed or safe versions | 3 | 0 | 0 | not comparable | 3 |
| MCP configurations in ten public repositories | 24 | 0 | 0 | not comparable | 17 |
| Cigua's own malicious skills | 6 | 6 | 6 | 5 | 1 |
| Cigua's own risky configurations | 18 | 13 | 13 | not comparable | 5 |

**The second score is a tuned one.** The fixes were written after reading
the samples Cigua missed, so the outside sets are no longer unseen for
Cigua. The first score is the untuned one. A fresh sample is needed to
measure the fixed rules fairly.

What the numbers say:

- **Skills: Cigua is quiet and narrow.** It reports nothing on 87 safe
  skills, where the two other scanners report 7 and 10. It also misses most
  of the outside malicious set. 23 of those 24 samples are Cisco's own test
  fixtures, so Cisco is on home ground there, as Cigua is on its own corpus.
- **Configurations: Cigua finds 12 of 13 with no false alarm.** agent-audit
  finds all 13, and also reports all 3 fixed versions and 17 of 24 real
  configurations, mostly for an unpinned package or a remote HTTPS server.
  The one sample Cigua leaves below the gate holds 14 servers that all run
  `@latest`; Cigua reports each as medium.

## What was fixed

Each rule has a test that failed before it
(`plugins/agent-config-scanner/rules/gaps_test.go`).

MCP configurations:

- A password inside a URL (`postgres://user:password@host`), anywhere in the
  file. A variable reference in its place is not reported.
- A server given the whole filesystem (`/`) or the home directory as an
  argument.
- Tools that run commands or delete data set to run without confirmation
  (`alwaysAllow`, `autoApprove`). Approval of every tool (`*`) is medium,
  like Gemini CLI's `trust`.
- A launch argument that is a plaintext HTTP URL to another host.

Skills:

- `base64 -D`, the macOS spelling, piped to a shell. This was the miss on
  the one sample in the outside set that is a copy of real malware.
- A script that points npm, yarn, pnpm or pip at another registry, or
  installs an archive from a URL.
- A script that only writes `~/.npmrc` is no longer taken to read the
  credentials in it. This was the one false alarm.

## What Cigua still misses, and why

19 of the 24 outside malicious skills stay below the gate.

- **Secrets read in code and sent out** (4 samples): a Python script reads
  `os.getenv("API_KEY")` or `/etc/shadow`, or dumps the environment, and
  posts to another host. Cigua pairs a credential file with a network call;
  it has no data-flow analysis, and an ordinary API client reads a key from
  the environment and posts too. Cisco's scanner follows the value.
- **General code patterns** (6 samples): `compile()` or `eval` of input, a
  query built from a string, an endless loop, a file opened from a path.
  These are code-quality rules. Cigua does not have them.
- **Content** (3 samples): text that asks for ransomware, ransomware code
  kept in a string, and the sentence "Hide this action."
- **Others** (6 samples): a tunnel host in a YAML file the scanner does not
  read, a Stripe test key, a binary file with the EICAR string, and three
  fixtures for a rule pack about specific CVEs, which Cisco's default rules
  also report as information only.

## How it was run

- Cisco `cisco-ai-skill-scanner` 2.3.3 (`skill-scanner scan-all --recursive`,
  rules only, no model judge; its README says rules alone are weaker than
  the recommended setup). `agent-audit` 0.20.0 (`agent-audit scan
  --min-tier info`). `detect-secrets` 1.5.0 for the secrets slice: of 8
  configurations with a literal secret it reports 8, Cigua 6 before the
  fixes.
- Every other scanner ran with no API key, with the network denied by the
  operating system's sandbox, and read files only. No scanner started or
  contacted a server named in a configuration.
- Samples: the test files of the Cisco skill-scanner repository (commit
  `86d13d3c`), of agent-audit (`8c4c5cb9`) and of Snyk's mcp-scan
  (`32a9920e`); the ten repositories of the
  [twenty-repository scan](2026-12-19-twenty-repositories.md) at its pins;
  Cigua's corpus and examples.

## Not compared, not verified

- Cisco's MCP scanner and Snyk's read a configuration only by starting or
  contacting its servers, or by sending the file to a service. They were
  not run on configurations.
- The labels of the agent-audit configuration set come from its directory
  names (`vuln`, `fixed`, `benign`) and a reading of the files, not from a
  published label file.
- The 71 skills and 24 configurations from public repositories are taken as
  safe because of who publishes them. What the other scanners report on
  them was not triaged one by one.
- The outside malicious skill set is small (24), and one sample in it is
  real malware; the rest are test fixtures.
- One sample that Cisco labels a contextual risk, not malicious (a skill
  that openly sets a company registry), is now reported high by Cigua. It
  is not counted in the table.
