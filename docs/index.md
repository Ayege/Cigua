---
hide:
  - navigation
  - toc
---

<div class="cg-hero" markdown>

![Cigua](assets/logo-animated.svg#only-light){ .cg-hero__logo }
![Cigua](assets/logo-animated-dark.svg#only-dark){ .cg-hero__logo }

# Catch poisoned AI tooling before it merges

Cigua is an open-source supply-chain scanner for AI agents. One command and
one CI gate read agent skills, MCP configuration and model files before they
are installed or deployed.

[Get started in 20 minutes](guides/01-getting-started.md){ .md-button .md-button--primary }
[See the results](scanner-results.md){ .md-button }
[Read the FAQ](faq.md){ .md-button }

<p class="cg-hero__facts">Apache-2.0 · offline by default · no account · findings as SARIF for GitHub code scanning</p>

</div>

![cigua ci on examples/vulnerable-agent-repo: 22 findings and RESULT: FAIL](assets/scan.png){ .cg-shot }

<p class="cg-caption">Real output: <code>cigua ci</code> on <a href="https://github.com/Ayege/Cigua/tree/main/examples/vulnerable-agent-repo">examples/vulnerable-agent-repo</a>.</p>

!!! note "Pre-1.0: v0.1.1 is the current release"

    v0.1.1 is released ([install](install.md)). It is
    the scanner and the CI gate. Everything else here is a
    [preview](#beyond-the-scanner-preview). The project has one maintainer
    and no external security audit yet; the [roadmap](roadmap.md) says what
    is done, and [known gaps](known-gaps.md) says what is not.

## What Cigua checks

An agent is assembled from other people's files. A reviewer reads them as
text, but the agent treats them as instructions and code.

<div class="grid cards" markdown>

-   **Model files**

    ---

    Code that runs when the file is loaded: pickle imports, Keras Lambda
    layers, chat templates that escape their sandbox. A format no scanner
    reads is listed, not passed without a word.

-   **MCP configurations**

    ---

    Servers that launch more than they should, such as a download piped into
    a shell or a container with the host's socket, and poisoned tool
    descriptions.

-   **Agent Skills and `AGENTS.md`**

    ---

    Malicious scripts, and instructions an ordinary skill does not give: read
    a key, send it somewhere, do not mention it.

-   **Secrets**

    ---

    Tokens and API keys written into any of these files.

</div>

Cigua is not a dependency scanner: it does not look up CVEs in your
packages, so keep osv-scanner, Trivy or Grype beside it
([how they differ](faq.md#how-is-it-different-from-osv-scanner-trivy-or-grype)).
By default the scan is offline. The opt-in `--judge claude` sends the text of
skills to the Anthropic API
([what is sent](guides/02-scan-in-ci.md#an-opt-in-llm-judge-for-skills)).

## Scan your own project

```sh
brew install Ayege/tap/cigua     # macOS or Linux
cd /path/to/your/project
cigua scan .
```

No Homebrew? The [install page](install.md) has the signed installer, Docker,
`go install` and a build from source.

A finding names its rule, the file and the line:

```text
critical  CG-SC-004  .mcp.json:12  MCP server "installer": launch command pipes a download into a shell
critical  CG-SC-001  model.pkl     pickle imports os.system: arbitrary code execution when loaded
```

The exit code is `0` when the gate passes, `1` when it fails and `2` when
Cigua could not run.

No findings? Clone the repository and scan
[`examples/vulnerable-agent-repo`](https://github.com/Ayege/Cigua/tree/main/examples/vulnerable-agent-repo)
to see what a bad day looks like.

Next: [the 20-minute tutorial](guides/01-getting-started.md), then
[gate pull requests in CI](guides/02-scan-in-ci.md).

## How good is it?

Cigua is scored beside other open-source scanners on files it was not tuned
on, and the losses are published too. The latest results, beside the best
other scanner on the same files, as of 2026-12-30:

| Question | Cigua | Best other scanner | |
|---|---|---|---|
| **Model files** | | | |
| Dangerous model repositories caught | 100% (28 of 28) | 100% (modelscan) | 🟡 Level |
| Safe model files flagged | 0.3% (9 of 3,263) | 0.6% (modelscan, 19 of 3,263) | 🟡 Level |
| **MCP servers** | | | |
| Poisoned tool descriptions caught | 65% (51 of 78) | 59% (Cisco mcp-scanner) | 🟡 Level |
| Genuine servers flagged | 0.3% (3 of 1,058) | 2.9% (Cisco mcp-scanner) | 🟢 Ahead |
| **Agent Skills** | | | |
| Malicious skills of a benchmark caught † | 66% (1,071 of 1,620) | 56% (agent-audit) | 🟢 Ahead |
| Of those, the ones written only as instructions † | 50% (237 of 472) | 11% (Cisco skill-scanner) | 🟢 Ahead |
| Wild malicious skills caught, held-out half | 3.6% (1 of 28) | 28.6% (Cisco skill-scanner, 8 of 28) | 🔴 Behind |

† Measured with the rules of fix round 4; the current rules have not been
scored on that held-out split.

!!! warning "Do not rely on the skill check alone yet"

    The latest frozen rules caught 1 of 28 wild malicious skills that no
    rule was written from. Over all fourteen published comparisons Cigua is
    ahead on 4, level on 5 and behind on 5.

Every run, with versions, settings and intervals, is in
[scanner results](scanner-results.md).

## What sets the scanner apart

<div class="grid cards" markdown>

-   **One scan for everything an agent is built from**

    ---

    Skills, MCP configurations, model files and secrets in one command with
    one gate, not one tool for each.

-   **It reads instructions, not only code**

    ---

    A skill can do harm with plain sentences and no script. Cigua reads a
    skill's prose for orders an ordinary skill does not give.

-   **Offline, with rules you can read**

    ---

    No account, no upload and no model call by default. The same input
    always gives the same answer, and a finding names its rule.

-   **A gate for a repository that already has findings**

    ---

    A baseline, exceptions with an owner and an expiry date, and `new-only`,
    all read from the base branch, so a pull request cannot approve itself
    ([scan in CI](guides/02-scan-in-ci.md)).

</div>

## Beyond the scanner (preview)

The scanner and the CI gate are the release. The repository also holds
previews for LLM applications and agents: they work and are tested, run from
a source build, and are not release artifacts.

![The Cigua guard blocking a prompt injection, redacting personal data and letting clean traffic through](assets/guard.gif){ .cg-shot }

<p class="cg-caption">Real output: the guard in front of an LLM, with the OWASP Coraza rules, Presidio and Hugging Face detectors.</p>

<div class="grid cards" markdown>

-   **An LLM application**

    ---

    Put the guard in front of your LLM: no code change, only a new base URL.
    It blocks injection and jailbreaks, redacts personal data and stops data
    exfiltration.

    [Protect an LLM app](guides/03-protect-an-llm-app.md) ·
    [Red-team it](guides/05-red-team.md)

-   **Agents and MCP tools**

    ---

    Decide which tools an agent may call. Cigua shows which untrusted content
    the arguments of a privileged or egress call came from, and holds that
    exact call for a person.

    [Secure an agent](guides/04-secure-an-agent.md) ·
    [What it holds and what it does not](runtime-guard.md#what-flow-control-covers-the-coverage-statement)

-   **Inventory and compliance**

    ---

    Inventory every model, agent and MCP server, decide approvals in the
    console, and produce signed compliance evidence.

    [Inventory and posture](guides/06-inventory-and-posture.md) ·
    [Console](guides/07-console.md) ·
    [Compliance](guides/08-compliance-evidence.md)

-   **Detection measured in public**

    ---

    Every detector is a plugin, scored on public datasets by Cigua Bench.
    `cigua coverage` shows, for every threat, whether a rule, a measured
    detector or nothing covers it.

    [Cigua Bench](bench.md) ·
    [Write a detector plugin](guides/10-write-a-detector-plugin.md)

</div>

## Runs where you are

| Where | How | Kubernetes needed? |
|---|---|---|
| Your laptop | The `cigua` CLI, pre-commit hooks, a local guard for AI coding assistants | No |
| CI | `cigua ci` and a GitHub Action: SARIF to code scanning, a pass/fail gate | No |
| In front of an LLM (preview) | The guard as a reverse proxy, or the Scan API from your code | No |
| Production (preview) | Envoy Gateway integration, admission control, operator, console (Helm) | Yes |

Cigua wraps proven open-source projects (OWASP Coraza, Presidio, garak,
Envoy, OPA) and speaks the standards your tools read: OCSF, SARIF, CycloneDX
and OpenTelemetry.

## Join in

- **Write a detector plugin in 30 minutes:**
  [the plugin guide](guides/10-write-a-detector-plugin.md). One plugin is a
  complete first contribution.
- Read [how to contribute](https://github.com/Ayege/Cigua/blob/main/CONTRIBUTING.md)
  and the [Code of Conduct](https://github.com/Ayege/Cigua/blob/main/CODE_OF_CONDUCT.md).
- Found a bug or have an idea? [Open an issue](https://github.com/Ayege/Cigua/issues).
- Found a vulnerability? Report it privately, as described in the
  [security policy](https://github.com/Ayege/Cigua/blob/main/SECURITY.md).
