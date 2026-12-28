---
hide:
  - navigation
  - toc
---

# Cigua

**Open-source security for AI applications and agents.**

Cigua stops prompt injection, data leaks, hijacked agents, poisoned MCP
servers and malicious packages, from the developer laptop to production
traffic. One engine and one policy run in your editor, your CI and in front of
your LLMs. Open source (AGPL-3.0), no account, no data sent anywhere.

[Get started in 15 minutes](guides/01-getting-started.md){ .md-button .md-button--primary }
[Read the FAQ](faq.md){ .md-button }

![The Cigua guard blocking a prompt injection, redacting personal data and letting clean traffic through](assets/guard.gif)

<sub>Real output: the guard in front of an LLM, with the OWASP Coraza rules, Presidio and Hugging Face detectors.</sub>

## Try it on your own project

You need Go 1.21 or later. Cigua scans for poisoned MCP configs and tools,
malicious Agent Skills, leaked secrets in prompts and unsafe model files:

```sh
git clone https://github.com/Ayege/Cigua && cd Cigua
make build
./bin/cigua scan /path/to/your/project
```

No findings? Run `./bin/cigua scan examples/vulnerable-agent-repo` to see
what a bad day looks like. Then [install Cigua properly](install.md).

## What do you want to protect?

<div class="grid cards" markdown>

-   **An LLM application**

    ---

    Put the guard in front of your LLM: no code change, only a new base URL.
    Block injection and jailbreaks, redact personal data, stop data
    exfiltration.

    [Protect an LLM app](guides/03-protect-an-llm-app.md) ·
    [Red-team it](guides/05-red-team.md)

-   **Agents and MCP tools**

    ---

    Decide which tools an agent may call, with which arguments. Hold risky
    calls for a human, stop a hijacked agent with one command.

    [Secure an agent](guides/04-secure-an-agent.md) ·
    [Agent security reference](agent-security.md)

-   **Your AI supply chain**

    ---

    Fail pull requests that add a poisoned MCP server, a malicious skill or
    model file, or a hijacked AI package.

    [Scan in CI](guides/02-scan-in-ci.md) ·
    [Keep threat intel current](guides/09-keep-threat-intel-current.md)

-   **A whole platform**

    ---

    Inventory every model, agent and MCP server. Decide approvals in the
    console. Produce signed compliance evidence.

    [Inventory and posture](guides/06-inventory-and-posture.md) ·
    [Console](guides/07-console.md) ·
    [Compliance](guides/08-compliance-evidence.md)

</div>

## Why Cigua

**Enforcement that holds when detection misses.** Classifiers miss attacks.
Cigua's most important agent controls are rules, not guesses: with the
default flow settings, a value from a tool result or a web page can't fill a
data-sending tool call, even with every detector switched off. An argument
the policy exempts, such as an e-mail body sent to a recipient the user
named, can carry text an injection wrote
([agent security](agent-security.md)).

**Detection measured in public.** Every detector is a plugin, scored on public
datasets by [Cigua Bench](bench.md). The scorecards are published, including
the numbers that fall short.

**Gaps shown per detection.** `cigua coverage` shows, for every threat,
whether a rule, a measured detector or nothing covers it. No detection shows
green without evidence. A scan lists the files of a known model format that no
scanner read (`CG-SC-011`, low, failing in the strict profile), so a model in a
format Cigua does not read no longer passes without a word. It also names the
programs of coding-assistant hooks that it did not read (`CG-SC-015`, low).

**Built on what you already trust.** Cigua wraps proven open-source projects
(OWASP Coraza, Presidio, garak, Envoy, OPA) instead of reinventing them, and
speaks the standards your tools read: OCSF, SARIF, CycloneDX and OpenTelemetry.

## Runs where you are

| Where | How | Kubernetes needed? |
|---|---|---|
| Your laptop | The `cigua` CLI, pre-commit hooks, a local guard for AI coding assistants | No |
| CI | `cigua ci` and a GitHub Action: SARIF to code scanning, a pass/fail gate | No |
| In front of an LLM | The guard as a reverse proxy, or the Scan API from your code | No |
| Production | Envoy Gateway integration, admission control, operator, console (Helm) | Yes |

Works with OpenAI, Anthropic, Gemini and any OpenAI-compatible API, the Model
Context Protocol (MCP) and Agent2Agent (A2A).

## Project status

Cigua is **pre-1.0** and not yet production-hardened. We say what works and
what doesn't: every phase and its evidence is on the [roadmap](roadmap.md),
and known gaps are listed, not hidden. Expect breaking changes before 1.0.

## Join in

- **Write a detector plugin in 30 minutes:**
  [the plugin guide](guides/10-write-a-detector-plugin.md). One plugin is a
  complete first contribution.
- Read [how to contribute](https://github.com/Ayege/Cigua/blob/main/CONTRIBUTING.md)
  and the [Code of Conduct](https://github.com/Ayege/Cigua/blob/main/CODE_OF_CONDUCT.md).
- Found a bug or have an idea? [Open an issue](https://github.com/Ayege/Cigua/issues).
- Found a vulnerability? Report it privately, as described in the
  [security policy](https://github.com/Ayege/Cigua/blob/main/SECURITY.md).
