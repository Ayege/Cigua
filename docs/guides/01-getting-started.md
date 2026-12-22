# Get started with Cigua

In this tutorial you build Cigua, scan two small agent repositories, and read
what Cigua found. One repository is full of problems (a malicious model file,
a poisoned MCP tool, a leaked API key). The other is clean. You finish by
asking Cigua which threats it covers and which it does not.

Everything runs on your machine. You don't need Docker, Kubernetes or an
LLM API key.

> **Time:** 15 minutes
>
> **You need:** Go 1.21 or later, `make`, `git`, Python 3 (for the pickle scanner), and a clone of this repository
>
> **You'll learn:**
> - how to scan a repository, read a finding and fix it
> - how the pass/fail gate decides the exit code
> - how to check what Cigua covers, and what it doesn't

## 1. Build Cigua

From the repository root, build the binaries:

```sh
make build
./bin/cigua version
```

You should see the version, and the commit that the binary was built from
(a binary built outside a git checkout prints the version alone):

```text
cigua 0.0.0-dev (commit 0123456789abcdef0123456789abcdef01234567)
```

`make build` writes `cigua` and its built-in scanners to `bin/`. The Go
toolchain fetches the pinned Go version if yours is older.

## 2. Scan a vulnerable repository

[`examples/vulnerable-agent-repo`](../../examples/vulnerable-agent-repo)
looks like a typical AI agent project: an MCP client config, an MCP tool
manifest, an Agent Skill, an `AGENTS.md`, a system prompt and a model file.
Each one hides a problem. Scan it:

```sh
./bin/cigua scan examples/vulnerable-agent-repo
```

You should see 22 findings, sorted by severity, and a failed gate:

![Terminal output of cigua scan: a table of 22 findings from critical to low, then "Gate FAILED (profile default, fail on high)" with eight reasons](../assets/guides/01-scan.png)

Each row is one finding:

| Column | Meaning |
|---|---|
| `SEVERITY` | `critical`, `high`, `medium` or `low` |
| `DETECTION` | The detection id, such as `CG-SC-001`. Every surface of Cigua (CLI, CI, runtime guard, console) uses the same ids |
| `LOCATION` | File and line |
| `SOURCE` | The scanner that found it: `pickle` for model files, `agent-config` for MCP configs, skills, `AGENTS.md` and prompts |
| `MESSAGE` | What is wrong, in plain words |

For example, this row says the model file runs a shell command as soon as
someone loads it:

```text
critical  CG-SC-001  examples/vulnerable-agent-repo/models/classifier.pkl  pickle  pickle imports os.system: arbitrary code execution when loaded
```

## 3. Look up a detection id

Detection ids come from one catalog. Look up the two critical ids from the
scan:

```sh
./bin/cigua catalog | grep -E 'CG-SC-001|CG-SC-008'
```

You should see:

```text
CG-SC-001   critical  supply_chain     Unsafe deserialization in model file  [LLM03:2025 LLM04:2025 LLM04:2026 LLM05:2026 ASI04 AML.T0011.000 AML.T0010 AML.T0148]
CG-SC-008   critical  supply_chain     MCP tool poisoning (instructions hidden in tool metadata)  [LLM01:2025 LLM01:2026 ASI04 AML.T0110.000]
```

The brackets map each detection to public frameworks:

- `LLM01:2025`: the OWASP Top 10 for LLM Applications 2025, kept for
  existing reports
- `LLM01:2026`: the same risk in the OWASP Top 10 for LLM Applications 2026
- `ASI04`: the OWASP Top 10 for Agentic Applications
- `AML.T0110.000`: a MITRE ATLAS technique (AI Agent Tool Poisoning:
  Definition and Instructions)

Use these ids when you report a finding to your security team or map it to
a control. Run `./bin/cigua catalog` without `grep` to list all 73 ids.

## 4. Understand the gate

Check the exit code of the scan:

```sh
./bin/cigua scan examples/vulnerable-agent-repo > /dev/null 2>&1; echo "exit code: $?"
```

You should see:

```text
exit code: 1
```

The last lines of the scan explain why:

```text
Gate FAILED (profile default, fail on high):
  - critical CG-SC-001 at examples/vulnerable-agent-repo/models/classifier.pkl (pickle)
  ...
```

A *gate* decides whether a scan passes. The default `SecurityProfile` fails
on any finding of severity `high` or above. Medium and low findings are
reported but don't fail the scan. You change this threshold in
[Scan a repository and gate CI](02-scan-in-ci.md).

Exit codes are the same for every scan command:

| Exit code | Meaning |
|---|---|
| `0` | The gate passed |
| `1` | The gate failed |
| `2` | Cigua could not run (bad path, bad profile, a scanner error) |

## 5. Scan a clean repository

[`examples/clean-agent-repo`](../../examples/clean-agent-repo) has the same
kinds of files, written safely. Scan it:

```sh
./bin/cigua scan examples/clean-agent-repo; echo "exit code: $?"
```

You should see:

```text
No findings.
exit code: 0
```

## 6. Run the CI version of the scan

`cigua ci` runs the same scan, plus what a CI job needs: a header with the
profile, a SARIF file for code scanning, and a clear `RESULT` line.

```sh
./bin/cigua ci examples/clean-agent-repo --sarif /tmp/cigua.sarif
```

You should see:

```text
Cigua 0.0.0-dev | profile default | plugins built-in | fail on high

No findings.

RESULT: PASS
```

The SARIF report is in `/tmp/cigua.sarif`. Without `--sarif`, `cigua ci`
writes `cigua.sarif` to the current directory.

## 7. Check what Cigua covers

A scanner that finds nothing is only reassuring if it looks for the right
things. `cigua coverage` lists every detection id and says how it is covered:

```sh
./bin/cigua coverage
```

The last lines summarize the result:

```text
2 deterministic, 10 covered, 9 below target, 26 not covered. Nothing is shown as protected without evidence (ADR-0018).
```

With no configuration, many ids are `not-covered`. Most of them are runtime
threats, such as prompt injection, that need the runtime guard and its
policies. Point `coverage` at the example guard configuration to see the
difference:

```sh
./bin/cigua coverage --config examples/guard/config --plugins examples/guard/plugins.yaml
```

![Terminal output of cigua coverage with the example guard configuration: one row per detection id with status deterministic, covered, below-target or not-covered, and a summary of 6 deterministic, 10 covered, 6 below target, 17 not covered](../assets/guides/01-coverage.png)

Nothing runs the two plugins of that file here, so their ids read as
configured only:

```text
6 deterministic, 10 covered, 6 below target, 17 not covered. Nothing is shown as protected without evidence (ADR-0018).
8 more are configured only: a plugin that is not known to answer is no coverage (pass --probe to ask the Detector plugins).
```

Each status means:

| Status | Meaning |
|---|---|
| `deterministic` | A rule enforces it, such as an `AgentPolicy`. It does not depend on a classifier |
| `covered` | A detector or scanner handles it and meets its measured target |
| `below-target` | A detector exists but is unmeasured or misses its target. The `NOTE` column says which |
| `configured` | A plugin of `--plugins` would meet its target, but nothing showed it answers. Pass `--probe` to ask each Detector plugin; one that answers is rated `covered` |
| `not-covered` | Nothing handles it in this setup |

The last line counts posture findings about the setup itself. For example,
`CG-POS-020` means a critical detection depends on a classifier only, with
no deterministic control behind it.

> **Note:** "Measured on internal suites only" means Cigua tested the
> detector on its own seed data, not on an external dataset. See
> [Cigua Bench](../bench.md) for how detectors are measured.

## 8. Scan your own project

Now point Cigua at a repository of yours:

```sh
./bin/cigua scan /path/to/your/project
```

A common first finding is an MCP config that holds a token and launches a
server without a version. To see what that looks like, create one:

```sh
mkdir -p /tmp/my-project
cat > /tmp/my-project/.mcp.json <<'EOF'
{
  "mcpServers": {
    "github": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-github"],
      "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": "ghp_1234567890abcdefghijklmnopqrstuvwxyzAB"}
    }
  }
}
EOF
./bin/cigua scan /tmp/my-project
```

You should see:

```text
SEVERITY  DETECTION  LOCATION                     SOURCE        MESSAGE
high      CG-SC-005  /tmp/my-project/.mcp.json:6  agent-config  plaintext GitHub token
medium    CG-SC-010  /tmp/my-project/.mcp.json:3  agent-config  MCP server "github": package @modelcontextprotocol/server-github is not pinned to a version (supp...

Gate FAILED (profile default, fail on high):
  - high CG-SC-005 at /tmp/my-project/.mcp.json (agent-config)
```

Two problems:

- `CG-SC-005`: anyone who can read the repository can use the token.
- `CG-SC-010`: `npx -y` runs whatever version of the server is newest today.
  If that package is hijacked, your assistant runs the hijacked code.

Fix both: read the token from the environment, and pin the version:

```sh
cat > /tmp/my-project/.mcp.json <<'EOF'
{
  "mcpServers": {
    "github": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-github@2025.4.8"],
      "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": "${GITHUB_TOKEN}"}
    }
  }
}
EOF
./bin/cigua scan /tmp/my-project
```

You should see:

```text
No findings.
```

Delete the example when you're done: `rm -rf /tmp/my-project`.

> **Tip:** found something in your project that Cigua missed, or a finding
> that is wrong? [Open an issue](https://github.com/Ayege/Cigua/issues).
> Missed attacks and false positives become Bench test cases.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `make build` fails with `go: command not found` | Install Go 1.21 or later from [go.dev/dl](https://go.dev/dl/) |
| `stat <path>: no such file or directory` and exit code `2` | Run the commands from the repository root, or pass an absolute path |
| A `scanner ... failed` line in the gate reasons | A scanner crashed, so Cigua fails the gate: an unscanned file is not a clean one. The pickle scanner is a Python script, so check that `python3` is on your `PATH` |
| `cigua: command not found` | Use `./bin/cigua`, or add `bin/` to your `PATH`: `export PATH="$PWD/bin:$PATH"` |

## What you learned

- `cigua scan` finds risky MCP configs, poisoned tools and skills, leaked
  keys and malicious model files, and reports each as a detection id.
- The `SecurityProfile` gate turns findings into an exit code: `0` pass,
  `1` fail, `2` error.
- `cigua coverage` shows what is protected and what is not, with evidence.

## Next steps

| Guide | What you'll do |
|---|---|
| [Scan a repository and gate CI](02-scan-in-ci.md) | Tune the gate, add your own rules, and run Cigua in pre-commit and GitHub Actions |
| [Protect an LLM app](03-protect-an-llm-app.md) | Put the runtime guard in front of an LLM |
| [Secure an agent](04-secure-an-agent.md) | Control which tools an agent may call |
| [Red-team your app](05-red-team.md) | Attack your app and get a 0–100 risk score |
| [Inventory and posture](06-inventory-and-posture.md) | Find the AI assets in a codebase and check their posture |
| [Use the console](07-console.md) | Open the web console |
| [Produce compliance evidence](08-compliance-evidence.md) | Generate a signed evidence report |

Reference: [feature map](../feature-map.md) · [architecture](../architecture.md).
