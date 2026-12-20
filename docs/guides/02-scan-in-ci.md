# Scan a repository and gate CI

This guide shows you how to stop risky AI configuration before it merges.
You scan a small agent repository with `cigua ci`, tighten the pass/fail
gate with a `SecurityProfile`, add a house rule in Rego, and then run the
same check in a pre-commit hook and in GitHub Actions.

The same profile file works on your laptop, in CI and in the cluster, so a
change that passes locally passes in CI for the same reasons.

> **Time:** 20 minutes
>
> **You need:** Cigua built (`make build`, see [Get started](01-getting-started.md)); for step 8, [pre-commit](https://pre-commit.com) or [uv](https://docs.astral.sh/uv/) to run it
>
> **You'll learn:**
> - how to set the gate threshold with a `SecurityProfile`
> - how to add and unit-test a custom rule
> - how to wire Cigua into pre-commit and GitHub Actions

Run every command from the root of your Cigua clone.

## 1. Create a sample repository

Create a small repository with one MCP client config. The MCP server
package has no version, so whatever the registry serves next is what runs:

```sh
mkdir -p /tmp/my-agent
cat > /tmp/my-agent/.mcp.json <<'EOF'
{
  "mcpServers": {
    "filesystem": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "./docs"]
    }
  }
}
EOF
```

To follow along with your own project instead, replace `/tmp/my-agent`
with its path.

## 2. Run the CI scan

```sh
./bin/cigua ci /tmp/my-agent --sarif /tmp/my-agent/cigua.sarif; echo "exit code: $?"
```

You should see:

```text
Cigua 0.0.0-dev | profile default | plugins built-in | fail on high

SEVERITY  DETECTION  LOCATION                   SOURCE        MESSAGE
medium    CG-SC-010  /tmp/my-agent/.mcp.json:3  agent-config  MCP server "filesystem": package @modelcontextprotocol/server-filesystem is not pinned to a versi...

RESULT: PASS
exit code: 0
```

Cigua reports the unpinned package as `CG-SC-010`, severity `medium`. The
default gate fails only on `high` and above, so the scan passes.

`cigua ci` also wrote a SARIF 2.1.0 report. GitHub code scanning and most
code-review tools read SARIF:

```sh
python3 -m json.tool /tmp/my-agent/cigua.sarif | grep -E '"(ruleId|level|uri|startLine)"'
```

You should see:

```text
                    "level": "warning",
                                    "uri": "/tmp/my-agent/.mcp.json"
                                    "startLine": 3
                    "ruleId": "CG-SC-010",
```

> **Note:** SARIF paths are the paths you pass to `cigua ci`. In CI, run
> `cigua ci .` from the repository root so that code scanning can link each
> result to a file.

## 3. Tighten the gate with a SecurityProfile

Your team may want unpinned MCP servers to fail the build. The gate
threshold lives in a `SecurityProfile`. Create one that fails on `medium`
and above:

```sh
mkdir -p /tmp/my-agent/.cigua
cat > /tmp/my-agent/.cigua/profile.yaml <<'EOF'
apiVersion: cigua.dev/v1beta1
kind: SecurityProfile
metadata:
  name: my-agent
spec:
  failOn: medium
EOF
```

Scan again with the profile:

```sh
./bin/cigua ci /tmp/my-agent --profile /tmp/my-agent/.cigua/profile.yaml --sarif /tmp/my-agent/cigua.sarif; echo "exit code: $?"
```

You should see the gate fail:

![Terminal output of cigua ci with the my-agent profile: one medium CG-SC-010 finding, then RESULT: FAIL and exit code 1](../assets/guides/02-gate-fail.png)

`failOn` accepts `critical`, `high`, `medium` or `low`. Ready-made profiles
are in [`examples/profiles/`](../../examples/profiles): `default.yaml`
(fail on high) and `strict.yaml` (fail on medium). The same file also sets
runtime behavior for the guard, which the
[runtime guard reference](../runtime-guard.md) describes.

To let one detection pass without loosening the gate for the rest, add a rule
for its id. The finding is still reported, and the output says that the rule
took it out of the gate:

```yaml
spec:
  failOn: medium
  detections:
    - {id: CG-SC-010, action: flag}
```

`enabled: false` and `action: allow` do the same. This works for a critical
finding too, so treat a change to the profile like a change to the code, and
have a second person review it.
[One profile at every stage](../one-policy.md) lists what each field does in a
scan, at admission and in the guard.

## 4. Fix the finding

Pin the package to a version:

```sh
sed -i.bak 's#"@modelcontextprotocol/server-filesystem"#"@modelcontextprotocol/server-filesystem@2025.8.21"#' /tmp/my-agent/.mcp.json && rm /tmp/my-agent/.mcp.json.bak
./bin/cigua ci /tmp/my-agent --profile /tmp/my-agent/.cigua/profile.yaml --sarif /tmp/my-agent/cigua.sarif; echo "exit code: $?"
```

You should see:

```text
Cigua 0.0.0-dev | profile my-agent | plugins built-in | fail on medium

No findings.

RESULT: PASS
exit code: 0
```

## 5. Add a custom rule

Some rules don't fit a severity threshold. Say your team requires every MCP
server to be pinned, including container images, which Cigua reports as
`low`. Write the rule in Rego.

First, add a container-based MCP server that uses a tag instead of a digest:

```sh
cat > /tmp/my-agent/.mcp.json <<'EOF'
{
  "mcpServers": {
    "filesystem": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem@2025.8.21", "./docs"]
    },
    "github": {
      "command": "docker",
      "args": ["run", "-i", "--rm", "ghcr.io/github/github-mcp-server:v0.9.0"]
    }
  }
}
EOF
```

Then write the rule. Custom rules go in package `cigua.custom` and add
entries to `violations`. Each finding in `input.findings` has
`detection_id`, `severity`, `category`, `source`, `location` and
`attributes`:

```sh
mkdir -p /tmp/my-agent/policies
cat > /tmp/my-agent/policies/pin_mcp.rego <<'EOF'
package cigua.custom

import rego.v1

# House rule: every MCP server is pinned (package version or image digest),
# whatever the finding's severity.
violations contains {"message": sprintf("MCP server %q is not pinned", [f.attributes.server])} if {
	some f in input.findings
	f.detection_id == "CG-SC-010"
}
EOF
```

Pass the rule directory with `--policy-dir`. Cigua loads a policy directory
only when it is signed (step 6 signs it,
[ADR-0045](../adr/0045-signed-policy-bundles.md)). While you write the
rule, `--allow-unsigned-policy` runs it unsigned and prints a warning. This
run uses the default profile, which fails only on `high`:

```sh
./bin/cigua ci /tmp/my-agent --policy-dir /tmp/my-agent/policies --allow-unsigned-policy --sarif /tmp/my-agent/cigua.sarif; echo "exit code: $?"
```

You should see the warning, and the custom rule fail the gate:

```text
WARNING: policy directory /tmp/my-agent/policies runs without a verified signature (no bundle.dsse; --allow-unsigned-policy) (CG-POS-027)
Cigua 0.0.0-dev | profile default | plugins built-in | fail on high

SEVERITY  DETECTION  LOCATION                   SOURCE        MESSAGE
low       CG-SC-010  /tmp/my-agent/.mcp.json:7  agent-config  MCP server "github": image ghcr.io/github/github-mcp-server:v0.9.0 is not pinned by digest

RESULT: FAIL
  - custom rule: MCP server "github" is not pinned
exit code: 1
```

For another example, see
[`policies/rego/custom/example_model_rules.rego`](../../policies/rego/custom/example_model_rules.rego),
which allowlists the Python globals a pickle model may import.

## 6. Unit-test the rule

A rule that silently matches nothing is worse than no rule. Add a test next
to it:

```sh
cat > /tmp/my-agent/policies/pin_mcp_test.rego <<'EOF'
package cigua.custom_test

import rego.v1

import data.cigua.custom

test_unpinned_server_is_a_violation if {
	count(custom.violations) == 1 with input as {"findings": [
		{"detection_id": "CG-SC-010", "attributes": {"server": "github"}},
	]}
}

test_other_findings_are_ignored if {
	count(custom.violations) == 0 with input as {"findings": [
		{"detection_id": "CG-SC-004", "attributes": {"server": "github"}},
	]}
}
EOF
./bin/cigua policy test --policy-dir /tmp/my-agent/policies
```

Cigua runs your tests together with its built-in policy tests, in no fixed
order. Among the results you should see your two tests and a clean total:

```text
...
PASS data.cigua.custom_test.test_unpinned_server_is_a_violation
PASS data.cigua.custom_test.test_other_findings_are_ignored
...
105 tests, 0 failed
coverage: 94.32% of policy lines (482 of 511)
```

The last line is the share of policy lines the tests evaluate, yours and the
built-in ones together. `--coverage` lists it per file, so you can check that
your tests reach every line of your rule:

```sh
./bin/cigua policy test --policy-dir /tmp/my-agent/policies --coverage
```

```text
...
100.00% /tmp/my-agent/policies/pin_mcp.rego (3 of 3 lines)
...
coverage: 94.32% of policy lines (482 of 511)
```

Run `cigua policy test` in CI too, so a broken rule fails the build. With
`--threshold 90` it also fails when the lines covered fall below 90%.

Now sign the directory. `cigua policy sign` writes `bundle.dsse`, a signed
list of the SHA-256 of every file in it; keep the key outside the scanned
repository:

```sh
mkdir -p /tmp/my-agent-keys
./bin/cigua keygen --out /tmp/my-agent-keys/policy
./bin/cigua policy sign /tmp/my-agent/policies --key /tmp/my-agent-keys/policy.key
./bin/cigua policy verify /tmp/my-agent/policies --key /tmp/my-agent-keys/policy.pub
```

`policy verify` checks the directory the way the guard and `cigua ci` load
it, and compiles the rules:

```text
OK /tmp/my-agent/policies: 2 files signed by key 3f9c… at 2026-12-07T10:00:00Z (manifest sha256:…); the rules compile
```

From now on pass the public key instead of `--allow-unsigned-policy`. If a
rule changes and is not signed again, the scan stops (exit `2`) with
`contents do not match the signed manifest: changed: "pin_mcp.rego"`, so a
pull request cannot weaken the gate that checks it.

## 7. Choose your outputs

`cigua ci` always prints a table and exits `0` (pass), `1` (fail) or `2`
(could not run). Add outputs as you need them:

| You want | Use |
|---|---|
| SARIF for code scanning | `--sarif FILE` (default `cigua.sarif`; `--sarif ""` to skip) |
| OCSF findings for a SIEM | `--ocsf FILE` (one JSON object per line) |
| A job summary on GitHub | Nothing: `cigua ci` appends a summary to `$GITHUB_STEP_SUMMARY` when GitHub sets it |
| Report only, never fail | `cigua scan --no-fail` (exits `0` but still prints the gate result) |
| Another format from `scan` | `cigua scan --format table\|json\|ocsf\|sarif -o FILE` |

For example, this is the job summary for the failing run in step 5:

```sh
GITHUB_STEP_SUMMARY=/tmp/my-agent/summary.md ./bin/cigua ci /tmp/my-agent --policy-dir /tmp/my-agent/policies --policy-key /tmp/my-agent-keys/policy.pub --sarif "" > /dev/null
cat /tmp/my-agent/summary.md
```

You should see:

```text
## Cigua scan ❌ failed

Profile `default`, fail on `high`.

| Critical | High | Medium | Low |
|---|---|---|---|
| 0 | 0 | 0 | 1 |

<details><summary>Gate reasons</summary>

- custom rule: MCP server "github" is not pinned

</details>
```

## 8. Scan before each commit

Cigua ships two [pre-commit](https://pre-commit.com) hooks in
[`.pre-commit-hooks.yaml`](../../.pre-commit-hooks.yaml):

| Hook id | Runs | When |
|---|---|---|
| `cigua-scan` | `cigua scan` on the repository | A commit touches an MCP config, `SKILL.md` or any file under a `skills/` directory, `AGENTS.md`, `CLAUDE.md`, a prompt or a model file |
| `cigua-policy-test` | `cigua policy test --policy-dir policies` | A commit touches a `.rego` file |

The hooks call `cigua` and its scanners from your `PATH`. Put them there:

```sh
export PATH="$PWD/bin:$PATH"
```

To try the hook without changing any config, use `pre-commit try-repo`. It
runs a hook straight from a local clone. The sample repository must be a git
repository, and here it also gets a leaked API key:

```sh
CIGUA_SRC="$PWD"
cd /tmp/my-agent
git init -q .
printf '# Agent notes\n\nUse the key sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789 for testing.\n' > AGENTS.md
git add -A
uvx pre-commit try-repo "$CIGUA_SRC" cigua-scan --all-files
cd "$CIGUA_SRC"
```

If you installed pre-commit another way, run `pre-commit` instead of
`uvx pre-commit`. pre-commit first prints the temporary config it built,
then the hook result. You should see the hook fail on the key:

![pre-commit output: the Cigua AI security scan hook failed with exit code 1 on a high CG-SC-005 plaintext OpenAI-style API key in AGENTS.md](../assets/guides/02-precommit.png)

To install the hook for good, add it to `.pre-commit-config.yaml` in your
repository. Pin `rev` to a Cigua commit SHA, and pass your profile with
`args`:

```yaml
repos:
  - repo: https://github.com/Ayege/Cigua
    rev: <commit-sha>
    hooks:
      - id: cigua-scan
        args: [--profile, .cigua/profile.yaml]
      - id: cigua-policy-test
```

Then run `pre-commit install`.

## 9. Gate pull requests in GitHub Actions

The [`actions/scan`](../../actions/scan/action.yml) action builds Cigua
from the pinned source, runs `cigua ci` (the same command as step 5),
uploads SARIF to code scanning, and fails the job when the gate fails.

Add a workflow such as `.github/workflows/cigua.yml`:

```yaml
name: cigua
on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write   # SARIF upload to code scanning

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<sha>
      - uses: Ayege/Cigua/actions/scan@<sha>
        with:
          profile: .cigua/profile.yaml
          policy-dir: policies
          policy-key: .cigua/policy.pub
```

Pin both actions to a full commit SHA, not a tag. The action's inputs:

| Input | Default | Meaning |
|---|---|---|
| `path` | `.` | Path to scan |
| `profile` | (built-in default) | `SecurityProfile` YAML |
| `policy-dir` | none | Directory of custom Rego rules (package `cigua.custom`), signed with `cigua policy sign` |
| `policy-key` | none | Public key that signs `policy-dir` |
| `allow-unsigned-policy` | `"false"` | Load `policy-dir` without a verified signature (prints coverage gap `CG-POS-027`) |
| `plugins` | `.cigua/plugins.yaml` or built-in scanners | Plugins file |
| `sarif` | `cigua.sarif` | SARIF output path |
| `upload-sarif` | `"true"` | Upload SARIF to code scanning (needs `security-events: write`) |
| `intel` | `"false"` | Also check AI packages and MCP servers against OSV advisories. Sends package names and versions only. See [Inventory and posture](06-inventory-and-posture.md) |
| `intel-fail-on` | `high` | Lowest posture severity that fails the job when `intel` is on |

> **Note:** This repository's own
> [shift-left self-test](../../.github/workflows/shift-left-selftest.yml)
> runs the action on every pull request. It checks that the action fails on
> `examples/vulnerable-agent-repo` and passes on `examples/clean-agent-repo`.

## 10. Clean up

```sh
rm -rf /tmp/my-agent
```

## Troubleshooting

| Symptom | Fix |
|---|---|
| `profile: open .cigua/profile.yaml: no such file or directory`, exit code `2` | The profile path is relative to where you run `cigua`. Run from the repository root or use an absolute path |
| `stat <path>: no such file or directory`, exit code `2` | The scan path does not exist |
| A custom rule never fires | Rules see the fields in step 5 only, not the message text. Print a finding's attributes with `cigua scan --format json` (look under `unmapped.cigua`) and unit-test the rule (step 6) |
| pre-commit says ``Executable `cigua` not found`` | The hooks use `language: system`. Add Cigua's `bin/` (or a release) to `PATH` |
| The hook passes but CI fails | They use different profiles. Pass the same `--profile` to both |
| Code scanning shows no results | The job needs `security-events: write`, and SARIF paths must be relative: scan `.` from the repository root |

## What you learned

- `failOn` in a `SecurityProfile` sets the gate, and the same file works in
  every environment.
- Custom Rego rules in package `cigua.custom` add house rules, and
  `cigua policy test` keeps them honest.
- The `cigua-scan` pre-commit hook and the `actions/scan` action run the
  same scan before commit and on every pull request.

## Next steps

- [Protect an LLM app](03-protect-an-llm-app.md): the same `SecurityProfile`
  drives the runtime guard.
- [Red-team your app](05-red-team.md): add a risk-score gate on preview
  environments with `actions/redteam`.
- Reference: [detection catalog](../../catalog/detections.yaml) ·
  [architecture](../architecture.md) ·
  [actions README](../../actions/README.md).
