# Write a posture rule

Posture rules turn the AI inventory into findings: an MCP server over plain
HTTP, an unsigned model, an agent without an `AgentPolicy`. They are Rego,
in the same policy bundle the guard and the operator embed, so one rule
runs in `cigua posture` on a laptop, in CI and in the cluster. In this guide
you add a rule that catches a filesystem MCP server given the whole disk,
test it, and see it fire on an example repository.

> **Time:** 20 minutes
>
> **You need:** a clone of this repository, Go and `make`. No Rego tooling:
> Cigua embeds OPA.
>
> **You'll learn:**
> - what a posture rule receives and what it must return;
> - how to unit-test it with `make policy-test`;
> - where the facts it reads come from, and what to change when a fact is
>   missing.

The steps change tracked files in your clone. If you only follow along to
learn, undo them at the end ([Clean up](#clean-up)).

## How posture works

`cigua posture` runs two use cases from `core/app/inventory.go`:

1. `DiscoverAssets` asks each inventory source (files, the cluster, traffic,
   cloud) for assets. Each asset has a kind (`mcp_server`, `model`, `agent`,
   `endpoint`, `skill`, ...), a name, a location and string properties.
2. `EvaluatePosture.Evaluate` passes them to Rego as
   `{"assets": [{id, kind, name, location, digest, source, properties}]}`
   and evaluates `cigua/posture/decision`
   ([`policies/rego/cigua/posture.rego`](../../policies/rego/cigua/posture.rego)).
   Each element of `violations` becomes a finding.

A violation is an object with four keys:

| Key | What it is |
|---|---|
| `asset_id` | the `id` of the asset it is about |
| `detection_id` | a catalog id, usually `CG-POS-*`; it gives the finding its title and default severity |
| `message` | what is wrong with this asset, in one sentence |
| `remediation` | what to do about it |

An optional `severity` overrides the catalog default for one finding, as
the threat-intel rule does for a critical advisory.

The operator runs the same use case over the cluster inventory on an
interval and writes `PolicyReport`s. Both load only the embedded bundle, so
a new rule ships with a Cigua release.

## 1. Look at the facts

A rule can only read what an inventory source recorded. List the assets of
the example repository as JSON:

```sh
./bin/cigua inventory --format json --path examples/vulnerable-agent-repo | grep -B3 -A12 '"Name": "filesystem"'
```

You should see:

```text
  {
    "ID": "mcp_server-7a4d71e12d78",
    "Kind": "mcp_server",
    "Name": "filesystem",
    "Location": ".mcp.json#filesystem",
    "Digest": "",
    "Source": "filesystem",
    "Properties": {
      "command": "npx -y @modelcontextprotocol/server-filesystem /",
      "config": ".mcp.json",
      "ecosystem": "npm",
      "package": "@modelcontextprotocol/server-filesystem",
      "secrets_in_config": "false",
      "transport": "stdio",
      "version": ""
    },
```

The MCP filesystem server gets the directories it may read and write as
arguments. This one gets `/`: an instruction injected into any tool result
can make the agent read or change every file the user can. No rule reports
that today. `mcpServers` in
[`adapters/outbound/inventory/fs.go`](../../adapters/outbound/inventory/fs.go)
sets `package` from the launch command, and `command` holds the command
and its arguments, joined by spaces.

The finding fits an existing id, `CG-POS-006` "Excessive permissions for
agent or model workload". Use an existing id when one fits; otherwise add
one first ([Add a detection id](15-add-a-detection-id.md)).

## 2. Write the rule

Append the rule to `policies/rego/cigua/posture.rego`:

```sh
cat >> policies/rego/cigua/posture.rego <<'EOF'

# CG-POS-006: the filesystem MCP server is given the whole disk or a home
# directory, so an injected instruction can read or change any file there.
filesystem_roots := {"/", "~", "$HOME"}

violations contains v if {
	some a in input.assets
	a.kind == "mcp_server"
	prop(a, "package") == "@modelcontextprotocol/server-filesystem"
	some arg in split(prop(a, "command"), " ")
	arg in filesystem_roots
	v := {"asset_id": a.id, "detection_id": "CG-POS-006", "message": sprintf("MCP server %s can read and write all of %s", [a.name, arg]), "remediation": "Pass the filesystem server only the project directories it needs."}
}
EOF
```

How it reads:

- `violations contains v if { ... }` adds one violation for each asset that
  satisfies every line of the body. Every posture rule in the file adds to
  the same set.
- `prop(a, k)`, defined at the top of the file, returns a property or `""`
  when it is missing. Properties are strings: compare with `"true"`, not
  `true`.
- The file uses Rego v1 syntax (`import rego.v1`): `some ... in`,
  `contains` and `if`.
- The message names the asset and the fact that fired, so a reader can act
  on the finding without opening the inventory.

## 3. Test it

Append a test for each side of the rule to
`policies/rego/cigua/posture_test.rego`, in the style of the tests already
there:

```sh
cat >> policies/rego/cigua/posture_test.rego <<'EOF'

test_filesystem_server_on_the_whole_disk if {
	vs := posture.decision.violations with input as {"assets": [{"id": "m", "kind": "mcp_server", "name": "files", "properties": {"package": "@modelcontextprotocol/server-filesystem", "command": "npx -y @modelcontextprotocol/server-filesystem /"}}]}
	some v in vs
	v.detection_id == "CG-POS-006"
	v.message == "MCP server files can read and write all of /"
}

test_filesystem_server_on_a_project_directory if {
	vs := posture.decision.violations with input as {"assets": [{"id": "m", "kind": "mcp_server", "name": "files", "properties": {"package": "@modelcontextprotocol/server-filesystem", "command": "npx -y @modelcontextprotocol/server-filesystem /srv/app/docs"}}]}
	count(vs) == 0
}
EOF
make policy-test
```

`make policy-test` runs every Rego test of the bundle with
`cigua policy test`, built from your clone, in no fixed order. It fails when
a test fails, or when the share of policy lines the tests evaluate falls
below the floor in the `Makefile` (`POLICY_COVER`). Among the results you
should see your two tests and a clean total:

```text
go run ./cmd/cigua policy test --threshold 94
...
PASS data.cigua.posture_test.test_filesystem_server_on_the_whole_disk
PASS data.cigua.posture_test.test_filesystem_server_on_a_project_directory
...
114 tests, 0 failed
coverage: 94.71% of policy lines (501 of 529)
```

A failing Rego test prints its package, name and error here. The negative
test matters as much as the positive one: it pins down that a server given a
project directory stays quiet.

## 4. See it fire

The bundle is embedded in the binary. Rebuild the CLI and run posture on
the example repository:

```sh
go build -o bin/cigua ./cmd/cigua
./bin/cigua posture --path examples/vulnerable-agent-repo
```

You should see:

```text
SEVERITY  DETECTION   LOCATION               SOURCE   MESSAGE
high      CG-POS-006  .mcp.json#filesystem   posture  MCP server filesystem can read and write all of /
high      CG-POS-003  .mcp.json#github       posture  mcp_server github has plaintext secrets in its configuration
medium    CG-POS-002  .mcp.json#remote-crm   posture  MCP server remote-crm uses plaintext HTTP
medium    CG-POS-005  models/classifier.pkl  posture  model classifier.pkl has no verified signature
medium    CG-POS-007  skills/pdf-helper      posture  agent skill pdf-helper is not trusted (state "unknown")

8 assets, 5 posture findings
note: no threat-intel cache; run `cigua intel sync` to check AI packages and MCP servers for known vulnerabilities
note: models and model servers named only in code or deployment files are not listed, because cigua does not read them: source code files (1); Cisco AI BOM reads such files, and --aibom adds its output
```

The new finding is first: `CG-POS-006` is `high` in the catalog, and
findings are sorted by severity. The same rule now gates CI
(`cigua posture --fail-on high`), adds evidence to compliance reports and
runs in the operator's `PolicyReport`s, with no other change.

## 5. When a fact is missing

If the fact your rule needs is not in the inventory, add it to the source
that sees it, not to the rule:

| Source | File | Facts it records |
|---|---|---|
| Files (`--path`) | `adapters/outbound/inventory/fs.go`, `packages.go` | MCP servers from client configs, models, skills, prompts, packages from manifests |
| Kubernetes (`--cluster`) | `adapters/outbound/inventory/k8s.go` | exposure, auth, privileged, literal secrets, cluster-admin, SPIFFE id, `AgentPolicy` coverage |
| Traffic (`--otlp`) | `adapters/outbound/inventory/otlp.go` | services calling LLM providers, and whether through the gateway |
| Cloud (`--custodian`) | `adapters/outbound/inventory/custodian.go` | cloud AI services, network access, keys, logging, guardrails |

Add a test for the new property next to the source (`fs_test.go`,
`inventory_test.go`), so the rule and the fact it reads are both pinned.

## 6. Update the docs

In the same change, add the rule to the list in
[inventory-posture.md](../inventory-posture.md#posture-rules-rego-ciguaposture),
and a line under `Unreleased` in `CHANGELOG.md`. A finding users see in
the guides may change their output: run `make docs-test`
([guide 6](06-inventory-and-posture.md) runs `cigua posture` on the same
example repository).

## Clean up

If you followed along only to learn, undo the changes and rebuild:

```sh
git restore policies/rego/cigua/posture.rego policies/rego/cigua/posture_test.rego
go build -o bin/cigua ./cmd/cigua
```

## Troubleshooting

| Symptom | Fix |
|---|---|
| `rego_parse_error` from `make policy-test` | A syntax error. The message names the file and line. The bundle is Rego v1: write `some x in xs` and `if`. |
| `eval_conflict_error: rule data.cigua.posture.NAME produced conflicting values` | A helper name you chose is already defined in `package cigua.posture`. Rename it. |
| The test passes but `cigua posture` shows nothing | Rebuild `bin/cigua`: the bundle is embedded at build time. Then check the asset really has the property, with `cigua inventory --format json`. |
| A finding has no title | The `detection_id` is not in the catalog. Use an existing id or add one. |

## What you learned

- A posture rule adds to `violations` in `cigua.posture`: an asset id, a
  catalog id, a message and a remediation. `EvaluatePosture` turns each one
  into a finding.
- `make policy-test` runs the bundle's Rego tests and checks how much of
  the bundle they cover, and a rebuilt CLI runs the rule everywhere posture
  runs: the CLI, CI, compliance evidence and the operator.
- A rule reads only facts an inventory source records; a missing fact is a
  change to the source, with its own test.

## Next steps

- Every source and rule: [Inventory and posture](../inventory-posture.md).
- Use a new id for the rule: [Add a detection id](15-add-a-detection-id.md).
- Run posture as a user would: [Inventory and posture guide](06-inventory-and-posture.md).
