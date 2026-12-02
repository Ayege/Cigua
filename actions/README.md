# actions

## `actions/scan`: Thureon scan for GitHub Actions

```yaml
permissions:
  contents: read
  security-events: write   # SARIF upload
steps:
  - uses: actions/checkout@<sha>
  - uses: thureon/thureon/actions/scan@<sha>
    with:
      profile: .thureon/profile.yaml   # optional SecurityProfile (same file as in-cluster)
      policy-dir: policies/custom      # optional custom Rego rules
      intel: "true"                    # optional: fail on known-vulnerable / malicious AI packages and MCP servers
      intel-fail-on: high
```

It builds Thureon from the pinned action source, runs `thureon ci`, uploads
SARIF to code scanning and fails the job when the profile gate fails. With
`intel: "true"` it also syncs OSV advisories for the AI packages and MCP
servers in the path (names and versions only are sent) and runs
`thureon posture` (TH-POS-012/013, [ADR-0011](../docs/adr/0011-threat-intel-feed.md)).
`.github/workflows/shift-left-selftest.yml` proves it fails on
`examples/vulnerable-agent-repo` and passes on `examples/clean-agent-repo`.
