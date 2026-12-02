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
```

It builds Thureon from the pinned action source, runs `thureon ci`, uploads
SARIF to code scanning and fails the job when the profile gate fails.
`.github/workflows/shift-left-selftest.yml` proves it fails on
`examples/vulnerable-agent-repo` and passes on `examples/clean-agent-repo`.
