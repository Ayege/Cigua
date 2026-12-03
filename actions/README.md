# actions

## `actions/scan`: Cigua scan for GitHub Actions

```yaml
permissions:
  contents: read
  security-events: write   # SARIF upload
steps:
  - uses: actions/checkout@<sha>
  - uses: ayege/cigua/actions/scan@<sha>
    with:
      profile: .cigua/profile.yaml   # optional SecurityProfile (same file as in-cluster)
      policy-dir: policies/custom      # optional custom Rego rules
      intel: "true"                    # optional: fail on known-vulnerable / malicious AI packages and MCP servers
      intel-fail-on: high
```

It builds Cigua from the pinned action source, runs `cigua ci`, uploads
SARIF to code scanning and fails the job when the profile gate fails. With
`intel: "true"` it also syncs OSV advisories for the AI packages and MCP
servers in the path (names and versions only are sent) and runs
`cigua posture` (CG-POS-012/013, [ADR-0011](../docs/adr/0011-threat-intel-feed.md)).
`.github/workflows/shift-left-selftest.yml` proves it fails on
`examples/vulnerable-agent-repo` and passes on `examples/clean-agent-repo`.

## Other CI systems (ADR-0037)

The same `cigua ci` for GitLab (`gitlab/templates/scan.yml`, a CI/CD
component), Azure DevOps (`azure-devops/cigua-scan.yml`), Jenkins
(`jenkins/vars/ciguaScan.groovy`, shared library), Bitbucket
(`bitbucket/bitbucket-pipelines.yml`) and Tekton (`tekton/cigua-scan-task.yaml`).
The release image is distroless, so the shell-based systems install a pinned
release with `install-cigua.sh`, which verifies `checksums.txt` (and its
cosign signature when cosign is on PATH) before running anything. Tekton runs
the signed image directly. See [integrations](../docs/integrations.md#ci-systems).
