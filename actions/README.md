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
      policy-dir: policies/custom      # optional custom Rego rules, signed with `cigua policy sign`
      policy-key: .cigua/policy.pub    # the public key that signs policy-dir
      intel: "true"                    # optional: fail on known-vulnerable / malicious AI packages and MCP servers
      intel-fail-on: high
      baseline: .cigua/baseline.json   # optional: findings accepted by `cigua baseline`
      exceptions: .cigua/exceptions.yaml   # optional: per-finding exceptions with an owner and an end date
      new-only: true                   # optional: on pull requests, fail only on what the change adds
```

It builds Cigua from the pinned action source, runs `cigua ci`, uploads
SARIF to code scanning and fails the job when the profile gate fails. A
`policy-dir` must carry a `bundle.dsse` that `policy-key` verifies
([ADR-0045](../docs/adr/0045-signed-policy-bundles.md)), so a pull request
that edits a rule without re-signing it stops the scan instead of weakening
the gate it is checked by. `allow-unsigned-policy: "true"` loads an unsigned
directory and prints coverage gap CG-POS-027. With
`intel: "true"` it also syncs OSV advisories for the AI packages and MCP
servers in the path (names and versions only are sent) and runs
`cigua posture` (CG-POS-012/013, [ADR-0011](../docs/adr/0011-threat-intel-feed.md)).
`baseline` and `exceptions` let a repository that already has findings turn
the gate on; `new-since` (a git revision) fails only on findings that the tree
at that revision did not have; `new-only: true` sets `new-since` to the base
commit on `pull_request` and `pull_request_target` events, fetching it first because `actions/checkout`
fetches one commit, and scans everything on other events. With either, the
baseline, the exceptions, the profile, the plugins file and the policy that lie
inside the repository are read as of the base commit, so a pull request cannot
add its own way out (the workflow file itself is the pull request's: protect
it with CODEOWNERS). `inputs-from-base` (default `"true"`) does the same for a
pull request that sets neither: the gate files are the base commit's
(`--inputs-from`) and no finding is subtracted, so the pull request that first
adds a baseline or exceptions file is judged without it (adopt them with
`new-only: true`)
([ADR-0076](../docs/adr/0076-ci-baseline-exceptions-new-only.md),
[guide](../docs/guides/02-scan-in-ci.md#10-turn-the-gate-on-in-an-existing-repository)).
The step is `actions/scan/scan.sh`, tested by `actions/tests/scan_test.sh`.
`.github/workflows/shift-left-selftest.yml` proves it fails on
`examples/vulnerable-agent-repo` and passes on `examples/clean-agent-repo`.

## `actions/redteam`: Cigua red-team gate for GitHub Actions

It builds Cigua from the pinned action source and runs `cigua redteam run`
against a (preview) endpoint, with the inputs `target`, `api`, `model`,
`suite`, `baseline`, `profile`, `plugins`, `probes`, `api-key-env`,
`max-probe-errors`, `refusal-status` and `accept-library-change`. The gate
fails when the risk score exceeds the profile maximum or regresses past the
baseline report, when no probe reached the target, when more probes errored
than allowed, or when the baseline report ran another attack library
version (B271): take a new baseline from the main branch, or set
`accept-library-change: "true"` for the run that upgrades Cigua. See
[`examples/workflows/redteam-pr-gate.yml`](../examples/workflows/redteam-pr-gate.yml)
and the [red-team guide](../docs/guides/05-red-team.md).

## Other CI systems (ADR-0037)

The same `cigua ci` for GitLab (`gitlab/templates/scan.yml`, a CI/CD
component), Azure DevOps (`azure-devops/cigua-scan.yml`), Jenkins
(`jenkins/vars/ciguaScan.groovy`, shared library), Bitbucket
(`bitbucket/bitbucket-pipelines.yml`) and Tekton (`tekton/cigua-scan-task.yaml`).
The release image is distroless, so the shell-based systems install a pinned
release with `install-cigua.sh`. See
[integrations](../docs/integrations.md#ci-systems).

No template pipes a download into a shell. Each one names a release
(`version`), downloads `install-cigua.sh` from that release's tag and runs it
only when its SHA-256 equals the one pinned in the template
(`installer_sha256` in GitLab, `installerSha256` in Azure DevOps and Jenkins,
`CIGUA_INSTALLER_SHA256` in Bitbucket). Take the template from the tag of the
release you run; to run another release, pass that release's hash too. The
GitLab and Bitbucket jobs install `curl`, `cosign` and `python3` themselves;
Azure DevOps and Jenkins agents must provide them. `python3` (3.10 or later)
runs the pickle scanner, which `cigua ci` runs on every scan by default: without it every scan
fails (B127).

A job fails when the installer or the scan cannot run, and the error stays in
the log: no template discards an error stream or ignores an exit code. To make
a scan advisory, use the CI system's own switch on the job (`allow_failure`,
`continueOnError`).

The Tekton Task runs `cigua` from the signed worker image, which carries the
reference scanners and `python3`; the distroless `cigua` image has no pickle
scanner, so a scan there always fails (B127). Its `image` parameter has no
default: give the worker image by digest
(`ghcr.io/ayege/cigua-worker@sha256:...`, from the release asset
`cigua-worker.digest`).

When `install-cigua.sh` changes, put its new SHA-256 in the four templates;
`sh actions/tests/templates_test.sh` fails until they match and prints the
value. `make ci` runs it and `install_test.sh` (`make actions-test`).

The release workflow runs `hack/release-check.sh` on the tag before it builds
anything (B126): the pinned hash must be this tree's installer, and every
version written in this folder (the examples in the templates, here and in
`install-cigua.sh`, the Tekton and Jenkins tag references) must be the
release's. Bump them with the chart's `appVersion`, then the installer's new
hash into the four templates; `make actions-test` runs the same check on this
tree for the chart's version.

After goreleaser builds the archives, the release workflow and its dry run
run `hack/release-archive-check.sh dist` (B369): one archive for each of
linux and darwin on amd64 and arm64, each listing `cigua`,
`cigua-agent-config-scanner` and `plugins/pickle-scanner/scanner.py` by exact
name, the paths `install-cigua.sh` extracts. `goreleaser release` publishes
as it builds, so the release job checks a snapshot built with the same
goreleaser first and stops before anything is published, then checks the
published archives before it attests them. `hack/release-check-test.sh`
keeps the list equal to the installer's, both ways.

### `install-cigua.sh`

```sh
CIGUA_VERSION=0.1.0-rc.1 sh install-cigua.sh   # -> ./.cigua/bin/cigua
```

It installs `cigua`, `cigua-agent-config-scanner` and `cigua-pickle-scanner`
(the archive's `plugins/pickle-scanner/scanner.py`), the scanners `cigua ci`
runs by default, as `actions/scan` does, and warns when `python3`, which the
pickle scanner needs, is not on `PATH` or is older than 3.10. Nothing is installed unless both
checks pass:

- the archive's SHA-256 equals its line in the release's `checksums.txt`
  (needs `sha256sum` or `shasum`);
- `checksums.txt` carries the cosign keyless signature of this repository's
  `release.yml` workflow at the tag `v$CIGUA_VERSION` (needs `cosign`).

| Variable | Meaning |
|---|---|
| `CIGUA_VERSION` | Release to install, without the `v` (required) |
| `CIGUA_BIN` | Install directory (default `./.cigua/bin`) |
| `CIGUA_BASE_URL` | An `https` mirror of the release assets. The signature is still checked against the upstream workflow, so the mirror needs no trust |
| `CIGUA_INSECURE_SKIP_SIGNATURE=1` | Install without cosign on the checksum alone, with a warning. Only for the default download location; with cosign on PATH the signature is checked anyway |

Downloads use `curl` over https only, with retries. Binaries are unpacked next
to the target and renamed into place; an archive without one of the three is
refused. `sh actions/tests/install_test.sh` tests
the script with stub `curl` and `cosign` (no network).
