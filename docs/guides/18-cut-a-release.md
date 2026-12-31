# Cut a release

A Cigua release is a signed tag. Pushing a `v*` tag runs
[`.github/workflows/release.yml`](../../.github/workflows/release.yml),
which builds the binaries with goreleaser, builds and signs the container
images, writes a digest-pinned values file for the Helm chart and publishes
the Python SDK. This guide is for maintainers
([GOVERNANCE.md](../../GOVERNANCE.md): maintainers cut releases).

> **Two releases have run.** `v0.1.0-rc.1` and `v0.1.0` were cut on
> 2026-12-30 with this guide: the release candidate first, then the release
> once its installer, signature and SDK had been checked on a clean machine.
> What they did not settle is listed in
> [What is not checked yet](#what-is-not-checked-yet). Run the
> [dry run](#rehearse-the-release-dry-run) first, cut a release candidate
> before a release, and verify every artifact as a user would (step 5)
> before you announce it.

> **Time:** an hour for the first release
>
> **You need:** maintainer rights on the repository (to push tags), a
> signing key for `git tag -s`, `helm` to rehearse the chart, and `cosign`
> to verify the result.
>
> **You'll learn:**
> - which version numbers must match the tag, and which nothing checks;
> - what each job of the release workflow builds, signs and publishes;
> - how to rehearse the chart half before you tag;
> - how to verify a release the way users and the installer do.

## 1. Choose the version

Cigua follows [Semantic Versioning](https://semver.org/) (see the header of
[CHANGELOG.md](../../CHANGELOG.md)). The promises in
[compatibility.md](../compatibility.md) decide what a release may contain:

- a served CRD version is removed only after two minor releases with a
  deprecation warning, never in a patch release;
- the Scan API `/v1` takes additive changes only;
- a change of a pinned standard (OCSF, SARIF, CycloneDX, in
  `contracts/VERSIONS`) is a minor release with a CHANGELOG note;
- a deprecation is announced one release before it takes effect.

The plugin contract is v1-stable: `make proto-breaking` (`buf breaking`
against `main`) must pass.

## 2. Check that main is green

Release from a commit on `main` whose checks passed: every job of the `ci`
workflow (`make ci` is only its `gates` job), the `docs` workflow
(`make docs-site`, `make docs-test`), the nightly `e2e` workflow and the
weekly `compat` workflow (Helm upgrade and rollback on kind). A tag on a
red commit ships the failure, signed.

Then rehearse the chart half of the release. The `chart-values` job writes
`values-digests.yaml`, which pins every Cigua image of the chart by digest
and turns on `image.requireDigest`. Render the chart with the same keys and
stand-in digests, to check that they still cover every image a default
install runs:

```sh
cat > /tmp/values-digests.yaml <<'EOF'
image: {digest: "sha256:1111", requireDigest: true}
worker: {image: {digest: "sha256:2222"}}
coraza: {image: {digest: "sha256:3333"}}
mlDetectors: {image: {digest: "sha256:7777"}}
extractors:
  doc-extractor: {image: {digest: "sha256:4444"}}
  ocr-extractor: {image: {digest: "sha256:5555"}}
  asr-extractor: {image: {digest: "sha256:6666"}}
EOF
helm template cigua deploy/helm/cigua -f /tmp/values-digests.yaml | grep -oE 'image: .*' | sort -u
```

You should see each image pinned by digest, with no tag:

```text
image: ghcr.io/ayege/cigua-coraza@sha256:3333
image: ghcr.io/ayege/cigua-worker@sha256:2222
image: ghcr.io/ayege/cigua@sha256:1111
```

The extractor plugins and ml-detectors are off by default. Turn them on to check that they
are pinned too:

```sh
helm template cigua deploy/helm/cigua -f /tmp/values-digests.yaml --set extractors.doc-extractor.enabled=true,extractors.ocr-extractor.enabled=true,extractors.asr-extractor.enabled=true,mlDetectors.enabled=true | grep -oE 'image: .*-(extractor|detectors)@.*' | sort -u
```

```text
image: ghcr.io/ayege/cigua-asr-extractor@sha256:6666
image: ghcr.io/ayege/cigua-doc-extractor@sha256:4444
image: ghcr.io/ayege/cigua-ml-detectors@sha256:7777
image: ghcr.io/ayege/cigua-ocr-extractor@sha256:5555
```

If a chart change added an image that the job does not pin, `helm` stops
with `image.requireDigest is set but REPOSITORY has no digest`. Add the
image to the `images` matrix and to the `chart-values` job in the same pull
request.

## 3. Bump the versions

Open one pull request that sets the new version, without the `v`, where it
appears:

| File | Field | Checked by |
|---|---|---|
| `sdk/python/pyproject.toml` and `sdk/python/src/cigua_sdk/__init__.py` | `version` and `__version__` | the `check` job, for a stable tag: the tag must be `v` plus this version, or nothing is built (a pre-release tag is not published to PyPI) |
| `deploy/helm/cigua/Chart.yaml` | `version` and `appVersion` | `appVersion`: the `check` job, which fails before anything is built unless the tag is `v` plus `appVersion`. `appVersion` is the default image tag (`cigua.image` in `templates/_helpers.tpl`). `version` (the chart's own): nothing |
| `sdk/typescript/package.json` | `version` | nothing; the workflow does not publish the TypeScript SDK |
| every version written in `actions/` (the examples in the GitLab, Azure DevOps, Jenkins, Bitbucket and Tekton templates, `install-cigua.sh` and the README) | release version | the `check` job, and `make actions-test` against the chart's `appVersion` |
| the SHA-256 of `actions/install-cigua.sh` in the four shell templates | the installer's hash in the tagged tree | the `check` job, and `make actions-test` |

Every artifact carries the version without the `v`. The binaries get it
from the tag: goreleaser sets `main.version` from `{{.Version}}` (the tag
without the `v`). The images are tagged `:X.Y.Z`, the same version, which
is the chart's `appVersion` and so the tag a tag-based install pulls; the
binaries in them get it from the `VERSION` build argument.

In the same pull request, move the entries under `## [Unreleased]` in
`CHANGELOG.md` to a new `## [X.Y.Z] - YYYY-MM-DD` section, and keep the
**Upgrade note** markers: users read them before they upgrade
([compatibility.md](../compatibility.md#upgrading)).

## 4. Tag and push

After the pull request merges, tag the merge commit on `main`:

```sh
git switch main && git pull --ff-only
git tag -s vX.Y.Z -m "Cigua vX.Y.Z"
git push origin vX.Y.Z
```

The tag starts the workflow. Its jobs:

| Job | What it does |
|---|---|
| `check` | `hack/release-check.sh` on the tag: its shape (`vX.Y.Z` or `vX.Y.Z-rc.1`, nothing else), the chart's `appVersion`, the SDK version of a stable tag, the installer hash pinned in the four CI templates and every version written in `actions/`. Any mismatch fails the run before a binary or image exists. It also says whether the tag is a pre-release |
| `binaries` | goreleaser (`.goreleaser.yaml`): builds `cigua` for Linux, macOS and Windows on amd64 and arm64, `cigua-guard` for Linux, and the agent-config scanner; packs the CLI archives `cigua_X.Y.Z_OS_ARCH` with the pickle scanner; writes `checksums.txt`, SBOMs (syft) and a keyless cosign signature of `checksums.txt` (`checksums.txt.sigstore.json`); creates the GitHub release. Then a build provenance attestation over every file in `checksums.txt` |
| `images` | for `cigua`, `cigua-cli` (the image that scans a mounted folder: Python, both scanners, user 65532), `cigua-worker`, `cigua-coraza`, `cigua-cloud-guardrails`, `cigua-ml-detectors` and the extractors `cigua-doc-extractor`, `cigua-ocr-extractor` and `cigua-asr-extractor`: a multi-arch build (linux/amd64, linux/arm64) pushed to `ghcr.io/ayege/NAME:X.Y.Z` with an SBOM and provenance, a keyless cosign signature by digest, a provenance attestation, and `NAME.digest` attached to the release |
| `chart-values` | assembles `values-digests.yaml` from the digests: every Cigua image of the chart pinned by digest (the extractors too, though they are off by default), and `image.requireDigest: true` |
| `python-sdk` | builds the package with `uv` and publishes `cigua-sdk` to PyPI with trusted publishing (no stored token; the PyPI project needs a trusted publisher for `release.yml` and the `pypi` environment, set up once). It does not run for a pre-release tag |

The `images` job sets up QEMU (`docker/setup-qemu-action`, arm64 only, its
binfmt image pinned by digest and never taken from the Actions cache) before
the multi-arch build, because every Dockerfile has a `RUN` that executes in
the target architecture (the Go stages are not cross-compiled, the Python
images run `apt-get`, `useradd` and `chmod`) and a runner without binfmt
cannot run them (B463). A pre-release tag (`v1.0.0-rc.1`) builds, signs and
publishes everything except the Python SDK, and goreleaser marks the GitHub
release a pre-release.

Every signature is keyless: the certificate names the workflow
`https://github.com/Ayege/Cigua/.github/workflows/release.yml@refs/tags/vX.Y.Z`,
so nobody holds a long-lived signing key.

### Rehearse the release (dry run)

Before the first tag, and before any release that changes the workflow, run
the workflow by hand: Actions, `release`, Run workflow, on the branch you
mean to release from, with the tag you mean to cut as `tag` (or
`gh workflow run release.yml --ref BRANCH -f tag=vX.Y.Z`). It runs `check`
against that tree and tag, `goreleaser release --snapshot --clean
--skip=sign` and the multi-arch build of all seven images (QEMU included),
and publishes nothing: its jobs have read-only `contents`, no secret, no
`id-token` and no environment, so they cannot push, sign, attest or upload,
and the tag input only reaches a script through an environment variable.
What it cannot show is signing, attestation, the push and the PyPI upload;
those run only on a pushed tag. To run the same check without GitHub:

```sh
sh hack/release-check.sh vX.Y.Z      # prints version=... and prerelease=...
```

### Rehearse the install on a clean machine

Before the first tag, and after any change to the installer, the archives or
the scanner lookup, run the clean-machine test. It builds a GoReleaser snapshot
for Linux, serves it over HTTPS from a local server, and runs the real
`actions/install-cigua.sh` in fresh Debian and Alpine containers with nothing
but `curl` and `ca-certificates`. Then it scans `examples/vulnerable-agent-repo`
with the installed binaries and expects the documented gate failure (exit 1),
and runs the installer's refusals (a tampered archive, checksums signed by
another key, no cosign, a mirror without a signature) and a machine without
`python3`:

```sh
make e2e-install
```

It needs Docker. Keyless verification of a snapshot cannot work offline, so
the signed path signs `checksums.txt` with a throwaway key pair and runs the
real `cosign` behind a wrapper that holds the installer to the release
workflow's identity; the checksum-only path (`CIGUA_INSECURE_SKIP_SIGNATURE=1`)
runs with no cosign at all. GoReleaser and cosign are fetched once into
`~/.cache/cigua-e2e`, checked against the SHA-256 pinned in the script.
`hack/e2e/clean-install.sh VERSION` is the other half: the same install of the
published release, which exists only after the tag.

## 5. Verify it as a user would

Check every artifact with the tools users have, before you announce the
release:

- **CLI.** Install it with the CI installer, which refuses an archive whose
  SHA-256 is not in `checksums.txt`, or a `checksums.txt` without the
  workflow's signature at this tag:

  ```sh
  CIGUA_VERSION=X.Y.Z sh actions/install-cigua.sh && ./.cigua/bin/cigua version
  ```

- **Other installs.** `go install github.com/ayege/cigua/cmd/cigua@vX.Y.Z`
  in a machine with Go, then `cigua doctor` (both scanners run from the binary;
  Python 3.10 or later is needed for model files). The scanning image:
  `docker run --rm -v "$PWD:/work" ghcr.io/ayege/cigua-cli:X.Y.Z scan examples/vulnerable-agent-repo`
  exits 1. Homebrew: `brew install Ayege/tap/cigua`.

- **Images.** Verify each image by digest, with the digest from its
  `NAME.digest` file on the release:

  ```sh
  cosign verify "ghcr.io/ayege/cigua@$(cat cigua.digest)" \
    --certificate-identity https://github.com/Ayege/Cigua/.github/workflows/release.yml@refs/tags/vX.Y.Z \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com
  ```

- **Chart.** Install from the tag with the digest file, on a test cluster:
  `helm install cigua deploy/helm/cigua -f values-digests.yaml`. A
  tag-based install, without the file, pulls `:X.Y.Z` (the chart's
  `appVersion`), the tag the workflow pushes; check that one too.
- **Python SDK.** `pip install cigua-sdk==X.Y.Z` in a clean environment.

## 6. One-time setup for the install paths

Three install paths need something that only the maintainer can do. None
works before the repository is public and v0.1.0 is tagged.

1. **Make the repository public** (a decision, B287). `go install`, the
   installer's download URL and the container registry all need it.
2. **Container images.** The `images` job pushes `ghcr.io/ayege/cigua-cli`
   and the others on a pushed `v*` tag only; nothing publishes without a tag.
   The first push creates each package as private: on GitHub, open the
   package, then Package settings, and change its visibility to public, so
   `docker run ghcr.io/ayege/cigua-cli:X.Y.Z` works without a login.
3. **Homebrew tap.** `.goreleaser.yaml` has a `brews` block for the tap
   `Ayege/homebrew-tap` with `skip_upload: true`, so a release writes the
   formula to `dist/homebrew/Formula/cigua.rb` and uploads nothing. To
   publish it:
   1. Create the public repository `Ayege/homebrew-tap` (done on 2026-12-30;
      it holds the formula for v0.1.0, written by hand from the release
      files).
   2. Create a fine-grained token with Contents: read and write on that
      repository only, and save it as the secret `HOMEBREW_TAP_TOKEN` of the
      Cigua repository (the release step already passes it).
   3. In `.goreleaser.yaml`, change `skip_upload: true` to `auto` (a
      pre-release tag then does not update the tap).
   4. After the next release, `brew install Ayege/tap/cigua` and `brew test
      cigua` on a Mac and on Linux, and check the formula in the tap.

   The formula depends on `python@3.13` and rewrites the pickle scanner's
   `#!/usr/bin/env python3` to that Python (`rewrite_shebang`), so the
   scanner never runs the `python3` of stock macOS, which is 3.9.

   The formula is a formula, not a cask, on purpose: a cask arrives with the
   macOS quarantine flag and Cigua's binaries are not notarized, so
   Gatekeeper would refuse them. GoReleaser marks the `brews` block
   deprecated in favour of `homebrew_casks`; revisit it when the binaries are
   notarized.

## What is not checked yet

The first two tags settled the workflow itself: the dry run, the check job,
the binaries, the signatures, the attestations and the PyPI upload ran on
GitHub for `v0.1.0-rc.1` and `v0.1.0`, and the installer was verified on a
clean Linux machine for both. These are still open:

- **A push or a signing step can fail on the registry.** On `v0.1.0`,
  ghcr.io answered `blob unknown to registry` twice, once while an image was
  signed and once while another was pushed, and each time the other image
  jobs were cancelled with it. The image jobs no longer cancel each other.
  Run the failed jobs again (`gh run rerun <run> --failed`); the tag does
  not move.
- **The images are private until someone makes them public.** A new package
  on ghcr.io is private. Set each `cigua*` package to public in its package
  settings, once, or an anonymous `docker pull` answers 404.
- `hack/e2e/clean-install.sh`, which installs a published release, has not
  run. `make e2e-install` passed on 2026-12-29 (Debian and Alpine
  containers).
- No release was cut from a signed tag: the two tags are annotated and not
  signed, so step 4 of this guide has not run as written.
- The Homebrew tap exists and `brew install Ayege/tap/cigua` was checked on
  a Mac for v0.1.0, with a formula written by hand. No release has updated
  the tap itself: the token and `skip_upload: auto` of step 6 are not set, so
  until they are, someone updates the formula after each release.
- `go install ...@v0.1.0` builds a `cigua` that prints `0.0.0-dev` as its
  version. Later tags print their own.
- The plugin images that the workflow does not build are not published, and
  `plugins/index.yaml` has no digest-pinned `image:` lines yet (B284). The
  Helm chart is installed from the repository, not from a chart registry,
  and the TypeScript SDK is not published.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `check` fails with `tag vX.Y.Z but ... appVersion`, `pyproject.toml version`, a pinned hash or an example version | Bump what it names (the hash is the SHA-256 of `actions/install-cigua.sh`, which `make actions-test` prints), merge, and tag again with a new version. Never move a published tag. |
| PyPI refuses the upload as untrusted | The trusted publisher for `release.yml` and the `pypi` environment is not set up on pypi.org, or the environment name differs. |
| `cosign verify` fails on the identity | The image was not built by `release.yml` at this tag. Do not announce the release; find out what pushed it. |
| `helm install` fails with `image.requireDigest is set but ... has no digest` | Pass `-f values-digests.yaml`, or set every `image.digest`. |

## What you learned

- A release is a signed tag; `release.yml` builds, signs, attests and
  publishes everything from it.
- The `check` job holds the tag to the chart, the Python SDK, the pinned
  installer hash and the version examples in `actions/`; the TypeScript
  SDK and the chart's own `version` are bumped by hand.
- Verify every artifact as users do before you announce, and treat the
  first release as a test of the workflow.

## Next steps

- What a release may change: [compatibility and upgrades](../compatibility.md).
- How the CI installer checks a release: [`actions/README.md`](../../actions/README.md).
- Record a decision a release depends on: [Write an ADR](19-write-an-adr.md).
