# Cut a release

A Cigua release is a signed tag. Pushing a `v*` tag runs
[`.github/workflows/release.yml`](../../.github/workflows/release.yml),
which builds the binaries with goreleaser, builds and signs the container
images, writes a digest-pinned values file for the Helm chart and publishes
the Python SDK. This guide is for maintainers
([GOVERNANCE.md](../../GOVERNANCE.md): maintainers cut releases).

> **No release has run yet.** The workflow and `.goreleaser.yaml` exist,
> but no tag has been pushed, so none of it has run end to end (backlog
> B284). Known gaps are listed in
> [What is not checked yet](#what-is-not-checked-yet). Treat the first tag
> as a test: verify every artifact as a user would (step 5), and fix what
> fails before you announce it.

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

The extractor plugins are off by default. Turn them on to check that they
are pinned too:

```sh
helm template cigua deploy/helm/cigua -f /tmp/values-digests.yaml --set extractors.doc-extractor.enabled=true,extractors.ocr-extractor.enabled=true,extractors.asr-extractor.enabled=true | grep -oE 'image: .*-extractor.*' | sort -u
```

```text
image: ghcr.io/ayege/cigua-asr-extractor@sha256:6666
image: ghcr.io/ayege/cigua-doc-extractor@sha256:4444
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
| `sdk/python/pyproject.toml` | `version` | the `python-sdk` job: the tag must be `v` plus this version, or the job fails before publishing |
| `deploy/helm/cigua/Chart.yaml` | `version` and `appVersion` | `appVersion`: the `binaries` job, which fails before anything is built unless the tag is `v` plus `appVersion`. `appVersion` is the default image tag (`cigua.image` in `templates/_helpers.tpl`). `version` (the chart's own): nothing |
| `sdk/typescript/package.json` | `version` | nothing; the workflow does not publish the TypeScript SDK |
| the `0.2.0` examples in `actions/` (GitLab, Azure DevOps, Jenkins, Tekton templates and `install-cigua.sh`) | release version | nothing (backlog B126) |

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
| `binaries` | goreleaser (`.goreleaser.yaml`): builds `cigua` for Linux, macOS and Windows on amd64 and arm64, `cigua-guard` for Linux, and the agent-config scanner; packs the CLI archives `cigua_X.Y.Z_OS_ARCH` with the pickle scanner; writes `checksums.txt`, SBOMs (syft) and a keyless cosign signature of `checksums.txt` (`checksums.txt.sigstore.json`); creates the GitHub release. Then a build provenance attestation over every file in `checksums.txt` |
| `images` | for `cigua`, `cigua-worker`, `cigua-coraza`, `cigua-cloud-guardrails` and the extractors `cigua-doc-extractor`, `cigua-ocr-extractor` and `cigua-asr-extractor`: a multi-arch build (linux/amd64, linux/arm64) pushed to `ghcr.io/ayege/NAME:X.Y.Z` with an SBOM and provenance, a keyless cosign signature by digest, a provenance attestation, and `NAME.digest` attached to the release |
| `chart-values` | assembles `values-digests.yaml` from the digests: every Cigua image of the chart pinned by digest (the extractors too, though they are off by default), and `image.requireDigest: true` |
| `python-sdk` | checks the tag against `sdk/python/pyproject.toml`, builds the package with `uv` and publishes `cigua-sdk` to PyPI with trusted publishing (no stored token; the PyPI project needs a trusted publisher for `release.yml` and the `pypi` environment, set up once) |

Every signature is keyless: the certificate names the workflow
`https://github.com/Ayege/Cigua/.github/workflows/release.yml@refs/tags/vX.Y.Z`,
so nobody holds a long-lived signing key.

## 5. Verify it as a user would

Check every artifact with the tools users have, before you announce the
release:

- **CLI.** Install it with the CI installer, which refuses an archive whose
  SHA-256 is not in `checksums.txt`, or a `checksums.txt` without the
  workflow's signature at this tag:

  ```sh
  CIGUA_VERSION=X.Y.Z sh actions/install-cigua.sh && ./.cigua/bin/cigua version
  ```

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

## What is not checked yet

These are open, and the first release should settle them:

- The workflow has never run (B284). There is no dry-run path: no
  `workflow_dispatch` trigger and no snapshot job, so the first run is a
  real tag, and the `python-sdk` job publishes to PyPI on every `v*` tag,
  pre-releases included.
- Nothing checks that the version examples in `actions/` match the tag, or
  that the release is cut from a tree whose `install-cigua.sh` matches the
  hash the templates pin (B126; `make actions-test` checks the pins against
  the installer in the same tree only).
- Only the seven images above are published. The other plugin images are
  not, and `plugins/index.yaml` has no digest-pinned `image:` lines yet
  (B284). The Helm chart is installed from the repository, not from a chart
  registry, and the TypeScript SDK is not published.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `python-sdk` fails with `tag vX.Y.Z but sdk/python version ...` | Bump `sdk/python/pyproject.toml` to the tag's version, merge, and tag again with a new version. Never move a published tag. |
| PyPI refuses the upload as untrusted | The trusted publisher for `release.yml` and the `pypi` environment is not set up on pypi.org, or the environment name differs. |
| `cosign verify` fails on the identity | The image was not built by `release.yml` at this tag. Do not announce the release; find out what pushed it. |
| `helm install` fails with `image.requireDigest is set but ... has no digest` | Pass `-f values-digests.yaml`, or set every `image.digest`. |

## What you learned

- A release is a signed tag; `release.yml` builds, signs, attests and
  publishes everything from it.
- Only the Python SDK version is checked against the tag; the chart, the
  TypeScript SDK and the CI templates are bumped by hand.
- Verify every artifact as users do before you announce, and treat the
  first release as a test of the workflow.

## Next steps

- What a release may change: [compatibility and upgrades](../compatibility.md).
- How the CI installer checks a release: [`actions/README.md`](../../actions/README.md).
- Record a decision a release depends on: [Write an ADR](19-write-an-adr.md).
