#!/bin/sh
# release-check.sh TAG [ROOT]: the checks a release (or its dry run) makes on
# the tree before anything is built or published (B126, B404). POSIX sh, no
# network. TAG comes from a pushed tag or a workflow_dispatch input, so it is
# data: it is checked against a strict pattern before any other use.
#
#   - TAG is vX.Y.Z or vX.Y.Z-prerelease (no build metadata, no newline)
#   - deploy/helm/cigua/Chart.yaml appVersion is the version (the default
#     image tag)
#   - for a stable tag, sdk/python/pyproject.toml version and the package's
#     __version__ are the version; a pre-release tag is not published to
#     PyPI, so they are not checked
#   - every 64-character token in the four shell CI templates is the SHA-256
#     of actions/install-cigua.sh in this tree, and each template has one:
#     a release cut from a tree whose installer changed ships templates that
#     refuse to run it
#   - every version written in actions/ (the examples in the templates, the
#     installer and its README, the Tekton and Jenkins tag references) is the
#     version, so the templates at the tag do not name another release
#
# Prints to stdout, for $GITHUB_OUTPUT: version=X.Y.Z and prerelease=true|false.
# Problems go to stderr, all of them; the exit status is 1 if there are any.
#   sh hack/release-check.sh v0.1.0 [ROOT]
set -eu

tag=${1:-}
root=${2:-.}
fails=0
bad() { echo "release-check: $*" >&2; fails=$((fails + 1)); }

# The tag is data: one line, 64 bytes at most, semver with an optional
# dot-separated alphanumeric pre-release part.
if [ "${#tag}" -gt 64 ] || [ "$(printf '%s' "$tag" | wc -l | tr -d ' ')" != 0 ] ||
  ! printf '%s\n' "$tag" | grep -Eq '^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z]+(\.[0-9A-Za-z]+)*)?$'; then
  echo "release-check: tag must look like vX.Y.Z or vX.Y.Z-rc.1, got a different shape" >&2
  exit 1
fi
version=${tag#v}
case $version in *-*) prerelease=true ;; *) prerelease=false ;; esac
cd "$root"

sha256() { set -- "$(sha256sum "$1" 2>/dev/null || shasum -a 256 "$1")"; echo "${1%% *}"; }

chart=deploy/helm/cigua/Chart.yaml
v=$(sed -n 's/^appVersion: "\(.*\)"/\1/p' "$chart" | head -1)
[ "$v" = "$version" ] || bad "tag $tag but $chart appVersion is \"$v\": bump it (it is the default image tag)"

if [ "$prerelease" = false ]; then
  v=$(sed -n 's/^version = "\(.*\)"/\1/p' sdk/python/pyproject.toml | head -1)
  [ "$v" = "$version" ] || bad "tag $tag but sdk/python/pyproject.toml version is \"$v\": bump it"
  init=sdk/python/src/cigua_sdk/__init__.py
  v=$(sed -n 's/^__version__ = "\(.*\)"/\1/p' "$init" 2>/dev/null | head -1)
  [ "$v" = "$version" ] || bad "tag $tag but $init __version__ is \"$v\": bump it with pyproject.toml"
fi

installer=actions/install-cigua.sh
pin=$(sha256 "$installer")
for t in gitlab/templates/scan.yml azure-devops/cigua-scan.yml jenkins/vars/ciguaScan.groovy bitbucket/bitbucket-pipelines.yml; do
  found=0
  for tok in $(grep -oE '[0-9A-Za-z]{64,}' "actions/$t" || true); do
    if [ "$tok" = "$pin" ]; then found=1; else bad "actions/$t pins $tok but $installer is $pin: put the new hash in the four templates"; fi
  done
  [ "$found" = 1 ] || bad "actions/$t does not pin $installer ($pin)"
done

# Every semver in actions/ (not the tests, not the version comment of an
# action pinned by a 40-character commit) is this release's; an example such
# as "uses: ayege/cigua/actions/scan@v0.2.0" is checked like any other.
for f in $(find actions -type f ! -path 'actions/tests/*' | sort); do
  for tok in $(grep -vE 'uses: *[^ ]+@[0-9a-f]{40}( |$)' "$f" | grep -oE '[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z]+(\.[0-9A-Za-z]+)*)?' || true); do
    [ "$tok" = "$version" ] || bad "$f names version $tok but the tag is $tag: the examples must name the release they ship in"
  done
done

[ "$fails" = 0 ] || exit 1
echo "version=$version"
echo "prerelease=$prerelease"
