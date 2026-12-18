#!/bin/sh
# release-image.sh MODE FILE TARGET VERSION IMAGE: the one `docker buildx
# build` of a Cigua image, for the release (push) and for its dry run (dry),
# so both build the same platforms with the same build arguments (B404).
#   push: pushes IMAGE:VERSION with an SBOM and max provenance, and writes
#         meta.json (the release workflow reads the digest from it)
#   dry:  builds and discards; nothing leaves the runner
# FILE is the Dockerfile, TARGET a build stage or empty. Needs docker buildx
# and, for the arm64 half on an amd64 runner, binfmt (docker/setup-qemu-action).
set -eu
[ $# = 5 ] || { echo "usage: release-image.sh push|dry FILE TARGET VERSION IMAGE" >&2; exit 2; }
mode=$1 file=$2 target=$3 version=$4 image=$5
set -- --platform linux/amd64,linux/arm64 -f "$file" --build-arg "VERSION=$version" -t "$image:$version"
[ -z "$target" ] || set -- "$@" --target "$target"
case $mode in
  push) set -- "$@" --push --sbom=true --provenance=mode=max --metadata-file meta.json ;;
  dry) ;;
  *) echo "release-image.sh: mode must be push or dry" >&2; exit 2 ;;
esac
exec docker buildx build "$@" .
