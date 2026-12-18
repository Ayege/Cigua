#!/bin/sh
# Lists each release archive in a directory (goreleaser's dist/) and fails when
# one lacks a path the installer extracts (B369): actions/install-cigua.sh
# unpacks cigua, cigua-agent-config-scanner and plugins/pickle-scanner/scanner.py
# by exact name, so an archive that names them differently, wraps them in a
# directory or drops the scanner makes every CI template fail at install time.
# The names are listed here once; hack/release-check-test.sh compares them with
# the installer. Windows archives carry the binaries as .exe.
#   sh hack/release-archive-check.sh [DIR]      (default: dist)
#   sh hack/release-archive-check.sh --paths    (the paths of a unix archive, one per line)
set -eu
SCANNER=plugins/pickle-scanner/scanner.py
unix_paths() { printf '%s\n' cigua cigua-agent-config-scanner "$SCANNER"; }
windows_paths() { printf '%s\n' cigua.exe cigua-agent-config-scanner.exe "$SCANNER"; }
if [ "${1:-}" = --paths ]; then unix_paths; exit 0; fi
dir=${1:-dist}
bad=0
say() { printf 'release-archive-check: %s\n' "$*" >&2; }
# The archives the installer downloads must exist: a goreleaser change that
# drops a platform is as broken as one that drops a file.
for os in linux darwin; do
  for arch in amd64 arm64; do
    set -- "$dir"/cigua_*_"${os}_${arch}".tar.gz
    [ -f "$1" ] && [ "$#" = 1 ] || { say "expected one cigua_*_${os}_${arch}.tar.gz in $dir"; bad=1; }
  done
done
for a in "$dir"/cigua_*.tar.gz; do
  [ -f "$a" ] || continue
  case $a in *_windows_*) paths=$(windows_paths) ;; *) paths=$(unix_paths) ;; esac
  list=$(tar -tzf "$a") || { say "cannot list $a"; bad=1; continue; }
  for p in $paths; do
    # exact entry names, as the installer extracts them: "./cigua" or a
    # wrapping directory is not "cigua"
    printf '%s\n' "$list" | grep -qxF -- "$p" || { say "$a does not contain $p"; bad=1; }
  done
done
[ "$bad" = 0 ] || exit 1
echo "release-archive-check: every archive in $dir has its required paths"
