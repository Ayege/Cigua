#!/bin/sh
# Says whether a change needs the jobs that only code can break. Reads the
# changed paths on stdin, one per line, and prints `code=true` or
# `code=false` (for $GITHUB_OUTPUT). The `changes` job of ci.yml runs it.
#
# Documentation is docs/, mkdocs.yml, a Markdown file at the root and a
# folder's README.md. Other Markdown is not: SKILL.md and AGENTS.md files are
# scan fixtures. Three folders count as documentation does, because the jobs
# that read them always run and the skipped ones never do: console/ (job
# console), sdk/typescript/ (job typescript-sdk, and sdk-check in gates) and
# hack/docs/site/ (the docs workflow). So a dependency update there does not
# start the Go suites. The answer is `true` whenever it is not certain: no
# path at all, or 300 or more (the compare API lists no more than that).
#   git diff --name-only main | sh hack/ci-changes.sh
set -eu
code=false
n=0
while IFS= read -r p || [ -n "$p" ]; do
  [ -n "$p" ] || continue
  n=$((n + 1))
  case "$p" in
    docs/*|mkdocs.yml) ;;
    console/*|sdk/typescript/*|hack/docs/site/*) ;;
    README.md|*/README.md) ;;
    */*) code=true ;;
    *.md) ;;
    *) code=true ;;
  esac
done
if [ "$n" -eq 0 ] || [ "$n" -ge 300 ]; then code=true; fi
echo "code=$code"
