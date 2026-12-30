#!/bin/sh
# Tests for hack/ci-changes.sh, which lets ci.yml skip its heavy jobs on a
# change to documentation only. A wrong `false` skips tests, so every doubt
# must answer `true`.
#   sh hack/ci-changes-test.sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
fail=0
# t WANT NAME PATH...: the answer for those paths.
t() {
  want=$1 name=$2
  shift 2
  got=$(printf '%s\n' "$@" | sh "$here/ci-changes.sh")
  if [ "$got" = "code=$want" ]; then printf '  PASS %s\n' "$name"; else printf '  FAIL %s: %s\n' "$name" "$got"; fail=1; fi
}
echo "==> ci-changes.sh"
t false "docs only" docs/backlog.md docs/adr/0074-status.md mkdocs.yml
t false "root Markdown and folder READMEs" README.md CHANGELOG.md plugins/README.md hack/e2e/README.md
t true "a Go file" docs/backlog.md core/app/query.go
t true "a workflow" .github/workflows/ci.yml
t true "the Makefile" Makefile
t true "go.sum" go.sum
t true "a scan fixture in Markdown" examples/vulnerable-agent-repo/skills/x/SKILL.md
t true "AGENTS.md in a folder" conformance/fixtures/AGENTS.md
t true "Markdown test data" core/app/testdata/prompt.md
t true "a file named like docs in another folder" hack/docs/guides/run-all.sh
t false "the console, the TypeScript client, the site tools" console/backstage-plugin-cigua/package-lock.json sdk/typescript/package.json hack/docs/site/requirements.txt
t true "the console with a Go file" console/backstage-plugin-cigua/package.json go.mod
t true "the Python SDK" sdk/python/uv.lock
t true "the Go client" sdk/go/scanapi/client.go
t true "a folder named console elsewhere" adapters/inbound/console/server.go
t true "a folder named README.md" README.md/evil.go
t true "a path with a space" "cmd/my file.go"
t true "no path" ""
got=$(printf 'docs/a.md' | sh "$here/ci-changes.sh")
if [ "$got" = "code=false" ]; then echo "  PASS last line without a newline"; else echo "  FAIL last line without a newline: $got"; fail=1; fi
got=$(i=0; while [ $i -lt 300 ]; do echo "docs/$i.md"; i=$((i + 1)); done | sh "$here/ci-changes.sh")
if [ "$got" = "code=true" ]; then echo "  PASS 300 paths (a truncated list)"; else echo "  FAIL 300 paths: $got"; fail=1; fi
exit $fail
