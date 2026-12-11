#!/usr/bin/env bash
# The Python SDK's framework hooks against the frameworks themselves (B119).
# sdk/python/tests runs them against stand-ins with no framework installed;
# sdk/python/tests-frameworks imports the real packages, each in its own
# environment at the version below (the versions the hook modules name):
#
#   - claude-agent-sdk and the Claude Code CLI it bundles, in a real run
#     against a fake Messages API: what updatedToolOutput, continue_ False,
#     a denied call and a blocked prompt do (B117);
#   - litellm: the real CustomGuardrail, GuardrailRaisedException counted as
#     an intervention (B318), redaction in real responses and streams;
#   - LangChain, LlamaIndex, autogen-core, Google ADK, CrewAI and Semantic
#     Kernel: their own message classes converted to provider requests, media
#     and all, a LlamaIndex block given by its local path, a Semantic Kernel
#     rendered chat prompt (B116) and streamed reply (B33);
#   - ag2 (AG2 1.x): a real Agent with the middleware, a scripted model and
#     real tools (B33).
#
# Nothing leaves the machine but the package downloads; the guard is the
# tests' fake guard. Needs uv.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"

# A test skipped here means its framework did not import: a failure, not a pass.
run() {
  local only=$1 file=$2 out
  shift 2
  printf '\n\033[1m==> %s\033[0m\n' "$only"
  out=$(uv run --project sdk/python --extra dev --python 3.12 "$@" \
    pytest -q -rs -p no:cacheprovider -W ignore::UserWarning -W ignore::DeprecationWarning \
    "sdk/python/tests-frameworks/$file" -k "$only" 2>&1) || { printf '%s\n' "$out"; return 1; }
  printf '%s\n' "$out"
  if grep -q skipped <<<"$out"; then
    echo "FAIL: $only: a test was skipped" >&2
    return 1
  fi
}

run claude test_claude_agent_sdk.py --with claude-agent-sdk==0.2.190
run litellm test_litellm.py --with litellm==1.112.3
run langchain test_frameworks.py --with langchain-core==1.9.2
run llamaindex test_frameworks.py --with llama-index-core==0.14.26
run autogen test_frameworks.py --with autogen-core==0.7.5 --with pillow==12.0.0
run ag2 test_frameworks.py --with ag2==1.4.1
run google_adk test_frameworks.py --with google-adk==2.16.0
run crewai test_frameworks.py --with crewai==1.15.49
run semantic_kernel test_frameworks.py --prerelease=allow --with semantic-kernel==1.47.0
