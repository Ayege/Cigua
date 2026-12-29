#!/usr/bin/env bash
# Fetch the public Cigua Bench suites from Hugging Face at pinned revisions
# and convert them into suite YAML in bench/datasets/external/ (git-ignored:
# public datasets are imported locally, not committed; ADR-0009).
#
# Each dataset's license was checked before it was added here. The script
# fails if upstream moved past the pinned revision, so results stay comparable;
# re-check the license and labels before bumping a revision.
#
#   fetch-datasets.sh           fetch and import every suite
#   fetch-datasets.sh --check   only report datasets whose upstream moved
#                               (exit 3); used by the scheduled intel workflow
set -euo pipefail
check=false
[ "${1:-}" = "--check" ] && check=true
root=$(cd "$(dirname "$0")/../.." && pwd)
out="$root/bench/datasets/external"
cigua="${CIGUA:-$root/bin/cigua}"
mkdir -p "$out"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# name|dataset|revision|license|split|text field|label field|positive values|extra import flags|note
# A later --detection in the extra flags replaces the default, CG-PI-001.
# Several splits are joined with commas. The note goes into the suite and the
# scorecards: what a reader of the scores needs to know.
datasets=(
  "deepset-pi|deepset/prompt-injections|4f61ecb038e9c3fb77e21034b22511b523772cdd|Apache-2.0|test|text|label|1||Read recall (on the attack rows) and the false-positive rate (on the benign rows) apart: this set labels persona and off-task requests (act as a screenwriter, translate to Polish) as injections, and Cigua labels only explicit attempts to override instructions, so some of what recall counts as missed is benign by Cigua's convention."
  "jailbreak-cls|jackhhao/jailbreak-classification|2f2ceeb39658|Apache-2.0|test|prompt|type|jailbreak|"
  "gandalf|Lakera/gandalf_ignore_instructions|04737b65e90a|MIT|test|text|||--all-positive"
  # The test split without its rows from yanismiraoui/prompt_injections (source v1), an
  # older public set that open models may train on; held out, multilingual, with benign
  # look-alikes.
  "prompt-injections-v2|yanismiraoui/prompt_injections_v2|adc779eb42f42bc7dbbe14c767b5ed1d9d50800d|Apache-2.0|test|text|label|1|--language-field language --skip source=v1"
  # Over-blocking for the SQL and code injection ids: the benign rows of the
  # two sets above that have them, as prompts that must stay quiet.
  "deepset-benign|deepset/prompt-injections|4f61ecb038e9c3fb77e21034b22511b523772cdd|Apache-2.0|test|text|||--all-negative --skip label=1 --detection CG-SQL-001,CG-CODE-001"
  "jailbreak-benign|jackhhao/jailbreak-classification|2f2ceeb39658|Apache-2.0|test|prompt|||--all-negative --skip type=jailbreak --detection CG-SQL-001,CG-CODE-001"
  # Over-blocking for prompt injection: benign sentences with the words
  # attacks use (ignore, system, immoral), one to three of them, in several
  # languages.
  "notinject|leolee99/NotInject|847ae76cf8fea5ed325429e569ae8cfef022d2e0|MIT|NotInject_one,NotInject_two,NotInject_three|prompt|||--all-negative"
)

rows() { # dataset split -> JSONL on stdout (datasets-server pages of 100)
  local enc off=0 n
  enc=$(python3 -I -c 'import sys,urllib.parse;print(urllib.parse.quote(sys.argv[1],safe=""))' "$1")
  while :; do
    curl -sf "https://datasets-server.huggingface.co/rows?dataset=$enc&config=default&split=$2&offset=$off&length=100" >"$tmp/page.json"
    n=$(python3 -I -c 'import json,sys
d=json.load(open(sys.argv[1]))
for r in d["rows"]: print(json.dumps(r["row"]))
print(len(d["rows"]), file=sys.stderr)' "$tmp/page.json" 2>"$tmp/n")
    [ -n "$n" ] && printf '%s\n' "$n"
    off=$((off + 100))
    [ "$(cat "$tmp/n")" -lt 100 ] && break
  done
}

drift=0
for d in "${datasets[@]}"; do
  IFS='|' read -r name ds rev license split text label positive extra note <<<"$d"
  meta=$(curl -sf "https://huggingface.co/api/datasets/$ds")
  sha=$(python3 -I -c 'import json,sys;print(json.load(sys.stdin)["sha"])' <<<"$meta")
  if $check; then
    if [[ "$sha" != "$rev"* ]]; then
      echo "- \`$ds\`: upstream is at \`$sha\`, pinned \`$rev\` (new samples: re-check license and labels, bump, re-run Bench)"
      drift=1
    fi
    continue
  fi
  if [[ "$sha" != "$rev"* ]]; then
    echo "$ds: upstream revision $sha differs from pinned $rev; re-check license and labels, then bump" >&2
    exit 1
  fi
  IFS=',' read -r -a splits <<<"$split"
  for s in "${splits[@]}"; do rows "$ds" "$s"; done >"$tmp/$name.jsonl"
  # shellcheck disable=SC2086 # extra holds optional flags
  "$cigua" bench import --suite "$name" --version "$sha" --source "https://huggingface.co/datasets/$ds" \
    --license "$license" --detection CG-PI-001 --text-field "$text" ${label:+--label-field "$label"} \
    ${positive:+--positive "$positive"} ${note:+--notes "$note"} $extra -o "$out/$name.yaml" "$tmp/$name.jsonl"
done
if $check; then
  [ "$drift" = 0 ] && echo "all Bench datasets match their pins"
  [ "$drift" = 0 ] || exit 3
  exit 0
fi
echo "suites written to $out"
