#!/usr/bin/env bash
# Signed policy bundles in the chart (ADR-0045, B170): without
# guard.policyBundle the guard runs the embedded bundle only; with it, the
# operator renders the bundle and the guard verifies it with the same key,
# and a new key (rotation) rolls both; a bundle without a key renders only
# with allowUnsigned, which the install notes warn about. Needs helm.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
. hack/lib/chart.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
printf '%s\n' '-----BEGIN PUBLIC KEY-----' 'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE' '-----END PUBLIC KEY-----' >"$tmp/key.pub"

NS=cigua-system
notes_chart "$tmp"

render() { helm template t "$C" -n cigua-system "$@" 2>&1; }

out=$(render)
check "default: no policy directory, key or flag" '! grep -qE -- "-policy-dir|-policy-key|-policy-bundle|-policy-state|allow-unsigned-policy|cigua-guard-policy" <<<"$out"'

out=$(render --set guard.policyBundle.configMap=my-policy --set-file guard.policyBundle.publicKey="$tmp/key.pub")
check "guard loads the rendered bundle" 'grep -q -- "- -policy-dir=/etc/cigua/policy$" <<<"$out" && grep -q "{name: policy, configMap: {name: cigua-guard-policy}}" <<<"$out"'
check "guard keeps its rollback mark across container restarts" 'grep -q -- "- -policy-state=/var/lib/cigua/policy-state/marks.json$" <<<"$out" && grep -q "{name: policy-state, mountPath: /var/lib/cigua/policy-state}" <<<"$out" && grep -q "{name: policy-state, emptyDir:" <<<"$out"'
check "the guards share their rollback marks through one ConfigMap they can only read and raise (state kubernetes)" '[ "$(grep -c "name: cigua-policy-marks$" <<<"$out")" = 1 ] && grep -q "resourceNames: \[cigua-policy-marks\]" <<<"$out" && grep -A3 "resourceNames: \[cigua-policy-marks\]" <<<"$out" | grep -q "verbs: \[get, update\]" && grep -q "helm.sh/resource-policy: keep" <<<"$out"'
check "no marks ConfigMap without a policy bundle" '! render | grep -q "cigua-policy-marks"'
check "no marks ConfigMap with memory state" '! render --set guard.state=memory --set guard.replicas=1 --set guard.policyBundle.configMap=my-policy --set-file guard.policyBundle.publicKey="$tmp/key.pub" | grep -q "cigua-policy-marks"'
check "guard and operator verify with the key" '[ "$(grep -c -- "-policy-key=/etc/cigua/policy-key/key.pub$" <<<"$out")" = 2 ] && grep -q "name: cigua-policy-key" <<<"$out"'
check "the key ConfigMap holds the PEM" 'grep -q "    MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE" <<<"$out"'
check "operator renders the named ConfigMap" 'grep -q -- "- --policy-bundle=my-policy$" <<<"$out"'
check "no allow-unsigned flag by default" '! grep -q -- "allow-unsigned-policy" <<<"$out"'
printf '%s\n' '-----BEGIN PUBLIC KEY-----' 'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAF' '-----END PUBLIC KEY-----' >>"$tmp/key2.pub"
cat "$tmp/key.pub" "$tmp/key2.pub" >"$tmp/both.pub"
out2=$(render --set guard.policyBundle.configMap=my-policy --set-file guard.policyBundle.publicKey="$tmp/both.pub")
ann() { grep -o "cigua.dev/policy-key-sha256: [0-9a-f]*" <<<"$1" | sort -u; }
check "guard and operator pods carry the key digest" '[ "$(grep -c "cigua.dev/policy-key-sha256: " <<<"$out")" = 2 ] && [ "$(ann "$out" | wc -l | tr -d " ")" = 1 ]'
check "a key change rolls guard and operator (rotation)" '[ -n "$(ann "$out2")" ] && [ "$(ann "$out")" != "$(ann "$out2")" ] && grep -q "    MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAF" <<<"$out2"'
check "no install warning when signed" '! notes --set guard.policyBundle.configMap=my-policy --set-file guard.policyBundle.publicKey="$tmp/key.pub" | grep -q allowUnsigned'

check "a bundle without a key is refused" '! render --set guard.policyBundle.configMap=my-policy >/dev/null && { render --set guard.policyBundle.configMap=my-policy || true; } | grep -q "without guard.policyBundle.publicKey"'
check "the rendered name cannot be the source" '! render --set guard.policyBundle.configMap=cigua-guard-policy --set guard.policyBundle.allowUnsigned=true >/dev/null'
check "a bundle needs the operator" '! render --set guard.policyBundle.configMap=my-policy --set guard.policyBundle.allowUnsigned=true --set operator.enabled=false >/dev/null'

out=$(render --set guard.policyBundle.configMap=my-policy --set guard.policyBundle.allowUnsigned=true)
check "allowUnsigned sets the flag on guard and operator" '[ "$(grep -c -- "allow-unsigned-policy$" <<<"$out")" = 2 ] && ! grep -q -- "-policy-key=" <<<"$out"'
check "allowUnsigned warns in the install notes" 'notes --set guard.policyBundle.configMap=my-policy --set guard.policyBundle.allowUnsigned=true | grep -q "WARNING: guard.policyBundle.allowUnsigned is on"'

[ $fail -eq 0 ] || { echo "==> chart policy bundle: FAIL"; exit 1; }
echo "==> chart policy bundle: PASS"
