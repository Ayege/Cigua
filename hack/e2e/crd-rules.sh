#!/usr/bin/env bash
# CRD rules that only an API server enforces (CEL, patterns, length and item
# bounds), checked with server-side dry runs against the current kubectl
# context. Needs the chart's CRDs installed (kubectl apply -f
# deploy/helm/cigua/crds). Run by phase3-admission.sh; it creates nothing, so
# it can run on any test cluster.
set -euo pipefail
kubectl wait --for=condition=Established crd/scanpolicies.cigua.dev crd/securityprofiles.cigua.dev crd/agentpolicies.cigua.dev crd/agentquarantines.cigua.dev crd/redteamcampaigns.cigua.dev --timeout=60s >/dev/null
fail=0
I='issuer: https://token.actions.githubusercontent.com'
S='https://github.com/org/repo/.github/workflows/release.yml@refs/heads/main'
sp() { # name, spec lines: a ScanPolicy
  printf 'apiVersion: cigua.dev/v1beta1\nkind: ScanPolicy\nmetadata: {name: %s}\nspec:\n  imageReferences: ["registry.example/models/*"]\n%s\n' "$1" "$2"
}
keyless() { # name, one keyless identity as a YAML flow map
  sp "$1" "  requireSignature: true
  keylessIdentities: [$2]"
}
ap() { # name, spec lines: an AgentPolicy in default
  printf 'apiVersion: cigua.dev/v1beta1\nkind: AgentPolicy\nmetadata: {name: %s, namespace: default}\nspec:\n%s\n' "$1" "$2"
}
aq() { # name, agent: an AgentQuarantine in default
  printf 'apiVersion: cigua.dev/v1beta1\nkind: AgentQuarantine\nmetadata: {name: %s, namespace: default}\nspec: {agent: "%s", reason: e2e}\n' "$1" "$2"
}
rt() { # name, spec fields: a RedTeamCampaign in default
  printf 'apiVersion: cigua.dev/v1beta1\nkind: RedTeamCampaign\nmetadata: {name: %s, namespace: default}\nspec: {target: "http://t.example/v1", %s}\n' "$1" "$2"
}
gp() { # name, targetRef: a GatewayPolicy in default
  printf 'apiVersion: cigua.dev/v1beta1\nkind: GatewayPolicy\nmetadata: {name: %s, namespace: default}\nspec: {targetRef: "%s", profile: default}\n' "$1" "$2"
}
expect() { # accept|refuse name document [text the refusal must contain]
  local out rc
  set +e
  out=$(printf '%s\n' "$3" | kubectl apply --dry-run=server -f - 2>&1)
  rc=$?
  set -e
  if { [ "$1" = accept ] && [ $rc -eq 0 ]; } || { [ "$1" = refuse ] && [ $rc -ne 0 ] && [[ $out == *"${4:-}"* ]]; }; then
    echo "  PASS $2: $1"
  else
    echo "  FAIL $2: expected $1, got rc=$rc: $out"
    fail=1
  fi
}
# B172: exactly one of subject (exact) or subjectRegExp, and a non-empty issuer.
expect accept keyless-exact "$(keyless keyless-exact "{$I, subject: '$S'}")"
expect accept keyless-regexp "$(keyless keyless-regexp "{$I, subjectRegExp: 'https://github\\.com/org/.*'}")"
expect refuse keyless-both "$(keyless keyless-both "{$I, subject: '$S', subjectRegExp: '.*'}")" "exactly one of subject"
expect refuse keyless-neither "$(keyless keyless-neither "{$I}")" "exactly one of subject"
expect refuse keyless-no-issuer "$(keyless keyless-no-issuer "{subject: '$S'}")" "issuer"
expect refuse keyless-empty-issuer "$(keyless keyless-empty-issuer "{issuer: '', subject: '$S'}")" "issuer"
# B195: a ScanPolicy must enforce something and name a key or identity; one key per policy.
expect refuse sp-nothing "$(sp sp-nothing "  keylessIdentities: [{$I, subject: '$S'}]")" "nothing to enforce"
expect refuse sp-no-signer "$(sp sp-no-signer "  requireSignature: true")" "set publicKeys or keylessIdentities"
expect refuse sp-two-keys "$(sp sp-two-keys "  requireSignature: true
  publicKeys: [a, b]")" "must have at most 1 item"
expect refuse sp-no-images "$(printf 'apiVersion: cigua.dev/v1beta1\nkind: ScanPolicy\nmetadata: {name: sp-no-images}\nspec: {imageReferences: [], requireSignature: true, publicKeys: [k]}\n')" "should have at least 1 item"
# B192/B195: SPIFFE ids and patterns, and an agents list that is not empty.
expect accept ap-glob "$(ap ap-glob '  agents: ["spiffe://acme.dev/ns/support/*", "spiffe://acme.dev/ns/a/sa/b"]
  allowedPeers: ["*"]')"
expect refuse ap-empty "$(ap ap-empty '  agents: []')" "should have at least 1 item"
expect refuse ap-dot-segment "$(ap ap-dot-segment '  agents: ["spiffe://acme.dev/ns/../x"]')" "should match"
expect refuse ap-mid-glob "$(ap ap-mid-glob '  agents: ["spiffe://acme.dev/*/sa/bot"]')" "should match"
expect refuse ap-upper-scheme "$(ap ap-upper-scheme '  agents: ["*"]
  allowedPeers: ["SPIFFE://acme.dev/x"]')" "should match"
expect refuse ap-too-many "$(ap ap-too-many "  agents: [$(for i in $(seq 1 257); do printf '"spiffe://acme.dev/a%s",' "$i"; done)]")" "must have at most 256 items"
expect refuse ap-session "$(printf 'apiVersion: cigua.dev/v1beta1\nkind: SecurityProfile\nmetadata: {name: ap-session, namespace: default}\nspec: {session: {minTurns: 8, window: 4}}\n')" "minTurns must not exceed window"
# B426: failureModes keys are the four directions in upper case, values open or closed.
expect accept sp-failure-modes "$(printf 'apiVersion: cigua.dev/v1beta1\nkind: SecurityProfile\nmetadata: {name: sp-failure-modes, namespace: default}\nspec: {failureModes: {PROMPT: closed, TOOL_CALL: closed}}\n')"
expect refuse sp-failure-lower "$(printf 'apiVersion: cigua.dev/v1beta1\nkind: SecurityProfile\nmetadata: {name: sp-failure-lower, namespace: default}\nspec: {failureModes: {prompt: closed}}\n')" "in upper case"
expect refuse sp-failure-value "$(printf 'apiVersion: cigua.dev/v1beta1\nkind: SecurityProfile\nmetadata: {name: sp-failure-value, namespace: default}\nspec: {failureModes: {PROMPT: fail-closed}}\n')" "open or closed"
expect accept aq-exact "$(aq aq-exact spiffe://acme.dev/ns/support/sa/bot)"
expect refuse aq-glob "$(aq aq-glob 'spiffe://acme.dev/ns/support/*')" "should match"
expect accept gp-253 "$(gp gp-253 "$(printf 'r%.0s' $(seq 1 253))")"
expect refuse gp-254 "$(gp gp-254 "$(printf 'r%.0s' $(seq 1 254))")" "Too long"
# ADR-0051: a campaign image is pinned by digest (the operator also checks its list).
DG=sha256:$(printf 'a%.0s' $(seq 1 64))
expect accept rt-digest "$(rt rt-digest "image: \"ghcr.io/ayege/cigua@$DG\"")"
expect accept rt-no-image "$(rt rt-no-image 'image: ""')"
expect refuse rt-tag "$(rt rt-tag 'image: "ghcr.io/ayege/cigua:latest"')" "pinned by digest"
expect refuse rt-short-digest "$(rt rt-short-digest 'image: "ghcr.io/ayege/cigua@sha256:abc"')" "pinned by digest"
# B41: the gate flags of a campaign, bounded as the CLI bounds them.
expect accept rt-gate "$(rt rt-gate 'maxProbeErrors: 2, refusalStatuses: [422, 451]')"
expect refuse rt-unusable-status "$(rt rt-unusable-status 'refusalStatuses: [422, 401]')" "unusable or busy"
expect refuse rt-not-4xx "$(rt rt-not-4xx 'refusalStatuses: [500]')" "less than or equal to 499"
expect refuse rt-negative-errors "$(rt rt-negative-errors 'maxProbeErrors: -1')" "greater than or equal to 0"
# B464: a URL or a TargetAdapter plugin, and what each API kind needs.
rtp() { # name, spec fields: a RedTeamCampaign in default with no target of its own
  printf 'apiVersion: cigua.dev/v1beta1\nkind: RedTeamCampaign\nmetadata: {name: %s, namespace: default}\nspec: {%s}\n' "$1" "$2"
}
expect accept rt-plugin "$(rtp rt-plugin 'targetPlugin: my-agent, judgePluginsConfigMap: plugins')"
expect refuse rt-no-target "$(rtp rt-no-target 'api: openai')" "exactly one of target and targetPlugin"
expect refuse rt-two-targets "$(rt rt-two-targets 'targetPlugin: my-agent, judgePluginsConfigMap: plugins')" "exactly one of target and targetPlugin"
expect refuse rt-plugin-no-file "$(rtp rt-plugin-no-file 'targetPlugin: my-agent')" "set judgePluginsConfigMap"
expect accept rt-bedrock "$(rt rt-bedrock 'api: bedrock, awsCredentialsSecret: aws, region: eu-west-1')"
expect refuse rt-bedrock-no-secret "$(rt rt-bedrock-no-secret 'api: bedrock')" "set awsCredentialsSecret"
expect accept rt-http "$(rt rt-http 'api: http, bodyTemplate: "{}", responsePath: reply')"
expect refuse rt-http-no-body "$(rt rt-http-no-body 'api: http')" "set bodyTemplate"
expect refuse rt-secret-on-openai "$(rt rt-secret-on-openai 'awsCredentialsSecret: aws')" "apply to api bedrock only"
expect refuse rt-template-on-openai "$(rt rt-template-on-openai 'bodyTemplate: "{}"')" "apply to api http only"
expect refuse rt-secret-on-plugin "$(rtp rt-secret-on-plugin 'targetPlugin: my-agent, judgePluginsConfigMap: plugins, api: bedrock, awsCredentialsSecret: aws')" "apply to api bedrock only"
# B558: the campaign's client certificate Secret needs the plugins file, and is a name.
expect accept rt-plugin-cert "$(rtp rt-plugin-cert 'targetPlugin: my-agent, judgePluginsConfigMap: plugins, pluginTLSSecret: campaign-client')"
expect refuse rt-cert-no-file "$(rt rt-cert-no-file 'pluginTLSSecret: campaign-client')" "set judgePluginsConfigMap"
expect refuse rt-cert-bad-name "$(rtp rt-cert-bad-name 'targetPlugin: my-agent, judgePluginsConfigMap: plugins, pluginTLSSecret: "../x"')" "should match"
[ $fail -eq 0 ] || { echo "==> CRD rules: FAIL"; exit 1; }
echo "==> CRD rules: PASS"
