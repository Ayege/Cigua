#!/usr/bin/env bash
# Operator and console RBAC (B217, ADR-0047): ConfigMaps and leases by a Role
# in the release namespace, the four policy kinds and ResponsePlaybooks by a
# Role in each policy namespace, Argo Workflows by a Role in each campaign
# namespace (ADR-0051), and none of them in a ClusterRole. The console reads
# the policy kinds from the same namespaces as the operator. Needs helm and
# python3.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
. hack/lib/chart.sh

# rbac KIND NAME [helm args]: "namespace:resource,resource;..." for every
# KIND (ClusterRole, Role) called NAME, one line per object.
rbac() {
  local kind=$1 name=$2
  shift 2
  helm template t "$C" -n cigua-system --set console.enabled=true "$@" | python3 -I -c '
import sys, re
kind, name = sys.argv[1], sys.argv[2]
for d in sys.stdin.read().split("\n---\n"):
    if not re.search(r"(?m)^kind: %s$" % kind, d) or not re.search(r"(?m)^  name: %s$" % re.escape(name), d):
        continue
    ns = re.search(r"(?m)^  namespace: (\S+)$", d)
    res, block = set(), False
    for line in d.splitlines():
        m = re.match(r"^\s*-?\s*resources:\s*(.*)$", line)
        if m:
            flow = m.group(1).strip()
            block = flow == ""  # files/role.yaml lists one per line below
            res.update(r for r in re.split(r"[\[\],\s]+", flow) if r)
        elif block and re.match(r"^\s*- [a-z/.]+$", line):
            res.add(line.split("- ", 1)[1])
        else:
            block = False
    print("%s:%s" % (ns.group(1) if ns else "", ",".join(sorted(res))))' "$kind" "$name"
}
has() { [[ ",$2," == *",$1,"* ]]; } # has RESOURCE "ns:a,b,c" (namespace prefix ignored)
strip() { echo "${1#*:}"; }

op=$(strip "$(rbac ClusterRole cigua-operator)")
check "operator ClusterRole has no configmaps" '! has configmaps "$op"'
check "operator ClusterRole has no leases" '! has leases "$op"'
for k in securityprofiles gatewaypolicies agentpolicies agentquarantines responseplaybooks; do
  check "operator ClusterRole has no $k" "! has $k \"\$op\""
done
check "operator ClusterRole keeps pods (quarantine labels in any namespace, ADR-0047)" 'has pods "$op"'
check "operator ClusterRole has no workflows or cronworkflows (ADR-0051)" '! has workflows "$op" && ! has cronworkflows "$op"'
check "operator ClusterRole reads redteamcampaigns (a campaign elsewhere is refused with an event)" 'has redteamcampaigns "$op"'

camp=$(rbac Role cigua-operator-campaigns)
check "operator Workflow Role in the release namespace by default" '[ "$camp" = "cigua-system:cronworkflows,workflows" ]'
camp=$(rbac Role cigua-operator-campaigns --set 'operator.campaignNamespaces={red-team,ai-apps}')
check "one operator Workflow Role per campaign namespace" '[ "$(echo "$camp" | cut -d: -f1 | sort | tr "\n" " ")" = "ai-apps red-team " ] && [ "$(echo "$camp" | cut -d: -f2 | sort -u)" = "cronworkflows,workflows" ]'
camp=$(rbac Role cigua-operator-campaigns --set 'operator.campaignNamespaces=red-team\, ai-apps\,red-team')
check "a comma-separated campaign list gives one Workflow Role per namespace" '[ "$(echo "$camp" | cut -d: -f1 | sort | tr "\n" " ")" = "ai-apps red-team " ]'
exe=$(rbac Role cigua-redteam-executor --set 'operator.campaignNamespaces={red-team,ai-apps}')
check "the campaign executor may only write task results, per campaign namespace" '[ "$(echo "$exe" | sort | tr "\n" " ")" = "ai-apps:workflowtaskresults red-team:workflowtaskresults " ]'
# The campaign container's account mounts no token and has no Role.
sa=$(helm template t "$C" -n cigua-system | python3 -I -c '
import sys, re
for d in sys.stdin.read().split("\n---\n"):
    if re.search(r"(?m)^kind: ServiceAccount$", d) and re.search(r"(?m)^  name: cigua-redteam$", d):
        print(re.search(r"(?m)^  namespace: (\S+)$", d).group(1), "automount=false" if re.search(r"(?m)^automountServiceAccountToken: false$", d) else "automount=default")')
check "cigua-redteam has no token mounted" '[ "$sa" = "cigua-system automount=false" ]'
check "cigua-redteam has no Role" '[ -z "$(rbac Role cigua-redteam)" ]'

# Operator flags: the campaign namespaces, the image list (the chart image
# by digest; the repository while the chart has no digest) and the default.
flag() { helm template t "$C" -n cigua-system "${@:2}" | grep -o -- "--$1=[^\"' ]*" | head -1; }
D=sha256:$(printf 'a%.0s' {1..64})
check "campaign namespaces default to the release namespace" '[ "$(flag campaign-namespaces)" = "--campaign-namespaces=cigua-system" ]'
check "campaign images default to the chart repository without a digest" '[ "$(flag campaign-images)" = "--campaign-images=ghcr.io/ayege/cigua" ]'
check "campaign images default to the chart image by digest" '[ "$(flag campaign-images --set image.digest=$D)" = "--campaign-images=ghcr.io/ayege/cigua@$D" ]'
check "the default campaign image is the chart image" '[ "$(flag campaign-default-image --set image.digest=$D)" = "--campaign-default-image=ghcr.io/ayege/cigua@$D" ]'
check "campaign images can be set" '[ "$(flag campaign-images --set "operator.campaignImages={reg.example/rt,ghcr.io/ayege/cigua@$D}")" = "--campaign-images=reg.example/rt,ghcr.io/ayege/cigua@$D" ]'

role=$(rbac Role cigua-operator)
check "operator Role in the release namespace: configmaps and leases" '[[ $role == cigua-system:* ]] && has configmaps "$(strip "$role")" && has leases "$(strip "$role")"'

pol=$(rbac Role cigua-operator-policies)
check "operator reads the policy kinds in the release namespace by default" '[ "$pol" = "cigua-system:agentpolicies,agentquarantines,gatewaypolicies,responseplaybooks,securityprofiles" ]'
pol=$(rbac Role cigua-operator-policies --set 'operator.policyNamespaces={policies,platform}')
check "one operator policy Role per policy namespace" '[ "$(echo "$pol" | cut -d: -f1 | sort | tr "\n" " ")" = "platform policies " ]'

con=$(strip "$(rbac ClusterRole cigua-console)")
for k in securityprofiles gatewaypolicies agentpolicies agentquarantines responseplaybooks; do
  check "console ClusterRole has no $k" "! has $k \"\$con\""
done
cpol=$(rbac Role cigua-console-policies --set 'operator.policyNamespaces={policies,platform}')
check "one console policy Role per policy namespace" '[ "$(echo "$cpol" | cut -d: -f1 | sort | tr "\n" " ")" = "platform policies " ]'

# Both Deployments (operator, console) carry the flag, with the same value.
args() { helm template t "$C" -n cigua-system --set console.enabled=true "$@" | grep -o -- "--policy-namespaces=[^\"' ]*" | sort | tr "\n" " "; }
check "operator and console get the same policy namespaces (default)" '[ "$(args)" = "--policy-namespaces=cigua-system --policy-namespaces=cigua-system " ]'
check "operator and console get the same policy namespaces (set)" '[ "$(args --set "operator.policyNamespaces={policies,platform}")" = "--policy-namespaces=policies,platform --policy-namespaces=policies,platform " ]'
check "a comma-separated string also works, trimmed, without duplicates" '[ "$(args --set "operator.policyNamespaces=policies\, platform\,policies")" = "--policy-namespaces=policies,platform --policy-namespaces=policies,platform " ]'
spol=$(rbac Role cigua-operator-policies --set 'operator.policyNamespaces=policies\,platform')
check "a comma-separated string gives one policy Role per namespace" '[ "$(echo "$spol" | cut -d: -f1 | sort | tr "\n" " ")" = "platform policies " ]'

# The guards publish which detector plugins answered them in one ConfigMap,
# for the operator's policy review (B575, T276): a guard may patch that one
# object and nothing else, and the operator reads it with the ConfigMap access
# it has. Without shared state there is no API access for it, and no flag.
role=$(doc Role cigua-guard-plugin-status -n cigua-system)
check "the guard may only patch the plugin status ConfigMap, by name" '[[ $role == *"resources: [configmaps]"* && $role == *"resourceNames: [cigua-plugin-status]"* && $role == *"verbs: [patch]"* ]] && [ "$(grep -c "^  - apiGroups" <<<"$role")" = 1 ]'
check "the guard Role for shared state has no configmaps" '! has configmaps "$(strip "$(rbac Role cigua-guard-state)")"'
pb=(--set guard.policyBundle.configMap=p --set guard.policyBundle.allowUnsigned=true)
check "with the policy marks, the shared-state Role still does not name the plugin status ConfigMap" '[[ $(doc Role cigua-guard-state -n cigua-system "${pb[@]}") == *"resourceNames: [cigua-policy-marks]"* && $(doc Role cigua-guard-state -n cigua-system "${pb[@]}") != *"cigua-plugin-status"* ]]'
check "the plugin status ConfigMap is rendered empty, for the guards to fill" '[[ $(doc ConfigMap cigua-plugin-status -n cigua-system) == *"data: {}"* ]]'
check "the plugin status Role is bound to the guard's service account" '[[ $(doc RoleBinding cigua-guard-plugin-status -n cigua-system) == *"name: cigua-guard-plugin-status"*"name: cigua-guard, namespace: cigua-system"* ]]'
check "the guard and the operator name the plugin status ConfigMap" '[ "$(flag plugin-status)" = "--plugin-status=cigua-plugin-status" ] && [ "$(helm template t "$C" -n cigua-system | grep -c -- "-plugin-status=cigua-plugin-status")" = 2 ]'
mem=(--set guard.state=memory --set guard.replicas=1)
check "with guard.state=memory there is no plugin status object, Role or flag" '[ -z "$(doc ConfigMap cigua-plugin-status -n cigua-system "${mem[@]}")" ] && [ -z "$(doc Role cigua-guard-plugin-status -n cigua-system "${mem[@]}")" ] && ! helm template t "$C" -n cigua-system "${mem[@]}" | grep -q -- "plugin-status"'

[ $fail -eq 0 ] || { echo "==> chart RBAC: FAIL"; exit 1; }
echo "==> chart RBAC: PASS"
