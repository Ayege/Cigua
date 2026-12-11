package inventory

import (
	"sort"
	"strings"

	"github.com/ayege/cigua/core/domain"
)

// Excessive permissions of the identities AI workloads run as, on AWS and
// Azure (deploy/custodian/aws-ai-iam.yaml and azure-ai-iam.yaml). Google
// Cloud's are gcpBroadBindings. Each identity carries the broad roles it
// holds in "roles" and excessive_permissions=true, which posture reports as
// CG-POS-006. These kinds are read only from a policy that declares
// excessive_permissions, so a policy listing every role reports nothing.
func init() {
	custodianKinds["aws.iam-role"] = custodianSpec{kind: domain.AssetAgent, name: []string{"RoleName"}, id: []string{"Arn"},
		facts: awsIAMRole, factsOnly: true}
	custodianKinds["azure.roleassignment"] = custodianSpec{kind: domain.AssetAgent, factsOnly: true, identities: azureBroadAssignment}
}

// awsIAMRole reads what made Custodian match a role: the broad managed
// policies (c7n:MatchedPolicies, has-specific-managed-policy) and the IAM
// actions the policy simulator allowed (c7n:perm-matches, check-permissions).
func awsIAMRole(r map[string]any, p map[string]string) {
	p[propIdentity] = "role"
	var held []string
	for _, k := range []struct{ list, field string }{{"c7n:MatchedPolicies", "PolicyName"}, {"c7n:perm-matches", "EvalActionName"}} {
		items, _ := r[k.list].([]any)
		for _, it := range items[:min(len(items), maxCustodianBindings)] {
			m, _ := it.(map[string]any)
			held = append(held, str(m, k.field))
		}
	}
	setIf(p, propRoles, roleList(held))
}

// Azure built-in roles that are broad at subscription or management-group
// scope, by role definition id (learn.microsoft.com, Azure built-in roles).
var azureBroadRoles = map[string]string{
	"8e3af657-a8ff-443c-a75c-2fe8c4bcb635": "Owner",
	"b24988ac-6180-42a0-ab88-20f7382dd24c": "Contributor",
	"18d7d88d-d35e-4fb5-a5c3-7773c20a72d9": "User Access Administrator",
	"f58310d9-a9f6-439a-9e8d-f62e7b41a168": "Role Based Access Control Administrator",
	"b78c5d69-af96-48a3-bf8d-a8b4d589de94": "Azure AI Administrator",
	"25fbc0a9-bd7c-42a3-aa1a-3b75d497ee68": "Cognitive Services Contributor",
}

// azureBroadAssignment turns one matched role assignment into the identity
// it grants: one asset per principal and subscription (or management
// group), so the assignments of one principal merge and its roles add up.
func azureBroadAssignment(r map[string]any, meta custodianMeta) []domain.Asset {
	props := obj(r, fieldProperties)
	principal := clean(str(props, "principalId"))
	if meta.declared[propExcessive] != valTrue || principal == "" || strings.ContainsAny(principal, "/, ") {
		return nil
	}
	scope := str(props, "scope")
	account := segmentAfter(scope, "subscriptions")
	if account == "" {
		account = segmentAfter(scope, "managementGroups")
	}
	if account == "" {
		account = meta.account
	}
	def := strings.ToLower(str(props, "roleDefinitionId"))
	def = def[strings.LastIndexByte(def, '/')+1:]
	role, known := azureBroadRoles[def]
	if !known {
		role = def // a role added to the policy by hand: named by its id
	}
	name := clean(firstString(r, []string{fieldDisplayName, "principalName"}))
	if name == "" {
		name = principal
	}
	p := map[string]string{propCloudType: "azure.role-assignment", propPolicy: meta.policy, propProvider: providerAzure,
		propExcessive: valTrue, propResourceID: principal}
	setIf(p, propRoles, roleList([]string{role}))
	setIf(p, propIdentity, str(props, "principalType"))
	setIf(p, propAccount, account)
	setIf(p, "scope", scope)
	return []domain.Asset{{Kind: domain.AssetAgent, Name: name, Location: "azure.role-assignment/" + clean(account) + "/" + principal,
		Source: sourceCustodian, Properties: p}}
}

// roleList joins role or policy names, sorted and without repeats, and
// bounded as any value read from a resource; a name that is empty or holds
// the separator is dropped.
func roleList(names []string) string {
	set := map[string]bool{}
	for _, n := range names {
		if n = clean(n); n != "" && !strings.Contains(n, ",") {
			set[n] = true
		}
	}
	out := make([]string, 0, len(set))
	for n := range set {
		out = append(out, n)
	}
	sort.Strings(out)
	return clean(strings.Join(out, ","))
}
