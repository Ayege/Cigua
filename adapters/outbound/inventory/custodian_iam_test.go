package inventory

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"

	"github.com/ayege/cigua/core/domain"
)

// TestCustodianAWSIAM: roles that SageMaker or Bedrock assume and that hold a
// broad managed policy (c7n:MatchedPolicies) or may change IAM
// (c7n:perm-matches) are identities with excessive permissions; the two
// policies' findings on one role merge.
func TestCustodianAWSIAM(t *testing.T) {
	const role = "arn:aws:iam::123456789012:role/service-role/AmazonSageMaker-ExecutionRole-1"
	by := discoverCustodian(t,
		policyDir{"aws-ai-roles-with-broad-policies", `{"policy":{"name":"aws-ai-roles-with-broad-policies","resource":"aws.iam-role","metadata":{"cigua":{"excessive_permissions":"true"}}},` + awsMeta + `}`, `[
		 {"RoleName":"AmazonSageMaker-ExecutionRole-1","Arn":"` + role + `","AssumeRolePolicyDocument":{"Statement":[{"Effect":"Allow","Principal":{"Service":"sagemaker.amazonaws.com"},"Action":"sts:AssumeRole"}]},
		  "c7n:AttachedPolicies":[{"PolicyName":"AmazonSageMakerFullAccess","PolicyArn":"arn:aws:iam::aws:policy/AmazonSageMakerFullAccess"},{"PolicyName":"AmazonS3ReadOnlyAccess","PolicyArn":"arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess"}],
		  "c7n:MatchedPolicies":[{"PolicyName":"AmazonSageMakerFullAccess","PolicyArn":"arn:aws:iam::aws:policy/AmazonSageMakerFullAccess"}]},
		 {"RoleName":"bedrock-agent-admin","Arn":"arn:aws:iam::123456789012:role/bedrock-agent-admin",
		  "c7n:MatchedPolicies":[{"PolicyName":"AdministratorAccess"},{"PolicyName":17},"junk",{"PolicyName":"a,b"}]}]`},
		policyDir{"aws-ai-roles-that-can-change-iam", `{"policy":{"name":"aws-ai-roles-that-can-change-iam","resource":"aws.iam-role","metadata":{"cigua":{"excessive_permissions":"true"}}},` + awsMeta + `}`, `[
		 {"RoleName":"AmazonSageMaker-ExecutionRole-1","Arn":"` + role + `",
		  "c7n:perm-matches":[{"EvalActionName":"iam:PutRolePolicy","EvalDecision":"allowed","EvalResourceName":"*"},{"EvalActionName":"iam:AttachRolePolicy","EvalDecision":"allowed"}]}]`},
		// Every role, from a policy that declares no fact, is not an asset.
		policyDir{"all-roles", `{"policy":{"name":"all-roles","resource":"aws.iam-role"},` + awsMeta + `}`, `[{"RoleName":"plain","Arn":"arn:aws:iam::123456789012:role/plain"}]`},
	)
	cases := []struct {
		asset string
		want  map[string]string
	}{
		{"AmazonSageMaker-ExecutionRole-1", map[string]string{"provider": "aws", "account": "123456789012", "identity_type": "role", "excessive_permissions": "true",
			"roles": "AmazonSageMakerFullAccess,iam:AttachRolePolicy,iam:PutRolePolicy", "resource_id": role, "cloud_resource": "aws.iam-role",
			"custodian_policy": "aws-ai-roles-that-can-change-iam,aws-ai-roles-with-broad-policies"}},
		{"bedrock-agent-admin", map[string]string{"roles": "AdministratorAccess", "excessive_permissions": "true"}},
	}
	if len(by) != len(cases) {
		t.Errorf("want %d assets, got %d: %v", len(cases), len(by), by)
	}
	for _, c := range cases {
		checkAsset(t, by, c.asset, domain.AssetAgent, c.want)
	}
}

// TestCustodianAzureIAM: service principals (managed identities included)
// with a broad built-in role at subscription or management-group scope are
// one identity each, with every broad role they hold.
func TestCustodianAzureIAM(t *testing.T) {
	const mi = "aaaaaaaa-1111-2222-3333-444444444444"
	assignment := func(id, principal, role, scope, display string) string {
		return `{"id":"` + scope + `/providers/Microsoft.Authorization/roleAssignments/` + id + `","name":"` + id + `","type":"Microsoft.Authorization/roleAssignments",` +
			`"properties":{"roleDefinitionId":"/subscriptions/` + azSub + `/providers/Microsoft.Authorization/roleDefinitions/` + role + `","principalId":"` + principal + `",` +
			`"principalType":"ServicePrincipal","scope":"` + scope + `"},"displayName":"` + display + `","aadType":"ServicePrincipal"}`
	}
	sub := "/subscriptions/" + azSub
	by := discoverCustodian(t,
		policyDir{"azure-service-principals-with-broad-roles", `{"policy":{"name":"azure-service-principals-with-broad-roles","resource":"azure.roleassignment","metadata":{"cigua":{"excessive_permissions":"true"}}},` + azMeta + `}`, `[` +
			assignment("r1", mi, "b24988ac-6180-42a0-ab88-20f7382dd24c", sub, "fraud-openai") + `,` +
			assignment("r2", mi, "B78C5D69-AF96-48A3-BF8D-A8B4D589DE94", sub, "fraud-openai") + `,` +
			assignment("r3", "bbbbbbbb-1111-2222-3333-444444444444", "8e3af657-a8ff-443c-a75c-2fe8c4bcb635", "/providers/Microsoft.Management/managementGroups/acme-root", "") + `,` +
			assignment("r4", "cccccccc-1111-2222-3333-444444444444", "0123abcd-0000-0000-0000-000000000000", sub, "custom-role-holder") + `,` +
			`{"id":"x","properties":{"principalId":"a/b"}}, {"id":"y","properties":"none"}, null]`},
		policyDir{"all-assignments", `{"policy":{"name":"all-assignments","resource":"azure.roleassignment"},` + azMeta + `}`, `[` + assignment("r9", "dddddddd-1111-2222-3333-444444444444", "8e3af657-a8ff-443c-a75c-2fe8c4bcb635", sub, "not-reported") + `]`},
	)
	cases := []struct {
		asset string
		want  map[string]string
	}{
		{"fraud-openai", map[string]string{"provider": "azure", "account": azSub, "identity_type": "ServicePrincipal", "excessive_permissions": "true",
			"roles": "Azure AI Administrator,Contributor", "cloud_resource": "azure.role-assignment", "resource_id": mi, "scope": sub}},
		{"bbbbbbbb-1111-2222-3333-444444444444", map[string]string{"account": "acme-root", "roles": "Owner"}},
		{"custom-role-holder", map[string]string{"roles": "0123abcd-0000-0000-0000-000000000000"}},
	}
	if len(by) != len(cases) {
		t.Errorf("want %d assets, got %d: %v", len(cases), len(by), by)
	}
	for _, c := range cases {
		checkAsset(t, by, c.asset, domain.AssetAgent, c.want)
	}
}

// TestShippedCustodianPolicies checks deploy/custodian against the ingest
// (Custodian itself is not run here): names are unique across the files,
// every resource type is one Cigua reads, a declared fact is one it accepts,
// and a type read only for declared facts (accounts, projects, IAM) is never
// run without one, which would inventory every account or role.
func TestShippedCustodianPolicies(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "..", "..", "deploy", "custodian", "*.yaml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no policy files: %v", err)
	}
	seen := map[string]string{}
	for _, f := range files {
		b, err := os.ReadFile(f) // #nosec G304 -- repository file
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Policies []struct {
				Name     string `json:"name"`
				Resource string `json:"resource"`
				Metadata struct {
					Cigua map[string]string `json:"cigua"`
				} `json:"metadata"`
			} `json:"policies"`
		}
		if err := yaml.Unmarshal(b, &doc); err != nil {
			t.Errorf("%s: %v", f, err)
			continue
		}
		for _, p := range doc.Policies {
			if prev, dup := seen[p.Name]; dup || p.Name == "" {
				t.Errorf("%s: policy name %q is empty or also in %s", f, p.Name, prev)
			}
			seen[p.Name] = f
			rtype := p.Resource
			if !strings.Contains(rtype, ".") {
				rtype = providerAWS + "." + rtype
			}
			spec, ok := custodianKinds[rtype]
			if !ok {
				t.Errorf("%s: policy %s: resource %s is not read by the ingest", f, p.Name, rtype)
			}
			for k, v := range p.Metadata.Cigua {
				if !declaredFacts[k][v] {
					t.Errorf("%s: policy %s declares %s=%s, which the ingest ignores", f, p.Name, k, v)
				}
			}
			if spec.factsOnly && len(p.Metadata.Cigua) == 0 {
				t.Errorf("%s: policy %s on %s declares no fact, so the ingest skips it", f, p.Name, rtype)
			}
		}
	}
	for _, want := range []string{"aws-ai-roles-with-broad-policies", "aws-ai-roles-that-can-change-iam", "azure-service-principals-with-broad-roles", "gcp-ai-service-accounts-with-broad-roles"} {
		if _, ok := seen[want]; !ok {
			t.Errorf("policy %s is not shipped", want)
		}
	}
}

// TestAzureBroadRolesMatchThePolicy: the role ids the Azure policy matches
// are the ones the ingest names.
func TestAzureBroadRolesMatchThePolicy(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "deploy", "custodian", "azure-ai-iam.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	ids := regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`).FindAllString(string(b), -1)
	if len(ids) != len(azureBroadRoles) {
		t.Errorf("policy matches %d role ids, the ingest names %d", len(ids), len(azureBroadRoles))
	}
	for _, id := range ids {
		if _, ok := azureBroadRoles[id]; !ok {
			t.Errorf("role id %s is in the policy but not named by the ingest", id)
		}
	}
}
