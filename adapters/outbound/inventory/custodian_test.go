package inventory

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/ayege/cigua/core/domain"
)

// policyDir is one Custodian policy output directory.
type policyDir struct{ name, meta, resources string }

func writeCustodian(t testing.TB, dirs ...policyDir) string {
	t.Helper()
	root := t.TempDir()
	for _, d := range dirs {
		p := filepath.Join(root, d.name)
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
		for f, body := range map[string]string{"metadata.json": d.meta, "resources.json": d.resources} {
			if body == "" {
				continue
			}
			if err := os.WriteFile(filepath.Join(p, f), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	return root
}

func discoverCustodian(t *testing.T, dirs ...policyDir) map[string]domain.Asset {
	t.Helper()
	as, err := (&Custodian{OutputDir: writeCustodian(t, dirs...)}).Discover(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]domain.Asset{}
	for _, a := range as {
		if _, dup := by[a.Name]; dup {
			t.Fatalf("asset %s reported twice: %+v", a.Name, as)
		}
		by[a.Name] = a
	}
	return by
}

// Fixtures follow the shapes Custodian writes: metadata.json carries the
// policy as written plus config.account_id / config.region; resources.json is
// the list of resources as the provider API returns them (ARM resources for
// Azure, REST resources for Google Cloud, boto3 responses for AWS), with
// Custodian's c7n:* annotations.
const (
	azSub     = "11111111-2222-3333-4444-555555555555"
	azAccount = "/subscriptions/" + azSub + "/resourceGroups/ai-rg/providers/Microsoft.CognitiveServices/accounts/"
	azMeta    = `"config":{"account_id":"` + azSub + `","region":"AzureCloud"}`
	gcpMeta   = `"config":{"account_id":"acme-ml","region":"us-east-1"}`
	awsMeta   = `"config":{"account_id":"123456789012","region":"eu-west-1"}`
)

func TestCustodianAzure(t *testing.T) {
	by := discoverCustodian(t,
		policyDir{"azure-ai-accounts", `{"policy":{"name":"azure-ai-accounts","resource":"azure.cognitiveservice"},` + azMeta + `}`, `[
		 {"id":"` + azAccount + `acme-openai","name":"acme-openai","type":"Microsoft.CognitiveServices/accounts","kind":"OpenAI","location":"eastus","resourceGroup":"ai-rg","sku":{"name":"S0"},
		  "properties":{"endpoint":"https://acme-openai.openai.azure.com/","publicNetworkAccess":"Enabled","networkAcls":{"defaultAction":"Allow"},"privateEndpointConnections":[],"encryption":{"keySource":"Microsoft.CognitiveServices"},"provisioningState":"Succeeded"}},
		 {"id":"` + azAccount + `locked-foundry","name":"locked-foundry","type":"Microsoft.CognitiveServices/accounts","kind":"AIServices","location":"westeurope","resourceGroup":"ai-rg",
		  "properties":{"publicNetworkAccess":"Disabled","disableLocalAuth":true,"networkAcls":{"defaultAction":"Deny"},"privateEndpointConnections":[{"id":"pe1"}],"encryption":{"keySource":"Microsoft.KeyVault","keyVaultProperties":{"keyName":"k"}}}},
		 {"id":"` + azAccount + `filtered","name":"filtered","kind":"ContentSafety","location":"eastus",
		  "properties":{"publicNetworkAccess":"Enabled","disableLocalAuth":true,"networkAcls":{"defaultAction":"Deny","ipRules":[{"value":"203.0.113.0/24"}]}}}]`},
		policyDir{"azure-ai-accounts-without-diagnostic-logs", `{"policy":{"name":"azure-ai-accounts-without-diagnostic-logs","resource":"azure.cognitiveservice","metadata":{"cigua":{"logging":"off"}}},` + azMeta + `}`,
			`[{"id":"` + azAccount + `acme-openai","name":"acme-openai","kind":"OpenAI","location":"eastus","properties":{"publicNetworkAccess":"Enabled"}}]`},
		policyDir{"azure-ai-deployments", `{"policy":{"name":"azure-ai-deployments","resource":"azure.cognitiveservice-deployment"},` + azMeta + `}`, `[
		 {"id":"` + azAccount + `acme-openai/deployments/chat","name":"chat","type":"Microsoft.CognitiveServices/accounts/deployments","sku":{"name":"Standard","capacity":10},
		  "properties":{"model":{"format":"OpenAI","name":"gpt-4o","version":"2024-11-20"},"raiPolicyName":"Microsoft.DefaultV2","provisioningState":"Succeeded"}},
		 {"id":"` + azAccount + `acme-openai/deployments/embed","name":"embed","properties":{"model":{"format":"OpenAI","name":"text-embedding-3-large","version":"1"}}}]`},
		policyDir{"azure-ai-search", `{"policy":{"name":"azure-ai-search","resource":"azure.search"},` + azMeta + `}`, `[
		 {"id":"/subscriptions/` + azSub + `/resourceGroups/ai-rg/providers/Microsoft.Search/searchServices/rag-index","name":"rag-index","type":"Microsoft.Search/searchServices","location":"eastus","sku":{"name":"standard"},
		  "properties":{"publicNetworkAccess":"enabled","disableLocalAuth":false,"authOptions":{"apiKeyOnly":{}},"networkRuleSet":{"ipRules":[]},"privateEndpointConnections":[]}}]`},
		policyDir{"azure-ml-workspaces", `{"policy":{"name":"azure-ml-workspaces","resource":"azure.machine-learning-workspace"},` + azMeta + `}`, `[
		 {"id":"/subscriptions/` + azSub + `/resourceGroups/ml-rg/providers/Microsoft.MachineLearningServices/workspaces/train","name":"train","kind":"Default","location":"eastus2",
		  "properties":{"publicNetworkAccess":"Enabled","encryption":{"status":"Enabled","keyVaultProperties":{"keyVaultArmId":"/x","keyIdentifier":"https://kv.vault.azure.net/keys/k/1"}}}}]`},
		policyDir{"azure-ml-online-endpoints", `{"policy":{"name":"azure-ml-online-endpoints","resource":"azure.machine-learning-online-endpoint"},` + azMeta + `}`, `[
		 {"id":"/subscriptions/` + azSub + `/resourceGroups/ml-rg/providers/Microsoft.MachineLearningServices/workspaces/train/onlineEndpoints/score","name":"score","location":"eastus2","c7n:parent-id":"x",
		  "properties":{"authMode":"Key","publicNetworkAccess":"Enabled","scoringUri":"https://score.eastus2.inference.ml.azure.com/score"}}]`},
		policyDir{"azure-ai-foundry-agents", `{"policy":{"name":"azure-ai-foundry-agents","resource":"azure.ai-foundry-agent"},` + azMeta + `}`, `[
		 {"id":"` + azAccount + `locked-foundry/projects/p/applications/app/agents/triage","name":"triage","type":"Microsoft.CognitiveServices/accounts/projects/applications/agents","resourceGroup":"ai-rg","properties":{"agentId":"a1","agentName":"triage"}}]`},
	)
	cases := []struct {
		asset string
		kind  domain.AssetKind
		want  map[string]string // "" means the property must be absent
	}{
		{"acme-openai", domain.AssetEndpoint, map[string]string{"provider": "azure", "account": azSub, "region": "eastus", "resource_id": azAccount + "acme-openai", "ai_kind": "openai",
			"network_access": "public", "exposure": "public", "auth": "key", "local_auth": "enabled", "cmk": "false", "private_endpoint": "false", "logging": "off",
			"custodian_policy": "azure-ai-accounts,azure-ai-accounts-without-diagnostic-logs"}},
		{"locked-foundry", domain.AssetEndpoint, map[string]string{"ai_kind": "aiservices", "region": "westeurope", "network_access": "", "exposure": "", "local_auth": "", "cmk": "true", "private_endpoint": "true", "logging": ""}},
		{"filtered", domain.AssetEndpoint, map[string]string{"ai_kind": "contentsafety", "network_access": "", "local_auth": ""}}, // public access on, but the firewall denies by default
		{"chat", domain.AssetEndpoint, map[string]string{"ai_kind": "deployment", "models": "gpt-4o", "model_version": "2024-11-20", "rai_policy": "Microsoft.DefaultV2", "account": azSub}},
		{"embed", domain.AssetEndpoint, map[string]string{"rai_policy": "default", "guardrails": ""}},
		{"rag-index", domain.AssetEndpoint, map[string]string{"ai_kind": "search", "network_access": "public", "auth": "key", "local_auth": "enabled", "cmk": ""}},
		{"train", domain.AssetEndpoint, map[string]string{"ai_kind": "ml-workspace", "network_access": "public", "auth": "entra", "cmk": "true", "local_auth": "", "region": "eastus2"}},
		{"score", domain.AssetEndpoint, map[string]string{"ai_kind": "ml-online-endpoint", "network_access": "public", "local_auth": "enabled", "auth": "key"}},
		{"triage", domain.AssetAgent, map[string]string{"provider": "azure", "account": azSub}},
	}
	if len(by) != len(cases) {
		t.Errorf("want %d assets, got %d: %v", len(cases), len(by), by)
	}
	for _, c := range cases {
		checkAsset(t, by, c.asset, c.kind, c.want)
	}
}

func checkAsset(t *testing.T, by map[string]domain.Asset, name string, kind domain.AssetKind, want map[string]string) {
	t.Helper()
	a, ok := by[name]
	if !ok {
		t.Errorf("%s: not discovered", name)
		return
	}
	if a.Kind != kind || a.Source != "cloud-custodian" {
		t.Errorf("%s: kind %s source %s", name, a.Kind, a.Source)
	}
	for k, v := range want {
		if got := a.Properties[k]; got != v {
			t.Errorf("%s: %s = %q, want %q", name, k, got, v)
		}
	}
}

func TestCustodianGCP(t *testing.T) {
	const loc = "projects/acme-ml/locations/us-central1/"
	by := discoverCustodian(t,
		policyDir{"gcp-vertex-ai-endpoints", `{"policy":{"name":"gcp-vertex-ai-endpoints","resource":"gcp.vertex-ai-endpoint"},` + gcpMeta + `}`, `[
		 {"name":"` + loc + `endpoints/1234567890","displayName":"fraud-scoring","deployedModels":[{"id":"1","model":"` + loc + `models/42","displayName":"fraud-v3"}],"etag":"x","createTime":"2026-01-01T00:00:00Z"},
		 {"name":"` + loc + `endpoints/777","displayName":"private-llm","network":"projects/1/global/networks/vpc","encryptionSpec":{"kmsKeyName":"projects/acme-ml/locations/us-central1/keyRings/r/cryptoKeys/k"},
		  "predictRequestResponseLoggingConfig":{"enabled":true,"samplingRate":1,"bigqueryDestination":{"outputUri":"bq://acme-ml.logs"}}},
		 {"name":"` + loc + `endpoints/888","privateServiceConnectConfig":{"enablePrivateServiceConnect":true}}]`},
		policyDir{"gcp-vertex-ai-models", `{"policy":{"name":"gcp-vertex-ai-models","resource":"gcp.vertex-ai-model"},` + gcpMeta + `}`,
			`[{"name":"` + loc + `models/42","displayName":"fraud-v3","versionId":"1","supportedDeploymentResourcesTypes":["DEDICATED_RESOURCES"]}]`},
		policyDir{"gcp-vertex-ai-datasets", `{"policy":{"name":"gcp-vertex-ai-datasets","resource":"gcp.vertex-ai-dataset"},` + gcpMeta + `}`,
			`[{"name":"` + loc + `datasets/9","displayName":"claims","metadataSchemaUri":"gs://google-cloud-aiplatform/schema/dataset/metadata/tabular_1.0.0.yaml","encryptionSpec":{"kmsKeyName":"k"}}]`},
		policyDir{"gcp-vertex-ai-workbench", `{"policy":{"name":"gcp-vertex-ai-workbench","resource":"gcp.notebook-v2"},` + gcpMeta + `}`, `[
		 {"name":"projects/acme-ml/locations/us-central1-a/instances/research","state":"ACTIVE","gceSetup":{"machineType":"e2-standard-4","bootDisk":{"diskEncryption":"GMEK"},"serviceAccounts":[{"email":"1-compute@developer.gserviceaccount.com"}]}},
		 {"name":"projects/acme-ml/locations/us-central1-a/instances/sealed","gceSetup":{"disablePublicIp":true,"bootDisk":{"diskEncryption":"CMEK","kmsKey":"k"}}}]`},
		policyDir{"gcp-notebooks-v1", `{"policy":{"name":"gcp-notebooks-v1","resource":"gcp.notebook"},` + gcpMeta + `}`,
			`[{"name":"projects/acme-ml/locations/us-west1-b/instances/legacy","noPublicIp":true,"diskEncryption":"CMEK","kmsKey":"k"}]`},
		policyDir{"gcp-ai-service-accounts-with-broad-roles", `{"policy":{"name":"gcp-ai-service-accounts-with-broad-roles","resource":"gcp.project","metadata":{"cigua":{"excessive_permissions":"true"}}},` + gcpMeta + `}`, `[
		 {"projectNumber":"1","projectId":"acme-ml","lifecycleState":"ACTIVE","name":"Acme ML","c7n:matched-iam-bindings":[
		   {"role":"roles/editor","member":"serviceAccount:1-compute@developer.gserviceaccount.com"},
		   {"role":"roles/aiplatform.admin","member":"serviceAccount:1-compute@developer.gserviceaccount.com"},
		   {"role":"roles/editor","member":"serviceAccount:1-compute@developer.gserviceaccount.com"},
		   {"role":"roles/owner","member":"serviceAccount:agent@acme-ml.iam.gserviceaccount.com"},
		   {"role":17,"member":["x"]}, "junk"]}]`},
		// The same resource type from a policy that declares no fact is not an asset.
		policyDir{"all-projects", `{"policy":{"name":"all-projects","resource":"gcp.project"},` + gcpMeta + `}`, `[{"projectId":"other","c7n:matched-iam-bindings":[{"role":"roles/owner","member":"serviceAccount:x@y"}]}]`},
	)
	cases := []struct {
		asset string
		kind  domain.AssetKind
		want  map[string]string
	}{
		{"fraud-scoring", domain.AssetEndpoint, map[string]string{"provider": "gcp", "account": "acme-ml", "region": "us-central1", "resource_id": loc + "endpoints/1234567890",
			"network_access": "public", "exposure": "public", "auth": "iam", "cmk": "false", "logging": "off"}},
		{"private-llm", domain.AssetEndpoint, map[string]string{"network_access": "", "exposure": "", "cmk": "true", "logging": ""}},
		{"888", domain.AssetEndpoint, map[string]string{"network_access": "", "logging": "off"}},
		{"fraud-v3", domain.AssetModel, map[string]string{"cmk": "false", "region": "us-central1"}},
		{"claims", domain.AssetDataset, map[string]string{"cmk": "true", "public": ""}},
		{"research", domain.AssetEndpoint, map[string]string{"ai_kind": "workbench", "network_access": "public", "cmk": "false", "region": "us-central1-a"}},
		{"sealed", domain.AssetEndpoint, map[string]string{"network_access": "", "cmk": "true"}},
		{"legacy", domain.AssetEndpoint, map[string]string{"network_access": "", "cmk": "true", "region": "us-west1-b"}},
		{"1-compute@developer.gserviceaccount.com", domain.AssetAgent, map[string]string{"excessive_permissions": "true", "roles": "roles/aiplatform.admin,roles/editor", "identity_type": "serviceAccount", "account": "acme-ml", "cloud_resource": "gcp.iam-binding"}},
		{"agent@acme-ml.iam.gserviceaccount.com", domain.AssetAgent, map[string]string{"excessive_permissions": "true", "roles": "roles/owner"}},
	}
	if len(by) != len(cases) {
		t.Errorf("want %d assets, got %d: %v", len(cases), len(by), by)
	}
	for _, c := range cases {
		checkAsset(t, by, c.asset, c.kind, c.want)
	}
}

func TestCustodianAWS(t *testing.T) {
	by := discoverCustodian(t,
		policyDir{"bedrock-knowledge-bases", `{"policy":{"name":"bedrock-knowledge-bases","resource":"aws.bedrock-knowledge-base"},` + awsMeta + `}`,
			`[{"knowledgeBaseId":"KB1","name":"support-docs","knowledgeBaseArn":"arn:aws:bedrock:us-east-1:210987654321:knowledge-base/KB1","status":"ACTIVE","Tags":[]}]`},
		policyDir{"bedrock-without-guardrails", `{"policy":{"name":"bedrock-without-guardrails","resource":"aws.account","metadata":{"cigua":{"guardrails":"none"}}},` + awsMeta + `}`,
			`[{"account_id":"123456789012","account_name":"acme-prod"}]`},
		policyDir{"bedrock-without-invocation-logging", `{"policy":{"name":"bedrock-without-invocation-logging","resource":"account","metadata":{"cigua":{"logging":"off","made_up":"x","guardrails":"plenty"}}},` + awsMeta + `}`,
			`[{"account_id":"123456789012","account_name":"acme-prod"}]`},
		policyDir{"account-password-policy", `{"policy":{"name":"account-password-policy","resource":"aws.account"},"config":{"account_id":"999999999999","region":"eu-west-1"}}`, `[{"account_id":"999999999999"}]`},
		policyDir{"bedrock-agents", `{"policy":{"name":"bedrock-agents","resource":"aws.bedrock-agent"},` + awsMeta + `}`, `[
		 {"agentId":"A1","agentName":"refunds","agentArn":"arn:aws:bedrock:eu-west-1:123456789012:agent/A1","agentResourceRoleArn":"arn:aws:iam::123456789012:role/r","foundationModel":"anthropic.claude-sonnet-4","Tags":[]},
		 {"agentId":"A2","agentName":"guarded","agentArn":"arn:aws:bedrock:eu-west-1:123456789012:agent/A2","agentResourceRoleArn":"arn:aws:iam::123456789012:role/r","guardrailConfiguration":{"guardrailIdentifier":"gr1","guardrailVersion":"1"}},
		 {"agentId":"A3","agentName":"summary-only","agentStatus":"PREPARED"}]`},
		policyDir{"s3-public-training-data", `{"policy":{"name":"s3-public-training-data","resource":"s3"},` + awsMeta + `}`, `[{"Name":"acme-training","CreationDate":"2026-01-01T00:00:00+00:00"}]`},
	)
	cases := []struct {
		asset string
		kind  domain.AssetKind
		want  map[string]string
	}{
		{"support-docs", domain.AssetDataset, map[string]string{"provider": "aws", "account": "210987654321", "region": "us-east-1", "resource_id": "arn:aws:bedrock:us-east-1:210987654321:knowledge-base/KB1"}},
		{"bedrock-123456789012", domain.AssetEndpoint, map[string]string{"ai_kind": "bedrock-account", "guardrails": "none", "logging": "off", "made_up": "", "account": "123456789012", "region": "eu-west-1",
			"custodian_policy": "bedrock-without-guardrails,bedrock-without-invocation-logging"}},
		{"refunds", domain.AssetAgent, map[string]string{"guardrails": "none", "region": "eu-west-1"}},
		{"guarded", domain.AssetAgent, map[string]string{"guardrails": ""}},
		{"summary-only", domain.AssetAgent, map[string]string{"guardrails": "", "account": "123456789012"}},
		{"acme-training", domain.AssetDataset, map[string]string{"public": "true"}},
	}
	if len(by) != len(cases) {
		t.Errorf("want %d assets, got %d: %v", len(cases), len(by), by)
	}
	for _, c := range cases {
		checkAsset(t, by, c.asset, c.kind, c.want)
	}
	if loc := by["refunds"].Location; loc != "aws.bedrock-agent/refunds" {
		t.Errorf("AWS asset locations (and so asset ids) must stay name-based, got %q", loc)
	}
}

// Malformed and hostile output: nothing may panic, a broken policy directory
// must not hide the others unless its resources.json is unreadable JSON (then
// the source fails loudly), and no value escapes the size bound.
func TestCustodianHostileOutput(t *testing.T) {
	good := policyDir{"ok", `{"policy":{"name":"ok","resource":"gcp.vertex-ai-model"}}`, `[{"name":"projects/p/locations/l/models/1","displayName":"m"}]`}
	long := strings.Repeat("A", 4096)
	skipped := []policyDir{
		{"no-meta", "", `[{"name":"x"}]`},
		{"meta-not-json", `{"policy":`, `[{"name":"x"}]`},
		{"meta-array", `[1,2,3]`, `[{"name":"x"}]`},
		{"meta-null", `null`, `[{"name":"x"}]`},
		{"policy-wrong-type", `{"policy":"gcp.vertex-ai-model"}`, `[{"name":"x"}]`},
		{"resource-wrong-type", `{"policy":{"name":7,"resource":{"a":1}}}`, `[{"name":"x"}]`},
		{"unknown-type", `{"policy":{"name":"u","resource":"aws.ec2"}}`, `[{"InstanceId":"i-1"}]`},
		{"no-resources", `{"policy":{"name":"n","resource":"gcp.vertex-ai-model"}}`, ""},
		{"metadata-wrong-types", `{"policy":{"name":"m","resource":"gcp.project","metadata":{"cigua":["excessive_permissions"]}},"config":[1]}`, `[{"projectId":"p"}]`},
		{"entries-wrong-types", `{"policy":{"name":"e","resource":"azure.cognitiveservice"},"config":{"account_id":5,"region":null}}`,
			`[null, 7, "s", [], {}, {"name":42}, {"name":{"x":1}}, {"name":""}, {"name":"\u0000\u001b\u202e"}]`},
	}
	as, err := (&Custodian{OutputDir: writeCustodian(t, append(skipped, good)...)}).Discover(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(as) != 1 || as[0].Name != "m" {
		t.Fatalf("want only the well-formed asset, got %+v", as)
	}

	// Wrong-typed fields inside an otherwise valid resource are ignored.
	by := discoverCustodian(t, policyDir{"typed", `{"policy":{"name":"typed","resource":"azure.cognitiveservice"}}`, `[
	 {"id":["not","a","string"],"name":"odd","kind":9,"location":{},"properties":{"publicNetworkAccess":true,"disableLocalAuth":"yes","networkAcls":"Deny","privateEndpointConnections":{"a":1},"encryption":[]}},
	 {"id":"/subscriptions/` + long + `/x","name":"` + long + "\\u001b[2K\\u202e" + `","kind":"` + long + `","properties":"none"}]`})
	if a := by["odd"]; a.Properties["network_access"] != "" || a.Properties["local_auth"] != "enabled" || a.Properties["cmk"] != "false" {
		t.Errorf("wrong-typed fields: %+v", a.Properties)
	}
	for _, a := range by {
		for _, s := range append([]string{a.Name}, values(a.Properties)...) {
			if len(s) > maxInputString || strings.ContainsAny(s, "\x1b\u202e\x00") {
				t.Errorf("unbounded or unsanitised value (%d bytes): %q", len(s), s[:min(len(s), 40)])
			}
		}
	}

	for name, body := range map[string]string{"truncated": `[{"name":"a"`, "object": `{"name":"a"}`, "scalar": `7`, "deep": strings.Repeat("[", 20000)} {
		if _, err := (&Custodian{OutputDir: writeCustodian(t, good, policyDir{"bad", good.meta, body})}).Discover(context.Background()); err == nil {
			t.Errorf("%s resources.json must fail the source, not pass silently", name)
		}
	}
}

func values(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

func TestCustodianBounds(t *testing.T) {
	// A file over the size bound is refused before it is parsed.
	root := writeCustodian(t, policyDir{"big", `{"policy":{"name":"big","resource":"gcp.vertex-ai-model"}}`, ""})
	f, err := os.Create(filepath.Join(root, "big", "resources.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(maxInputFile + 1); err != nil { // sparse: no disk used
		t.Fatal(err)
	}
	_ = f.Close()
	if _, err := (&Custodian{OutputDir: root}).Discover(context.Background()); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("oversized resources.json: %v", err)
	}

	// A symlinked resources.json (to a file outside the output) is not read.
	root = writeCustodian(t, policyDir{"link", `{"policy":{"name":"link","resource":"gcp.vertex-ai-model"}}`, ""})
	secret := filepath.Join(t.TempDir(), "secret.json")
	if err := os.WriteFile(secret, []byte(`[{"name":"projects/p/locations/l/models/1","displayName":"leaked"}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(root, "link", "resources.json")); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
	if as, err := (&Custodian{OutputDir: root}).Discover(context.Background()); err == nil || len(as) != 0 {
		t.Errorf("symlinked resources.json must be refused, got %v, %+v", err, as)
	}

	// A cancelled context stops the walk.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := (&Custodian{OutputDir: root}).Discover(ctx); err == nil {
		t.Error("cancelled context must stop discovery")
	}
}

// FuzzCustodianIngest feeds arbitrary metadata.json and resources.json to the
// ingester for every resource type it maps: the output directory comes from a
// tool run in someone else's cloud account and is untrusted. Nothing may
// panic, and every asset must be named, bounded and valid UTF-8.
func FuzzCustodianIngest(f *testing.F) {
	f.Add("azure.cognitiveservice", `{"logging":"off"}`, []byte(`[{"id":"/subscriptions/s/resourceGroups/g/providers/Microsoft.CognitiveServices/accounts/a","name":"a","kind":"OpenAI","location":"eastus","properties":{"publicNetworkAccess":"Enabled","networkAcls":{"defaultAction":"Allow"}}}]`))
	f.Add("gcp.vertex-ai-endpoint", `{}`, []byte(`[{"name":"projects/p/locations/l/endpoints/1","displayName":"e","encryptionSpec":{"kmsKeyName":"k"}}]`))
	f.Add("gcp.project", `{"excessive_permissions":"true"}`, []byte(`[{"projectId":"p","c7n:matched-iam-bindings":[{"role":"roles/owner","member":"serviceAccount:a@b"}]}]`))
	f.Add("aws.account", `{"guardrails":"none"}`, []byte(`[{"account_id":"123456789012"}]`))
	f.Add("aws.iam-role", `{"excessive_permissions":"true"}`, []byte(`[{"RoleName":"r","Arn":"arn:aws:iam::1:role/r","c7n:MatchedPolicies":[{"PolicyName":"AdministratorAccess"},7],"c7n:perm-matches":[{"EvalActionName":"iam:PutRolePolicy"}]}]`))
	f.Add("azure.roleassignment", `{"excessive_permissions":"true"}`, []byte(`[{"properties":{"principalId":"p","principalType":"ServicePrincipal","scope":"/subscriptions/s","roleDefinitionId":"/subscriptions/s/providers/Microsoft.Authorization/roleDefinitions/8e3af657-a8ff-443c-a75c-2fe8c4bcb635"}},{"properties":{"principalId":"a/b"}}]`))
	f.Add("gcp.notebook-v2", `null`, []byte(`[{"name":"projects/p/locations/l/instances/i","gceSetup":{"disablePublicIp":"no","bootDisk":[]}}]`))
	f.Add("azure.search", `{"logging":7}`, []byte(`[null,1,{"name":{"a":[]}},{"name":"s","properties":{"networkRuleSet":{"ipRules":"x"}}}]`))
	types := make([]string, 0, len(custodianKinds))
	for k := range custodianKinds {
		types = append(types, k)
	}
	f.Fuzz(func(t *testing.T, rtype, facts string, resources []byte) {
		if len(resources) > 1<<16 || len(facts) > 1<<10 {
			return
		}
		meta := custodianMeta{policy: "fuzz", rtype: rtype, provider: strings.SplitN(rtype, ".", 2)[0], account: "acct", region: "r"}
		if m, ok := parseCustodianMeta([]byte(`{"policy":{"name":"fuzz","resource":"` + rtype + `","metadata":{"cigua":` + facts + `}}}`)); ok {
			meta = m
		}
		for _, k := range append(types, meta.rtype) {
			spec, ok := custodianKinds[k]
			if !ok {
				continue
			}
			m := meta
			m.rtype, m.provider = k, strings.SplitN(k, ".", 2)[0]
			as, err := custodianAssets(resources, m, spec)
			if err != nil {
				return // not a JSON array: the same for every type
			}
			for _, a := range as {
				if a.Name == "" || a.Location == "" || a.Kind == "" {
					t.Fatalf("%s: unnamed asset %+v", k, a)
				}
				for key, v := range a.Properties {
					if len(v) > maxInputString || !utf8.ValidString(v) || v == "" {
						t.Fatalf("%s: property %s = %q", k, key, v)
					}
				}
				if len(a.Name) > maxInputString || !utf8.ValidString(a.Name) {
					t.Fatalf("%s: name %q", k, a.Name)
				}
			}
		}
	})
}
