package inventory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode"

	"github.com/ayege/cigua/core/domain"
)

// Custodian ingests Cloud Custodian (CNCF Incubating, ADR-0007) output: each
// policy directory holds metadata.json (the policy and the run's account and
// region) and resources.json (the matched resources as the cloud API returned
// them). Cigua ships the policies in deploy/custodian; Custodian runs them in
// the customer's cloud account with its own credentials.
//
// The output directory is read as untrusted input: files are size-bounded,
// only regular files are opened, and resource fields are read defensively.
type Custodian struct{ OutputDir string }

// Name implements ports.InventorySource.
func (c *Custodian) Name() string { return sourceCustodian }

// Bounds on what the file sources read (Custodian output, AI-BOMs): bytes
// per file, and bytes kept of any name, id or value (clean).
const (
	maxInputFile   = 32 << 20
	maxInputString = 512
)

// Bounds on what one Custodian output directory may hold.
const (
	maxCustodianPolicies  = 2048    // policy directories
	maxCustodianResources = 100_000 // resources per policy
	maxCustodianBindings  = 1000    // IAM bindings read per resource
)

// Property names and values the posture rules read (policies/rego/cigua/posture.rego).
const (
	sourceCustodian = "cloud-custodian"

	providerAWS   = "aws"
	providerAzure = "azure"
	providerGCP   = "gcp"

	propProvider   = "provider"
	propAccount    = "account" // AWS account, Azure subscription or GCP project
	propRegion     = "region"
	propResourceID = "resource_id"
	propAIKind     = "ai_kind"
	propExposure   = "exposure"
	propAuth       = "auth"
	propNetwork    = "network_access"        // public (CG-POS-022)
	propPrivateEP  = "private_endpoint"      // true | false
	propLocalAuth  = "local_auth"            // enabled (CG-POS-023)
	propCMK        = "cmk"                   // true | false (CG-POS-024)
	propLogging    = "logging"               // off (CG-POS-025)
	propGuardrails = "guardrails"            // none (CG-POS-026)
	propExcessive  = "excessive_permissions" // true (CG-POS-006)
	propPublic     = "public"                // dataset readable by anyone (CG-POS-008)
	propNamespace  = "namespace"             // a Kubernetes asset's namespace (its PolicyReport's)
	propRoles      = "roles"                 // the broad roles an identity holds, comma-separated
	propIdentity   = "identity_type"         // serviceAccount, role, ServicePrincipal...
	propPolicy     = "custodian_policy"      // the policies that matched, comma-separated
	propCloudType  = "cloud_resource"        // the Custodian resource type

	valTrue    = "true"
	valPublic  = "public"
	valEnabled = "enabled"
	valNone    = "none"
	valOff     = "off"
	valUnknown = "unknown" // what a source could not establish: a list that failed (B485), no trust decision yet

	fieldName        = "name"
	fieldID          = "id"
	fieldDisplayName = "displayName"
	fieldProperties  = "properties"
)

// declaredFacts are the facts a policy may state under metadata.cigua, for
// findings only a Custodian filter can establish (diagnostic settings, IAM
// bindings, a missing resource). Anything else in the metadata is ignored.
var declaredFacts = map[string]map[string]bool{
	propLogging:    {valOff: true},
	propGuardrails: {valNone: true},
	propExcessive:  {valTrue: true},
	propPublic:     {valTrue: true},
}

type custodianSpec struct {
	kind domain.AssetKind
	name []string // field paths tried in order
	id   []string // field paths of the cloud resource id
	// facts reads misconfiguration from the raw resource into properties.
	facts func(r map[string]any, p map[string]string)
	// factsOnly: the resource is an account, a project or an identity, an
	// asset only when the policy declares a fact about it.
	factsOnly bool
	// identities, when set, turns one resource into the identities it
	// grants roles to (IAM bindings) instead of one asset for the resource.
	identities func(r map[string]any, meta custodianMeta) []domain.Asset
}

// resource type -> asset kind and the fields carrying name, id and facts.
var custodianKinds = map[string]custodianSpec{
	"aws.sagemaker-endpoint":     {kind: domain.AssetEndpoint, name: []string{"EndpointName"}, id: []string{"EndpointArn"}},
	"aws.sagemaker-model":        {kind: domain.AssetModel, name: []string{"ModelName"}, id: []string{"ModelArn"}, facts: awsSageMakerModel},
	"aws.sagemaker-notebook":     {kind: domain.AssetEndpoint, name: []string{"NotebookInstanceName"}, id: []string{"NotebookInstanceArn"}, facts: awsSageMakerNotebook},
	"aws.bedrock-agent":          {kind: domain.AssetAgent, name: []string{"agentName", "AgentName"}, id: []string{"agentArn"}, facts: awsBedrockAgent},
	"aws.bedrock-custom-model":   {kind: domain.AssetModel, name: []string{"modelName", "ModelName"}, id: []string{"modelArn"}},
	"aws.bedrock-knowledge-base": {kind: domain.AssetDataset, name: []string{fieldName}, id: []string{"knowledgeBaseArn"}},
	"aws.s3":                     {kind: domain.AssetDataset, name: []string{"Name"}},
	"aws.account":                {kind: domain.AssetEndpoint, name: []string{"account_id"}, factsOnly: true},
	"aws.iam-role":               {kind: domain.AssetAgent, name: []string{"RoleName"}, id: []string{"Arn"}, facts: awsIAMRole, factsOnly: true},

	"azure.cognitiveservice":                 {kind: domain.AssetEndpoint, name: []string{fieldName}, id: []string{fieldID}, facts: azureCognitiveService},
	"azure.cognitiveservice-deployment":      {kind: domain.AssetEndpoint, name: []string{fieldName}, id: []string{fieldID}, facts: azureDeployment},
	"azure.ai-foundry-deployment":            {kind: domain.AssetEndpoint, name: []string{fieldName}, id: []string{fieldID}, facts: azureDeployment},
	"azure.ai-foundry-agent":                 {kind: domain.AssetAgent, name: []string{fieldName}, id: []string{fieldID}},
	"azure.search":                           {kind: domain.AssetEndpoint, name: []string{fieldName}, id: []string{fieldID}, facts: azureSearch},
	"azure.machine-learning-workspace":       {kind: domain.AssetEndpoint, name: []string{fieldName}, id: []string{fieldID}, facts: azureMLWorkspace},
	"azure.machine-learning-online-endpoint": {kind: domain.AssetEndpoint, name: []string{fieldName}, id: []string{fieldID}, facts: azureMLOnlineEndpoint},
	"azure.roleassignment":                   {kind: domain.AssetAgent, factsOnly: true, identities: azureBroadAssignment},

	"gcp.vertex-ai-endpoint": {kind: domain.AssetEndpoint, name: []string{fieldDisplayName, fieldName}, id: []string{fieldName}, facts: gcpVertexEndpoint},
	"gcp.vertex-ai-model":    {kind: domain.AssetModel, name: []string{fieldDisplayName, fieldName}, id: []string{fieldName}, facts: gcpEncryptionSpec},
	"gcp.vertex-ai-dataset":  {kind: domain.AssetDataset, name: []string{fieldDisplayName, fieldName}, id: []string{fieldName}, facts: gcpEncryptionSpec},
	"gcp.notebook":           {kind: domain.AssetEndpoint, name: []string{fieldName}, id: []string{fieldName}, facts: gcpNotebookV1},
	"gcp.notebook-v2":        {kind: domain.AssetEndpoint, name: []string{fieldName}, id: []string{fieldName}, facts: gcpNotebookV2},
	"gcp.project":            {kind: domain.AssetAgent, name: []string{"projectId"}, factsOnly: true, identities: gcpBroadBindings},
}

type custodianMeta struct {
	policy, rtype, provider string
	account, region         string
	declared                map[string]string
}

// Discover implements ports.InventorySource.
func (c *Custodian) Discover(ctx context.Context) ([]domain.Asset, error) {
	dirs, err := os.ReadDir(c.OutputDir)
	if err != nil {
		return nil, err
	}
	if len(dirs) > maxCustodianPolicies {
		return nil, fmt.Errorf("%s: more than %d entries", c.OutputDir, maxCustodianPolicies)
	}
	var out []domain.Asset
	index := map[string]int{} // location -> position in out, to merge policies
	for _, d := range dirs {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !d.IsDir() { // a symlink is not a directory here: it is skipped
			continue
		}
		dir := filepath.Join(c.OutputDir, d.Name())
		mb, err := readBounded(filepath.Join(dir, "metadata.json"))
		if err != nil {
			continue
		}
		meta, ok := parseCustodianMeta(mb)
		if !ok {
			continue
		}
		spec, ok := custodianKinds[meta.rtype]
		if !ok || (spec.factsOnly && len(meta.declared) == 0) {
			continue
		}
		rb, err := readBounded(filepath.Join(dir, "resources.json"))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", dir, err)
		}
		assets, err := custodianAssets(rb, meta, spec)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", dir, err)
		}
		for _, a := range assets {
			if i, seen := index[a.Location]; seen {
				mergeCustodian(&out[i], a)
				continue
			}
			index[a.Location] = len(out)
			out = append(out, a)
		}
	}
	return out, nil
}

// readBounded reads a regular file of at most maxInputFile bytes. It does
// not follow a symlink in the last path element.
func readBounded(path string) ([]byte, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: not a regular file", filepath.Base(path))
	}
	f, err := os.Open(path) // #nosec G304 -- custodian output dir chosen by the operator
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxInputFile+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxInputFile {
		return nil, fmt.Errorf("%s: larger than %d bytes", filepath.Base(path), maxInputFile)
	}
	return b, nil
}

// parseCustodianMeta reads the policy name, resource type, declared facts,
// account and region from metadata.json. ok is false when it names no policy
// resource.
func parseCustodianMeta(b []byte) (custodianMeta, bool) {
	var doc map[string]any
	if json.Unmarshal(b, &doc) != nil {
		return custodianMeta{}, false
	}
	pol := obj(doc, "policy")
	m := custodianMeta{policy: clean(str(pol, fieldName)), rtype: str(pol, "resource")}
	if m.rtype == "" {
		return m, false
	}
	if !strings.Contains(m.rtype, ".") {
		m.rtype = providerAWS + "." + m.rtype // custodian defaults to aws
	}
	m.provider, _, _ = strings.Cut(m.rtype, ".")
	cfg := obj(doc, "config")
	m.account, m.region = str(cfg, "account_id"), str(cfg, "region")
	for k, v := range obj(obj(pol, "metadata"), "cigua") {
		if s, _ := v.(string); declaredFacts[k][s] {
			if m.declared == nil {
				m.declared = map[string]string{}
			}
			m.declared[k] = s
		}
	}
	return m, true
}

// custodianAssets turns one policy's resources.json into assets.
func custodianAssets(b []byte, meta custodianMeta, spec custodianSpec) ([]domain.Asset, error) {
	var res []json.RawMessage
	if err := json.Unmarshal(b, &res); err != nil {
		return nil, err
	}
	if len(res) > maxCustodianResources {
		return nil, fmt.Errorf("more than %d resources", maxCustodianResources)
	}
	var out []domain.Asset
	for _, raw := range res {
		var r map[string]any
		if json.Unmarshal(raw, &r) != nil || r == nil {
			continue // not an object: skip the entry, keep the rest
		}
		if spec.identities != nil {
			out = append(out, spec.identities(r, meta)...)
			continue
		}
		if a, ok := custodianAsset(r, meta, spec); ok {
			out = append(out, a)
		}
	}
	return out, nil
}

func custodianAsset(r map[string]any, meta custodianMeta, spec custodianSpec) (domain.Asset, bool) {
	name, id := firstString(r, spec.name), firstString(r, spec.id)
	if name == "" {
		return domain.Asset{}, false
	}
	props := map[string]string{propCloudType: meta.rtype, propPolicy: meta.policy, propProvider: meta.provider}
	account, region := meta.account, meta.region
	switch meta.provider {
	case providerAzure:
		region = "" // custodian's "region" is the Azure cloud name, not a location
		if sub := segmentAfter(id, "subscriptions"); sub != "" {
			account = sub
		}
		if loc := str(r, "location"); loc != "" {
			region = loc
		}
	case providerGCP:
		if p := segmentAfter(id, "projects"); p != "" {
			account = p
		}
		if loc := segmentAfter(id, "locations"); loc != "" {
			region = loc
		}
		if name == id { // no displayName: the last segment of the resource name
			name = name[strings.LastIndexByte(name, '/')+1:]
		}
	default:
		if p := strings.Split(id, ":"); len(p) >= 6 && p[0] == "arn" { // arn:partition:service:region:account:resource
			if p[3] != "" {
				region = p[3]
			}
			if p[4] != "" {
				account = p[4]
			}
		}
	}
	setIf(props, propAccount, account)
	setIf(props, propRegion, region)
	setIf(props, propResourceID, id)
	if spec.facts != nil {
		spec.facts(r, props)
	}
	for k, v := range meta.declared {
		props[k] = v
	}
	key := name // AWS names are the stable key (asset ids predate resource ids here)
	switch {
	case meta.rtype == "aws.account":
		props[propAIKind] = "bedrock-account"
		key = "bedrock/" + name + "/" + region
		name = "bedrock-" + name
	case meta.rtype == "aws.s3":
		if _, declared := props[propPublic]; !declared {
			props[propPublic] = fmt.Sprint(strings.Contains(meta.policy, valPublic))
		}
	case meta.provider != providerAWS && id != "":
		key = strings.TrimPrefix(id, "/")
	}
	if name = clean(name); name == "" {
		return domain.Asset{}, false
	}
	return domain.Asset{Kind: spec.kind, Name: name, Location: meta.rtype + "/" + clean(key), Source: sourceCustodian, Properties: props}, true
}

// mergeCustodian folds a second policy's view of the same resource into the
// first: facts add up, and the policy names and an identity's roles are both
// kept.
func mergeCustodian(dst *domain.Asset, src domain.Asset) {
	for k, v := range src.Properties {
		switch {
		case k == propPolicy || k == propRoles:
			dst.Properties[k] = roleList(append(strings.Split(dst.Properties[k], ","), strings.Split(v, ",")...))
		case dst.Properties[k] == "" || declaredFacts[k][v]:
			dst.Properties[k] = v
		}
	}
}

// --- AWS ---

func awsSageMakerModel(r map[string]any, p map[string]string) {
	if r["VpcConfig"] == nil {
		p[propExposure], p[propAuth] = valPublic, valNone
	}
}

func awsSageMakerNotebook(r map[string]any, p map[string]string) {
	if str(r, "DirectInternetAccess") == "Enabled" {
		p[propExposure], p[propAuth] = valPublic, valNone
	}
}

// awsBedrockAgent: an agent whose detail (get_agent) names no guardrail. The
// list summary alone does not say, so it yields no fact.
func awsBedrockAgent(r map[string]any, p map[string]string) {
	if _, detailed := r["agentResourceRoleArn"]; !detailed {
		return
	}
	if str(obj(r, "guardrailConfiguration"), "guardrailIdentifier") == "" {
		p[propGuardrails] = valNone
	}
}

// --- Azure (ARM resource shape: id, name, kind, location, properties) ---

func azureNetwork(props map[string]any, p map[string]string, restricted bool, auth string) {
	if strings.EqualFold(str(props, "publicNetworkAccess"), valEnabled) && !restricted {
		p[propNetwork], p[propExposure], p[propAuth] = valPublic, valPublic, auth
	}
	if pe, listed := props["privateEndpointConnections"]; listed || p[propNetwork] == valPublic {
		l, _ := pe.([]any)
		p[propPrivateEP] = fmt.Sprint(len(l) > 0)
	}
}

func azureLocalAuth(props map[string]any, p map[string]string) string {
	if b, _ := props["disableLocalAuth"].(bool); b {
		return "entra"
	}
	p[propLocalAuth] = valEnabled
	return "key"
}

func azureCognitiveService(r map[string]any, p map[string]string) {
	setIf(p, propAIKind, strings.ToLower(str(r, "kind")))
	props := obj(r, fieldProperties)
	if props == nil {
		return
	}
	auth := azureLocalAuth(props, p)
	azureNetwork(props, p, strings.EqualFold(str(obj(props, "networkAcls"), "defaultAction"), "Deny"), auth)
	p[propCMK] = fmt.Sprint(strings.EqualFold(str(obj(props, "encryption"), "keySource"), "Microsoft.KeyVault"))
}

func azureSearch(r map[string]any, p map[string]string) {
	p[propAIKind] = "search"
	props := obj(r, fieldProperties)
	if props == nil {
		return
	}
	auth := azureLocalAuth(props, p)
	rules, _ := obj(props, "networkRuleSet")["ipRules"].([]any)
	azureNetwork(props, p, len(rules) > 0, auth)
}

func azureMLWorkspace(r map[string]any, p map[string]string) {
	p[propAIKind] = "ml-workspace"
	props := obj(r, fieldProperties)
	if props == nil {
		return
	}
	azureNetwork(props, p, false, "entra")
	p[propCMK] = fmt.Sprint(str(obj(obj(props, "encryption"), "keyVaultProperties"), "keyIdentifier") != "")
}

func azureMLOnlineEndpoint(r map[string]any, p map[string]string) {
	p[propAIKind] = "ml-online-endpoint"
	props := obj(r, fieldProperties)
	if props == nil {
		return
	}
	auth := "entra"
	if strings.EqualFold(str(props, "authMode"), "Key") {
		auth, p[propLocalAuth] = "key", valEnabled
	}
	azureNetwork(props, p, false, auth)
}

// azureDeployment records the deployed model and its content filter (RAI
// policy). A deployment that names none uses Azure's default filter.
func azureDeployment(r map[string]any, p map[string]string) {
	p[propAIKind] = "deployment"
	props := obj(r, fieldProperties)
	if props == nil {
		return
	}
	model := obj(props, "model")
	setIf(p, "models", clean(str(model, fieldName)))
	setIf(p, "model_version", clean(str(model, "version")))
	p["rai_policy"] = "default"
	setIf(p, "rai_policy", clean(str(props, "raiPolicyName")))
}

// --- GCP (resource name: projects/P/locations/L/<collection>/ID) ---

func gcpEncryptionSpec(r map[string]any, p map[string]string) {
	p[propCMK] = fmt.Sprint(str(obj(r, "encryptionSpec"), "kmsKeyName") != "")
}

func gcpVertexEndpoint(r map[string]any, p map[string]string) {
	gcpEncryptionSpec(r, p)
	if on, _ := obj(r, "predictRequestResponseLoggingConfig")["enabled"].(bool); !on {
		p[propLogging] = valOff
	}
	if str(r, "network") == "" && r["privateServiceConnectConfig"] == nil {
		p[propNetwork], p[propExposure], p[propAuth] = valPublic, valPublic, "iam"
	}
}

func gcpNotebookV1(r map[string]any, p map[string]string) {
	p[propAIKind] = "workbench"
	if no, _ := r["noPublicIp"].(bool); !no {
		p[propNetwork], p[propExposure], p[propAuth] = valPublic, valPublic, "iam"
	}
	p[propCMK] = fmt.Sprint(str(r, "kmsKey") != "" || str(r, "diskEncryption") == "CMEK")
}

func gcpNotebookV2(r map[string]any, p map[string]string) {
	p[propAIKind] = "workbench"
	gce := obj(r, "gceSetup")
	if gce == nil {
		return
	}
	// networkInterfaces[].accessConfigs is not consulted: disablePublicIp is
	// the instance-level switch the Workbench API documents.
	if no, _ := gce["disablePublicIp"].(bool); !no {
		p[propNetwork], p[propExposure], p[propAuth] = valPublic, valPublic, "iam"
	}
	p[propCMK] = fmt.Sprint(str(obj(gce, "bootDisk"), "diskEncryption") == "CMEK")
}

// gcpBroadBindings turns a project matched by the iam-policy filter into one
// identity per member, from Custodian's c7n:matched-iam-bindings annotation
// ({role, member} pairs).
func gcpBroadBindings(r map[string]any, meta custodianMeta) []domain.Asset {
	if meta.declared[propExcessive] != valTrue {
		return nil
	}
	project := clean(str(r, "projectId"))
	if project == "" {
		project = meta.account
	}
	bindings, _ := r["c7n:matched-iam-bindings"].([]any)
	if len(bindings) > maxCustodianBindings {
		bindings = bindings[:maxCustodianBindings]
	}
	roles := map[string][]string{}
	for _, b := range bindings {
		bm, _ := b.(map[string]any)
		member, role := clean(str(bm, "member")), clean(str(bm, "role"))
		if member == "" || role == "" || strings.ContainsAny(member+role, ", ") {
			continue
		}
		roles[member] = append(roles[member], role)
	}
	out := make([]domain.Asset, 0, len(roles))
	for member, rs := range roles {
		typ, name, _ := strings.Cut(member, ":")
		if name == "" {
			typ, name = "", member
		}
		props := map[string]string{propCloudType: "gcp.iam-binding", propPolicy: meta.policy, propProvider: providerGCP,
			propRoles: roleList(rs), propExcessive: valTrue}
		setIf(props, propIdentity, typ)
		setIf(props, propAccount, project)
		out = append(out, domain.Asset{Kind: domain.AssetAgent, Name: name, Location: "gcp.iam-binding/" + project + "/" + member, Source: sourceCustodian, Properties: props})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Location < out[j].Location })
	return out
}

// --- defensive readers over decoded JSON ---

func obj(m map[string]any, k string) map[string]any {
	o, _ := m[k].(map[string]any)
	return o
}

func str(m map[string]any, k string) string {
	s, _ := m[k].(string)
	return s
}

func firstString(r map[string]any, keys []string) string {
	for _, k := range keys {
		if s := str(r, k); s != "" {
			return s
		}
	}
	return ""
}

func setIf(p map[string]string, k, v string) {
	if v = clean(v); v != "" {
		p[k] = v
	}
}

// segmentAfter returns the path segment following key in an id such as
// /subscriptions/S/resourceGroups/G or projects/P/locations/L.
func segmentAfter(id, key string) string {
	parts := strings.Split(id, "/")
	for i := 0; i+1 < len(parts); i++ {
		if strings.EqualFold(parts[i], key) {
			return parts[i+1]
		}
	}
	return ""
}

// clean bounds a value read from a resource and drops control and format
// (bidi, zero-width) characters, so a hostile name cannot flood a report,
// rewrite a terminal line or hide text.
func clean(s string) string {
	if len(s) > maxInputString {
		s = s[:maxInputString]
	}
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf) || r == unicode.ReplacementChar {
			return -1
		}
		return r
	}, s)
}
