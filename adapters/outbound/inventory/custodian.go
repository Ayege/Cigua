package inventory

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/thureon/thureon/core/domain"
)

// Custodian ingests Cloud Custodian (CNCF Incubating, ADR-0007) output: each
// policy directory holds metadata.json (policy.resource) and resources.json.
// Thureon ships the policies in deploy/custodian; Custodian runs them in the
// customer's cloud account with its own credentials.
type Custodian struct{ OutputDir string }

// Name implements ports.InventorySource.
func (c *Custodian) Name() string { return "cloud-custodian" }

// resource type -> asset kind and the fields carrying name and exposure.
var custodianKinds = map[string]struct {
	kind   domain.AssetKind
	name   []string
	public func(map[string]any) bool
}{
	"aws.sagemaker-endpoint":   {domain.AssetEndpoint, []string{"EndpointName"}, nil},
	"aws.sagemaker-model":      {domain.AssetModel, []string{"ModelName"}, func(r map[string]any) bool { return r["VpcConfig"] == nil }},
	"aws.sagemaker-notebook":   {domain.AssetEndpoint, []string{"NotebookInstanceName"}, func(r map[string]any) bool { return r["DirectInternetAccess"] == "Enabled" }},
	"aws.bedrock-agent":        {domain.AssetAgent, []string{"agentName", "AgentName"}, nil},
	"aws.bedrock-custom-model": {domain.AssetModel, []string{"modelName", "ModelName"}, nil},
	"aws.s3":                   {domain.AssetDataset, []string{"Name"}, nil},
	"azure.cognitiveservice": {domain.AssetEndpoint, []string{"name"}, func(r map[string]any) bool {
		props, _ := r["properties"].(map[string]any)
		return props != nil && props["publicNetworkAccess"] == "Enabled"
	}},
	"azure.machinelearningservice": {domain.AssetEndpoint, []string{"name"}, nil},
	"gcp.vertex-ai-endpoint":       {domain.AssetEndpoint, []string{"displayName", "name"}, nil},
}

// Discover implements ports.InventorySource.
func (c *Custodian) Discover(context.Context) ([]domain.Asset, error) {
	dirs, err := os.ReadDir(c.OutputDir)
	if err != nil {
		return nil, err
	}
	var out []domain.Asset
	for _, d := range dirs {
		if !d.IsDir() {
			continue
		}
		dir := filepath.Join(c.OutputDir, d.Name())
		var meta struct {
			Policy struct {
				Name     string `json:"name"`
				Resource string `json:"resource"`
			} `json:"policy"`
		}
		mb, err := os.ReadFile(filepath.Join(dir, "metadata.json")) // #nosec G304 -- custodian output dir
		if err != nil || json.Unmarshal(mb, &meta) != nil {
			continue
		}
		rtype := meta.Policy.Resource
		if !strings.Contains(rtype, ".") {
			rtype = "aws." + rtype // custodian defaults to aws
		}
		spec, ok := custodianKinds[rtype]
		if !ok {
			continue
		}
		rb, err := os.ReadFile(filepath.Join(dir, "resources.json")) // #nosec G304 -- custodian output dir
		if err != nil {
			continue
		}
		var res []map[string]any
		if err := json.Unmarshal(rb, &res); err != nil {
			return nil, fmt.Errorf("%s: %w", dir, err)
		}
		for _, r := range res {
			name := ""
			for _, k := range spec.name {
				if s, _ := r[k].(string); s != "" {
					name = s
					break
				}
			}
			if name == "" {
				continue
			}
			props := map[string]string{"cloud_resource": rtype, "custodian_policy": meta.Policy.Name}
			if spec.public != nil && spec.public(r) {
				props["exposure"], props["auth"] = "public", "none"
			}
			if rtype == "aws.s3" {
				props["public"] = fmt.Sprint(strings.Contains(meta.Policy.Name, "public"))
			}
			out = append(out, domain.Asset{Kind: spec.kind, Name: name, Location: rtype + "/" + name, Source: "cloud-custodian", Properties: props})
		}
	}
	return out, nil
}
