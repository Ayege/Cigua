// Package cyclonedx renders the AI inventory as a CycloneDX 1.7 BOM (ML-BOM,
// ECMA-424): models as machine-learning-model, datasets as data, endpoints,
// agents and MCP servers as application, instruction files as file.
package cyclonedx

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/thureon/thureon/core/domain"
)

// SpecVersion is the pinned CycloneDX version (contracts/VERSIONS).
const SpecVersion = "1.7"

func componentType(k domain.AssetKind) string {
	switch k {
	case domain.AssetModel:
		return "machine-learning-model"
	case domain.AssetDataset:
		return "data"
	case domain.AssetAgentsMD, domain.AssetPrompt, domain.AssetSkill:
		return "file"
	case domain.AssetPackage:
		return "library"
	}
	return "application"
}

func uuid() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// Render returns the BOM JSON for assets.
func Render(assets []domain.Asset, subject, toolVersion string, now time.Time) ([]byte, error) {
	sorted := append([]domain.Asset(nil), assets...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].ID < sorted[j].ID })
	comps := make([]any, 0, len(sorted))
	for _, a := range sorted {
		c := map[string]any{
			"type":    componentType(a.Kind),
			"bom-ref": a.ID,
			"name":    a.Name,
			"group":   "thureon:" + string(a.Kind),
		}
		if a.Digest != "" {
			if alg, hexd, ok := strings.Cut(a.Digest, ":"); ok && alg == "sha256" {
				c["hashes"] = []any{map[string]any{"alg": "SHA-256", "content": hexd}}
			}
		}
		props := []any{
			map[string]any{"name": "thureon:kind", "value": string(a.Kind)},
			map[string]any{"name": "thureon:location", "value": a.Location},
			map[string]any{"name": "thureon:source", "value": a.Source},
		}
		keys := make([]string, 0, len(a.Properties))
		for k := range a.Properties {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if a.Properties[k] != "" {
				props = append(props, map[string]any{"name": "thureon:" + k, "value": a.Properties[k]})
			}
		}
		c["properties"] = props
		if a.Kind == domain.AssetDataset {
			c["data"] = []any{map[string]any{"type": "dataset", "name": a.Name}}
		}
		if a.Kind == domain.AssetModel {
			card := map[string]any{"properties": []any{map[string]any{"name": "thureon:signed", "value": a.Properties["signed"]}}}
			if f := a.Properties["format"]; f != "" {
				card["modelParameters"] = map[string]any{"modelArchitecture": f}
			}
			c["modelCard"] = card
		}
		comps = append(comps, c)
	}
	bom := map[string]any{
		"bomFormat":    "CycloneDX",
		"specVersion":  SpecVersion,
		"serialNumber": "urn:uuid:" + uuid(),
		"version":      1,
		"metadata": map[string]any{
			"timestamp": now.UTC().Format(time.RFC3339),
			"tools": map[string]any{"components": []any{map[string]any{
				"type": "application", "name": "thureon", "version": toolVersion, "group": "thureon"}}},
			"component": map[string]any{"type": "application", "name": subject, "bom-ref": "subject"},
		},
		"components": comps,
	}
	return json.MarshalIndent(bom, "", "  ")
}
