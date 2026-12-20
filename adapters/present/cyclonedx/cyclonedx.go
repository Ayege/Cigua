// Package cyclonedx renders the AI inventory as a CycloneDX 1.7 BOM (ML-BOM,
// ECMA-424): models as machine-learning-model, datasets as data, endpoints,
// agents and MCP servers as application, instruction files as file.
package cyclonedx

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/ayege/cigua/core/domain"
)

// SpecVersion is the pinned CycloneDX version (contracts/VERSIONS).
const SpecVersion = "1.7"

// The CycloneDX component types an AI-BOM uses.
const (
	TypeModel       = "machine-learning-model"
	TypeData        = "data"
	TypeFile        = "file"
	TypeLibrary     = "library"
	TypeApplication = "application"
)

// PropNamedModel marks an endpoint that is a model somebody calls by name
// (gpt-4o), with no artifact at hand: in a BOM it is a model all the same.
const PropNamedModel = "named_model"

func componentType(a domain.Asset) string {
	if a.Properties[PropNamedModel] == "true" {
		return TypeModel
	}
	switch a.Kind {
	case domain.AssetModel:
		return TypeModel
	case domain.AssetDataset:
		return TypeData
	case domain.AssetAgentsMD, domain.AssetPrompt, domain.AssetSkill:
		return TypeFile
	case domain.AssetPackage:
		return TypeLibrary
	}
	return TypeApplication
}

func uuid() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// The CycloneDX model Render writes and Parse reads: one copy of the
// fields Cigua uses. Fields are declared in the order of their JSON names,
// as the BOM was written before it had types.
type (
	// BOM is a CycloneDX document.
	BOM struct {
		BOMFormat       string          `json:"bomFormat"`
		Components      []Component     `json:"components"`
		Compositions    []Composition   `json:"compositions,omitempty"`
		Metadata        Metadata        `json:"metadata"`
		SerialNumber    string          `json:"serialNumber,omitempty"`
		SpecVersion     string          `json:"specVersion"`
		Version         int             `json:"version"`
		Vulnerabilities []Vulnerability `json:"vulnerabilities,omitempty"`
	}
	// Metadata names the BOM's subject and the tools that wrote it.
	Metadata struct {
		Component  *Component `json:"component,omitempty"`
		Properties []Property `json:"properties,omitempty"`
		Timestamp  string     `json:"timestamp,omitempty"`
		Tools      Tools      `json:"tools"`
	}
	// Composition says how complete the parts of the named components are.
	Composition struct {
		Aggregate  string   `json:"aggregate"`
		Assemblies []string `json:"assemblies,omitempty"`
	}
	// Tools lists the tools that wrote a BOM: an object with components
	// since CycloneDX 1.5, an array of {vendor, name, version} before.
	Tools struct {
		Components []Component `json:"components,omitempty"`
	}
	// Component is one entry of the BOM.
	Component struct {
		BOMRef     string     `json:"bom-ref,omitempty"`
		Data       []Data     `json:"data,omitempty"`
		Group      string     `json:"group,omitempty"`
		Hashes     []Hash     `json:"hashes,omitempty"`
		ModelCard  *ModelCard `json:"modelCard,omitempty"`
		Name       string     `json:"name"`
		Properties []Property `json:"properties,omitempty"`
		Purl       string     `json:"purl,omitempty"`
		Type       string     `json:"type"`
		Version    string     `json:"version,omitempty"`
	}
	// Data describes a data component.
	Data struct {
		Name string `json:"name"`
		Type string `json:"type"`
	}
	// Hash is a component digest.
	Hash struct {
		Alg     string `json:"alg"`
		Content string `json:"content"`
	}
	// ModelCard holds a model component's card.
	ModelCard struct {
		ModelParameters *ModelParameters `json:"modelParameters,omitempty"`
		Properties      []Property       `json:"properties,omitempty"`
	}
	// ModelParameters names a model's architecture.
	ModelParameters struct {
		ModelArchitecture string `json:"modelArchitecture,omitempty"`
	}
	// Property is a name and value pair.
	Property struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	}
	// Vulnerability is an issue the BOM reports, with the components it
	// affects.
	Vulnerability struct {
		ID      string `json:"id"`
		Affects []struct {
			Ref string `json:"ref"`
		} `json:"affects,omitempty"`
	}
)

// UnmarshalJSON reads both forms of the tools list.
func (t *Tools) UnmarshalJSON(b []byte) error {
	if bytes.HasPrefix(bytes.TrimSpace(b), []byte("[")) {
		var legacy []struct{ Vendor, Name, Version string }
		if err := json.Unmarshal(b, &legacy); err != nil {
			return err
		}
		for _, l := range legacy {
			t.Components = append(t.Components, Component{Type: TypeApplication, Group: l.Vendor, Name: l.Name, Version: l.Version})
		}
		return nil
	}
	type plain Tools
	return json.Unmarshal(b, (*plain)(t))
}

// Property returns the value of the property named name, or "".
func (c Component) Property(name string) string {
	for _, p := range c.Properties {
		if p.Name == name {
			return p.Value
		}
	}
	return ""
}

// Parse reads a CycloneDX JSON document. Fields Cigua does not use are
// ignored; a document that is not CycloneDX is an error.
func Parse(b []byte) (BOM, error) {
	var bom BOM
	if err := json.Unmarshal(b, &bom); err != nil {
		return BOM{}, fmt.Errorf("not a CycloneDX JSON document: %w", err)
	}
	if bom.BOMFormat != "CycloneDX" || bom.SpecVersion == "" {
		return BOM{}, fmt.Errorf("not a CycloneDX JSON document: bomFormat %q, specVersion %q", bom.BOMFormat, bom.SpecVersion)
	}
	return bom, nil
}

// PropNotRead is the BOM metadata property that names the files discovery
// found and did not read.
const PropNotRead = "cigua:not_read"

// subjectRef is the bom-ref of the component the BOM describes.
const subjectRef = "subject"

// Render returns the BOM JSON for assets. With notRead, what discovery found
// and did not read (app.DiscoveryReport.NotRead), the BOM declares that its
// completeness is unknown: the files may name a model, or may not. Without
// it the BOM makes no statement, because an inventory cannot show that
// nothing is missing.
func Render(assets []domain.Asset, notRead, subject, toolVersion string, now time.Time) ([]byte, error) {
	sorted := append([]domain.Asset(nil), assets...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].ID < sorted[j].ID })
	comps := make([]Component, 0, len(sorted))
	for _, a := range sorted {
		c := Component{Type: componentType(a), BOMRef: a.ID, Name: a.Name, Group: "cigua:" + string(a.Kind)}
		if a.Digest != "" {
			if alg, hexd, ok := strings.Cut(a.Digest, ":"); ok && alg == "sha256" {
				c.Hashes = []Hash{{Alg: "SHA-256", Content: hexd}}
			}
		}
		c.Properties = []Property{{"cigua:kind", string(a.Kind)}, {"cigua:location", a.Location}, {"cigua:source", a.Source}}
		for _, k := range slices.Sorted(maps.Keys(a.Properties)) {
			if a.Properties[k] != "" {
				c.Properties = append(c.Properties, Property{"cigua:" + k, a.Properties[k]})
			}
		}
		if a.Kind == domain.AssetDataset {
			c.Data = []Data{{Type: "dataset", Name: a.Name}}
		}
		if a.Kind == domain.AssetModel {
			c.ModelCard = &ModelCard{Properties: []Property{{"cigua:signed", a.Properties["signed"]}}}
			if f := a.Properties["format"]; f != "" {
				c.ModelCard.ModelParameters = &ModelParameters{ModelArchitecture: f}
			}
		}
		comps = append(comps, c)
	}
	bom := BOM{
		BOMFormat: "CycloneDX", SpecVersion: SpecVersion, SerialNumber: "urn:uuid:" + uuid(), Version: 1,
		Metadata: Metadata{
			Timestamp: now.UTC().Format(time.RFC3339),
			Tools:     Tools{Components: []Component{{Type: TypeApplication, Name: "cigua", Version: toolVersion, Group: "cigua"}}},
			Component: &Component{Type: TypeApplication, Name: subject, BOMRef: subjectRef},
		},
		Components: comps,
	}
	if notRead != "" {
		bom.Metadata.Properties = []Property{{PropNotRead, notRead}}
		bom.Compositions = []Composition{{Aggregate: "unknown", Assemblies: []string{subjectRef}}}
	}
	return json.MarshalIndent(bom, "", "  ")
}
