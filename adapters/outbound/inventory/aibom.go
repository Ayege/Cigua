package inventory

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/ayege/cigua/adapters/present/cyclonedx"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// AIBOM reads the CycloneDX AI-BOMs other tools write: Cisco AI BOM
// (cisco-aibom, which scans code, containers and IaC) and k8s-aibom (one BOM
// per Kubernetes workload). It never runs them and reaches no network. An
// asset gets the location Cigua's own sources give the same thing (a
// workload's namespace/kind/name, an MCP server's config#name, a skill's
// directory), so app.DiscoverAssets merges what several sources report
// about it.
//
// The files are untrusted input: regular files only, size-bounded, every
// value cut and cleaned, and a BOM from any other tool is refused rather
// than guessed at.
type AIBOM struct {
	// Paths are BOM files, or directories whose .json files are BOMs.
	Paths []string
}

var _ ports.InventorySource = (*AIBOM)(nil)

// The producers AIBOM reads, by their name in metadata.tools.
const (
	producerCisco = "cisco-aibom"
	producerK8s   = "k8s-aibom"
)

// Bounds on the BOMs one source reads.
const (
	maxAIBOMFiles      = 10_000  // files per directory
	maxAIBOMComponents = 100_000 // components per BOM
)

// Name implements ports.InventorySource.
func (s *AIBOM) Name() string { return "aibom" }

// Discover implements ports.InventorySource. A BOM that cannot be read is an
// error, and the assets of the others are still returned.
func (s *AIBOM) Discover(context.Context) ([]domain.Asset, error) {
	var out []domain.Asset
	var errs []error
	for _, p := range s.Paths {
		files, err := bomFiles(p)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for _, f := range files {
			as, err := readAIBOM(f)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", f, err))
				continue
			}
			out = append(out, as...)
		}
	}
	return out, errors.Join(errs...)
}

// bomFiles returns p, or the .json regular files in directory p.
func bomFiles(p string) ([]string, error) {
	st, err := os.Lstat(p)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() {
		return []string{p}, nil
	}
	entries, err := os.ReadDir(p)
	if err != nil {
		return nil, err
	}
	var files []string
	for _, e := range entries {
		if e.Type().IsRegular() && strings.EqualFold(filepath.Ext(e.Name()), ".json") {
			files = append(files, filepath.Join(p, e.Name()))
		}
	}
	if len(files) > maxAIBOMFiles {
		return nil, fmt.Errorf("%s: more than %d BOM files", p, maxAIBOMFiles)
	}
	return files, nil
}

func readAIBOM(file string) ([]domain.Asset, error) {
	b, err := readBounded(file)
	if err != nil {
		return nil, err
	}
	bom, err := cyclonedx.Parse(b)
	if err != nil {
		return nil, err
	}
	if len(bom.Components) > maxAIBOMComponents {
		return nil, fmt.Errorf("more than %d components", maxAIBOMComponents)
	}
	for _, t := range bom.Metadata.Tools.Components {
		switch t.Name {
		case producerCisco:
			return ciscoAssets(bom), nil
		case producerK8s:
			return k8sAIBOMAssets(bom)
		}
	}
	return nil, fmt.Errorf("written by none of %s, %s (metadata.tools)", producerCisco, producerK8s)
}

// ciscoKinds maps a cisco-aibom component to an asset kind: by its CycloneDX
// type, or for an application by its cisco-aibom:type. A model without a
// storage URI is an endpoint (ciscoAssets). Libraries, tools and the ML
// platform pieces (trackers, registries, pipelines) are not assets.
var ciscoKinds = map[string]domain.AssetKind{
	cyclonedx.TypeModel:                       domain.AssetModel,
	cyclonedx.TypeData:                        domain.AssetDataset,
	cyclonedx.TypeFile:                        domain.AssetSkill,
	cyclonedx.TypeApplication + "/agent":      domain.AssetAgent,
	cyclonedx.TypeApplication + "/mcp_server": domain.AssetMCPServer,
}

// ciscoAssets maps a cisco-aibom BOM. A component found in a file is located
// at file#name, as the filesystem source locates MCP servers, and a skill at
// its directory; a secret the tool reports marks its component
// secrets_in_config (CG-POS-003).
func ciscoAssets(bom cyclonedx.BOM) []domain.Asset {
	secrets := map[string]bool{}
	for _, v := range bom.Vulnerabilities {
		if ref, ok := strings.CutPrefix(v.ID, "aibom-secret-"); ok {
			secrets[ref] = true
			for _, a := range v.Affects {
				secrets[a.Ref] = true
			}
		}
	}
	var out []domain.Asset
	for _, c := range bom.Components {
		key := c.Type
		if c.Type == cyclonedx.TypeApplication {
			key += "/" + c.Property("cisco-aibom:type")
		}
		kind, name := ciscoKinds[key], clean(c.Name)
		if kind == "" || name == "" {
			continue
		}
		if kind == domain.AssetModel && c.Property("cisco-aibom:storage_uri") == "" {
			// A model the code calls by name (a hosted API model), not an
			// artifact whose signature could be checked (CG-POS-005).
			kind = domain.AssetEndpoint
		}
		file := strings.TrimPrefix(clean(c.Property("cisco-aibom:file")), "./")
		loc := producerCisco + "/" + clean(c.BOMRef)
		switch {
		case kind == domain.AssetSkill && path.Base(file) == "SKILL.md":
			loc = path.Dir(file)
		case file != "":
			loc = file + "#" + name
		}
		props := map[string]string{}
		if c.Type == cyclonedx.TypeModel && kind == domain.AssetEndpoint {
			props[cyclonedx.PropNamedModel] = valTrue
		}
		setIf(props, "file", file)
		setIf(props, "line", c.Property("cisco-aibom:line"))
		setIf(props, "framework", c.Property("cisco-aibom:framework"))
		setIf(props, "transport", c.Property("cisco-aibom:transport"))
		setIf(props, "storage_uri", c.Property("cisco-aibom:storage_uri"))
		if kind == domain.AssetSkill {
			props["trust"] = valUnknown // as the filesystem source, until cigua skill trust
		}
		if secrets[c.BOMRef] {
			props["secrets_in_config"] = valTrue
		}
		out = append(out, domain.Asset{Kind: kind, Name: name, Location: loc, Source: producerCisco, Properties: props})
	}
	return out
}

// k8sCategories maps a k8s-aibom workload category to the kind of asset the
// workload is. A workload of another category adds only its models.
var k8sCategories = map[string]domain.AssetKind{"inference": domain.AssetEndpoint}

// k8sAIBOMAssets maps a k8s-aibom BOM, which describes one workload
// (metadata.component, bom-ref workload:<namespace>/<Kind>/<name>). The
// workload is located as the Kubernetes source locates it, and a model at
// <namespace>/model/<name>, as the Kubernetes source locates model images.
func k8sAIBOMAssets(bom cyclonedx.BOM) ([]domain.Asset, error) {
	wl := bom.Metadata.Component
	if wl == nil {
		return nil, errors.New("no metadata.component: k8s-aibom names the workload there")
	}
	ref, ok := strings.CutPrefix(clean(wl.BOMRef), "workload:")
	parts := strings.Split(ref, "/")
	if !ok || len(parts) != 3 || slices.Contains(parts, "") {
		return nil, fmt.Errorf("metadata.component bom-ref %q is not workload:<namespace>/<Kind>/<name>", clean(wl.BOMRef))
	}
	ns, wkind, name := parts[0], parts[1], parts[2]
	loc := app.ObjectLocation(ns, wkind, name)
	var out []domain.Asset
	var models []string
	for _, c := range bom.Components {
		mname := clean(c.Name)
		if c.Type != cyclonedx.TypeModel || mname == "" {
			continue
		}
		models = append(models, mname)
		props := map[string]string{propNamespace: ns, "used_by": loc}
		setIf(props, "confidence", c.Property("k8s-aibom:confidence"))
		setIf(props, "identity_confidence", c.Property("k8s-aibom:identity:confidence"))
		setIf(props, "evidence", strings.TrimSpace(c.Property("k8s-aibom:evidence:source")+" "+c.Property("k8s-aibom:evidence:locator")))
		out = append(out, domain.Asset{Kind: domain.AssetModel, Name: mname, Location: app.ObjectLocation(ns, "model", mname), Source: producerK8s, Properties: props})
	}
	category := clean(wl.Property("k8s-aibom:workload:category"))
	if kind := k8sCategories[category]; kind != "" {
		slices.Sort(models)
		props := map[string]string{propNamespace: ns, "workload": wkind, "aibom_category": category}
		setIf(props, "models", strings.Join(models, ","))
		out = append(out, domain.Asset{Kind: kind, Name: name, Location: loc, Source: producerK8s, Properties: props})
	}
	return out, nil
}
