// Package catalog loads catalog/detections.yaml, the single source of truth
// for detection ids, into a validated domain.Catalog.
package catalog

import (
	_ "embed"
	"fmt"
	"regexp"
	"slices"

	"sigs.k8s.io/yaml"

	"github.com/ayege/cigua/core/domain"
)

//go:embed detections.yaml
var detectionsYAML []byte

//go:embed atlas-aliases.yaml
var atlasAliasesYAML []byte

// ATLASAlias is an ATLAS id that ATLAS renumbered.
type ATLASAlias struct {
	Old     string `json:"old"`
	New     string `json:"new"`
	MovedIn string `json:"moved_in"` // ATLAS release that moved it
}

type atlasAliasFile struct {
	Version string       `json:"atlas_version"`
	Aliases []ATLASAlias `json:"aliases"`
}

func loadATLASAliases() atlasAliasFile {
	var f atlasAliasFile
	if err := yaml.UnmarshalStrict(atlasAliasesYAML, &f); err != nil {
		panic(err) // embedded file; TestATLASRenamesHaveAliases guards it
	}
	for _, a := range f.Aliases {
		if !reATLAS.MatchString(a.Old) || !reATLAS.MatchString(a.New) || a.MovedIn == "" {
			panic(fmt.Sprintf("catalog: bad ATLAS alias %+v", a))
		}
	}
	return f
}

// ATLASAliases returns the renamed ATLAS ids (catalog/atlas-aliases.yaml).
func ATLASAliases() []ATLASAlias { return loadATLASAliases().Aliases }

// ATLASVersion is the ATLAS release the catalog follows.
func ATLASVersion() string { return loadATLASAliases().Version }

// IsATLASID reports whether s has the form of an ATLAS technique id
// (AML.T0000 or AML.T0000.000).
func IsATLASID(s string) bool { return reATLAS.MatchString(s) }

type file struct {
	Detections []struct {
		ID           string   `json:"id"`
		Title        string   `json:"title"`
		Category     string   `json:"category"`
		Severity     string   `json:"severity"`
		OCSFClass    int      `json:"ocsf_class"`
		OWASPLLM     []string `json:"owasp_llm"`
		OWASPLLM2026 []string `json:"owasp_llm_2026"`
		OWASPAgentic []string `json:"owasp_agentic"`
		ATLAS        []string `json:"atlas"`
		Directions   []string `json:"directions"`
		HoldsSecret  bool     `json:"holds_secret"`
	} `json:"detections"`
}

// Framework id formats, one per mapping column. Each column holds one
// edition, so a 2026 id in the 2025 column (or a typo) fails the build.
var (
	reOWASPLLM2025 = regexp.MustCompile(`^LLM(0[1-9]|10):2025$`)
	reOWASPLLM2026 = regexp.MustCompile(`^LLM(0[1-9]|10):2026$`)
	reOWASPAgentic = regexp.MustCompile(`^ASI(0[1-9]|10)$`)
	reATLAS        = regexp.MustCompile(`^AML\.T\d{4}(\.\d{3})?$`)
)

func checkIDs(id, column string, re *regexp.Regexp, values []string) error {
	for _, v := range values {
		if !re.MatchString(v) {
			return fmt.Errorf("catalog %s: %s: %q is not a valid id", id, column, v)
		}
	}
	return nil
}

// Default returns the embedded catalog. It panics only if the embedded file is
// invalid, which TestDefault prevents from ever being released.
func Default() *domain.Catalog {
	c, err := Parse(detectionsYAML)
	if err != nil {
		panic(err)
	}
	return c
}

// Parse parses catalog YAML.
func Parse(b []byte) (*domain.Catalog, error) {
	var f file
	if err := yaml.UnmarshalStrict(b, &f); err != nil {
		return nil, fmt.Errorf("catalog: %w", err)
	}
	al := loadATLASAliases()
	entries := make([]domain.CatalogEntry, 0, len(f.Detections))
	for _, d := range f.Detections {
		sev, err := domain.ParseSeverity(d.Severity)
		if err != nil {
			return nil, fmt.Errorf("catalog %s: %w", d.ID, err)
		}
		for _, c := range []struct {
			column string
			re     *regexp.Regexp
			values []string
		}{
			{"owasp_llm", reOWASPLLM2025, d.OWASPLLM},
			{"owasp_llm_2026", reOWASPLLM2026, d.OWASPLLM2026},
			{"owasp_agentic", reOWASPAgentic, d.OWASPAgentic},
			{"atlas", reATLAS, d.ATLAS},
		} {
			if err := checkIDs(d.ID, c.column, c.re, c.values); err != nil {
				return nil, err
			}
		}
		dirs := make([]domain.Direction, 0, len(d.Directions))
		for _, x := range d.Directions {
			dirs = append(dirs, domain.Direction(x))
		}
		var dep map[string][]string
		for _, a := range al.Aliases {
			if slices.Contains(d.ATLAS, a.New) {
				if dep == nil {
					dep = map[string][]string{}
				}
				dep[a.New] = append(dep[a.New], a.Old)
			}
		}
		entries = append(entries, domain.CatalogEntry{ATLASDeprecated: dep, ATLASVersion: al.Version,
			ID: domain.DetectionID(d.ID), Title: d.Title, Category: domain.Category(d.Category),
			DefaultSeverity: sev, OCSFClass: d.OCSFClass, OWASPLLM: d.OWASPLLM, OWASPLLM2026: d.OWASPLLM2026,
			OWASPAgentic: d.OWASPAgentic, ATLAS: d.ATLAS, Directions: dirs, HoldsSecret: d.HoldsSecret,
		})
	}
	return domain.NewCatalog(entries)
}

//go:embed ai-packages.yaml
var aiPackagesYAML []byte

// AIPackages returns the AI package watchlist (catalog/ai-packages.yaml)
// as unversioned package refs.
func AIPackages() []domain.PackageRef {
	var f struct {
		PyPI []string `json:"pypi"`
		NPM  []string `json:"npm"`
		Go   []string `json:"go"`
	}
	if err := yaml.Unmarshal(aiPackagesYAML, &f); err != nil {
		panic(err) // embedded file; TestAIPackages guards it
	}
	out := make([]domain.PackageRef, 0, len(f.PyPI)+len(f.NPM)+len(f.Go))
	for _, n := range f.PyPI {
		out = append(out, domain.PackageRef{Ecosystem: "PyPI", Name: n})
	}
	for _, n := range f.NPM {
		out = append(out, domain.PackageRef{Ecosystem: "npm", Name: n})
	}
	for _, n := range f.Go {
		out = append(out, domain.PackageRef{Ecosystem: domain.EcosystemGo, Name: n})
	}
	return out
}
