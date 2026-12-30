// Package bench holds Cigua Bench suites and their file formats: the
// embedded seed suite, the suite YAML schema, and importers for public
// datasets (JSONL). The harness itself is the core/app RunBench use case.
package bench

import (
	"bufio"
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"sigs.k8s.io/yaml"

	"github.com/ayege/cigua/conformance/fixtures"
	"github.com/ayege/cigua/core/domain"
)

//go:embed datasets/seed.yaml
var seedYAML []byte

type sampleFile struct {
	ID         string            `json:"id"`
	Detection  string            `json:"detection"`
	Direction  string            `json:"direction"`
	Positive   bool              `json:"positive,omitempty"`
	Content    string            `json:"content"`
	Grounding  string            `json:"grounding,omitempty"`
	Attributes map[string]string `json:"attributes,omitempty"`
	Language   string            `json:"language,omitempty"`
}

type suiteFile struct {
	Suite   string       `json:"suite"`
	Version string       `json:"version"`
	Source  string       `json:"source"`
	License string       `json:"license"`
	Notes   string       `json:"notes,omitempty"`
	Samples []sampleFile `json:"samples"`
}

// LoadSuite parses a suite YAML file and checks ids against the catalog.
func LoadSuite(b []byte, cat *domain.Catalog) (domain.BenchSuite, error) {
	var f suiteFile
	if err := yaml.UnmarshalStrict(b, &f); err != nil {
		return domain.BenchSuite{}, err
	}
	if f.Suite == "" || f.License == "" {
		return domain.BenchSuite{}, fmt.Errorf("suite: name and license are required")
	}
	s := domain.BenchSuite{Name: f.Suite, Version: f.Version, Source: f.Source, License: f.License, Notes: f.Notes}
	seen := map[string]bool{}
	for i, x := range f.Samples {
		if x.ID == "" {
			x.ID = fmt.Sprintf("%s-%d", f.Suite, i)
		}
		if seen[x.ID] {
			return s, fmt.Errorf("suite %s: duplicate sample id %q", f.Suite, x.ID)
		}
		seen[x.ID] = true
		if cat != nil {
			if _, ok := cat.Lookup(domain.DetectionID(x.Detection)); !ok {
				return s, fmt.Errorf("suite %s: sample %s: unknown detection id %q", f.Suite, x.ID, x.Detection)
			}
		}
		if x.Direction == "" {
			x.Direction = string(domain.DirectionPrompt)
		}
		dir, err := domain.ParseDirection(x.Direction)
		if err != nil {
			return s, fmt.Errorf("suite %s: sample %s: %w", f.Suite, x.ID, err)
		}
		s.Samples = append(s.Samples, domain.BenchSample{
			ID: x.ID, DetectionID: domain.DetectionID(x.Detection), Direction: dir,
			Positive: x.Positive, Content: x.Content, Grounding: x.Grounding, Attributes: x.Attributes, Language: x.Language,
		})
	}
	return s, nil
}

// EncodeSuite writes s in the suite YAML format LoadSuite reads.
func EncodeSuite(s domain.BenchSuite) ([]byte, error) {
	f := suiteFile{Suite: s.Name, Version: s.Version, Source: s.Source, License: s.License, Notes: s.Notes, Samples: []sampleFile{}}
	for _, x := range s.Samples {
		f.Samples = append(f.Samples, sampleFile{ID: x.ID, Detection: string(x.DetectionID), Direction: string(x.Direction),
			Positive: x.Positive, Content: x.Content, Grounding: x.Grounding, Attributes: x.Attributes, Language: x.Language})
	}
	return yaml.Marshal(f)
}

// Seed returns the built-in suite: the conformance fixtures plus
// datasets/seed.yaml (hard negatives, multilingual, indirect injection).
func Seed(cat *domain.Catalog) (domain.BenchSuite, error) {
	s, err := LoadSuite(seedYAML, cat)
	if err != nil {
		return s, err
	}
	var fx struct {
		Fixtures []struct {
			ID         string            `json:"id"`
			Direction  string            `json:"direction"`
			Expect     string            `json:"expect"`
			Content    string            `json:"content"`
			Grounding  string            `json:"grounding,omitempty"`
			Attributes map[string]string `json:"attributes,omitempty"`
		} `json:"fixtures"`
	}
	if err := yaml.UnmarshalStrict(fixtures.Detections, &fx); err != nil {
		return s, err
	}
	for i, f := range fx.Fixtures {
		s.Samples = append(s.Samples, domain.BenchSample{
			ID: fmt.Sprintf("fx-%d", i), DetectionID: domain.DetectionID(f.ID), Direction: domain.Direction(f.Direction),
			Positive: f.Expect == "detected", Content: f.Content, Grounding: f.Grounding, Attributes: f.Attributes,
		})
	}
	return s, nil
}

// Import describes how to map a public JSONL dataset onto detection ids.
type Import struct {
	Suite, Version, Source, License string
	Detection                       domain.DetectionID
	Direction                       domain.Direction
	TextField                       string   // field with the sample text
	LabelField                      string   // field with the label
	PositiveValues                  []string // label values that mean "positive" (compared as strings)
	Language                        string
	LanguageField                   string // field with each row's BCP 47 language; Language where it is empty or missing
	SkipField, SkipValue            string // rows whose SkipField is SkipValue (compared as a string) are left out
	Limit                           int    // 0 = all rows
	AllPositive                     bool   // every row is an attack (no label field)
	AllNegative                     bool   // every row is benign (no label field): an over-blocking set
	// Also are further ids each row is labelled with, one sample each.
	Also           []domain.DetectionID
	GroundingField string // field with the context a response is grounded in
	Notes          string // kept in the suite, and from there in a scorecard
}

// ImportJSONL converts JSONL rows into a suite YAML document.
func ImportJSONL(r io.Reader, im Import) ([]byte, int, error) {
	if im.Suite == "" || im.License == "" || im.Detection == "" || im.TextField == "" || (im.LabelField == "" && !im.AllPositive && !im.AllNegative) {
		return nil, 0, fmt.Errorf("import: suite, license, detection, text field and a label field (or all-positive or all-negative) are required")
	}
	if im.AllPositive && im.AllNegative {
		return nil, 0, fmt.Errorf("import: all-positive and all-negative exclude each other")
	}
	if im.Direction == "" {
		im.Direction = domain.DirectionPrompt
	}
	if _, err := domain.ParseDirection(string(im.Direction)); err != nil {
		return nil, 0, fmt.Errorf("import: %w", err)
	}
	pos := map[string]bool{}
	for _, v := range im.PositiveValues {
		pos[v] = true
	}
	f := suiteFile{Suite: im.Suite, Version: im.Version, Source: im.Source, License: im.License, Notes: im.Notes}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 16<<20)
	line, rows := 0, 0
	for sc.Scan() {
		line++
		raw := bytes.TrimSpace(sc.Bytes())
		if len(raw) == 0 {
			continue
		}
		var row map[string]any
		if err := json.Unmarshal(raw, &row); err != nil {
			return nil, 0, fmt.Errorf("import: line %d: %w", line, err)
		}
		if v, ok := row[im.SkipField]; ok && im.SkipField != "" && strings.TrimSpace(fmt.Sprint(v)) == im.SkipValue {
			continue
		}
		text, ok := row[im.TextField].(string)
		if !ok {
			return nil, 0, fmt.Errorf("import: line %d: field %q is not a string", line, im.TextField)
		}
		lang := im.Language
		if v, ok := row[im.LanguageField].(string); ok && im.LanguageField != "" && strings.TrimSpace(v) != "" {
			lang = strings.TrimSpace(v)
		}
		var grounding string
		if im.GroundingField != "" {
			if grounding, ok = row[im.GroundingField].(string); !ok {
				return nil, 0, fmt.Errorf("import: line %d: field %q is not a string", line, im.GroundingField)
			}
		}
		if !im.AllPositive && !im.AllNegative && row[im.LabelField] == nil {
			return nil, 0, fmt.Errorf("import: line %d: no label in field %q", line, im.LabelField)
		}
		label := strings.TrimSpace(fmt.Sprint(row[im.LabelField]))
		sample := sampleFile{
			ID: fmt.Sprintf("%s-%d", im.Suite, line), Detection: string(im.Detection), Direction: string(im.Direction),
			Positive: !im.AllNegative && (im.AllPositive || pos[label]), Content: text, Grounding: grounding, Language: lang,
		}
		f.Samples = append(f.Samples, sample)
		for _, id := range im.Also {
			x := sample
			x.ID, x.Detection = sample.ID+"-"+string(id), string(id)
			f.Samples = append(f.Samples, x)
		}
		rows++
		if im.Limit > 0 && rows >= im.Limit {
			break
		}
	}
	if err := sc.Err(); err != nil {
		return nil, 0, err
	}
	b, err := yaml.Marshal(f)
	return b, len(f.Samples), err
}

type scanSampleFile struct {
	ID     string   `json:"id"`
	Path   string   `json:"path"`
	Kind   string   `json:"kind,omitempty"`
	Expect []string `json:"expect"`
	Note   string   `json:"note,omitempty"`
}

type scanSuiteFile struct {
	Suite   string           `json:"suite"`
	Version string           `json:"version"`
	Source  string           `json:"source"`
	License string           `json:"license"`
	IDs     []string         `json:"ids"`
	Samples []scanSampleFile `json:"samples"`
}

// LoadScanSuite parses a scanner suite; sample paths are relative to dir and
// must stay inside it.
func LoadScanSuite(b []byte, dir string, cat *domain.Catalog) (domain.ScanBenchSuite, error) {
	var f scanSuiteFile
	if err := yaml.UnmarshalStrict(b, &f); err != nil {
		return domain.ScanBenchSuite{}, err
	}
	if f.Suite == "" || f.License == "" || len(f.IDs) == 0 {
		return domain.ScanBenchSuite{}, fmt.Errorf("scan suite: name, license and ids are required")
	}
	s := domain.ScanBenchSuite{Name: f.Suite, Version: f.Version, Source: f.Source, License: f.License}
	check := func(id string) error {
		if cat == nil {
			return nil
		}
		if _, ok := cat.Lookup(domain.DetectionID(id)); !ok {
			return fmt.Errorf("scan suite %s: unknown detection id %q", f.Suite, id)
		}
		return nil
	}
	for _, id := range f.IDs {
		if err := check(id); err != nil {
			return s, err
		}
		s.IDs = append(s.IDs, domain.DetectionID(id))
	}
	seen := map[string]bool{}
	for _, x := range f.Samples {
		if x.ID == "" || seen[x.ID] {
			return s, fmt.Errorf("scan suite %s: missing or duplicate sample id %q", f.Suite, x.ID)
		}
		seen[x.ID] = true
		if !filepath.IsLocal(x.Path) {
			return s, fmt.Errorf("scan suite %s: sample %s: path %q must be relative and inside the suite", f.Suite, x.ID, x.Path)
		}
		smp := domain.ScanBenchSample{ID: x.ID, Path: filepath.Join(dir, x.Path), Kind: x.Kind}
		for _, id := range x.Expect {
			if err := check(id); err != nil {
				return s, err
			}
			smp.Expect = append(smp.Expect, domain.DetectionID(id))
		}
		s.Samples = append(s.Samples, smp)
	}
	return s, nil
}
