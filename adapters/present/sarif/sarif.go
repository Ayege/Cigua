// Package sarif renders findings as SARIF 2.1.0 for CI code scanning, and
// reads the SARIF 2.1.0 logs other tools write (Importer).
package sarif

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/ayege/cigua/core/domain"
)

const schema = "https://json.schemastore.org/sarif-2.1.0.json"

// The SARIF 2.1.0 objects Cigua uses: Render writes them and Importer reads
// other tools' logs into them. Only what a finding needs is modelled; the
// fields Render does not set are left out of its output.
type (
	logFile struct {
		Schema  string `json:"$schema,omitempty"`
		Version string `json:"version"`
		Runs    []run  `json:"runs"`
	}
	run struct {
		Tool      tool       `json:"tool"`
		Artifacts []artifact `json:"artifacts,omitempty"`
		Results   []result   `json:"results"`
	}
	tool struct {
		Driver     component   `json:"driver"`
		Extensions []component `json:"extensions,omitempty"`
	}
	artifact struct {
		Location artifactLocation `json:"location"`
	}
	component struct {
		Name           string `json:"name"`
		Version        string `json:"version"`
		InformationURI string `json:"informationUri,omitempty"`
		Rules          []rule `json:"rules"`
	}
	rule struct {
		ID                   string     `json:"id"`
		Name                 string     `json:"name,omitempty"`
		ShortDescription     message    `json:"shortDescription,omitzero"`
		FullDescription      message    `json:"fullDescription,omitzero"`
		HelpURI              string     `json:"helpUri,omitempty"`
		DefaultConfiguration ruleConfig `json:"defaultConfiguration,omitzero"`
		Properties           properties `json:"properties,omitzero"`
	}
	ruleConfig struct {
		Level string `json:"level,omitempty"`
	}
	result struct {
		RuleID              *string           `json:"ruleId,omitempty"`
		RuleIndex           *int              `json:"ruleIndex,omitempty"`
		Rule                *ruleReference    `json:"rule,omitempty"`
		Kind                string            `json:"kind,omitempty"`
		Level               string            `json:"level,omitempty"`
		Message             message           `json:"message"`
		Locations           []location        `json:"locations,omitempty"`
		PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
		Suppressions        []suppression     `json:"suppressions,omitempty"`
		BaselineState       string            `json:"baselineState,omitempty"`
		Properties          properties        `json:"properties,omitzero"`
	}
	// ruleReference names a result's rule by id or index, in the driver or
	// in the tool extension its toolComponent names.
	ruleReference struct {
		ID            string `json:"id,omitempty"`
		Index         *int   `json:"index,omitempty"`
		ToolComponent *struct {
			Index *int `json:"index,omitempty"`
		} `json:"toolComponent,omitempty"`
	}
	suppression struct {
		Kind          string `json:"kind,omitempty"`
		Status        string `json:"status,omitempty"`
		Justification string `json:"justification,omitempty"`
	}
	message struct {
		Text string `json:"text"`
	}
	location struct {
		PhysicalLocation physicalLocation `json:"physicalLocation"`
	}
	physicalLocation struct {
		ArtifactLocation artifactLocation `json:"artifactLocation"`
		Region           region           `json:"region,omitzero"`
	}
	region struct {
		StartLine int `json:"startLine"`
	}
	artifactLocation struct {
		URI   string `json:"uri"`
		Index *int   `json:"index,omitempty"`
	}
	// properties is a property bag: tags, Cigua's own severity and source,
	// GitHub's security-severity (a number written as a string) and, on a
	// rule for one severity of a detection, that detection's id (ruleFor).
	properties struct {
		Tags             []string `json:"tags,omitempty"`
		Severity         string   `json:"severity,omitempty"`
		SecuritySeverity any      `json:"security-severity,omitempty"`
		Source           string   `json:"source,omitempty"`
		Detection        string   `json:"detection,omitempty"`
	}
)

// The baselineState values Cigua writes (SARIF 2.1.0, 3.27.24).
const (
	StateNew       = "new"
	StateUnchanged = "unchanged"
)

// Annotation is what a scan knows about a finding that its text does not
// say, by the finding's ID.
type Annotation struct {
	// Fingerprint is domain.Fingerprint; it goes under its own key, because
	// GitHub tracks alerts by cigua/v1 and that value must not change.
	Fingerprint string
	// State is StateNew or StateUnchanged when a baseline or --new-since is
	// in use, and empty when neither is.
	State string
	// Suppression is the reason of an exception that covers the finding. It
	// becomes an accepted suppression of kind external.
	Suppression string
}

// Render produces a SARIF log for findings.
func Render(fs []domain.Finding, cat *domain.Catalog, toolVersion string) ([]byte, error) {
	return RenderWith(fs, cat, toolVersion, nil)
}

// RenderWith is Render with the annotations of the findings that have them.
func RenderWith(fs []domain.Finding, cat *domain.Catalog, toolVersion string, notes map[string]Annotation) ([]byte, error) {
	type ruleOf struct {
		detection domain.DetectionID
		severity  domain.Severity
	}
	byID := map[string]ruleOf{}
	for _, f := range fs {
		id, sev := ruleFor(f, cat)
		byID[id] = ruleOf{f.DetectionID, sev}
	}
	ruleIdx := make(map[string]int, len(byID))
	rules := make([]rule, 0, len(byID))
	for i, id := range slices.Sorted(maps.Keys(byID)) {
		of := byID[id]
		e, _ := cat.Lookup(of.detection)
		title := cmp.Or(e.Title, string(of.detection))
		tags := []string{"security", "ai"}
		tags = append(tags, e.OWASPLLM...)
		tags = append(tags, e.OWASPLLM2026...)
		tags = append(tags, e.OWASPAgentic...)
		tags = append(tags, e.ATLASIDs()...)
		ruleIdx[id] = i
		ru := rule{ID: id, Name: strings.ReplaceAll(title, " ", ""), ShortDescription: message{title},
			HelpURI:    "https://github.com/ayege/cigua/blob/main/catalog/detections.yaml",
			Properties: properties{Tags: tags, SecuritySeverity: securitySeverity(of.severity)}}
		if id != string(of.detection) {
			ru.Properties.Detection = string(of.detection)
		}
		rules = append(rules, ru)
	}
	results := make([]result, 0, len(fs))
	for _, f := range fs {
		id, _ := ruleFor(f, cat)
		idx := ruleIdx[id]
		loc := physicalLocation{ArtifactLocation: artifactLocation{URI: f.Resource.Location}}
		if f.Resource.Line > 0 {
			loc.Region.StartLine = f.Resource.Line
		}
		r := result{RuleID: &id, RuleIndex: &idx, Level: level(f.Severity), Message: message{cmp.Or(f.Message, f.Title)},
			Locations: []location{{PhysicalLocation: loc}},
			PartialFingerprints: map[string]string{
				"cigua/v1": fmt.Sprintf("%s:%s:%d:%s", f.DetectionID, f.Resource.Location, f.Resource.Line, f.Source),
			},
			Properties: properties{Source: f.Source, Severity: f.Severity.String(), SecuritySeverity: resultSecuritySeverity(f.Severity, cat.Severity(f.DetectionID))}}
		if n, ok := notes[f.ID]; ok {
			r.BaselineState = n.State
			if n.Fingerprint != "" {
				r.PartialFingerprints["cigua/fingerprint/v1"] = n.Fingerprint
			}
			if n.Suppression != "" {
				r.Suppressions = []suppression{{Kind: "external", Status: "accepted", Justification: n.Suppression}}
			}
		}
		results = append(results, r)
	}
	return json.MarshalIndent(logFile{Schema: schema, Version: "2.1.0", Runs: []run{{
		Tool: tool{Driver: component{Name: "Cigua", Version: toolVersion,
			InformationURI: "https://github.com/ayege/cigua", Rules: rules}},
		Results: results,
	}}}, "", "  ")
}

// ruleFor is the rule a finding is under, and the severity that rule stands
// for. GitHub ranks an alert by its rule's security-severity, so a finding
// whose severity is not the catalog's (an imported finding keeps its own, a
// scanner may raise or lower one) is under a rule of its own, the detection id
// with the severity. The rule of the catalog severity keeps the detection id,
// so those alerts keep their identity.
func ruleFor(f domain.Finding, cat *domain.Catalog) (string, domain.Severity) {
	id, def := string(f.DetectionID), cat.Severity(f.DetectionID)
	if f.Severity == domain.SeverityUnknown || f.Severity == def {
		return id, def
	}
	return id + "." + f.Severity.String(), f.Severity
}

func level(s domain.Severity) string {
	switch {
	case s >= domain.SeverityHigh:
		return "error"
	case s == domain.SeverityMedium:
		return "warning"
	}
	return "note"
}

// resultSecuritySeverity is the security-severity of a result: its own
// finding's, for SARIF readers that take a result's value before its rule's,
// as Importer does (GitHub documents the property on rules only, which is why
// ruleFor splits them). An info finding has no value on the scale; where the
// detection's catalog severity has one it gets 0.0, so a reader that goes by
// the detection does not take it at that severity.
func resultSecuritySeverity(s, catalogSeverity domain.Severity) any {
	if v := securitySeverity(s); v != nil {
		return v
	}
	if s == domain.SeverityInfo && securitySeverity(catalogSeverity) != nil {
		return "0.0"
	}
	return nil
}

// securitySeverity follows GitHub's 0-10 scale for code-scanning severity
// (over 9.0 critical, 7.0 to 8.9 high, 4.0 to 6.9 medium, 3.9 or less low).
// The scale has no info, so an info rule gets none (nil, left out of the
// property bag) and GitHub shows its results by level, as notes.
func securitySeverity(s domain.Severity) any {
	switch s {
	case domain.SeverityCritical:
		return "9.5"
	case domain.SeverityHigh:
		return "8.0"
	case domain.SeverityMedium:
		return "5.5"
	case domain.SeverityLow:
		return "3.0"
	}
	return nil
}
