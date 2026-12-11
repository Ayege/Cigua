// Package sarif renders findings as SARIF 2.1.0 for CI code scanning, and
// reads the SARIF 2.1.0 logs other tools write (Importer, B282).
package sarif

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/ayege/cigua/core/domain"
)

const schema = "https://json.schemastore.org/sarif-2.1.0.json"

// Render produces a SARIF log for findings.
func Render(fs []domain.Finding, cat *domain.Catalog, toolVersion string) ([]byte, error) {
	ruleIdx := map[string]int{}
	var rules []any
	var results []any
	ids := make([]string, 0)
	seen := map[string]bool{}
	for _, f := range fs {
		if !seen[string(f.DetectionID)] {
			seen[string(f.DetectionID)] = true
			ids = append(ids, string(f.DetectionID))
		}
	}
	sort.Strings(ids)
	for _, id := range ids {
		e, _ := cat.Lookup(domain.DetectionID(id))
		title := e.Title
		if title == "" {
			title = id
		}
		tags := []string{"security", "ai"}
		tags = append(tags, e.OWASPLLM...)
		tags = append(tags, e.OWASPLLM2026...)
		tags = append(tags, e.OWASPAgentic...)
		tags = append(tags, e.ATLASIDs()...)
		ruleIdx[id] = len(rules)
		rules = append(rules, map[string]any{
			"id":               id,
			"name":             strings.ReplaceAll(title, " ", ""),
			"shortDescription": map[string]any{"text": title},
			"helpUri":          "https://github.com/ayege/cigua/blob/main/catalog/detections.yaml",
			"properties": map[string]any{
				"tags":              tags,
				"security-severity": securitySeverity(cat.Severity(domain.DetectionID(id))),
			},
		})
	}
	for _, f := range fs {
		loc := map[string]any{"artifactLocation": map[string]any{"uri": f.Resource.Location}}
		if f.Resource.Line > 0 {
			loc["region"] = map[string]any{"startLine": f.Resource.Line}
		}
		msg := f.Message
		if msg == "" {
			msg = f.Title
		}
		results = append(results, map[string]any{
			"ruleId":    string(f.DetectionID),
			"ruleIndex": ruleIdx[string(f.DetectionID)],
			"level":     level(f.Severity),
			"message":   map[string]any{"text": msg},
			"locations": []any{map[string]any{"physicalLocation": loc}},
			"partialFingerprints": map[string]any{
				"cigua/v1": fmt.Sprintf("%s:%s:%d:%s", f.DetectionID, f.Resource.Location, f.Resource.Line, f.Source),
			},
			"properties": map[string]any{"source": f.Source, "severity": f.Severity.String()},
		})
	}
	if results == nil {
		results = []any{}
	}
	if rules == nil {
		rules = []any{}
	}
	log := map[string]any{
		"$schema": schema,
		"version": "2.1.0",
		"runs": []any{map[string]any{
			"tool": map[string]any{"driver": map[string]any{
				"name": "Cigua", "version": toolVersion,
				"informationUri": "https://github.com/ayege/cigua", "rules": rules,
			}},
			"results": results,
		}},
	}
	return json.MarshalIndent(log, "", "  ")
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

// securitySeverity follows GitHub's 0-10 scale used for code-scanning severity.
func securitySeverity(s domain.Severity) string {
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
	return "1.0"
}
