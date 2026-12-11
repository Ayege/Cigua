package sarif

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// Limits on one log, which is untrusted input (T248). GitHub code scanning
// takes at most 20 runs of 25,000 results each; a log over either limit is
// refused rather than read in part. Variables so tests can lower them.
var (
	maxLogBytes int64 = 128 << 20
	maxResults        = 100_000
)

// Importer reads SARIF 2.1.0 logs other tools wrote (ports.FindingImporter,
// B282): code scanners, secret scanners, dependency scanners and Cigua
// itself. It reads only what a finding needs and leaves the mapping to the
// catalog to app.ImportFindings.
type Importer struct{}

// Format implements ports.FindingImporter.
func (Importer) Format() string { return "sarif" }

// Import implements ports.FindingImporter. A result that reports no problem
// is left out: kind pass, notApplicable or informational, every suppression
// accepted (a suppression without a status is accepted), or baselineState
// absent (fixed since the baseline).
func (Importer) Import(_ context.Context, r io.Reader) ([]ports.ImportedFinding, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxLogBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > maxLogBytes {
		return nil, fmt.Errorf("sarif: the log is larger than %d bytes", maxLogBytes)
	}
	var doc logFile
	if err := strictUnmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("sarif: %w", err)
	}
	if doc.Version != "2.1.0" {
		return nil, fmt.Errorf("sarif: version %q, want 2.1.0", doc.Version)
	}
	n := 0
	for _, run := range doc.Runs {
		n += len(run.Results)
	}
	if n > maxResults {
		return nil, fmt.Errorf("sarif: %d results, more than %d", n, maxResults)
	}
	out := make([]ports.ImportedFinding, 0, n)
	for _, run := range doc.Runs {
		for _, res := range run.Results {
			if res.reportsNoProblem() {
				continue
			}
			out = append(out, run.finding(res))
		}
	}
	return out, nil
}

// strictUnmarshal decodes one JSON document and refuses data after it.
func strictUnmarshal(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("data after the log")
	}
	return nil
}

// The parts of a SARIF 2.1.0 log a finding needs.
type (
	logFile struct {
		Version string `json:"version"`
		Runs    []run  `json:"runs"`
	}
	run struct {
		Tool struct {
			Driver     component   `json:"driver"`
			Extensions []component `json:"extensions"`
		} `json:"tool"`
		Artifacts []struct {
			Location artifactLocation `json:"location"`
		} `json:"artifacts"`
		Results []result `json:"results"`
	}
	component struct {
		Name  string `json:"name"`
		Rules []rule `json:"rules"`
	}
	rule struct {
		ID                   string  `json:"id"`
		Name                 string  `json:"name"`
		ShortDescription     message `json:"shortDescription"`
		FullDescription      message `json:"fullDescription"`
		DefaultConfiguration struct {
			Level string `json:"level"`
		} `json:"defaultConfiguration"`
		Properties properties `json:"properties"`
	}
	result struct {
		RuleID    *string `json:"ruleId"`
		RuleIndex *int    `json:"ruleIndex"`
		Rule      *struct {
			ID            string `json:"id"`
			Index         *int   `json:"index"`
			ToolComponent *struct {
				Index *int `json:"index"`
			} `json:"toolComponent"`
		} `json:"rule"`
		Kind          string        `json:"kind"`
		Level         string        `json:"level"`
		Message       message       `json:"message"`
		Locations     []location    `json:"locations"`
		Suppressions  []suppression `json:"suppressions"`
		BaselineState string        `json:"baselineState"`
		Properties    properties    `json:"properties"`
	}
	suppression struct {
		Status string `json:"status"`
	}
	message struct {
		Text string `json:"text"`
	}
	location struct {
		PhysicalLocation struct {
			ArtifactLocation artifactLocation `json:"artifactLocation"`
			Region           struct {
				StartLine int `json:"startLine"`
			} `json:"region"`
		} `json:"physicalLocation"`
	}
	artifactLocation struct {
		URI   string `json:"uri"`
		Index *int   `json:"index"`
	}
	// properties is a property bag: tags, Cigua's own severity, and
	// GitHub's security-severity (a number written as a string).
	properties struct {
		Tags             []string `json:"tags"`
		Severity         string   `json:"severity"`
		SecuritySeverity any      `json:"security-severity"`
	}
)

func (r result) reportsNoProblem() bool {
	switch r.Kind {
	case "pass", "notApplicable", "informational":
		return true
	}
	if r.BaselineState == "absent" {
		return true
	}
	return len(r.Suppressions) > 0 && !slices.ContainsFunc(r.Suppressions, func(s suppression) bool {
		return s.Status != "" && s.Status != "accepted"
	})
}

// ruleID is the rule id the result names itself, if any.
func (r result) ruleID() string {
	switch {
	case r.RuleID != nil:
		return *r.RuleID
	case r.Rule != nil:
		return r.Rule.ID
	}
	return ""
}

// finding reads one result of the run.
func (rn run) finding(res result) ports.ImportedFinding {
	ru := rn.rule(res)
	f := domain.Finding{Title: cmp.Or(ru.ShortDescription.Text, ru.FullDescription.Text, ru.Name), Message: res.Message.Text,
		Severity: severity(res, ru)}
	if len(res.Locations) > 0 {
		pl := res.Locations[0].PhysicalLocation
		f.Resource = domain.Resource{Kind: "file", Location: rn.uri(pl.ArtifactLocation), Line: max(pl.Region.StartLine, 0)}
		if f.Resource.Location == "" {
			f.Resource.Kind = ""
		}
	}
	return ports.ImportedFinding{Finding: f, Tool: rn.Tool.Driver.Name, RuleID: cmp.Or(res.ruleID(), ru.ID),
		Tags: append(slices.Clone(ru.Properties.Tags), res.Properties.Tags...)}
}

// rule is the rule a result refers to: by index (in the driver, or in the
// extension its toolComponent names), else by id among the driver's rules.
func (rn run) rule(res result) rule {
	rules, idx := rn.Tool.Driver.Rules, res.RuleIndex
	if res.Rule != nil {
		if res.Rule.Index != nil {
			idx = res.Rule.Index
		}
		if tc := res.Rule.ToolComponent; tc != nil && tc.Index != nil {
			rules = nil
			if i := *tc.Index; i >= 0 && i < len(rn.Tool.Extensions) {
				rules = rn.Tool.Extensions[i].Rules
			}
		}
	}
	if idx != nil && *idx >= 0 && *idx < len(rules) {
		return rules[*idx]
	}
	if id := res.ruleID(); id != "" {
		for _, ru := range rules {
			if ru.ID == id {
				return ru
			}
		}
	}
	return rule{}
}

// uri is the location's URI, or that of the run artifact it points to.
func (rn run) uri(a artifactLocation) string {
	if a.URI == "" && a.Index != nil && *a.Index >= 0 && *a.Index < len(rn.Artifacts) {
		return rn.Artifacts[*a.Index].Location.URI
	}
	return a.URI
}

// severity is Cigua's own severity property, else GitHub's
// security-severity (critical from 9.0, high from 7.0, medium from 4.0,
// low above 0), else the level: error high, warning (the default) medium,
// note low, none info.
func severity(res result, ru rule) domain.Severity {
	for _, p := range []properties{res.Properties, ru.Properties} {
		if s, err := domain.ParseSeverity(p.Severity); err == nil && s != domain.SeverityUnknown {
			return s
		}
	}
	for _, p := range []properties{res.Properties, ru.Properties} {
		if v, ok := score(p.SecuritySeverity); ok {
			switch {
			case v >= 9:
				return domain.SeverityCritical
			case v >= 7:
				return domain.SeverityHigh
			case v >= 4:
				return domain.SeverityMedium
			case v > 0:
				return domain.SeverityLow
			}
			return domain.SeverityInfo
		}
	}
	switch cmp.Or(res.Level, ru.DefaultConfiguration.Level, "warning") {
	case "error":
		return domain.SeverityHigh
	case "note":
		return domain.SeverityLow
	case "none":
		return domain.SeverityInfo
	}
	return domain.SeverityMedium
}

// score reads a security-severity, a string or a number from 0 to 10.
func score(v any) (float64, bool) {
	var f float64
	switch x := v.(type) {
	case string:
		var err error
		if f, err = strconv.ParseFloat(x, 64); err != nil {
			return 0, false
		}
	case float64:
		f = x
	default:
		return 0, false
	}
	return f, f >= 0 && f <= 10
}
