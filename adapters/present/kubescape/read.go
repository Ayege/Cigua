// Package kubescape reads the JSON report Kubescape writes (kubescape scan
// --format json) into findings, one per control that failed on a
// Kubernetes object (ports.FindingImporter, B273, ADR-0073). The user runs
// Kubescape; Cigua neither runs nor bundles it, and imports none of its
// packages.
package kubescape

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// Limits on one report, which is untrusted input (T257): the size of a
// SARIF log cigua import sarif takes, and its number of results. A report
// over either is refused rather than read in part. Variables so tests can
// lower them.
var (
	maxReportBytes int64 = 128 << 20
	maxFindings          = 100_000
)

// maxPaths bounds the paths and fixes one finding's message names.
const maxPaths = 5

// statusFailed is the status of a control that failed on an object. A
// control excepted in Kubescape reports passed (sub-status w/exceptions).
const statusFailed = "failed"

// remediation is the same for every control: the fix Kubescape proposes,
// when it proposes one, is in the message.
const remediation = "Change what the message names (the fix is Kubescape's, where it gives one), or record an exception in Kubescape, and scan again."

// Importer reads Kubescape JSON reports.
type Importer struct{}

// Format implements ports.FindingImporter.
func (Importer) Format() string { return "kubescape" }

// Import implements ports.FindingImporter. Only controls whose status is
// failed are findings; passed, skipped and excepted ones are left out. Of
// what the report holds only control ids, names, severities, statuses and
// the paths of the object a control names are read: no value from the
// objects (evidence, resources) reaches a finding.
func (Importer) Import(_ context.Context, r io.Reader) ([]ports.ImportedFinding, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxReportBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > maxReportBytes {
		return nil, fmt.Errorf("kubescape: the report is larger than %d bytes", maxReportBytes)
	}
	var doc report
	if err := json.Unmarshal(b, &doc); err != nil { // refuses data after the report too
		return nil, fmt.Errorf("kubescape: %w", err)
	}
	if doc.SummaryDetails == nil {
		return nil, errors.New("kubescape: not a Kubescape JSON report (no summaryDetails)")
	}
	var out []ports.ImportedFinding
	for _, res := range doc.Results {
		for _, c := range res.Controls {
			if c.Status.Status != statusFailed {
				continue
			}
			if len(out) == maxFindings {
				return nil, fmt.Errorf("kubescape: more than %d failed controls", maxFindings)
			}
			out = append(out, doc.finding(res.ResourceID, c))
		}
	}
	return out, nil
}

// report is the part of a Kubescape JSON report a finding needs.
type report struct {
	SummaryDetails *struct {
		Controls map[string]struct {
			ScoreFactor float64 `json:"scoreFactor"`
		} `json:"controls"`
	} `json:"summaryDetails"`
	Results []struct {
		ResourceID string    `json:"resourceID"`
		Controls   []control `json:"controls"`
	} `json:"results"`
}

type control struct {
	ControlID string `json:"controlID"`
	Name      string `json:"name"`
	Status    struct {
		Status string `json:"status"`
	} `json:"status"`
	Severity string `json:"severity"`
	Rules    []struct {
		Paths []struct {
			FailedPath string `json:"failedPath"`
			ReviewPath string `json:"reviewPath"`
			DeletePath string `json:"deletePath"`
			FixPath    struct {
				Path  string `json:"path"`
				Value string `json:"value"`
			} `json:"fixPath"`
		} `json:"paths"`
	} `json:"rules"`
}

func (d report) finding(resourceID string, c control) ports.ImportedFinding {
	res := resource(resourceID)
	return ports.ImportedFinding{
		Finding: domain.Finding{
			Title: strings.TrimSpace(c.ControlID + " " + c.Name), Category: domain.CategoryPosture,
			Severity: d.severity(c), Resource: res, Message: c.message(resourceID), Remediation: remediation,
		},
		RuleID: c.ControlID,
	}
}

// severity is the control's severity in the report, or, from a report
// written before Kubescape added it, the one its score factor gives
// (apis.ControlSeverityToString).
func (d report) severity(c control) domain.Severity {
	if s, err := domain.ParseSeverity(c.Severity); err == nil && s != domain.SeverityUnknown {
		return s
	}
	switch f := d.SummaryDetails.Controls[c.ControlID].ScoreFactor; {
	case f >= 9:
		return domain.SeverityCritical
	case f >= 7:
		return domain.SeverityHigh
	case f >= 4:
		return domain.SeverityMedium
	case f >= 1:
		return domain.SeverityLow
	}
	return domain.SeverityUnknown
}

// message names the control, the object and the paths Kubescape gives:
// those that failed, need review or should be deleted, and the fixes it
// proposes (a path and the value to set; Kubescape's value, not the
// object's).
func (c control) message(resourceID string) string {
	var paths, fixes []string
	add := func(list *[]string, s string) {
		if s != "" && len(*list) < maxPaths && !slices.Contains(*list, s) {
			*list = append(*list, s)
		}
	}
	for _, r := range c.Rules {
		for _, p := range r.Paths {
			add(&paths, p.FailedPath)
			add(&paths, p.ReviewPath)
			add(&paths, p.DeletePath)
			if p.FixPath.Path != "" {
				add(&fixes, p.FixPath.Path+"="+p.FixPath.Value)
			}
		}
	}
	m := fmt.Sprintf("Kubescape control %s failed on %s", c.ControlID, resourceID)
	if len(paths) > 0 {
		m += " at " + strings.Join(paths, ", ")
	}
	if len(fixes) > 0 {
		m += "; fix: " + strings.Join(fixes, ", ")
	}
	return m
}

// resource reads a Kubescape resource id, <group>/<version>/<namespace>/
// <kind>/<name> (no group for the core API, no namespace for a
// cluster-scoped object; a scan of files puts more in front), into the
// location Cigua's inventory gives the object: namespace/kind/name, the
// kind in lower case, or kind/name for a cluster-scoped object. An id of
// another shape is kept as the location.
func resource(id string) domain.Resource {
	parts := strings.Split(id, "/")
	n := len(parts)
	if n < 3 || parts[n-2] == "" || parts[n-1] == "" {
		return domain.Resource{Location: id}
	}
	ns, kind, name := parts[n-3], parts[n-2], parts[n-1]
	loc := strings.ToLower(kind) + "/" + name
	if ns != "" {
		loc = ns + "/" + loc
	}
	return domain.Resource{Kind: kind, Name: name, Location: loc}
}
