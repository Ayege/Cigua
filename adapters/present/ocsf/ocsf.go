// Package ocsf renders domain findings as OCSF 1.8 events wrapped in
// CloudEvents 1.0. It is the only place that knows the OCSF schema (ADR-0002).
package ocsf

import (
	"encoding/json"
	"time"

	"github.com/ayege/cigua/core/domain"
)

// Version is the pinned OCSF schema version (contracts/VERSIONS).
const Version = "1.8.0"

// Attribute names that several objects of an event share.
const (
	keyVersion  = "version"
	keyProduct  = "product"
	keySeverity = "severity"
)

// Product identifies Cigua in OCSF metadata.
type Product struct {
	Name, Vendor, Version string
}

// DefaultProduct is used when the caller does not set one.
var DefaultProduct = Product{Name: "Cigua", Vendor: "Cigua", Version: "0.0.0-dev"}

// Class uids used by Cigua.
const (
	ClassVulnerabilityFinding = 2002
	ClassComplianceFinding    = 2003
	ClassDetectionFinding     = 2004
)

var classNames = map[int]string{
	ClassVulnerabilityFinding: "Vulnerability Finding",
	ClassComplianceFinding:    "Compliance Finding",
	ClassDetectionFinding:     "Detection Finding",
}

// ClassName is the OCSF class_name of a class uid Cigua uses, or "".
func ClassName(class int) string { return classNames[class] }

// SeverityID maps domain severities to OCSF severity_id.
func SeverityID(s domain.Severity) int {
	switch s {
	case domain.SeverityInfo:
		return 1
	case domain.SeverityLow:
		return 2
	case domain.SeverityMedium:
		return 3
	case domain.SeverityHigh:
		return 4
	case domain.SeverityCritical:
		return 5
	}
	return 0
}

var severityCaption = map[int]string{0: "Unknown", 1: "Informational", 2: "Low", 3: "Medium", 4: "High", 5: "Critical"}

// actionIDs maps domain actions to OCSF action_id / disposition_id, each with
// the name OCSF 1.8 gives the id.
func actionIDs(a domain.Action) (actionID int, action string, dispositionID int, disposition string) {
	switch a {
	case domain.ActionAllow:
		return 1, "Allowed", 1, "Allowed"
	case domain.ActionFlag:
		return 1, "Allowed", 17, "Logged"
	case domain.ActionRedact:
		return 4, "Modified", 11, "Corrected"
	case domain.ActionRequireApproval:
		return 2, "Denied", 15, "Detected"
	default:
		return 2, "Denied", 2, "Blocked"
	}
}

// productObject is the OCSF product object, the same in every event.
func productObject(p Product) map[string]any {
	return map[string]any{"name": p.Name, "vendor_name": p.Vendor, keyVersion: p.Version}
}

// Event renders one finding as an OCSF event object.
func Event(f domain.Finding, cat *domain.Catalog, p Product) map[string]any {
	class := ClassDetectionFinding
	e, known := cat.Lookup(f.DetectionID)
	if known && e.OCSFClass != 0 {
		class = e.OCSFClass
	}
	sev := SeverityID(f.Severity)
	aid, aname, did, dname := actionIDs(f.Action)
	ts := f.Time
	if ts.IsZero() {
		ts = time.Now()
	}
	info := map[string]any{
		"uid":   f.ID,
		"title": f.Title,
		"desc":  f.Message,
		"types": []string{string(f.Category)},
		"analytic": map[string]any{
			"uid": string(f.DetectionID), "name": f.Title, "type_id": 1, "type": "Rule",
		},
		keyProduct: productObject(p),
	}
	metadata := map[string]any{
		keyVersion: Version,
		"uid":      f.ID,
		keyProduct: productObject(p),
	}
	ev := map[string]any{
		"class_uid":     class,
		"class_name":    classNames[class],
		"category_uid":  2,
		"category_name": "Findings",
		"activity_id":   1,
		"activity_name": "Create",
		"type_uid":      class*100 + 1,
		"severity_id":   sev,
		keySeverity:     severityCaption[sev],
		"status_id":     1,
		"status":        "New",
		"time":          ts.UnixMilli(),
		"message":       f.Message,
		"metadata":      metadata,
		"finding_info":  info,
		"resources": []any{map[string]any{
			"name": f.Resource.Name, "type": f.Resource.Kind, "uid": f.Resource.Location,
		}},
	}
	if class == ClassDetectionFinding {
		// The profile that action and disposition belong to.
		metadata["profiles"] = []string{"security_control"}
		ev["action_id"], ev["action"] = aid, aname
		ev["disposition_id"], ev["disposition"] = did, dname
		ev["confidence_score"] = int(f.Score * 100)
	}
	if class == ClassVulnerabilityFinding {
		ev["vulnerabilities"] = []any{map[string]any{
			"title": f.Title, "desc": f.Message, keySeverity: severityCaption[sev],
			"remediation":       map[string]any{"desc": f.Remediation},
			"affected_packages": []any{},
		}}
	}
	if class == ClassComplianceFinding {
		ev["compliance"] = map[string]any{
			"control": string(f.DetectionID), "status_id": 3, "status": "Fail",
			"standards": []string{"Cigua AI posture"},
		}
		if f.Remediation != "" {
			ev["remediation"] = map[string]any{"desc": f.Remediation}
		}
	}
	if f.Evidence != "" && class != ClassVulnerabilityFinding {
		ev["evidences"] = []any{map[string]any{"data": map[string]any{"excerpt": f.Evidence}}}
	}
	unmapped := map[string]any{"cigua_source": f.Source, "cigua_action": f.Action.String()}
	if known {
		if len(e.OWASPLLM) > 0 {
			unmapped["owasp_llm"] = e.OWASPLLM
		}
		if len(e.OWASPAgentic) > 0 {
			unmapped["owasp_agentic"] = e.OWASPAgentic
		}
		if len(e.ATLAS) > 0 {
			unmapped["mitre_atlas"] = e.ATLASIDs()
			unmapped["mitre_atlas_version"] = e.ATLASVersion
		}
	}
	for k, v := range f.Attributes {
		if v != "" {
			unmapped[k] = v
		}
	}
	if f.Resource.Line > 0 {
		unmapped["line"] = f.Resource.Line
	}
	if f.Resource.Digest != "" {
		unmapped["digest"] = f.Resource.Digest
	}
	// ADR-0020: Cigua's own attributes live under unmapped.cigua until
	// the OCSF upstream proposal is accepted. The flat keys above stay for
	// one minor release (deprecated) so existing consumers keep working.
	th := map[string]any{"source": f.Source, "action": f.Action.String(), "detection_id": string(f.DetectionID)}
	if known && len(e.OWASPLLM2026) > 0 {
		// New keys go only under unmapped.cigua, not in the deprecated flat set.
		th["owasp_llm_2026"] = e.OWASPLLM2026
	}
	for k, v := range unmapped {
		switch k {
		case "cigua_source", "cigua_action":
		default:
			th[k] = v
		}
	}
	// OCSF 1.8 gives Vulnerability Finding no evidences.
	if f.Evidence != "" && class == ClassVulnerabilityFinding {
		th["evidence"] = f.Evidence
	}
	unmapped["cigua"] = th
	ev["unmapped"] = unmapped
	return ev
}

// CloudEvent event types (docs/architecture.md, docs/c4-model.md#events).
const (
	TypeFinding = "dev.cigua.finding.v1"
	// TypeDecision carries a domain.DecisionEvent (ADR-0029) from the guard
	// to the worker's store. It is internal to Cigua, not an interchange
	// format (ADR-0020): findings stay OCSF.
	TypeDecision      = "dev.cigua.decision.v1"
	TypeScanRequested = "dev.cigua.scan.requested.v1"
	TypeAlertFired    = "dev.cigua.alert.fired.v1" // a domain.Alert (ADR-0030)
)

// Reserved event types: the names are kept so no other meaning takes them,
// but nothing emits them yet, so a consumer that subscribes gets nothing.
// Emitting one is a contract change: update docs/architecture.md and
// docs/c4-model.md in the same change.
const (
	TypeVerdict           = "dev.cigua.verdict.v1"
	TypeAssetDiscovered   = "dev.cigua.asset.discovered.v1"
	TypeCampaignCompleted = "dev.cigua.campaign.completed.v1"
	TypeTrustChanged      = "dev.cigua.trust.changed.v1"
)

// CloudEvent wraps data in a CloudEvents 1.0 structured-mode envelope.
func CloudEvent(id, source, typ string, t time.Time, data any) map[string]any {
	return map[string]any{
		"specversion":     "1.0",
		"id":              id,
		"source":          source,
		"type":            typ,
		"time":            t.UTC().Format(time.RFC3339Nano),
		"datacontenttype": "application/json",
		"data":            data,
	}
}

// FindingEvent renders a finding as a CloudEvent with OCSF data.
func FindingEvent(f domain.Finding, cat *domain.Catalog, p Product, source string) map[string]any {
	ev := Event(f, cat, p)
	ce := CloudEvent(f.ID, source, TypeFinding, f.Time, ev)
	ce["dataschema"] = "https://schema.ocsf.io/" + Version + "/classes/" + schemaName(ev["class_uid"].(int))
	return ce
}

func schemaName(class int) string {
	switch class {
	case ClassVulnerabilityFinding:
		return "vulnerability_finding"
	case ClassComplianceFinding:
		return "compliance_finding"
	}
	return "detection_finding"
}

// MarshalLines renders findings as newline-delimited OCSF JSON.
func MarshalLines(fs []domain.Finding, cat *domain.Catalog, p Product) ([]byte, error) {
	var out []byte
	for _, f := range fs {
		b, err := json.Marshal(Event(f, cat, p))
		if err != nil {
			return nil, err
		}
		out = append(append(out, b...), '\n')
	}
	return out, nil
}
