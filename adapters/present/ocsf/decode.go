package ocsf

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/ayege/cigua/core/domain"
)

// Decode reads an OCSF event written by Event back into a finding. The
// worker uses it to store findings that arrive on the bus (ADR-0028); it
// round-trips every field Event writes.
func Decode(b []byte) (domain.Finding, error) {
	var ev struct {
		Class      int    `json:"class_uid"`
		Time       int64  `json:"time"`
		Message    string `json:"message"`
		SeverityID int    `json:"severity_id"`
		Confidence *int   `json:"confidence_score"`
		Info       struct {
			UID      string   `json:"uid"`
			Title    string   `json:"title"`
			Desc     string   `json:"desc"`
			Types    []string `json:"types"`
			Analytic struct {
				UID string `json:"uid"`
			} `json:"analytic"`
		} `json:"finding_info"`
		Resources []struct {
			Name string `json:"name"`
			Type string `json:"type"`
			UID  string `json:"uid"`
		} `json:"resources"`
		Evidences []struct {
			Data struct {
				Excerpt string `json:"excerpt"`
			} `json:"data"`
		} `json:"evidences"`
		Remediation struct {
			Desc string `json:"desc"`
		} `json:"remediation"`
		Vulns []struct {
			Remediation struct {
				Desc string `json:"desc"`
			} `json:"remediation"`
		} `json:"vulnerabilities"`
		Unmapped struct {
			Cigua map[string]any `json:"cigua"`
		} `json:"unmapped"`
	}
	if err := json.Unmarshal(b, &ev); err != nil {
		return domain.Finding{}, fmt.Errorf("ocsf: %w", err)
	}
	if ev.Info.Analytic.UID == "" {
		return domain.Finding{}, fmt.Errorf("ocsf: no finding_info.analytic.uid (detection id)")
	}
	f := domain.Finding{
		ID: ev.Info.UID, DetectionID: domain.DetectionID(ev.Info.Analytic.UID), Title: ev.Info.Title, Message: ev.Info.Desc,
		Severity: severityFromID(ev.SeverityID), Time: time.UnixMilli(ev.Time).UTC(), Remediation: ev.Remediation.Desc,
		Attributes: map[string]string{},
	}
	if f.Message == "" {
		f.Message = ev.Message
	}
	if len(ev.Info.Types) > 0 {
		f.Category = domain.Category(ev.Info.Types[0])
	}
	if ev.Confidence != nil {
		f.Score = float64(*ev.Confidence) / 100
	}
	if len(ev.Resources) > 0 {
		f.Resource = domain.Resource{Name: ev.Resources[0].Name, Kind: ev.Resources[0].Type, Location: ev.Resources[0].UID}
	}
	if len(ev.Evidences) > 0 {
		f.Evidence = ev.Evidences[0].Data.Excerpt
	}
	if f.Remediation == "" && len(ev.Vulns) > 0 {
		f.Remediation = ev.Vulns[0].Remediation.Desc
	}
	// A Vulnerability Finding's excerpt is Cigua's own attribute (Event).
	if s, ok := ev.Unmapped.Cigua["evidence"].(string); ok && ev.Class == ClassVulnerabilityFinding {
		f.Evidence = s
		delete(ev.Unmapped.Cigua, "evidence")
	}
	for k, v := range ev.Unmapped.Cigua {
		switch k {
		case "source":
			f.Source, _ = v.(string)
		case "action":
			s, _ := v.(string)
			f.Action, _ = domain.ParseAction(s)
		case "detection_id", "owasp_llm", "owasp_llm_2026", "owasp_agentic", "mitre_atlas", "mitre_atlas_version":
			// derived from the catalog, not stored as attributes
		case "line":
			if n, ok := v.(float64); ok {
				f.Resource.Line = int(n)
			}
		case "digest":
			f.Resource.Digest, _ = v.(string)
		default:
			if s, ok := v.(string); ok {
				f.Attributes[k] = s
			}
		}
	}
	return f, nil
}

func severityFromID(id int) domain.Severity {
	for s := domain.SeverityUnknown; s <= domain.SeverityCritical; s++ {
		if SeverityID(s) == id {
			return s
		}
	}
	return domain.SeverityUnknown
}

// DecodeCloudEvent reads the OCSF data of a dev.cigua.finding.v1 event in
// structured mode, or returns the body as data in binary mode.
func DecodeCloudEvent(body []byte) (domain.Finding, error) {
	var ce struct {
		Type string          `json:"type"`
		Data json.RawMessage `json:"data"`
	}
	if json.Unmarshal(body, &ce) == nil && strings.HasPrefix(ce.Type, "dev.cigua.") && len(ce.Data) > 0 {
		return Decode(ce.Data)
	}
	return Decode(body)
}
