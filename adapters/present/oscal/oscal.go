// Package oscal renders a compliance report as an OSCAL assessment-results
// document (NIST OSCAL, version pinned in contracts/VERSIONS, schema vendored
// in contracts/oscal). See ADR-0021 for the mapping.
//
// Mapping:
//   - evidence: a finding whose objective state is "satisfied" (reason
//     "pass"), with the observations that support it;
//   - gap: a finding whose state is "not-satisfied" (reason "fail"), each gap
//     named in the description;
//   - not-applicable: the control is listed in exclude-controls, and an
//     observation records why.
//
// Every finding carries a cigua-status property with the Cigua status,
// and the document carries the disclaimer: "satisfied" means evidence was
// found, not that an assessor concluded conformity.
package oscal

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/ayege/cigua/core/domain"
)

// Version is the pinned OSCAL version (contracts/VERSIONS).
const Version = "1.1.3"

// NS is the namespace of Cigua-specific OSCAL properties.
const NS = "https://cigua.dev/ns/oscal"

// File names in a report directory (`cigua compliance report -o DIR`).
const (
	ReportFile    = "assessment-results.json"
	SignatureFile = "assessment-results.intoto.json"
)

// uuidNS is the namespace hashed before every name, so Cigua's OSCAL
// identifiers do not collide with other name-based ones.
var uuidNS = [16]byte{0x6b, 0x9e, 0x2c, 0x1a, 0x7d, 0x3f, 0x4e, 0x58, 0x9a, 0x01, 0x5c, 0x7e, 0x21, 0x43, 0x8f, 0xd2}

// UUID returns the identifier for name: the first 16 bytes of SHA-256 over
// uuidNS and name, with the version 4 and RFC 9562 variant bits set. The
// same report input produces the same identifiers (ADR-0021).
//
// OSCAL 1.1.3 accepts only version 4 and 5 UUIDs. Version 5 needs SHA-1,
// which FIPS 140-only mode refuses, and RFC 9562's SHA-256 name-based form
// (version 8) does not match the schema. The schema's version 4 is "random
// or pseudorandom"; the 122 bits taken from SHA-256 are pseudorandom
// (ADR-0038 amendment, B37).
func UUID(name string) string {
	h := sha256.New()
	h.Write(uuidNS[:])
	h.Write([]byte(name))
	b := h.Sum(nil)[:16]
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	x := hex.EncodeToString(b)
	return x[0:8] + "-" + x[8:12] + "-" + x[12:16] + "-" + x[16:20] + "-" + x[20:32]
}

type prop struct {
	Name  string `json:"name"`
	NS    string `json:"ns,omitempty"`
	Value string `json:"value"`
}

type document struct {
	AR assessmentResults `json:"assessment-results"`
}

type assessmentResults struct {
	UUID       string     `json:"uuid"`
	Metadata   metadata   `json:"metadata"`
	ImportAP   importAP   `json:"import-ap"`
	Results    []result   `json:"results"`
	BackMatter backMatter `json:"back-matter"`
}

type metadata struct {
	Title        string `json:"title"`
	LastModified string `json:"last-modified"`
	Version      string `json:"version"`
	OSCALVersion string `json:"oscal-version"`
	Props        []prop `json:"props,omitempty"`
	Remarks      string `json:"remarks,omitempty"`
}

type importAP struct {
	Href    string `json:"href"`
	Remarks string `json:"remarks,omitempty"`
}

type result struct {
	UUID             string           `json:"uuid"`
	Title            string           `json:"title"`
	Description      string           `json:"description"`
	Start            string           `json:"start"`
	Props            []prop           `json:"props,omitempty"`
	ReviewedControls reviewedControls `json:"reviewed-controls"`
	Observations     []observation    `json:"observations,omitempty"`
	Findings         []finding        `json:"findings,omitempty"`
	Remarks          string           `json:"remarks,omitempty"`
}

type reviewedControls struct {
	ControlSelections []controlSelection `json:"control-selections"`
}

type controlSelection struct {
	Description     string      `json:"description,omitempty"`
	IncludeControls []controlID `json:"include-controls,omitempty"`
	ExcludeControls []controlID `json:"exclude-controls,omitempty"`
}

type controlID struct {
	ControlID string `json:"control-id"`
}

type observation struct {
	UUID             string     `json:"uuid"`
	Title            string     `json:"title,omitempty"`
	Description      string     `json:"description"`
	Props            []prop     `json:"props,omitempty"`
	Methods          []string   `json:"methods"`
	Collected        string     `json:"collected"`
	RelevantEvidence []evidence `json:"relevant-evidence,omitempty"`
}

type evidence struct {
	Href        string `json:"href"`
	Description string `json:"description,omitempty"`
}

type finding struct {
	UUID                string       `json:"uuid"`
	Title               string       `json:"title"`
	Description         string       `json:"description"`
	Props               []prop       `json:"props,omitempty"`
	Target              target       `json:"target"`
	RelatedObservations []relatedObs `json:"related-observations,omitempty"`
}

type target struct {
	Type     string `json:"type"`
	TargetID string `json:"target-id"`
	Status   status `json:"status"`
}

type status struct {
	State  string `json:"state"`
	Reason string `json:"reason,omitempty"`
}

type relatedObs struct {
	ObservationUUID string `json:"observation-uuid"`
}

type backMatter struct {
	Resources []resource `json:"resources"`
}

type resource struct {
	UUID        string  `json:"uuid"`
	Title       string  `json:"title,omitempty"`
	Description string  `json:"description,omitempty"`
	Props       []prop  `json:"props,omitempty"`
	RLinks      []rlink `json:"rlinks,omitempty"`
}

type rlink struct {
	Href   string `json:"href"`
	Hashes []hash `json:"hashes,omitempty"`
}

type hash struct {
	Algorithm string `json:"algorithm"`
	Value     string `json:"value"`
}

// text makes s a valid OSCAL string (non-empty, no leading or trailing white
// space).
func text(s, fallback string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return fallback
	}
	return s
}

func ts(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// evidenceKey identifies an evidence item for de-duplication and UUIDs.
func evidenceKey(e domain.Evidence) string {
	ids := make([]string, len(e.Covers))
	for i, id := range e.Covers {
		ids[i] = string(id)
	}
	return fmt.Sprintf("%s|%s|%s|%t|%s|%s", e.Kind, e.Source, e.Digest, e.Passed, e.Detail, strings.Join(ids, ","))
}

// Render returns the OSCAL assessment-results JSON for r.
func Render(r domain.ComplianceReport, toolVersion string) ([]byte, error) {
	seed := r.Framework.ID + "|" + ts(r.Generated)
	planRes := UUID(seed + "|plan")
	doc := assessmentResults{
		UUID: UUID(seed + "|ar"),
		Metadata: metadata{
			Title:        text("Cigua evidence report: "+r.Framework.Title, "Cigua evidence report"),
			LastModified: ts(r.Generated), Version: text(toolVersion, "0.0.0-dev"), OSCALVersion: Version,
			Props: []prop{
				{Name: "framework", NS: NS, Value: text(r.Framework.ID, "unknown")},
				{Name: "framework-version", NS: NS, Value: text(r.Framework.Version, "unspecified")},
				{Name: "evidence", NS: NS, Value: fmt.Sprint(r.Count(domain.StatusEvidence))},
				{Name: "gap", NS: NS, Value: fmt.Sprint(r.Count(domain.StatusGap))},
				{Name: "not-applicable", NS: NS, Value: fmt.Sprint(r.Count(domain.StatusNotApplicable))},
			},
			Remarks: text(r.Disclaimer, domain.ComplianceDisclaimer),
		},
		ImportAP: importAP{Href: "#" + planRes, Remarks: "Cigua generated these results from automated evidence; no separate assessment plan was imported."},
	}
	bm := []resource{{UUID: planRes, Title: "Assessment scope", Description: text("Controls of "+r.Framework.Title+" from catalog/controls.yaml, evaluated against evidence collected by Cigua.", "Cigua control catalog"),
		Props: []prop{{Name: "framework-url", NS: NS, Value: text(r.Framework.URL, "none")}}}}

	// One back-matter resource per evidence source file, one observation per
	// evidence item.
	resBySource := map[string]string{}
	obsByKey := map[string]string{}
	var observations []observation
	addEvidence := func(e domain.Evidence) string {
		k := evidenceKey(e)
		if id, ok := obsByKey[k]; ok {
			return id
		}
		o := observation{UUID: UUID(seed + "|obs|" + k), Title: text(string(e.Kind)+" evidence", "evidence"),
			Description: text(e.Detail, string(e.Kind)+" evidence"), Methods: []string{"TEST"}, Collected: ts(timeOr(e.Time, r.Generated)),
			Props: []prop{{Name: "evidence-kind", NS: NS, Value: text(string(e.Kind), "unknown")}, {Name: "passed", NS: NS, Value: fmt.Sprint(e.Passed)}}}
		if len(e.Covers) > 0 {
			ids := make([]string, len(e.Covers))
			for i, id := range e.Covers {
				ids[i] = string(id)
			}
			o.Props = append(o.Props, prop{Name: "detections", NS: NS, Value: strings.Join(ids, ",")})
		}
		if e.Source != "" {
			rid, ok := resBySource[e.Source]
			if !ok {
				rid = UUID(seed + "|res|" + e.Source + "|" + e.Digest)
				resBySource[e.Source] = rid
				rs := resource{UUID: rid, Title: text(e.Source, "evidence"), RLinks: []rlink{{Href: e.Source}}}
				if alg, v, ok := strings.Cut(e.Digest, ":"); ok && alg == "sha256" && v != "" {
					rs.RLinks[0].Hashes = []hash{{Algorithm: "SHA-256", Value: v}}
				}
				bm = append(bm, rs)
			}
			o.RelevantEvidence = []evidence{{Href: "#" + rid, Description: text(string(e.Kind)+" evidence source", "evidence source")}}
		}
		obsByKey[k] = o.UUID
		observations = append(observations, o)
		return o.UUID
	}

	res := result{UUID: UUID(seed + "|result"), Title: text(r.Framework.Title, r.Framework.ID),
		Description: text(fmt.Sprintf("Evidence and gaps for %d controls of %s %s. AI systems in scope: %s.", len(r.Results), r.Framework.Title, r.Framework.Version, scope(r.Scope)), "Cigua evidence report"),
		Start:       ts(r.Generated), Remarks: text(r.Disclaimer, domain.ComplianceDisclaimer),
		Props: []prop{{Name: "framework", NS: NS, Value: text(r.Framework.ID, "unknown")}}}
	var include, exclude []controlID
	for _, cr := range r.Results {
		id := cr.Control.ID
		if cr.Status == domain.StatusNotApplicable {
			exclude = append(exclude, controlID{ControlID: id})
			observations = append(observations, observation{UUID: UUID(seed + "|na|" + id), Title: text("Not applicable: "+cr.Control.Ref, "Not applicable"),
				Description: text(cr.Reason, "not applicable"), Methods: []string{"EXAMINE"}, Collected: ts(r.Generated),
				Props: []prop{{Name: "cigua-status", NS: NS, Value: string(domain.StatusNotApplicable)}, {Name: "control-id", NS: NS, Value: id}}})
			continue
		}
		include = append(include, controlID{ControlID: id})
		f := finding{UUID: UUID(seed + "|finding|" + id), Title: text(cr.Control.Ref+" "+cr.Control.Title, id),
			Props:  []prop{{Name: "cigua-status", NS: NS, Value: string(cr.Status)}},
			Target: target{Type: "objective-id", TargetID: id}}
		if cr.Status == domain.StatusEvidence {
			f.Target.Status = status{State: "satisfied", Reason: "pass"}
			f.Description = "Cigua found the evidence this control asks for. This is not an assessor's conclusion."
		} else {
			f.Target.Status = status{State: "not-satisfied", Reason: "fail"}
			f.Description = text("Gaps: "+strings.Join(cr.Gaps, "; ")+".", "Gap.")
		}
		if cr.Control.ReplacedBy != "" {
			f.Props = append(f.Props, prop{Name: "deprecated", NS: NS, Value: "true"},
				prop{Name: "replaced-by", NS: NS, Value: cr.Control.ReplacedBy},
				prop{Name: "deprecated-since", NS: NS, Value: text(cr.Control.DeprecatedSince, "unknown")})
		}
		for _, e := range cr.Evidence {
			f.RelatedObservations = append(f.RelatedObservations, relatedObs{ObservationUUID: addEvidence(e)})
		}
		res.Findings = append(res.Findings, f)
	}
	sel := controlSelection{Description: "Controls evaluated by Cigua; excluded controls are not applicable to the registered AI systems."}
	sel.IncludeControls, sel.ExcludeControls = include, exclude
	if len(include) == 0 && len(exclude) == 0 {
		return nil, fmt.Errorf("oscal: report has no controls")
	}
	res.ReviewedControls = reviewedControls{ControlSelections: []controlSelection{sel}}
	sort.SliceStable(observations, func(i, j int) bool { return observations[i].UUID < observations[j].UUID })
	res.Observations = observations
	doc.Results = []result{res}
	doc.BackMatter = backMatter{Resources: bm}
	return json.MarshalIndent(document{AR: doc}, "", "  ")
}

func timeOr(t, def time.Time) time.Time {
	if t.IsZero() {
		return def
	}
	return t
}

func scope(s []string) string {
	if len(s) == 0 {
		return "none registered"
	}
	return strings.Join(s, ", ")
}
