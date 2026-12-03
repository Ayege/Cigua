package oscal

import (
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"time"
)

// Summary is what a reader (the console) needs from an assessment-results
// document written by Render: the framework, the per-control statuses with
// their gaps or reasons, and the disclaimer.
type Summary struct {
	Title      string
	Framework  string
	Version    string // framework version
	Generated  time.Time
	Disclaimer string
	Counts     map[string]int // evidence, gap, not-applicable
	Controls   []SummaryControl
}

// SummaryControl is one control's result.
type SummaryControl struct {
	ID     string
	Title  string
	Status string // evidence, gap, not-applicable (the cigua-status property)
	Detail string // the gaps, the reason it does not apply, or the evidence note
}

func propValue(ps []prop, name string) string {
	for _, p := range ps {
		if p.Name == name && (p.NS == "" || p.NS == NS) {
			return p.Value
		}
	}
	return ""
}

// Read parses an assessment-results document produced by Render. It reads
// only Cigua's own documents: the per-control status comes from the
// cigua-status property, which other tools do not write.
func Read(doc []byte) (Summary, error) {
	var d document
	if err := json.Unmarshal(doc, &d); err != nil {
		return Summary{}, err
	}
	ar := d.AR
	if len(ar.Results) == 0 {
		return Summary{}, errors.New("oscal: no results")
	}
	s := Summary{Title: ar.Metadata.Title, Framework: propValue(ar.Metadata.Props, "framework"),
		Version: propValue(ar.Metadata.Props, "framework-version"), Disclaimer: ar.Metadata.Remarks, Counts: map[string]int{}}
	s.Generated, _ = time.Parse(time.RFC3339, ar.Metadata.LastModified)
	res := ar.Results[0]
	for _, f := range res.Findings {
		st := propValue(f.Props, "cigua-status")
		if st == "" {
			continue
		}
		s.Controls = append(s.Controls, SummaryControl{ID: f.Target.TargetID, Title: f.Title, Status: st, Detail: f.Description})
		s.Counts[st]++
	}
	for _, o := range res.Observations {
		if st := propValue(o.Props, "cigua-status"); st != "" {
			title := strings.TrimPrefix(o.Title, "Not applicable: ")
			s.Controls = append(s.Controls, SummaryControl{ID: propValue(o.Props, "control-id"), Title: title, Status: st, Detail: o.Description})
			s.Counts[st]++
		}
	}
	if len(s.Controls) == 0 {
		return Summary{}, errors.New("oscal: no Cigua control results (cigua-status) in this document")
	}
	order := map[string]int{"gap": 0, "evidence": 1, "not-applicable": 2}
	sort.SliceStable(s.Controls, func(i, j int) bool {
		a, b := s.Controls[i], s.Controls[j]
		if order[a.Status] != order[b.Status] {
			return order[a.Status] < order[b.Status]
		}
		return a.ID < b.ID
	})
	return s, nil
}
