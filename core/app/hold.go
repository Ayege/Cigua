package app

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/ayege/cigua/core/domain"
)

// What the approval keeps of why its call was held (ADR-0016 amendment 13):
// the decision as the log records it, and the sources of the untrusted
// values. Names, ids and times only, each bounded: an approval is one object
// in the cluster store.

const (
	maxHeldList = 32
	maxHeldName = 256
)

func holdDetail(call domain.ToolCall, v domain.Verdict, cf callFacts) *domain.HoldDetail {
	h := &domain.HoldDetail{Event: toolCallEvent(call, v, cf)}
	e := &h.Event
	e.Session, e.Agent = capHeld(e.Session), capHeld(e.Agent)
	for _, l := range []*[]string{&e.TaintedArgs, &e.UnexplainedArgs, &e.UnsourcedIDs, &e.Destinations, &e.OffAllowlist, &e.FlowHits, &e.Reasons, &e.UntrustedInputs} {
		if len(*l) > maxHeldList {
			*l, h.Cut = (*l)[:maxHeldList], true
		}
		out := slices.Clone(*l)
		for i := range out {
			out[i] = domain.CapFieldN(out[i], 4*maxHeldName)
		}
		*l = out
	}
	if len(e.Detections) > maxHeldList {
		e.Detections, h.Cut = e.Detections[:maxHeldList], true
	}
	for _, a := range cf.flow.Affected {
		if len(h.Arguments) == maxHeldList {
			h.Cut = true
			break
		}
		a.Name = capHeld(a.Name)
		h.Arguments = append(h.Arguments, a)
	}
	h.ToolName, h.Flagged = cf.flow.NameFrom, cf.flow.FlaggedBy
	call.Sensitive = append(slices.Clone(call.Sensitive), cf.sensitive...)
	call.SensitiveAll = call.SensitiveAll || cf.sensitiveAll
	h.Sensitive, h.SensitiveAll = sensitiveArgs(call)
	return h
}

func capHeld(s string) string { return domain.CapFieldN(s, maxHeldName) }

// sensitiveArgs names the arguments that hold text a detector reported as
// sensitive data. all says every argument is to be masked: a finding pointed
// nowhere, or the names are too many or too long to keep.
func sensitiveArgs(call domain.ToolCall) (names []string, all bool) {
	if call.SensitiveAll {
		return nil, true
	}
	if len(call.Sensitive) == 0 {
		return nil, false
	}
	for k, v := range call.Arguments {
		b, err := json.Marshal(v)
		if err != nil {
			return nil, true
		}
		s, _ := v.(string)
		if !slices.ContainsFunc(call.Sensitive, func(x string) bool {
			return strings.Contains(string(b), x) || strings.Contains(s, x) || strings.Contains(k, x)
		}) {
			continue
		}
		if len(names) == maxHeldList || len(k) > maxHeldName {
			return nil, true
		}
		names = append(names, k)
	}
	slices.Sort(names)
	// Text a detector marked that no argument holds as written (it was
	// decoded, or split across them): which value it is cannot be told.
	return names, len(names) == 0
}

// SensitiveText returns the parts of body that the findings of v report as
// sensitive data, and whether one of them says no place (all of body is then
// suspect).
func (uc *InspectContent) SensitiveText(body string, v domain.Verdict) (found []string, all bool) {
	if uc == nil || uc.Catalog == nil {
		return nil, false
	}
	for _, d := range v.Detections {
		if e, ok := uc.Catalog.Lookup(d.ID); !ok || e.Category != domain.CategorySensitiveData {
			continue
		}
		n := len(found)
		for _, s := range d.Spans {
			if s.Start >= 0 && s.End <= len(body) && s.Start < s.End {
				found = append(found, body[s.Start:s.End])
			}
		}
		all = all || len(found) == n
	}
	return found, all
}
