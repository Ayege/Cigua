package wiring

import (
	"log/slog"
	"sort"
	"strings"
	"sync"

	"github.com/ayege/cigua/adapters/inbound/guard"
	"github.com/ayege/cigua/core/domain"
)

// SelectionUnresolved is the detector label of an id whose `detector: auto`
// found no measured detector: every detector that reports the id counts
// (B488).
const SelectionUnresolved = "unresolved"

// The reasons a selection is resolved and reported.
const (
	whyLoad   = "load"
	whyReload = "reload"
	whyChange = "change"
)

// selectionReport says what `detector: auto` chose: a log line, and the
// cigua_detector_auto_selected gauge (B488). It is called each time a
// selection is resolved.
type selectionReport struct {
	mu      sync.Mutex
	metrics *guard.Metrics
	cat     *domain.Catalog
	last    string // the choice reported last, "" before the first
}

// choices lists, for every id some profile asks `auto` for, the detectors
// the selection chose for it across the default and route profiles (or
// SelectionUnresolved), as id -> sorted detectors.
func (sn *snapshot) choices(s *selection) map[domain.DetectionID][]string {
	set := map[domain.DetectionID]map[string]bool{}
	add := func(asked, got domain.Profile) {
		for id, rule := range asked.Detections {
			if rule.Detector != domain.DetectorAuto || !rule.Enabled {
				continue
			}
			pick := SelectionUnresolved
			if r := got.Detections[id]; r.Detector != "" && r.Detector != domain.DetectorAuto {
				pick = r.Detector
			}
			if set[id] == nil {
				set[id] = map[string]bool{}
			}
			set[id][pick] = true
		}
	}
	add(sn.def, s.def)
	for route, p := range sn.routeProfile {
		add(p, s.routes[route])
	}
	out := make(map[domain.DetectionID][]string, len(set))
	for id, picks := range set {
		for d := range picks {
			out[id] = append(out[id], d)
		}
		sort.Strings(out[id])
	}
	return out
}

// describe renders choices in a stable order, as `CG-CODE-001=late`.
func describeChoices(c map[domain.DetectionID][]string) string {
	ids := make([]string, 0, len(c))
	for id := range c {
		ids = append(ids, string(id))
	}
	sort.Strings(ids)
	parts := make([]string, len(ids))
	for i, id := range ids {
		parts[i] = id + "=" + strings.Join(c[domain.DetectionID(id)], "|")
	}
	return strings.Join(parts, ", ")
}

// report logs and exports the selection s of sn. A load and a reload always
// say what was chosen; a change (a plugin described itself again) says it
// only when the choice differs from the one reported before. why is "load",
// "reload" or "change". current reports whether sn is still the snapshot in
// force: a request that began before a reload resolves its own, older
// snapshot again when a plugin's answer changes, and its choice must not
// replace the one of the configuration that replaced it. It is asked under
// the lock, so a reload's report, which comes after its store, is never
// overwritten by one that checked before it.
func (r *selectionReport) report(sn *snapshot, s *selection, why string, current func() bool) {
	if r == nil {
		return
	}
	c := sn.choices(s)
	text := describeChoices(c)
	if text == "" {
		text = "no profile asks for `detector: auto`"
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if !current() || (why == whyChange && text == r.last) {
		return
	}
	r.last = text
	slog.Info("detector: auto resolved", "why", why, "generation", s.gen, "choices", text)
	r.set(c)
}

// set replaces the gauge with c: one series per id and chosen detector. An id
// the catalog does not hold is "other", so a profile cannot add series.
func (r *selectionReport) set(c map[domain.DetectionID][]string) {
	if r.metrics == nil || r.metrics.DetectorSelected == nil {
		return
	}
	r.metrics.DetectorSelected.Reset()
	for id, ds := range c {
		label := string(id)
		if _, ok := r.cat.Lookup(id); !ok {
			label = "other"
		}
		for _, d := range ds {
			r.metrics.DetectorSelected.WithLabelValues(label, d).Set(1)
		}
	}
}
