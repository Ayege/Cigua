package jetstream

import (
	"context"
	"encoding/json"
	"slices"
	"strconv"

	"github.com/ayege/cigua/core/domain"
)

// Where values were first seen, for the explanation of a held call: one key
// per (session, label), o.<session>.<label>, apart from the label sets, so no
// decision depends on it and a replica of an earlier version never reads it.
// It is written and read on a best-effort basis: without it a held call says
// that no source was recorded.

// maxSourced bounds the values one key names a source for: the record stays
// well under the message limit.
const maxSourced = 12000

// maxSourceBytes is the size past which a record drops the origins of its
// written locations, to stay under the server's default message limit.
const maxSourceBytes = 768 << 10

// sourceRecord is domain.SourceList as stored: per source, the keyed hashes
// of its values, joined.
type sourceRecord struct {
	Expires int64                  `json:"expires"`
	Sources []domain.ContentSource `json:"sources"`
	Values  [][]byte               `json:"values,omitempty"`
}

func originKey(sid string, idx int) string { return "o." + sid + "." + strconv.Itoa(idx) }

// decodeSources returns the list of a record that is still live at now.
func decodeSources(b []byte, ok bool, now int64) domain.SourceList[[hashLen]byte] {
	var l domain.SourceList[[hashLen]byte]
	var r sourceRecord
	if !ok || json.Unmarshal(b, &r) != nil || r.Expires <= now || len(r.Sources) > domain.MaxSources {
		return l
	}
	l.All, l.Of = r.Sources, map[[hashLen]byte]int{}
	for i, vs := range r.Values {
		for ; i < len(l.All) && len(vs) >= hashLen; vs = vs[hashLen:] {
			l.Of[[hashLen]byte(vs[:hashLen])] = i
		}
	}
	return l
}

func encodeSources(l domain.SourceList[[hashLen]byte], expires int64) ([]byte, error) {
	r := sourceRecord{Expires: expires, Sources: l.All, Values: make([][]byte, len(l.All))}
	for v, i := range l.Of {
		r.Values[i] = append(r.Values[i], v[:]...)
	}
	b, err := json.Marshal(r)
	if err != nil || len(b) <= maxSourceBytes {
		return b, err
	}
	r.Sources = slices.Clone(r.Sources)
	for i := range r.Sources {
		r.Sources[i].From = nil
	}
	return json.Marshal(r)
}

// recordSources adds where the values of one record came from.
func (p *Provenance) recordSources(ctx context.Context, k []byte, sid string, idx int, sources []domain.SourcedValues, now, exp int64) error {
	return p.b.update(ctx, originKey(sid, idx), func(cur []byte, ok bool) ([]byte, error) {
		l := decodeSources(cur, ok, now)
		for _, s := range sources {
			vs := keyed(k, s.Values)
			// A mark has no values; a source cut to none is not one.
			room := maxSourced - len(l.Of)
			if len(vs) > room {
				vs = vs[:max(room, 0)]
				if len(vs) == 0 {
					continue
				}
			}
			l.Add(s.Source, vs, nil)
		}
		return encodeSources(l, exp)
	})
}

// lookupSources adds to v what the live labels of a session know of where the
// looked-up values were first seen.
func (p *Provenance) lookupSources(ctx context.Context, sid string, hashes []domain.ValueHash, probes [][hashLen]byte, now int64, live domain.ProvenanceLabel, v *domain.ProvenanceView) {
	var keys []string
	var labelsOf []domain.ProvenanceLabel
	for i := range labels {
		bit := domain.ProvenanceLabel(1 << i)
		if live&bit == 0 || bit == domain.LabelExplains || bit != domain.LabelFlagged && len(hashes) == 0 {
			continue
		}
		keys, labelsOf = append(keys, originKey(sid, i)), append(labelsOf, bit)
	}
	for i, r := range p.b.getAll(ctx, keys) {
		if r.err != nil {
			continue
		}
		l := decodeSources(r.val, r.ok, now)
		l.AddTo(v, labelsOf[i], hashes, func(j int) [hashLen]byte { return probes[j] })
	}
}
