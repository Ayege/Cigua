// Package flowstoretest is the contract every ports.ProvenanceStore,
// ports.PlanStore, ports.A2ABindingStore, ports.ReasoningItemStore and
// ports.SessionSeenStore, ports.PlaybookRunStore and ports.PolicyMarkStore implementation must pass (ADR-0040). Import it only
// from tests.
package flowstoretest

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/core/ports/fakes"
)

var t0 = time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)

// otherAgent is a second agent identity for the isolation checks.
const otherAgent = "spiffe://x/b"

// agent0 is an agent identity for the playbook checks.
const agent0 = "spiffe://x/a"

func h(b byte) domain.ValueHash { return domain.ValueHash{b} }

// Provenance runs the ProvenanceStore contract. mk returns an empty store
// bounded to maxSessions sessions and maxValues values per session and label.
func Provenance(t *testing.T, mk func(maxSessions, maxValues int) ports.ProvenanceStore) {
	ctx := context.Background()
	ttl := 30 * time.Minute
	a := domain.ProvenanceKey{Agent: "spiffe://x/a", Session: "s1"}
	rec := func(t *testing.T, s ports.ProvenanceStore, k domain.ProvenanceKey, l domain.ProvenanceLabel, at time.Time, hs ...domain.ValueHash) {
		t.Helper()
		if err := s.Record(ctx, k, domain.ProvenanceRecord{Label: l, Values: hs}, at, ttl); err != nil {
			t.Fatalf("Record: %v", err)
		}
	}
	look := func(t *testing.T, s ports.ProvenanceStore, k domain.ProvenanceKey, at time.Time, hs ...domain.ValueHash) domain.ProvenanceView {
		t.Helper()
		v, err := s.Lookup(ctx, k, hs, at)
		if err != nil {
			t.Fatalf("Lookup: %v", err)
		}
		return v
	}

	t.Run("a value keeps the source it was first seen in, and a mark says where it was", func(t *testing.T) {
		s := mk(10, 10)
		const second = "call_2"
		first := domain.ContentSource{Kind: domain.SourceToolResult, Tool: "fetch_page", CallID: "call_1", Time: t0}
		later := domain.ContentSource{Kind: domain.SourceToolResult, Tool: "read_mail", CallID: second, Time: t0.Add(time.Minute)}
		mark := domain.ContentSource{Kind: domain.SourceToolResult, CallID: second, Finding: "CG-PI-003", Time: t0.Add(time.Minute)}
		record := func(l domain.ProvenanceLabel, src domain.ContentSource, hs ...domain.ValueHash) {
			t.Helper()
			r := domain.ProvenanceRecord{Label: l, Values: hs, Sources: []domain.SourcedValues{{Source: src, Values: hs}}}
			if err := s.Record(ctx, a, r, src.Time, ttl); err != nil {
				t.Fatalf("Record: %v", err)
			}
		}
		record(domain.LabelUntrusted, first, h(1))
		record(domain.LabelUntrusted, first, h(1)) // the history sent again
		record(domain.LabelUntrusted, later, h(1), h(2))
		record(domain.LabelFlagged, mark)
		v := look(t, s, a, t0.Add(2*time.Minute), h(1), h(2), h(3))
		if got := v.Sources[h(1)]; got.CallID != "call_1" || got.Order != 1 || !got.Time.Equal(t0) {
			t.Fatalf("source of 1 = %+v", got)
		}
		if got := v.Sources[h(2)]; got.CallID != second || got.Order != 2 {
			t.Fatalf("source of 2 = %+v", got)
		}
		if _, ok := v.Sources[h(3)]; ok {
			t.Fatal("a value never seen has a source")
		}
		if len(v.Flagged) != 1 || v.Flagged[0].Finding != "CG-PI-003" || v.Flagged[0].CallID != second {
			t.Fatalf("flagged = %+v", v.Flagged)
		}
		if got := look(t, s, domain.ProvenanceKey{Agent: a.Agent, Session: "other"}, t0, h(1)); len(got.Sources) != 0 || len(got.Flagged) != 0 {
			t.Fatalf("another session sees %+v", got)
		}
		if got := look(t, s, a, t0.Add(2*ttl), h(1)); len(got.Sources) != 0 || len(got.Flagged) != 0 {
			t.Fatalf("an expired session keeps %+v", got)
		}
	})
	// The bound on sources is on the explanation alone: the value of a source
	// that was not listed is tracked and labelled as before.
	t.Run("past the source limit the first stand and a later value is still tracked", func(t *testing.T) {
		s := mk(10, 4*domain.MaxSources)
		n := domain.MaxSources + 5
		for i := range n {
			src := domain.ContentSource{Kind: domain.SourceToolResult, CallID: "call_" + strconv.Itoa(i), Time: t0}
			r := domain.ProvenanceRecord{Label: domain.LabelUntrusted, Values: []domain.ValueHash{h(byte(i))},
				Sources: []domain.SourcedValues{{Source: src, Values: []domain.ValueHash{h(byte(i))}}}}
			if err := s.Record(ctx, a, r, t0, ttl); err != nil {
				t.Fatalf("Record %d: %v", i, err)
			}
			mark := domain.ProvenanceRecord{Label: domain.LabelFlagged, Sources: []domain.SourcedValues{{Source: src}}}
			if err := s.Record(ctx, a, mark, t0, ttl); err != nil {
				t.Fatalf("Record mark %d: %v", i, err)
			}
		}
		last, past := h(byte(domain.MaxSources-1)), h(byte(n-1))
		v := look(t, s, a, t0, h(0), last, h(byte(domain.MaxSources)), past)
		if v.Sources[h(0)].CallID != "call_0" || v.Sources[last].Order != domain.MaxSources || len(v.Sources) != 2 {
			t.Fatalf("sources = %+v", v.Sources)
		}
		if len(v.Flagged) != domain.MaxSources || v.Flagged[0].CallID != "call_0" || v.Live&domain.LabelFlagged == 0 {
			t.Fatalf("%d marks, live %v", len(v.Flagged), v.Live)
		}
		if v.Labels[past]&domain.LabelUntrusted == 0 || v.Saturated != 0 {
			t.Fatalf("a value past the source limit is not tracked: %+v", v)
		}
	})
	// Two writes of one request are two sources: each location keeps where its
	// own values came from.
	t.Run("a written location keeps where its values came from", func(t *testing.T) {
		s := mk(10, 10)
		written := func(hash byte, from string) {
			t.Helper()
			src := domain.ContentSource{Kind: domain.SourceWritten, Tool: "download_file", RequestID: "r2", Time: t0,
				From: []domain.ContentSource{{Kind: domain.SourceToolResult, Tool: "search", CallID: from, Time: t0}}}
			r := domain.ProvenanceRecord{Label: domain.LabelUntrusted, Values: []domain.ValueHash{h(hash)},
				Sources: []domain.SourcedValues{{Source: src, Values: []domain.ValueHash{h(hash)}}}}
			if err := s.Record(ctx, a, r, t0, ttl); err != nil {
				t.Fatalf("Record: %v", err)
			}
		}
		written(1, "call_1")
		written(2, "call_2")
		written(1, "call_1") // the approved call, decided again
		v := look(t, s, a, t0, h(1), h(2))
		for hash, from := range map[byte]string{1: "call_1", 2: "call_2"} {
			got := v.Sources[h(hash)]
			if got.Kind != domain.SourceWritten || got.RequestID != "r2" || len(got.From) != 1 || got.From[0].CallID != from {
				t.Fatalf("source of %d = %+v", hash, got)
			}
		}
		if v.Sources[h(2)].Order != 2 {
			t.Fatalf("order = %+v", v.Sources[h(2)])
		}
	})
	t.Run("an unknown session is empty", func(t *testing.T) {
		v := look(t, mk(10, 10), a, t0, h(1))
		if v.Live != 0 || v.Saturated != 0 || len(v.Labels) != 0 {
			t.Fatalf("got %+v", v)
		}
	})
	t.Run("labels are kept apart and combine per hash", func(t *testing.T) {
		s := mk(10, 10)
		rec(t, s, a, domain.LabelUntrusted, t0, h(1), h(2))
		rec(t, s, a, domain.LabelExplains, t0, h(2), h(3))
		rec(t, s, a, domain.LabelDefinition, t0, h(3), h(5))
		v := look(t, s, a, t0, h(1), h(2), h(3), h(4), h(5))
		if v.Live != domain.LabelUntrusted|domain.LabelExplains|domain.LabelDefinition {
			t.Fatalf("live %b", v.Live)
		}
		want := map[domain.ValueHash]domain.ProvenanceLabel{h(1): domain.LabelUntrusted, h(2): domain.LabelUntrusted | domain.LabelExplains,
			h(3): domain.LabelExplains | domain.LabelDefinition, h(5): domain.LabelDefinition}
		if len(v.Labels) != len(want) {
			t.Fatalf("labels %v", v.Labels)
		}
		for k, l := range want {
			if v.Labels[k] != l {
				t.Fatalf("hash %v: %b, want %b", k, v.Labels[k], l)
			}
		}
	})
	t.Run("sessions and agents are separate", func(t *testing.T) {
		s := mk(10, 10)
		rec(t, s, a, domain.LabelUntrusted, t0, h(1))
		for _, k := range []domain.ProvenanceKey{{Agent: a.Agent, Session: "s2"}, {Agent: otherAgent, Session: a.Session}} {
			if v := look(t, s, k, t0, h(1)); v.Live != 0 || len(v.Labels) != 0 {
				t.Fatalf("%v sees %+v", k, v)
			}
		}
	})
	t.Run("agent-wide labels span the agent's sessions", func(t *testing.T) {
		// ADR-0044 decision 2: a session the store has never seen still
		// learns that its agent read untrusted content in another session.
		s := mk(10, 10)
		rec(t, s, a, domain.LabelUntrusted, t0, h(1))
		rec(t, s, domain.ProvenanceKey{Agent: a.Agent, Session: "s2"}, domain.LabelExplains, t0.Add(10*time.Minute), h(2))
		fresh := domain.ProvenanceKey{Agent: a.Agent, Session: "never-seen"}
		v := look(t, s, fresh, t0.Add(10*time.Minute), h(1), h(2))
		if v.Live != 0 || len(v.Labels) != 0 || v.AgentLive != domain.LabelUntrusted|domain.LabelExplains {
			t.Fatalf("a new session of the agent: %+v", v)
		}
		if v := look(t, s, a, t0.Add(10*time.Minute)); v.AgentLive != domain.LabelUntrusted|domain.LabelExplains {
			t.Fatalf("the agent-wide labels include the session's own: %+v", v)
		}
		if v := look(t, s, domain.ProvenanceKey{Agent: otherAgent, Session: "never-seen"}, t0.Add(10*time.Minute)); v.AgentLive != 0 {
			t.Fatalf("another agent sees this agent's labels: %+v", v)
		}
		// Each label expires ttl after its last record in any session.
		if v := look(t, s, fresh, t0.Add(31*time.Minute)); v.AgentLive != domain.LabelExplains {
			t.Fatalf("the untrusted label outlived its TTL: %+v", v)
		}
		if v := look(t, s, fresh, t0.Add(41*time.Minute)); v.AgentLive != 0 {
			t.Fatalf("expired labels still live agent-wide: %+v", v)
		}
	})
	t.Run("the mark of a flagged session is the session's alone and expires", func(t *testing.T) {
		s := mk(10, 10)
		rec(t, s, a, domain.LabelUntrusted, t0)
		rec(t, s, a, domain.LabelFlagged, t0.Add(10*time.Minute))
		if v := look(t, s, a, t0.Add(10*time.Minute)); v.Live != domain.LabelUntrusted|domain.LabelFlagged || v.AgentLive != domain.LabelUntrusted {
			t.Fatalf("the flagged session: %+v", v)
		}
		other := domain.ProvenanceKey{Agent: a.Agent, Session: "s2"}
		if v := look(t, s, other, t0.Add(10*time.Minute)); v.Live != 0 || v.AgentLive != domain.LabelUntrusted {
			t.Fatalf("another session of the agent: %+v", v)
		}
		if v := look(t, s, a, t0.Add(35*time.Minute)); v.Live != domain.LabelFlagged {
			t.Fatalf("the mark lives ttl after its own record: %+v", v)
		}
		if v := look(t, s, a, t0.Add(41*time.Minute)); v.Live != 0 {
			t.Fatalf("the mark outlived its TTL: %+v", v)
		}
	})
	t.Run("the guard's own record is the session's alone and expires", func(t *testing.T) {
		s := mk(10, 10)
		rec(t, s, a, domain.LabelGuard, t0, h(1))
		v := look(t, s, a, t0.Add(ttl-time.Second), h(1), h(2))
		if v.Live != domain.LabelGuard || v.Labels[h(1)] != domain.LabelGuard || len(v.Labels) != 1 || v.AgentLive != 0 {
			t.Fatalf("the session: %+v", v)
		}
		if v := look(t, s, domain.ProvenanceKey{Agent: a.Agent, Session: "s2"}, t0, h(1)); v.Live != 0 || len(v.Labels) != 0 {
			t.Fatalf("another session of the agent: %+v", v)
		}
		if v := look(t, s, a, t0.Add(ttl), h(1)); v.Live != 0 || len(v.Labels) != 0 {
			t.Fatalf("the record outlived its TTL: %+v", v)
		}
	})
	t.Run("a client-named parent counts only where the caller was recorded", func(t *testing.T) {
		// In a gateway or key session the flow tracker reads a parent
		// the client named through this port, and counts it only when the
		// caller's own identity has live state in it.
		s := mk(10, 10)
		rec(t, s, a, domain.LabelExplains, t0, h(1))
		tr := &app.ProvenanceTracker{Store: s, Clock: fakes.Clock{T: t0}, TTL: ttl}
		call := func(agent, parent string) domain.ToolCall {
			return domain.ToolCall{Agent: agent, Session: "child", Tool: "x", Lineage: domain.Lineage{ParentAgent: agent, ParentSession: parent, ParentSource: domain.ParentIfSeen}}
		}
		for _, tt := range []struct {
			name string
			call domain.ToolCall
			want domain.SessionOrigin
		}{
			{"the caller's own parent", call(a.Agent, a.Session), domain.ParentSeen},
			{"a parent it was never recorded in", call(a.Agent, "s9"), domain.ParentUnseen},
			{"another identity naming the same session", call(otherAgent, a.Session), domain.ParentUnseen},
		} {
			if f := tr.Assess(ctx, domain.AgentPolicy{}, tt.call); f.ParentSource != tt.want || f.StoreError {
				t.Errorf("%s: parent %q (store error %v), want %q", tt.name, f.ParentSource, f.StoreError, tt.want)
			}
		}
	})
	t.Run("a refused record is not live agent-wide", func(t *testing.T) {
		s := mk(1, 10)
		rec(t, s, domain.ProvenanceKey{Agent: otherAgent, Session: "1"}, domain.LabelExplains, t0)
		err := s.Record(ctx, a, domain.ProvenanceRecord{Label: domain.LabelUntrusted, Values: []domain.ValueHash{h(3)}}, t0, ttl)
		if !errors.Is(err, ports.ErrCapacity) {
			t.Fatalf("want ErrCapacity, got %v", err)
		}
		if v := look(t, s, domain.ProvenanceKey{Agent: a.Agent, Session: "s9"}, t0); v.AgentLive != 0 {
			t.Fatalf("refused untrusted content counts agent-wide: %+v", v)
		}
	})
	t.Run("a label expires ttl after its last record and then starts empty", func(t *testing.T) {
		s := mk(10, 10)
		rec(t, s, a, domain.LabelUntrusted, t0, h(1))
		rec(t, s, a, domain.LabelExplains, t0.Add(20*time.Minute), h(9))
		rec(t, s, a, domain.LabelUntrusted, t0.Add(20*time.Minute), h(2)) // renews the label
		if v := look(t, s, a, t0.Add(45*time.Minute), h(1), h(2)); v.Live&domain.LabelUntrusted == 0 || len(v.Labels) != 2 {
			t.Fatalf("renewed label lost: %+v", v)
		}
		v := look(t, s, a, t0.Add(51*time.Minute), h(1), h(2), h(9))
		if v.Live != 0 || len(v.Labels) != 0 {
			t.Fatalf("expired labels still live: %+v", v)
		}
		rec(t, s, a, domain.LabelUntrusted, t0.Add(52*time.Minute), h(3))
		if v := look(t, s, a, t0.Add(52*time.Minute), h(1), h(3)); v.Labels[h(1)] != 0 || v.Labels[h(3)] != domain.LabelUntrusted {
			t.Fatalf("an expired value came back: %+v", v)
		}
	})
	t.Run("a full value set is reported saturated and keeps its values", func(t *testing.T) {
		s := mk(10, 3)
		rec(t, s, a, domain.LabelUntrusted, t0, h(1), h(2))
		if v := look(t, s, a, t0); v.Saturated != 0 {
			t.Fatalf("saturated too early: %+v", v)
		}
		rec(t, s, a, domain.LabelUntrusted, t0, h(2), h(3), h(4), h(5))
		v := look(t, s, a, t0, h(1), h(2), h(3))
		if v.Saturated != domain.LabelUntrusted {
			t.Fatalf("saturation not reported: %+v", v)
		}
		if len(v.Labels) != 3 {
			t.Fatalf("kept values lost: %+v", v)
		}
		if v := look(t, s, domain.ProvenanceKey{Agent: a.Agent, Session: "other"}, t0); v.Saturated != 0 {
			t.Fatalf("saturation leaked to another session")
		}
	})
	t.Run("a store full of live sessions refuses a new one and evicts none", func(t *testing.T) {
		s := mk(2, 10)
		k := func(n string) domain.ProvenanceKey { return domain.ProvenanceKey{Agent: a.Agent, Session: n} }
		rec(t, s, k("1"), domain.LabelUntrusted, t0, h(1))
		rec(t, s, k("2"), domain.LabelUntrusted, t0.Add(20*time.Minute), h(2))
		err := s.Record(ctx, k("3"), domain.ProvenanceRecord{Label: domain.LabelUntrusted, Values: []domain.ValueHash{h(3)}}, t0.Add(10*time.Minute), ttl)
		if !errors.Is(err, ports.ErrCapacity) {
			t.Fatalf("want ErrCapacity, got %v", err)
		}
		if v := look(t, s, k("1"), t0.Add(10*time.Minute), h(1)); v.Labels[h(1)] == 0 {
			t.Fatal("a live session was evicted")
		}
		rec(t, s, k("1"), domain.LabelUntrusted, t0.Add(10*time.Minute), h(7)) // an existing session still records
		// After session 1 expires (renewed at 10 min, so at 40 min), its place
		// is free; session 2 (live until 50 min) stays.
		rec(t, s, k("3"), domain.LabelUntrusted, t0.Add(41*time.Minute), h(3))
		if v := look(t, s, k("2"), t0.Add(41*time.Minute), h(2)); v.Labels[h(2)] == 0 {
			t.Fatal("session 2 lost")
		}
		if v := look(t, s, k("1"), t0.Add(41*time.Minute), h(1)); v.Live != 0 {
			t.Fatal("session 1 outlived its TTL")
		}
	})
	t.Run("an unknown label is an error", func(t *testing.T) {
		if err := mk(10, 10).Record(ctx, a, domain.ProvenanceRecord{Label: 0x80}, t0, ttl); err == nil {
			t.Fatal("want an error")
		}
	})
}

// Plans runs the PlanStore contract on stores mk returns empty.
func Plans(t *testing.T, mk func() ports.PlanStore) {
	ctx := context.Background()
	plan := func(agent, session string, at time.Time, tools ...string) domain.Plan {
		return domain.Plan{Agent: agent, Session: session, Tools: tools, Submitted: at, ExpiresAt: at.Add(time.Hour)}
	}
	lim := ports.PlanLimits{Max: 3, PerAgent: 2}

	t.Run("first plan wins until it expires", func(t *testing.T) {
		s := mk()
		if _, err := s.Create(ctx, plan("a", "s", t0, "x/y"), t0, lim); err != nil {
			t.Fatal(err)
		}
		old, err := s.Create(ctx, plan("a", "s", t0, "*"), t0.Add(time.Minute), lim)
		if !errors.Is(err, ports.ErrExists) || len(old.Tools) != 1 || old.Tools[0] != "x/y" {
			t.Fatalf("want ErrExists with the live plan, got %v %v", old, err)
		}
		if p, ok, err := s.Get(ctx, "a", "s", t0.Add(time.Minute)); err != nil || !ok || p.Tools[0] != "x/y" {
			t.Fatalf("Get: %v %v %v", p, ok, err)
		}
		if _, ok, _ := s.Get(ctx, "a", "s", t0.Add(time.Hour)); ok {
			t.Fatal("an expired plan is live")
		}
		if _, err := s.Create(ctx, plan("a", "s", t0.Add(2*time.Hour), "z/z"), t0.Add(2*time.Hour), lim); err != nil {
			t.Fatalf("an expired plan blocks a new one: %v", err)
		}
	})
	t.Run("replace overwrites a live plan without using a slot", func(t *testing.T) {
		s := mk()
		_, _ = s.Create(ctx, plan("a", "s1", t0, "x/y"), t0, lim)
		_, _ = s.Create(ctx, plan("a", "s2", t0, "x/y"), t0, lim)
		r := plan("a", "s1", t0, "*")
		r.ReplacedBy = "alice"
		if _, err := s.Replace(ctx, r, t0, lim); err != nil {
			t.Fatalf("replace of a live key: %v", err)
		}
		if p, _, _ := s.Get(ctx, "a", "s1", t0); p.ReplacedBy != "alice" || p.Tools[0] != "*" {
			t.Fatalf("not replaced: %+v", p)
		}
		if _, err := s.Replace(ctx, plan("a", "s3", t0, "*"), t0, lim); !errors.Is(err, ports.ErrLimit) {
			t.Fatalf("replace under a new key must respect the agent limit, got %v", err)
		}
	})
	t.Run("limits refuse new keys and never evict a live plan", func(t *testing.T) {
		s := mk()
		_, _ = s.Create(ctx, plan("a", "1", t0, "x"), t0, lim)
		_, _ = s.Create(ctx, plan("a", "2", t0, "x"), t0, lim)
		if _, err := s.Create(ctx, plan("a", "3", t0, "x"), t0, lim); !errors.Is(err, ports.ErrLimit) {
			t.Fatalf("want ErrLimit, got %v", err)
		}
		_, _ = s.Create(ctx, plan("b", "1", t0.Add(30*time.Minute), "x"), t0.Add(30*time.Minute), lim)
		if _, err := s.Create(ctx, plan("c", "1", t0.Add(30*time.Minute), "x"), t0.Add(30*time.Minute), lim); !errors.Is(err, ports.ErrCapacity) {
			t.Fatalf("want ErrCapacity, got %v", err)
		}
		for _, k := range [][2]string{{"a", "1"}, {"a", "2"}, {"b", "1"}} {
			if _, ok, _ := s.Get(ctx, k[0], k[1], t0.Add(30*time.Minute)); !ok {
				t.Fatalf("live plan %v evicted", k)
			}
		}
		// Agent a's plans expire at t0+1h: they make room.
		if _, err := s.Create(ctx, plan("c", "1", t0.Add(61*time.Minute), "x"), t0.Add(61*time.Minute), lim); err != nil {
			t.Fatalf("expired plans did not make room: %v", err)
		}
		if _, err := s.Create(ctx, plan("a", "3", t0.Add(61*time.Minute), "x"), t0.Add(61*time.Minute), lim); err != nil {
			t.Fatalf("expired plans still count against the agent: %v", err)
		}
	})
}

// A2ABindings runs the A2ABindingStore contract (ADR-0048) on stores
// mk returns empty.
func A2ABindings(t *testing.T, mk func() ports.A2ABindingStore) {
	ctx := context.Background()
	ctxRef := func(id string) domain.A2ARef { return domain.A2ARef{Kind: domain.A2AContext, ID: id} }
	bind := func(agent string, ref domain.A2ARef, at time.Time) domain.A2ABinding {
		return domain.A2ABinding{Ref: ref, Agent: agent, Session: "s-" + agent, Created: at, ExpiresAt: at.Add(time.Hour)}
	}
	lim := ports.A2ABindingLimits{Max: 3, PerAgent: 2}

	t.Run("the first identity keeps the ref until it expires", func(t *testing.T) {
		s := mk()
		if got, err := s.Bind(ctx, bind("a", ctxRef("c1"), t0), t0, lim); err != nil || got.Agent != "a" {
			t.Fatalf("first Bind: %+v %v", got, err)
		}
		got, err := s.Bind(ctx, bind("b", ctxRef("c1"), t0.Add(time.Minute)), t0.Add(time.Minute), lim)
		if err != nil || got.Agent != "a" || got.Session != "s-a" || !got.ExpiresAt.Equal(t0.Add(time.Hour)) {
			t.Fatalf("another identity must get the live binding unchanged, got %+v %v", got, err)
		}
		if b, ok, err := s.Get(ctx, ctxRef("c1"), t0.Add(time.Minute)); err != nil || !ok || b.Agent != "a" {
			t.Fatalf("Get: %+v %v %v", b, ok, err)
		}
		// A context and a task with the same id are different refs.
		if got, _ := s.Bind(ctx, bind("b", domain.A2ARef{Kind: domain.A2ATask, ID: "c1"}, t0), t0, lim); got.Agent != "b" {
			t.Fatalf("a task named like a context is another ref: %+v", got)
		}
		if _, ok, _ := s.Get(ctx, ctxRef("c1"), t0.Add(time.Hour)); ok {
			t.Fatal("an expired binding is live")
		}
		if got, err := s.Bind(ctx, bind("b", ctxRef("c1"), t0.Add(time.Hour)), t0.Add(time.Hour), lim); err != nil || got.Agent != "b" {
			t.Fatalf("an expired binding must not hold the ref: %+v %v", got, err)
		}
	})
	t.Run("the owner's use renews the binding", func(t *testing.T) {
		s := mk()
		_, _ = s.Bind(ctx, bind("a", ctxRef("c1"), t0), t0, lim)
		got, err := s.Bind(ctx, bind("a", ctxRef("c1"), t0.Add(50*time.Minute)), t0.Add(50*time.Minute), lim)
		if err != nil || !got.ExpiresAt.Equal(t0.Add(110*time.Minute)) || !got.Created.Equal(t0) {
			t.Fatalf("renewal: %+v %v", got, err)
		}
		if _, ok, _ := s.Get(ctx, ctxRef("c1"), t0.Add(100*time.Minute)); !ok {
			t.Fatal("a renewed binding expired at its first expiry")
		}
	})
	t.Run("nothing but a new binding sets the creation time", func(t *testing.T) {
		// A delegate's time runs from it (AgentPolicy a2a.delegateTTL).
		s := mk()
		_, _ = s.Bind(ctx, bind("a", ctxRef("c1"), t0), t0, lim)
		for _, m := range []int{50, 40, 100, 150} { // renewals, one with an older clock
			for _, agent := range []string{"a", "b"} {
				at := t0.Add(time.Duration(m) * time.Minute)
				got, err := s.Bind(ctx, bind(agent, ctxRef("c1"), at), at, lim)
				if err != nil || got.Agent != "a" || !got.Created.Equal(t0) {
					t.Fatalf("Bind by %s after %d minutes: %+v %v", agent, m, got, err)
				}
				if b, ok, err := s.Get(ctx, ctxRef("c1"), at); err != nil || !ok || !b.Created.Equal(t0) {
					t.Fatalf("Get after %d minutes: %+v %v %v", m, b, ok, err)
				}
			}
		}
		later := t0.Add(211 * time.Minute) // past the last renewal: the id is free
		if got, err := s.Bind(ctx, bind("a", ctxRef("c1"), later), later, lim); err != nil || !got.Created.Equal(later) {
			t.Fatalf("a new binding: %+v %v", got, err)
		}
	})
	t.Run("limits refuse new refs and never evict a live binding", func(t *testing.T) {
		s := mk()
		_, _ = s.Bind(ctx, bind("a", ctxRef("1"), t0), t0, lim)
		_, _ = s.Bind(ctx, bind("a", ctxRef("2"), t0), t0, lim)
		if _, err := s.Bind(ctx, bind("a", ctxRef("3"), t0), t0, lim); !errors.Is(err, ports.ErrLimit) {
			t.Fatalf("want ErrLimit, got %v", err)
		}
		// The owner's use of a ref it holds is not a new ref.
		if _, err := s.Bind(ctx, bind("a", ctxRef("1"), t0), t0, lim); err != nil {
			t.Fatalf("renewal at the limit: %v", err)
		}
		at := t0.Add(30 * time.Minute)
		_, _ = s.Bind(ctx, bind("b", ctxRef("4"), at), at, lim)
		if _, err := s.Bind(ctx, bind("c", ctxRef("5"), at), at, lim); !errors.Is(err, ports.ErrCapacity) {
			t.Fatalf("want ErrCapacity, got %v", err)
		}
		for _, id := range []string{"1", "2", "4"} {
			if _, ok, _ := s.Get(ctx, ctxRef(id), at); !ok {
				t.Fatalf("live binding %s evicted", id)
			}
		}
		// Agent a's bindings expire at t0+1h: they make room.
		later := t0.Add(61 * time.Minute)
		if _, err := s.Bind(ctx, bind("c", ctxRef("5"), later), later, lim); err != nil {
			t.Fatalf("expired bindings did not make room: %v", err)
		}
		if _, err := s.Bind(ctx, bind("a", ctxRef("6"), later), later, lim); err != nil {
			t.Fatalf("expired bindings still count against the agent: %v", err)
		}
	})
}

// ReasoningItems runs the ReasoningItemStore contract (ADR-0049) on
// stores mk returns empty.
func ReasoningItems(t *testing.T, mk func() ports.ReasoningItemStore) {
	ctx := context.Background()
	ttl := time.Hour
	const agent = "spiffe://x/a"
	k := domain.ReasoningKey{Agent: agent, Session: "s1", Model: "m1"}
	lim := ports.ReasoningItemLimits{Max: 4, PerKey: 3}
	known := func(t *testing.T, s ports.ReasoningItemStore, key domain.ReasoningKey, at time.Time, hs ...domain.ValueHash) []bool {
		t.Helper()
		got, err := s.Known(ctx, key, hs, at)
		if err != nil || len(got) != len(hs) {
			t.Fatalf("Known: %v %v", got, err)
		}
		return got
	}
	eq := func(a, b []bool) bool {
		if len(a) != len(b) {
			return false
		}
		for i := range a {
			if a[i] != b[i] {
				return false
			}
		}
		return true
	}

	t.Run("a hash is known only under its own key until it expires", func(t *testing.T) {
		s := mk()
		if err := s.Record(ctx, k, []domain.ValueHash{h(1), h(2)}, t0, ttl, lim); err != nil {
			t.Fatal(err)
		}
		if got := known(t, s, k, t0, h(1), h(2), h(3)); !eq(got, []bool{true, true, false}) {
			t.Fatalf("own key: %v", got)
		}
		for _, other := range []domain.ReasoningKey{
			{Agent: otherAgent, Session: "s1", Model: "m1"},
			{Agent: agent, Session: "s2", Model: "m1"},
			{Agent: agent, Session: "s1", Model: "m2"},
		} {
			if got := known(t, s, other, t0, h(1)); got[0] {
				t.Fatalf("known under another key %+v", other)
			}
		}
		if got := known(t, s, k, t0.Add(ttl), h(1)); got[0] {
			t.Fatal("an expired hash is known")
		}
	})
	t.Run("recording a live hash renews it", func(t *testing.T) {
		s := mk()
		_ = s.Record(ctx, k, []domain.ValueHash{h(1)}, t0, ttl, lim)
		if err := s.Record(ctx, k, []domain.ValueHash{h(1)}, t0.Add(50*time.Minute), ttl, lim); err != nil {
			t.Fatal(err)
		}
		if got := known(t, s, k, t0.Add(100*time.Minute), h(1)); !got[0] {
			t.Fatal("a renewed hash expired at its first expiry")
		}
	})
	t.Run("limits refuse new hashes and never evict a live one", func(t *testing.T) {
		s := mk()
		err := s.Record(ctx, k, []domain.ValueHash{h(1), h(2), h(3), h(4)}, t0, ttl, lim)
		if !errors.Is(err, ports.ErrLimit) {
			t.Fatalf("want ErrLimit past PerKey, got %v", err)
		}
		if got := known(t, s, k, t0, h(1), h(2), h(3), h(4)); !eq(got, []bool{true, true, true, false}) {
			t.Fatalf("the hashes before the one that did not fit are kept: %v", got)
		}
		// Renewing a hash the key holds is not a new hash.
		if err := s.Record(ctx, k, []domain.ValueHash{h(2)}, t0, ttl, lim); err != nil {
			t.Fatalf("renewal at the limit: %v", err)
		}
		k2 := domain.ReasoningKey{Agent: otherAgent, Session: "s1", Model: "m1"}
		at := t0.Add(30 * time.Minute)
		if err := s.Record(ctx, k2, []domain.ValueHash{h(5), h(6)}, at, ttl, lim); !errors.Is(err, ports.ErrCapacity) {
			t.Fatalf("want ErrCapacity past Max, got %v", err)
		}
		if got := known(t, s, k, at, h(1), h(2), h(3)); !eq(got, []bool{true, true, true}) {
			t.Fatalf("live hashes evicted: %v", got)
		}
		if got := known(t, s, k2, at, h(5), h(6)); !eq(got, []bool{true, false}) {
			t.Fatalf("the store holds Max live hashes: %v", got)
		}
		// k's hashes expire at t0+1h (h(2) was renewed at t0): room.
		later := t0.Add(61 * time.Minute)
		if err := s.Record(ctx, k2, []domain.ValueHash{h(6), h(7)}, later, ttl, lim); err != nil {
			t.Fatalf("expired hashes did not make room: %v", err)
		}
		if err := s.Record(ctx, k, []domain.ValueHash{h(8)}, later, ttl, lim); err != nil {
			t.Fatalf("expired hashes still count against the key: %v", err)
		}
	})
	t.Run("an agent's limit counts all its keys, and only its own", func(t *testing.T) {
		s := mk()
		agentLim := ports.ReasoningItemLimits{Max: 8, PerKey: 3, PerAgent: 4}
		session := func(agent, id string) domain.ReasoningKey {
			return domain.ReasoningKey{Agent: agent, Session: id, Model: "m1"}
		}
		a1, a2, a3 := session(agent, "s1"), session(agent, "s2"), session(agent, "s3")
		for _, c := range []struct {
			key domain.ReasoningKey
			hs  []domain.ValueHash
			err error
		}{
			{a1, []domain.ValueHash{h(1), h(2), h(3)}, nil},
			{a2, []domain.ValueHash{h(4)}, nil},
			{a2, []domain.ValueHash{h(5)}, ports.ErrLimit},
			{a3, []domain.ValueHash{h(6)}, ports.ErrLimit},
			{session(otherAgent, "s1"), []domain.ValueHash{h(7), h(8)}, nil},
		} {
			if err := s.Record(ctx, c.key, c.hs, t0, ttl, agentLim); !errors.Is(err, c.err) {
				t.Fatalf("Record %+v: want %v, got %v", c.key, c.err, err)
			}
		}
		if got := known(t, s, a2, t0, h(4), h(5)); !eq(got, []bool{true, false}) {
			t.Fatalf("a refused hash is known, or a live one was evicted: %v", got)
		}
		// Renewing a hash the agent holds is not a new hash.
		if err := s.Record(ctx, a1, []domain.ValueHash{h(1)}, t0.Add(30*time.Minute), ttl, agentLim); err != nil {
			t.Fatalf("renewal at the agent's limit: %v", err)
		}
		// Every hash has expired by t0+90m, and a store may count one for a
		// renewal slack (ttl/40) past that.
		later := t0.Add(2 * ttl)
		if err := s.Record(ctx, a3, []domain.ValueHash{h(6), h(7)}, later, ttl, agentLim); err != nil {
			t.Fatalf("expired hashes did not make room for the agent: %v", err)
		}
	})
}

// SessionsSeen runs the SessionSeenStore contract. mk returns two
// handles on one empty store, as two replicas see it.
func SessionsSeen(t *testing.T, mk func() (a, b ports.SessionSeenStore)) {
	ctx := context.Background()
	ttl := time.Hour
	const agent = "spiffe://x/a"
	first := func(t *testing.T, s ports.SessionSeenStore, who, session string, at time.Time) bool {
		t.Helper()
		got, err := s.FirstSeen(ctx, who, session, at, ttl)
		if err != nil {
			t.Fatalf("FirstSeen(%q, %q): %v", who, session, err)
		}
		return got
	}

	t.Run("a session is first seen once, whichever replica asks", func(t *testing.T) {
		a, b := mk()
		if !first(t, a, agent, "s1", t0) {
			t.Fatal("the first call must be told it is first")
		}
		for name, s := range map[string]ports.SessionSeenStore{"same replica": a, "other replica": b} {
			if first(t, s, agent, "s1", t0.Add(time.Minute)) {
				t.Fatalf("%s: a session seen is first again", name)
			}
		}
	})
	t.Run("agents and sessions are told apart", func(t *testing.T) {
		a, b := mk()
		for _, id := range [][2]string{
			{agent, "s1"}, {otherAgent, "s1"}, {agent, "s2"}, {agent, ""},
			// Joining agent and session would make these two one.
			{"ab", "c"}, {"a", "bc"},
		} {
			if !first(t, a, id[0], id[1], t0) || first(t, b, id[0], id[1], t0) {
				t.Fatalf("%q: not first once, then seen", id)
			}
		}
	})
	t.Run("a session seen again after the TTL is new, and renewed", func(t *testing.T) {
		a, b := mk()
		first(t, a, agent, "s1", t0)
		later := t0.Add(2 * ttl)
		if !first(t, b, agent, "s1", later) {
			t.Fatal("an expired session is not new")
		}
		if first(t, a, agent, "s1", later.Add(time.Minute)) {
			t.Fatal("a session seen again after its expiry is new twice")
		}
	})
	t.Run("one of many replicas asking at once is first", func(t *testing.T) {
		a, b := mk()
		const askers = 16
		var wg sync.WaitGroup
		var firsts atomic.Int32
		for i := range askers {
			s := []ports.SessionSeenStore{a, b}[i%2]
			wg.Go(func() {
				if got, err := s.FirstSeen(ctx, agent, "race", t0, ttl); err != nil {
					t.Error(err)
				} else if got {
					firsts.Add(1)
				}
			})
		}
		wg.Wait()
		if n := firsts.Load(); n != 1 {
			t.Fatalf("%d of %d concurrent askers were told they were first, want exactly 1", n, askers)
		}
	})
}

// PlaybookRuns runs the PlaybookRunStore contract. mk returns two
// handles on one empty store, as two replicas see it.
func PlaybookRuns(t *testing.T, mk func() (a, b ports.PlaybookRunStore)) {
	ctx := context.Background()
	const window = time.Hour
	admit := func(t *testing.T, s ports.PlaybookRunStore, pb, agent string, at time.Time, maxRuns int) domain.PlaybookAdmission {
		t.Helper()
		got, err := s.Admit(ctx, pb, agent, at, window, maxRuns)
		if err != nil {
			t.Fatalf("Admit(%q, %q): %v", pb, agent, err)
		}
		return got
	}

	t.Run("the limit counts runs over every replica", func(t *testing.T) {
		a, b := mk()
		var got []domain.PlaybookAdmission
		for i, agent := range []string{"spiffe://x/a1", "spiffe://x/a2", "spiffe://x/a3", "spiffe://x/a4"} {
			got = append(got, admit(t, []ports.PlaybookRunStore{a, b}[i%2], "p", agent, t0.Add(time.Duration(i)*time.Second), 2))
		}
		want := []domain.PlaybookAdmission{domain.AdmitRun, domain.AdmitRun, domain.AdmitLimited, domain.AdmitLimited}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("admissions %v, want %v: N replicas must not allow N times maxRuns", got, want)
		}
	})
	t.Run("an agent is acted on once per window, whichever replica sees it", func(t *testing.T) {
		a, b := mk()
		if got := admit(t, a, "p", agent0, t0, 5); got != domain.AdmitRun {
			t.Fatalf("first trigger: %v", got)
		}
		for name, s := range map[string]ports.PlaybookRunStore{"same replica": a, "other replica": b} {
			if got := admit(t, s, "p", agent0, t0.Add(time.Minute), 5); got != domain.AdmitSkip {
				t.Fatalf("%s: a second trigger in the window is %v, want skip", name, got)
			}
		}
	})
	t.Run("an agent over the limit is recorded once", func(t *testing.T) {
		a, b := mk()
		admit(t, a, "p", "spiffe://x/a1", t0, 1)
		if got := admit(t, b, "p", agent0, t0, 1); got != domain.AdmitLimited {
			t.Fatalf("over the limit: %v", got)
		}
		if got := admit(t, a, "p", agent0, t0.Add(time.Minute), 1); got != domain.AdmitSkip {
			t.Fatalf("a limited agent triggers again: %v, want skip", got)
		}
	})
	t.Run("the window ends the limit", func(t *testing.T) {
		a, b := mk()
		admit(t, a, "p", agent0, t0, 1)
		later := t0.Add(window + time.Minute)
		if got := admit(t, b, "p", agent0, later, 1); got != domain.AdmitRun {
			t.Fatalf("after the window: %v, want run", got)
		}
	})
	t.Run("playbooks and agents are told apart", func(t *testing.T) {
		a, b := mk()
		// Joining playbook and agent would make these two one.
		for _, id := range [][2]string{{"p", agent0}, {"q", agent0}, {"p", otherAgent}, {"ab", "c"}, {"a", "bc"}, {"p", ""}} {
			if got := admit(t, a, id[0], id[1], t0, 1000); got != domain.AdmitRun {
				t.Fatalf("%q: %v, want run", id, got)
			}
			if got := admit(t, b, id[0], id[1], t0, 1000); got != domain.AdmitSkip {
				t.Fatalf("%q again: %v, want skip", id, got)
			}
		}
		// One playbook's runs do not count against another's limit.
		if got := admit(t, b, "other", agent0, t0, 1); got != domain.AdmitRun {
			t.Fatalf("another playbook: %v, want run", got)
		}
	})
	t.Run("concurrent triggers from many replicas run at most maxRuns", func(t *testing.T) {
		a, b := mk()
		const askers, maxRuns = 24, 5
		var wg sync.WaitGroup
		var runs, limited atomic.Int32
		for i := range askers {
			s := []ports.PlaybookRunStore{a, b}[i%2]
			wg.Go(func() {
				got, err := s.Admit(ctx, "race", fmt.Sprintf("spiffe://x/c%d", i), t0, window, maxRuns)
				switch {
				case err != nil:
					t.Error(err)
				case got == domain.AdmitRun:
					runs.Add(1)
				case got == domain.AdmitLimited:
					limited.Add(1)
				}
			})
		}
		wg.Wait()
		if runs.Load() != maxRuns || limited.Load() != askers-maxRuns {
			t.Fatalf("%d runs and %d limited of %d, want %d and %d", runs.Load(), limited.Load(), askers, maxRuns, askers-maxRuns)
		}
	})
	t.Run("concurrent triggers for one agent act once", func(t *testing.T) {
		a, b := mk()
		var wg sync.WaitGroup
		var acted atomic.Int32
		for i := range 16 {
			s := []ports.PlaybookRunStore{a, b}[i%2]
			wg.Go(func() {
				got, err := s.Admit(ctx, "same", agent0, t0, window, 5)
				if err != nil {
					t.Error(err)
				} else if got != domain.AdmitSkip {
					acted.Add(1)
				}
			})
		}
		wg.Wait()
		if acted.Load() != 1 {
			t.Fatalf("%d of 16 concurrent triggers for one agent acted, want 1", acted.Load())
		}
	})
}

// PolicyMarks runs the PolicyMarkStore contract. mk returns two
// handles on one empty store, as two guard pods see it.
func PolicyMarks(t *testing.T, mk func() (a, b ports.PolicyMarkStore)) {
	ctx := context.Background()
	const dir = "/etc/cigua/policy"
	raise := func(t *testing.T, s ports.PolicyMarkStore, d string, at time.Time) time.Time {
		t.Helper()
		got, err := s.Raise(ctx, d, at)
		if err != nil {
			t.Fatalf("Raise(%q): %v", d, err)
		}
		return got
	}
	marks := func(t *testing.T, s ports.PolicyMarkStore, dirs ...string) map[string]time.Time {
		t.Helper()
		got, err := s.Marks(ctx, dirs)
		if err != nil {
			t.Fatalf("Marks(%q): %v", dirs, err)
		}
		return got
	}

	t.Run("a new pod reads the mark another pod raised", func(t *testing.T) {
		a, b := mk()
		if got := marks(t, b, dir); len(got) != 0 {
			t.Fatalf("an empty store holds marks: %v", got)
		}
		if got := raise(t, a, dir, t0); !got.Equal(t0) {
			t.Fatalf("Raise returned %v, want %v", got, t0)
		}
		if got := marks(t, b, dir); len(got) != 1 || !got[dir].Equal(t0) {
			t.Fatalf("the other pod reads %v, want %s at %v", got, dir, t0)
		}
	})
	t.Run("a mark is never lowered", func(t *testing.T) {
		a, b := mk()
		raise(t, a, dir, t0)
		for name, s := range map[string]ports.PolicyMarkStore{"same pod": a, "other pod": b} {
			// An older signed bundle, written by whoever can write bundles.
			if got := raise(t, s, dir, t0.Add(-time.Hour)); !got.Equal(t0) {
				t.Fatalf("%s: Raise to an older time returned %v, want the mark %v", name, got, t0)
			}
			if got := raise(t, s, dir, t0); !got.Equal(t0) {
				t.Fatalf("%s: Raise to the same time returned %v", name, got)
			}
			if got := marks(t, s, dir); !got[dir].Equal(t0) {
				t.Fatalf("%s: the mark is %v after an older Raise, want %v", name, got[dir], t0)
			}
		}
		if got := raise(t, b, dir, t0.Add(time.Hour)); !got.Equal(t0.Add(time.Hour)) {
			t.Fatalf("a later Raise returned %v", got)
		}
		if got := marks(t, a, dir); !got[dir].Equal(t0.Add(time.Hour)) {
			t.Fatalf("the mark is %v, want it raised", got[dir])
		}
	})
	t.Run("directories are told apart", func(t *testing.T) {
		a, b := mk()
		dirs := []string{"/etc/policy", "/etc/policy/", "/etc/Policy", "/etc/policy/x", "/etc", "", "a", "A", "é", "e\u0301"}
		for i, d := range dirs {
			raise(t, a, d, t0.Add(time.Duration(i)*time.Minute))
		}
		got := marks(t, b, dirs...)
		if len(got) != len(dirs) {
			t.Fatalf("%d marks, want %d: %v", len(got), len(dirs), got)
		}
		for i, d := range dirs {
			if !got[d].Equal(t0.Add(time.Duration(i) * time.Minute)) {
				t.Fatalf("mark of %q is %v: directories share a mark", d, got[d])
			}
		}
		if only := marks(t, b, "/etc/policy"); len(only) != 1 {
			t.Fatalf("Marks of one directory returned %v", only)
		}
	})
	t.Run("concurrent raises keep the latest", func(t *testing.T) {
		a, b := mk()
		const raisers = 16
		var wg sync.WaitGroup
		for i := range raisers {
			s := []ports.PolicyMarkStore{a, b}[i%2]
			at := t0.Add(time.Duration(i) * time.Minute)
			wg.Go(func() {
				if got, err := s.Raise(ctx, dir, at); err != nil {
					t.Error(err)
				} else if got.Before(at) {
					t.Errorf("Raise(%v) returned the earlier mark %v", at, got)
				}
			})
		}
		wg.Wait()
		want := t0.Add((raisers - 1) * time.Minute)
		if got := marks(t, a, dir); !got[dir].Equal(want) {
			t.Fatalf("mark %v, want the latest raise %v", got[dir], want)
		}
	})
}
