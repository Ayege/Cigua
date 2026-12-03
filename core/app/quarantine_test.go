package app

import (
	"testing"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports/fakes"
)

func TestQuarantines(t *testing.T) {
	clk := &fakes.Clock{T: t0}
	q := &Quarantines{Clock: clk}
	for _, bad := range []domain.Quarantine{{Agent: "spiffe://a/*", By: "alice"}, {Agent: "spiffe://a/b"}, {Agent: "spiffe://a/b", By: "spiffe://a/b"}} {
		if _, err := q.Add(bad); err == nil {
			t.Errorf("%+v must be refused", bad)
		}
	}
	if _, err := q.Add(domain.Quarantine{Agent: "spiffe://a/b", By: "alice", Reason: "hijacked"}); err != nil {
		t.Fatal(err)
	}
	q.SetSource(func() []domain.Quarantine {
		return []domain.Quarantine{{Agent: "spiffe://a/c", Source: "crd", Until: t0.Add(time.Minute)}}
	})
	if _, ok := q.Get("spiffe://a/b"); !ok {
		t.Fatal("runtime entry")
	}
	if _, ok := q.Get("spiffe://a/c"); !ok {
		t.Fatal("CRD entry")
	}
	if len(q.List()) != 2 {
		t.Fatalf("list: %+v", q.List())
	}
	clk.T = clk.T.Add(2 * time.Minute)
	if _, ok := q.Get("spiffe://a/c"); ok {
		t.Fatal("expired entry")
	}
	if !q.Lift("spiffe://a/b") || q.Lift("spiffe://a/b") {
		t.Fatal("lift once")
	}
	if _, ok := (*Quarantines)(nil).Get("x"); ok {
		t.Fatal("nil")
	}
}

func TestRuntimeQuarantineExpiryIsRecorded(t *testing.T) {
	clk := &fakes.Clock{T: t0}
	sink := &decisionSink{}
	q := &Quarantines{Clock: clk, Decisions: &DecisionLog{Publisher: sink, Clock: clk, IDs: &fakes.IDGen{}}}
	if _, err := q.Add(domain.Quarantine{Agent: "spiffe://a/b", By: "alice", Reason: "incident", Until: t0.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	clk.T = t0.Add(2 * time.Minute)
	for range 3 { // read on every request: the release is recorded once
		if _, ok := q.Get("spiffe://a/b"); ok {
			t.Fatal("expired quarantine still applies")
		}
	}
	var released int
	for _, e := range sink.events {
		if e.Kind == domain.KindReleased && e.Agent == "spiffe://a/b" {
			released++
		}
	}
	if released != 1 {
		t.Fatalf("want one release event for the expiry, got %d: %+v", released, sink.events)
	}
	if len(q.runtime) != 0 {
		t.Fatalf("expired entry kept in memory: %+v", q.runtime)
	}
	if q.Lift("spiffe://a/b") {
		t.Fatal("an expired quarantine has nothing left to lift")
	}
}
