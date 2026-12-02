package app

import (
	"testing"
	"time"

	"github.com/thureon/thureon/core/domain"
	"github.com/thureon/thureon/core/ports/fakes"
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
