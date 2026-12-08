package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/core/ports/fakes"
)

var t0 = time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)

func refund(order string) domain.ToolCall {
	return domain.ToolCall{Agent: "spiffe://a/bot", Server: "payments", Tool: "refund", Arguments: map[string]any{"order": order}}
}

func approvals(st *MemoryApprovals) *app.ApproveToolCalls {
	return &app.ApproveToolCalls{Store: st, Clock: &fakes.Clock{T: t0}, IDs: &fakes.IDGen{}, TTL: time.Hour}
}

// concurrently runs f parallel times at once and waits for them all.
func concurrently(parallel int, f func(i int)) {
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < parallel; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			f(i)
		}()
	}
	close(start)
	wg.Wait()
}

func TestMemoryApprovalsUpdateIsCompareAndSwap(t *testing.T) {
	ctx := context.Background()
	st := &MemoryApprovals{}
	if _, err := st.Create(ctx, domain.Approval{ID: "a1", Status: domain.ApprovalApproved}, t0, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Create(ctx, domain.Approval{ID: "a1"}, t0, 0); !errors.Is(err, ports.ErrConflict) {
		t.Fatalf("creating an existing id = %v, want ErrConflict", err)
	}
	first, _, _ := st.Get(ctx, "a1")
	second, _, _ := st.Get(ctx, "a1")
	if first.Version == "" {
		t.Fatal("a stored approval must carry a version")
	}
	first.Status = domain.ApprovalUsed
	if err := st.Update(ctx, first); err != nil {
		t.Fatalf("update with the version that was read: %v", err)
	}
	second.Status = domain.ApprovalUsed
	if err := st.Update(ctx, second); !errors.Is(err, ports.ErrConflict) {
		t.Fatalf("update with a stale version = %v, want ErrConflict", err)
	}
	if err := st.Update(ctx, domain.Approval{ID: "a1", Status: domain.ApprovalPending}); !errors.Is(err, ports.ErrConflict) {
		t.Fatalf("update without a version = %v, want ErrConflict", err)
	}
	if err := st.Update(ctx, domain.Approval{ID: "gone", Version: "1"}); !errors.Is(err, ports.ErrConflict) {
		t.Fatalf("update of an unknown approval = %v, want ErrConflict", err)
	}
	if got, _, _ := st.Get(ctx, "a1"); got.Status != domain.ApprovalUsed || got.Version == second.Version {
		t.Fatalf("stored approval after the refused updates: %+v", got)
	}
}

func ids(as []domain.Approval) string {
	var out []string
	for _, a := range as {
		out = append(out, a.ID)
	}
	return strings.Join(out, ",")
}

func TestMemoryApprovalsSelectAndPrune(t *testing.T) {
	ctx := context.Background()
	st := &MemoryApprovals{}
	live, past := t0.Add(time.Hour), t0.Add(-time.Hour)
	for i, a := range []domain.Approval{
		{ID: "bot-waiting", Agent: "spiffe://a/bot", CallHash: "h1", Status: domain.ApprovalPending, ExpiresAt: live},
		{ID: "bot-stale", Agent: "spiffe://a/bot", CallHash: "h1", Status: domain.ApprovalPending, ExpiresAt: past},
		{ID: "bot-denied", Agent: "spiffe://a/bot", CallHash: "h2", Status: domain.ApprovalDenied, ExpiresAt: live},
		{ID: "other-waiting", Agent: "spiffe://a/other", CallHash: "h3", Status: domain.ApprovalPending, ExpiresAt: live},
	} {
		a.Created = t0.Add(time.Duration(i) * time.Second)
		if _, err := st.Create(ctx, a, t0, 0); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name string
		q    domain.ApprovalQuery
		want string
	}{
		{"all, oldest first", domain.ApprovalQuery{Now: t0}, "bot-waiting,bot-stale,bot-denied,other-waiting"},
		{"pending at now", domain.ApprovalQuery{Status: domain.ApprovalPending, Now: t0}, "bot-waiting,other-waiting"},
		{"expired at now", domain.ApprovalQuery{Status: domain.ApprovalExpired, Now: t0}, "bot-stale"},
		{"one agent", domain.ApprovalQuery{Agent: "spiffe://a/bot", Now: t0}, "bot-waiting,bot-stale,bot-denied"},
		{"one agent, pending", domain.ApprovalQuery{Agent: "spiffe://a/bot", Status: domain.ApprovalPending, Now: t0}, "bot-waiting"},
		{"unknown agent", domain.ApprovalQuery{Agent: "spiffe://a/none", Now: t0}, ""},
	} {
		if got, err := st.Select(ctx, tc.q); err != nil || ids(got) != tc.want {
			t.Errorf("Select %s = %q %v, want %q", tc.name, ids(got), err, tc.want)
		}
	}

	// An update keeps the indexes; a prune removes from them too.
	denied, _, _ := st.Get(ctx, "bot-waiting")
	denied.Status = domain.ApprovalDenied
	if err := st.Update(ctx, denied); err != nil {
		t.Fatal(err)
	}
	if got, _ := st.FindByHash(ctx, "h1"); ids(got) != "bot-waiting,bot-stale" {
		t.Fatalf("FindByHash after an update = %q", ids(got))
	}
	n, err := st.Prune(ctx, func(a domain.Approval) bool { return a.Status == domain.ApprovalDenied })
	if err != nil || n != 2 {
		t.Fatalf("Prune = %d %v, want the 2 denied approvals", n, err)
	}
	if _, ok, _ := st.Get(ctx, "bot-denied"); ok {
		t.Fatal("a pruned approval is still stored")
	}
	if got, _ := st.FindByHash(ctx, "h1"); ids(got) != "bot-stale" {
		t.Fatalf("FindByHash after the prune = %q", ids(got))
	}
	if got, _ := st.FindByHash(ctx, "h2"); len(got) != 0 {
		t.Fatalf("FindByHash of a pruned approval = %q", ids(got))
	}
	if got, _ := st.Select(ctx, domain.ApprovalQuery{Agent: "spiffe://a/bot", Now: t0}); ids(got) != "bot-stale" {
		t.Fatalf("Select by agent after the prune = %q", ids(got))
	}
	if got, _ := st.List(ctx, ""); ids(got) != "bot-stale,other-waiting" {
		t.Fatalf("List after the prune = %q", ids(got))
	}
}

func TestFinishedApprovalsAreRemovedAfterRetention(t *testing.T) {
	ctx := context.Background()
	st := &MemoryApprovals{}
	clock := &fakes.Clock{T: t0}
	uc := &app.ApproveToolCalls{Store: st, Clock: clock, IDs: &fakes.IDGen{}, TTL: time.Hour, Retention: 24 * time.Hour}
	request := func(order string) domain.Approval {
		t.Helper()
		a, err := uc.Request(ctx, refund(order), "refund needs approval")
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	stored := func() string {
		t.Helper()
		all, err := st.List(ctx, "")
		if err != nil {
			t.Fatal(err)
		}
		return ids(all)
	}
	undecided, denied, used := request("undecided"), request("denied"), request("used")
	if _, err := uc.Decide(ctx, denied.ID, false, "alice", "wrong order"); err != nil {
		t.Fatal(err)
	}
	if _, err := uc.Decide(ctx, used.ID, true, "alice", ""); err != nil {
		t.Fatal(err)
	}
	if ok, _, err := uc.Consume(ctx, refund("used")); !ok || err != nil {
		t.Fatalf("consume: %v %v", ok, err)
	}
	everything := ids([]domain.Approval{undecided, denied, used})

	// Within the retention period finished approvals stay listed.
	clock.T = t0.Add(23 * time.Hour)
	if as, _ := uc.List(ctx, domain.ApprovalExpired, ""); ids(as) != undecided.ID {
		t.Fatalf("expired approvals within retention = %q, want %s", ids(as), undecided.ID)
	}
	if got := stored(); got != everything {
		t.Fatalf("stored within retention = %q, want %q", got, everything)
	}

	// Denied and used were finished at t0, the undecided one at its expiry.
	clock.T = t0.Add(24*time.Hour + 30*time.Minute)
	if _, err := uc.List(ctx, "", ""); err != nil {
		t.Fatal(err)
	}
	if got := stored(); got != undecided.ID {
		t.Fatalf("stored 24h30m later = %q, want only %s (expired 23h30m ago)", got, undecided.ID)
	}
	clock.T = t0.Add(25 * time.Hour)
	later := request("later")
	if got := stored(); got != later.ID {
		t.Fatalf("stored 25h later = %q, want only the new request %s", got, later.ID)
	}
}

// A retention shorter than the approval TTL never removes a denial that
// still stands, so pruning cannot reopen a denied call (T182).
func TestRetentionNeverCutsAStandingDenial(t *testing.T) {
	ctx := context.Background()
	clock := &fakes.Clock{T: t0}
	uc := &app.ApproveToolCalls{Store: &MemoryApprovals{}, Clock: clock, IDs: &fakes.IDGen{}, TTL: 2 * time.Hour, Retention: time.Minute}
	a, err := uc.Request(ctx, refund("o1"), "refund needs approval")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := uc.Decide(ctx, a.ID, false, "alice", "not this refund"); err != nil {
		t.Fatal(err)
	}
	clock.T = t0.Add(90 * time.Minute)
	if _, err := uc.List(ctx, "", ""); err != nil { // sweeps
		t.Fatal(err)
	}
	if _, err := uc.Request(ctx, refund("o1"), "refund needs approval"); !errors.Is(err, app.ErrApprovalDenied) {
		t.Fatalf("a retry within the TTL of the denial = %v, want ErrApprovalDenied", err)
	}
}

func TestApprovalIsUsedOnceUnderConcurrentCalls(t *testing.T) {
	const rounds, parallel = 300, 16
	ctx := context.Background()
	for r := 0; r < rounds; r++ {
		uc := approvals(&MemoryApprovals{})
		call := refund("o1")
		a, err := uc.Request(ctx, call, "refund needs approval")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := uc.Decide(ctx, a.ID, true, "alice", "ok"); err != nil {
			t.Fatal(err)
		}
		var used atomic.Int64
		concurrently(parallel, func(int) {
			ok, _, err := uc.Consume(ctx, call)
			if err != nil {
				t.Errorf("consume: %v", err)
			}
			if ok {
				used.Add(1)
			}
		})
		if used.Load() != 1 {
			t.Fatalf("round %d: one approval authorized %d calls, want exactly 1", r, used.Load())
		}
	}
}

func TestApprovalHasOneDecisionUnderConcurrentDeciders(t *testing.T) {
	const rounds = 2000
	ctx := context.Background()
	for r := 0; r < rounds; r++ {
		st := &MemoryApprovals{}
		uc := approvals(st)
		a, err := uc.Request(ctx, refund("o1"), "refund needs approval")
		if err != nil {
			t.Fatal(err)
		}
		var errApprove, errDeny error
		concurrently(2, func(i int) {
			if i == 0 {
				_, errApprove = uc.Decide(ctx, a.ID, true, "alice", "")
			} else {
				_, errDeny = uc.Decide(ctx, a.ID, false, "bob", "not this one")
			}
		})
		if (errApprove == nil) == (errDeny == nil) {
			t.Fatalf("round %d: approve = %v, deny = %v, want exactly one winner", r, errApprove, errDeny)
		}
		lost := errApprove
		want := domain.ApprovalDenied
		if errApprove == nil {
			lost, want = errDeny, domain.ApprovalApproved
		}
		if !errors.Is(lost, app.ErrApprovalNotPending) {
			t.Fatalf("round %d: the losing decision = %v, want ErrApprovalNotPending", r, lost)
		}
		if got, _, _ := st.Get(ctx, a.ID); got.Status != want {
			t.Fatalf("round %d: stored status %s, want the winner's %s", r, got.Status, want)
		}
	}
}

// The per-agent cap holds when requests race: the store checks and creates
// in one step (B88).
func TestPendingCapHoldsUnderConcurrentRequests(t *testing.T) {
	const rounds, parallel, limit = 200, 16, 3
	ctx := context.Background()
	for r := 0; r < rounds; r++ {
		st := &MemoryApprovals{}
		uc := approvals(st)
		uc.MaxPending = limit
		var refused atomic.Int64
		concurrently(parallel, func(i int) {
			_, err := uc.Request(ctx, refund(fmt.Sprintf("o%d", i)), "refund needs approval")
			switch {
			case errors.Is(err, app.ErrApprovalLimit):
				refused.Add(1)
			case err != nil:
				t.Errorf("request: %v", err)
			}
		})
		pending, _ := st.List(ctx, domain.ApprovalPending)
		if len(pending) != limit || refused.Load() != parallel-limit {
			t.Fatalf("round %d: %d pending and %d refused, want %d and %d", r, len(pending), refused.Load(), limit, parallel-limit)
		}
	}
}

// Identical first calls sent at once share one pending approval (B88).
func TestIdenticalFirstCallsShareOnePendingApproval(t *testing.T) {
	const rounds, parallel = 200, 16
	ctx := context.Background()
	for r := 0; r < rounds; r++ {
		st := &MemoryApprovals{}
		uc := approvals(st)
		got := make([]string, parallel)
		concurrently(parallel, func(i int) {
			a, err := uc.Request(ctx, refund("o1"), "refund needs approval")
			if err != nil {
				t.Errorf("request: %v", err)
			}
			got[i] = a.ID
		})
		pending, _ := st.List(ctx, domain.ApprovalPending)
		if len(pending) != 1 {
			t.Fatalf("round %d: %d pending approvals for one call, want 1", r, len(pending))
		}
		for _, id := range got {
			if id != pending[0].ID {
				t.Fatalf("round %d: a caller got %q, want the one pending approval %s", r, id, pending[0].ID)
			}
		}
	}
}
