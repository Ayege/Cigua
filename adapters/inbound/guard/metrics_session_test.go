package guard

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/core/ports/fakes"
	"github.com/prometheus/client_golang/prometheus"
)

// sample returns the value of a counter, or the sample count and sum of a
// histogram, whose labels include every pair in labels.
func sample(t *testing.T, reg *prometheus.Registry, name string, labels map[string]string) (value, sum float64) {
	t.Helper()
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range mfs {
		if mf.GetName() != name {
			continue
		}
		for _, m := range mf.GetMetric() {
			n := 0
			for _, lp := range m.GetLabel() {
				if v, ok := labels[lp.GetName()]; ok && v == lp.GetValue() {
					n++
				}
			}
			if n != len(labels) {
				continue
			}
			if h := m.GetHistogram(); h != nil {
				return float64(h.GetSampleCount()), h.GetSampleSum()
			}
			return m.GetCounter().GetValue(), 0
		}
	}
	return 0, 0
}

// The approval and flow metrics (B248): the flow-control hit rate by mode,
// approvals per session as two counters, and how long humans take to
// decide. No series carries an agent or a session: sessions are counted
// once each, by a hash the metrics keep in memory.
func TestApprovalAndFlowMetrics(t *testing.T) {
	reg := prometheus.NewRegistry()
	m := NewMetrics(reg)
	for _, o := range []app.ToolCallOutcome{
		{Agent: "spiffe://a/bot", Session: "task-1", FlowMode: domain.FlowStrict, FlowHit: true},
		{Agent: "spiffe://a/bot", Session: "task-1", FlowMode: domain.FlowStrict, FlowHit: true},
		{Agent: "spiffe://a/bot", Session: "task-2", FlowMode: domain.FlowStrict},
		{Agent: "spiffe://a/other", Session: "task-1", FlowMode: domain.FlowMonitor, FlowHit: true}, // another agent's task-1
		{Agent: "spiffe://a/bot", Session: "", FlowMode: "\n# HELP forged"},                         // no session: the agent's shared one
		{Agent: "spiffe://a/bot", Session: "", FlowMode: domain.FlowApprove},
	} {
		m.ToolCallDecided(o)
	}
	m.ApprovalsRequested.Inc()
	m.ApprovalDecided(true, 90*time.Second)
	m.ApprovalDecided(false, 10*time.Minute)
	m.ApprovalsExpired.Inc()

	for _, c := range []struct {
		labels map[string]string
		want   float64
	}{
		{map[string]string{"mode": "strict", "outcome": "hit"}, 2},
		{map[string]string{"mode": "strict", "outcome": "clear"}, 1},
		{map[string]string{"mode": "monitor", "outcome": "hit"}, 1},
		{map[string]string{"mode": "other", "outcome": "clear"}, 1},
		{map[string]string{"mode": "approve", "outcome": "clear"}, 1},
	} {
		if got, _ := sample(t, reg, "cigua_flow_checks_total", c.labels); got != c.want {
			t.Errorf("cigua_flow_checks_total%v = %v, want %v", c.labels, got, c.want)
		}
	}
	if got, _ := sample(t, reg, "cigua_tool_call_sessions_total", nil); got != 4 {
		t.Errorf("cigua_tool_call_sessions_total = %v, want 4 (task-1 and task-2 of bot, task-1 of other, bot without a session)", got)
	}
	if got, _ := sample(t, reg, "cigua_approvals_requested_total", nil); got != 1 {
		t.Errorf("cigua_approvals_requested_total = %v, want 1", got)
	}
	if n, sum := sample(t, reg, "cigua_approval_wait_seconds", map[string]string{"decision": "approved"}); n != 1 || sum != 90 {
		t.Errorf("approved waits: %v observations, %vs, want 1 and 90s", n, sum)
	}
	if n, sum := sample(t, reg, "cigua_approval_wait_seconds", map[string]string{"decision": "denied"}); n != 1 || sum != 600 {
		t.Errorf("denied waits: %v observations, %vs, want 1 and 600s", n, sum)
	}
	if got, _ := sample(t, reg, "cigua_approvals_expired_total", nil); got != 1 {
		t.Errorf("cigua_approvals_expired_total = %v, want 1 (B455)", got)
	}
	mfs, _ := reg.Gather()
	for _, mf := range mfs {
		for _, s := range mf.GetMetric() {
			for _, lp := range s.GetLabel() {
				if lp.GetName() == "session" || lp.GetName() == "agent" {
					t.Errorf("%s has a %s label", mf.GetName(), lp.GetName())
				}
			}
		}
	}
}

// The sessions the metrics remember are bounded: a client that opens
// sessions without end costs at most two generations of hashes. A session
// seen in the last generation is not counted again.
func TestToolCallSessionsAreBounded(t *testing.T) {
	reg := prometheus.NewRegistry()
	m := NewMetrics(reg)
	seen := func(i int) {
		m.ToolCallDecided(app.ToolCallOutcome{Agent: "spiffe://a/bot", Session: fmt.Sprint("s-", i), FlowMode: domain.FlowApprove})
	}
	for i := range 3 * maxSessionsSeen {
		seen(i)
		if n := len(m.sessions) + len(m.oldSessions); n > 2*maxSessionsSeen {
			t.Fatalf("%d session hashes kept after %d sessions, want at most %d", n, i+1, 2*maxSessionsSeen)
		}
	}
	seen(3*maxSessionsSeen - maxSessionsSeen/2) // in the current or the last generation
	if got, _ := sample(t, reg, "cigua_tool_call_sessions_total", nil); got != 3*maxSessionsSeen {
		t.Fatalf("cigua_tool_call_sessions_total = %v, want %d: a recent session counted again", got, 3*maxSessionsSeen)
	}
	seen(0) // forgotten two generations ago: counts again
	if got, _ := sample(t, reg, "cigua_tool_call_sessions_total", nil); got != 3*maxSessionsSeen+1 {
		t.Fatalf("cigua_tool_call_sessions_total = %v, want %d", got, 3*maxSessionsSeen+1)
	}
}

// countingSeen counts the questions its store is asked.
type countingSeen struct {
	ports.SessionSeenStore
	asked int
}

func (c *countingSeen) FirstSeen(ctx context.Context, agent, session string, now time.Time, ttl time.Duration) (bool, error) {
	c.asked++
	return c.SessionSeenStore.FirstSeen(ctx, agent, session, now, ttl)
}

// B454: replicas with a shared store count a session once between them, and
// ask the store once per session each, not on every call.
func TestToolCallSessionsAreCountedOnceAcrossReplicas(t *testing.T) {
	shared := &fakes.SessionsSeen{}
	var replicas []*Metrics
	var regs []*prometheus.Registry
	var asks []*countingSeen
	for range 3 {
		reg := prometheus.NewRegistry()
		m := NewMetrics(reg)
		c := &countingSeen{SessionSeenStore: shared}
		m.ShareSessions(c, time.Hour)
		replicas, regs, asks = append(replicas, m), append(regs, reg), append(asks, c)
	}
	call := func(m *Metrics, session string) {
		m.ToolCallDecided(app.ToolCallOutcome{Agent: "spiffe://a/bot", Session: session, FlowMode: domain.FlowApprove})
	}
	// Ten sessions, each reaching every replica, three calls each.
	for range 3 {
		for i := range 10 {
			for _, m := range replicas {
				call(m, fmt.Sprint("task-", i))
			}
		}
	}
	total := 0.0
	for _, reg := range regs {
		got, _ := sample(t, reg, "cigua_tool_call_sessions_total", nil)
		total += got
	}
	if total != 10 {
		t.Fatalf("cigua_tool_call_sessions_total sums to %v over three replicas, want 10", total)
	}
	for i, c := range asks {
		if c.asked != 10 {
			t.Errorf("replica %d asked the shared store %d times, want once per session (10)", i, c.asked)
		}
	}
}

// B454: a store error neither blocks the call nor counts the session twice.
func TestToolCallSessionsSurviveAStoreError(t *testing.T) {
	shared := &fakes.SessionsSeen{Err: errors.New("nats is down")}
	reg := prometheus.NewRegistry()
	m := NewMetrics(reg)
	m.ShareSessions(shared, time.Hour)
	call := func(session string) {
		m.ToolCallDecided(app.ToolCallOutcome{Agent: "spiffe://a/bot", Session: session, FlowMode: domain.FlowApprove})
	}
	call("task-1")
	call("task-1")
	if got, _ := sample(t, reg, "cigua_tool_call_sessions_total", nil); got != 0 {
		t.Fatalf("a session the store could not place is counted: %v", got)
	}
	if got, _ := sample(t, reg, "cigua_flow_store_errors_total", map[string]string{"op": "session_seen"}); got != 1 {
		t.Fatalf("session_seen errors = %v, want 1 (the replica does not ask again for a session it asked about)", got)
	}
	if got, _ := sample(t, reg, "cigua_flow_checks_total", map[string]string{"mode": "approve", "outcome": "clear"}); got != 2 {
		t.Fatalf("the flow check of a call is lost with the store: %v", got)
	}
	shared.Err = nil
	call("task-1") // seen by this replica: not asked, not counted
	call("task-2")
	if got, _ := sample(t, reg, "cigua_tool_call_sessions_total", nil); got != 1 {
		t.Fatalf("after the store recovers: %v sessions, want 1 (task-2)", got)
	}
}
