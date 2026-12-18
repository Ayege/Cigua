package domain

import (
	"testing"
	"time"
)

// B500: the rule every playbook rate limit store applies.
func TestPlaybookRunsAdmit(t *testing.T) {
	t0 := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	const window = time.Hour
	var s PlaybookRuns
	admit := func(agent string, at time.Time, maxRuns, maxSeen int) PlaybookAdmission {
		return s.Admit(agent, at, window, maxRuns, maxSeen)
	}
	if admit("a", t0, 1, 2) != AdmitRun || admit("a", t0.Add(time.Minute), 1, 2) != AdmitSkip {
		t.Fatal("an agent is acted on once per window")
	}
	if admit("b", t0, 1, 2) != AdmitLimited || admit("b", t0.Add(time.Minute), 1, 2) != AdmitSkip {
		t.Fatal("a limited agent is recorded once")
	}
	if got := admit("c", t0, 1, 2); got != AdmitDropped {
		t.Fatalf("a third agent with room for two: %v, want dropped", got)
	}
	// A trigger exactly one window later is outside it.
	if got := admit("a", t0.Add(window), 1, 2); got != AdmitRun {
		t.Fatalf("one window later: %v, want run", got)
	}
	if len(s.Seen) > 2 {
		t.Fatalf("%d agents remembered, bound 2", len(s.Seen))
	}
}
