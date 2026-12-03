package domain

import (
	"testing"
	"time"
)

func TestAlertRuleStateAt(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name             string
		window, cooldown time.Duration
		ago              time.Duration // since the last firing; -1: never fired
		want             AlertRuleState
	}{
		{"never fired", time.Hour, 0, -1, AlertRuleNever},
		{"cooldown defaults to window", time.Hour, 0, 30 * time.Minute, AlertRuleFiring},
		{"window over, default cooldown over", time.Hour, 0, 2 * time.Hour, AlertRuleQuiet},
		{"cooldown longer than window", 10 * time.Minute, time.Hour, 30 * time.Minute, AlertRuleFiring},
		{"cooldown shorter than window", time.Hour, 5 * time.Minute, 10 * time.Minute, AlertRuleQuiet},
		{"cooldown ends exactly now", time.Hour, 0, time.Hour, AlertRuleQuiet},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var last time.Time
			if tc.ago >= 0 {
				last = now.Add(-tc.ago)
			}
			r := AlertRule{Window: tc.window, Cooldown: tc.cooldown}
			if got := r.StateAt(last, now); got != tc.want {
				t.Fatalf("StateAt = %s, want %s", got, tc.want)
			}
		})
	}
}
