package domain

import (
	"strconv"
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

func TestAlertRuleDedupKey(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 500, time.UTC)
	hourly := AlertRule{Name: "r", Window: 10 * time.Minute, Cooldown: time.Hour}
	if got, want := hourly.DedupKey(now), "r:"+strconv.FormatInt(now.Unix()/3600, 10); got != want {
		t.Fatalf("whole-second cooldowns bucket by seconds: %s, want %s", got, want)
	}
	if hourly.DedupKey(now) != hourly.DedupKey(now.Add(time.Minute)) || hourly.DedupKey(now) == hourly.DedupKey(now.Add(time.Hour)) {
		t.Fatal("the key is stable within a cooldown and changes with the next")
	}
	colon := AlertRule{Name: "team:a", Window: time.Hour}
	if DedupKeyRule(hourly.DedupKey(now)) != "r" || DedupKeyRule(colon.DedupKey(now)) != "team:a" || DedupKeyRule("") != "" {
		t.Fatal("the rule name reads back from its key")
	}
	for _, r := range []AlertRule{{Name: "fast", Window: 500 * time.Millisecond}, {Name: "ns", Window: time.Hour, Cooldown: 1}, {Name: "unset"}} {
		if r.DedupKey(now) == "" { // must not panic for any duration
			t.Fatalf("%s: empty key", r.Name)
		}
	}
}
