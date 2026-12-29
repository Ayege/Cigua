package main

import (
	"encoding/json"
	"testing"

	"github.com/ayege/cigua/core/app"
)

// -agents spreads the Scan API requests over that many agent identities, so
// the guard keeps that many flow-state keys: the identity goes in the
// attribute the guard reads.
func TestScanBodyNamesTheAgentTheGuardReads(t *testing.T) {
	seen := map[string]bool{}
	for i := range 10 {
		var got struct {
			Attributes map[string]string `json:"attributes"`
		}
		if err := json.Unmarshal(body(i, "text", true, 3), &got); err != nil {
			t.Fatal(err)
		}
		seen[got.Attributes[app.AttrAgent]] = true
	}
	if len(seen) != 3 || seen[""] {
		t.Fatalf("10 requests over 3 agents named %v", seen)
	}
}
