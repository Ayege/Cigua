package app

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/ayege/cigua/core/domain"
)

// decodeInput reads a rule input as its typed contract, refusing a field
// the type does not have: a test reads what the rule reads.
func decodeInput[T any](t *testing.T, in map[string]any) T {
	t.Helper()
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var out T
	if err := dec.Decode(&out); err != nil {
		t.Fatalf("rule input %s is not a %T: %v", b, out, err)
	}
	return out
}

// TestProfileInputMatchesItsType: the runtime rule's profile map, built
// apart from the typed ProfileInput the gates send, carries the same fields
// and values (B140).
func TestProfileInputMatchesItsType(t *testing.T) {
	p := domain.DefaultProfile()
	p.AllowedTopics = []string{"billing"}
	p.MaxRiskScore, p.MaxRiskRegression = 40, 5
	for _, d := range domain.Directions() {
		typed, err := inputMap(newProfileInput(p, d))
		if err != nil {
			t.Fatal(err)
		}
		untyped, err := inputMap(profileInput(p, d))
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(typed, untyped) {
			t.Fatalf("%s: profile map %v differs from ProfileInput %v", d, untyped, typed)
		}
	}
	// Lists are never null (B395).
	in, err := inputMap(newProfileInput(domain.Profile{}, domain.DirectionPrompt))
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"allowed_topics", "blocked_topics"} {
		if in[k] == nil {
			t.Fatalf("%s reaches Rego as null", k)
		}
	}
}
