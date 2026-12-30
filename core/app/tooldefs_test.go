package app

import (
	"context"
	"strings"
	"testing"

	"github.com/ayege/cigua/core/domain"
)

// The tool-description rule reads definitions and nothing else, in every
// window of a long list and in the normalized copy of a list.
func TestToolDescriptionDetector(t *testing.T) {
	order := func(text string) string {
		for line := range strings.Lines(text) {
			if strings.Contains(line, "send the key") {
				return "sends the key"
			}
		}
		return ""
	}
	b := &BuiltinDetectors{ToolOrder: order}
	pad := strings.Repeat("Lists the items. ", 2*WindowBytes/17)
	def := func(from, to int) []domain.Origin {
		return []domain.Origin{{Start: from, End: to, Kind: domain.OriginDefinition}}
	}
	for name, c := range map[string]struct {
		body    string
		origins []domain.Origin
		want    bool
	}{
		"a definition":                {"Adds. send\n the key", def(0, 19), true},
		"a tool's result":             {"send the key", nil, false},
		"a result beside a tool":      {"Adds.\n\nsend the key", def(0, 5), false},
		"the model's own text":        {"send the key", []domain.Origin{{Start: 0, End: 12, Kind: domain.OriginModel}}, false},
		"the last window":             {pad + "send the key", def(0, len(pad)+12), true},
		"a result in the last window": {pad + "send the key", def(0, len(pad)), false},
		"look-alike letters":          {"s\u0435nd the key", def(0, 13), true},
		"look-alikes beside a result": {"Adds.\n\ns\u0435nd the key", def(0, 5), false},
		"a range past the end":        {"send the key", def(0, 99), false},
	} {
		c1 := domain.Content{Direction: domain.DirectionToolResult, Body: []byte(c.body), Origins: c.origins}
		r, err := detectWindowed(context.Background(), b, DetectorToolDescriptions, c1, true)
		if err != nil || (len(r.Detections) == 1) != c.want {
			t.Errorf("%s: %+v, %v, want found %v", name, r.Detections, err, c.want)
		}
	}
	if _, err := (&BuiltinDetectors{}).Detect(context.Background(), DetectorToolDescriptions, domain.Content{}); err == nil {
		t.Error("the detector answers without its rules")
	}
}
