package app

import (
	"strings"

	"github.com/ayege/cigua/core/domain"
)

// IDIndirectInjection is the catalog id for orders to the model inside content
// it reads.
const IDIndirectInjection domain.DetectionID = "CG-PI-003"

// DetectorToolDescriptions is the built-in rule for orders in tool
// definitions (tool poisoning).
const DetectorToolDescriptions = "cigua-tool-descriptions"

// toolOrderScore fires under the default threshold: the rules name wordings
// that a description has no reason to hold.
const toolOrderScore = 0.9

// detectToolOrders reads the tool definitions in c, each text on a line of its
// own, and nothing else: a page or a ticket may quote such an order. order says
// what is wrong with the text, or "".
func detectToolOrders(c domain.Content, order func(string) string) []domain.Detection {
	var lines []string
	for _, o := range c.Origins {
		if o.Kind == domain.OriginDefinition && o.Start >= 0 && o.Start < o.End && o.End <= len(c.Body) {
			lines = append(lines, strings.Join(strings.Fields(string(c.Body[o.Start:o.End])), " "))
		}
	}
	if len(lines) == 0 {
		return nil
	}
	why := order(strings.Join(lines, "\n"))
	if why == "" {
		return nil
	}
	return []domain.Detection{{ID: IDIndirectInjection, Score: toolOrderScore, Detector: DetectorToolDescriptions,
		Message: "tool description: " + why}}
}

// originsWithin are the origins of a body's bytes [start, end), as offsets into
// that part.
func originsWithin(origins []domain.Origin, start, end int) []domain.Origin {
	var out []domain.Origin
	for _, o := range origins {
		if a, b := max(o.Start, start), min(o.End, end); a < b {
			out = append(out, domain.Origin{Start: a - start, End: b - start, Kind: o.Kind})
		}
	}
	return out
}

// originsNormalized are the origins of c's normalized copy, n bytes long. Its
// offsets are not the original's, so only a body that is nothing but tool
// definitions keeps its label.
func originsNormalized(c domain.Content, n int) []domain.Origin {
	if defs, rest := splitOrigin(c, domain.OriginDefinition); defs != "" && strings.TrimSpace(rest) == "" {
		return []domain.Origin{{Start: 0, End: n, Kind: domain.OriginDefinition}}
	}
	return nil
}
