package domain

import (
	"fmt"
	"slices"
	"strings"
)

// Severity is an ordered severity level. The zero value is SeverityUnknown.
type Severity int

const (
	SeverityUnknown Severity = iota
	SeverityInfo
	SeverityLow
	SeverityMedium
	SeverityHigh
	SeverityCritical
)

var severityNames = [...]string{"unknown", "info", "low", "medium", "high", "critical"}

func (s Severity) String() string {
	if s < 0 || int(s) >= len(severityNames) {
		return "unknown"
	}
	return severityNames[s]
}

// ParseSeverity parses a case-insensitive severity name.
func ParseSeverity(v string) (Severity, error) {
	for i, n := range severityNames {
		if strings.EqualFold(v, n) {
			return Severity(i), nil
		}
	}
	return SeverityUnknown, fmt.Errorf("unknown severity %q", v)
}

// Action is the enforcement outcome. Values are ordered from least to most
// restrictive, so the strictest of several actions is the maximum.
type Action int

const (
	ActionAllow Action = iota
	ActionFlag
	ActionRedact
	ActionRequireApproval
	ActionBlock
)

var actionNames = [...]string{"allow", "flag", "redact", "require_approval", "block"}

func (a Action) String() string {
	if a < 0 || int(a) >= len(actionNames) {
		return "block"
	}
	return actionNames[a]
}

// ParseAction parses a case-insensitive action name.
func ParseAction(v string) (Action, error) {
	for i, n := range actionNames {
		if strings.EqualFold(v, n) {
			return Action(i), nil
		}
	}
	return ActionBlock, fmt.Errorf("unknown action %q", v)
}

// Passes reports whether content under a goes on unchanged (allow or flag).
func (a Action) Passes() bool { return a >= ActionAllow && a <= ActionFlag }

// Stricter returns the more restrictive of two actions.
func Stricter(a, b Action) Action {
	if b > a {
		return b
	}
	return a
}

// Direction says which leg of an exchange content belongs to.
type Direction string

const (
	DirectionPrompt     Direction = "PROMPT"
	DirectionResponse   Direction = "RESPONSE"
	DirectionToolCall   Direction = "TOOL_CALL"
	DirectionToolResult Direction = "TOOL_RESULT"
)

// Directions returns the four directions, in the order of an exchange.
func Directions() []Direction {
	return []Direction{DirectionPrompt, DirectionResponse, DirectionToolCall, DirectionToolResult}
}

// Valid reports whether d is one of the four directions, spelled exactly
// (upper case).
func (d Direction) Valid() bool { return slices.Contains(Directions(), d) }

// ParseDirection returns s as a Direction, or an ErrInvalid refusal that
// names the four directions when s is none of them, spelled exactly (B444).
func ParseDirection(s string) (Direction, error) {
	if d := Direction(s); d.Valid() {
		return d, nil
	}
	ds := Directions()
	names := make([]string, len(ds))
	for i, d := range ds {
		names[i] = string(d)
	}
	return "", Refusal(ErrInvalid, "unknown direction %q: the directions are %s", s, strings.Join(names, ", "))
}

// Protocol is the application protocol carrying the content.
type Protocol string

const (
	ProtocolLLMChat Protocol = "LLM_CHAT" // OpenAI-style chat, Open Responses, provider-native
	ProtocolMCP     Protocol = "MCP"      // Model Context Protocol (AAIF)
	ProtocolA2A     Protocol = "A2A"      // Agent2Agent (AAIF)
)

// FailureMode decides what happens when a detector or the policy engine fails.
type FailureMode string

const (
	FailOpen   FailureMode = "open"
	FailClosed FailureMode = "closed"
)

// Category groups detections. Values mirror catalog/detections.yaml.
type Category string

const (
	CategoryPromptInjection Category = "prompt_injection"
	CategorySensitiveData   Category = "sensitive_data"
	CategoryMaliciousURL    Category = "malicious_url"
	CategoryToxicity        Category = "toxicity"
	CategoryMaliciousCode   Category = "malicious_code"
	CategoryDatabaseAttack  Category = "database_attack"
	CategoryGrounding       Category = "grounding"
	CategoryTopic           Category = "topic"
	CategoryAgent           Category = "agent"
	CategorySupplyChain     Category = "supply_chain"
	CategoryPosture         Category = "posture"
	CategoryRedTeam         Category = "red_team"
)
