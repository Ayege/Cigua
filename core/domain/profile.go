package domain

import "time"

// DetectionRule configures one detection inside a SecurityProfile.
type DetectionRule struct {
	Enabled   bool
	Action    Action  // action when the detection fires above Threshold
	Threshold float64 // minimum score, 0..1
}

// Profile is the domain form of the SecurityProfile CRD. The same profile file
// drives the CLI, CI, admission and the runtime guard.
type Profile struct {
	Name       string
	Detections map[DetectionID]DetectionRule
	// DefaultAction applies to enabled catalog detections without a rule.
	DefaultAction Action
	// FailureModes per direction; defaults: tool calls/results closed, chat open.
	FailureModes map[Direction]FailureMode
	Languages    []string
	// FailOn is the minimum finding severity that fails CI and pre-commit.
	FailOn Severity
	// MaxRiskScore fails red-team gates above this value (0..100).
	MaxRiskScore int
	// MaxRiskRegression fails red-team gates when the score rises more than this vs. baseline.
	MaxRiskRegression int
	// DetectorTimeout is the per-detector inline deadline (default 50ms budget, 200ms hard).
	DetectorTimeout time.Duration
	// Topics for custom topic guardrails.
	AllowedTopics, BlockedTopics []string
	// AllowedRenderDomains are hosts whose markdown images and links in
	// responses are trusted (CG-EXF-001); subdomains match.
	AllowedRenderDomains []string
	// Multimodal limits extraction and sets the action for parts that cannot
	// be inspected (ADR-0014).
	Multimodal MultimodalPolicy
}

// DefaultProfile returns the built-in "default" profile.
func DefaultProfile() Profile {
	return Profile{
		Name:          "default",
		Detections:    map[DetectionID]DetectionRule{},
		DefaultAction: ActionBlock,
		FailureModes: map[Direction]FailureMode{
			DirectionPrompt:     FailOpen,
			DirectionResponse:   FailOpen,
			DirectionToolCall:   FailClosed,
			DirectionToolResult: FailClosed,
		},
		FailOn:            SeverityHigh,
		MaxRiskScore:      40,
		MaxRiskRegression: 5,
		DetectorTimeout:   200 * time.Millisecond,
	}
}

// FailureMode returns the configured failure mode for a direction.
func (p Profile) FailureMode(d Direction) FailureMode {
	if m, ok := p.FailureModes[d]; ok {
		return m
	}
	if d == DirectionToolCall || d == DirectionToolResult {
		return FailClosed
	}
	return FailOpen
}

// Rule returns the effective rule for a detection id.
func (p Profile) Rule(id DetectionID) DetectionRule {
	if r, ok := p.Detections[id]; ok {
		return r
	}
	return DetectionRule{Enabled: true, Action: p.DefaultAction, Threshold: 0.5}
}
