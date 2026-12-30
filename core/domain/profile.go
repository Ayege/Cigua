package domain

import "time"

// DetectionRule configures one detection inside a SecurityProfile.
type DetectionRule struct {
	Enabled bool
	Action  Action // action when the detection fires above Threshold
	// ActionSet says that the profile writes Action for this id. Without it
	// Action is the profile's default action, which the file gate does not
	// follow.
	ActionSet bool
	Threshold float64 // minimum score, 0..1
	// MinDetectors is a k-of-n quorum: at least this many distinct detectors
	// must report the id at or above Threshold (0 or 1 = any detector).
	MinDetectors int
	// Detector is empty or DetectorAuto: every detector that reports the id
	// counts. Any other value names the one detector whose detections of the
	// id count, as app.SelectDetectors resolves DetectorAuto.
	Detector string
	// Severity is what the file gate counts a finding of this id at when it
	// is higher than the severity the finding carries; it never lowers one.
	// SeverityUnknown leaves it. fail_on still decides what fails.
	Severity Severity
}

// DetectorAuto in DetectionRule.Detector asks for the detector with the best
// Bench evidence for the id within the profile's per-detector timeout.
const DetectorAuto = "auto"

// Pin is the one detector whose detections count for the rule, or empty
// when every detector's do (Detector empty or still DetectorAuto).
func (r DetectionRule) Pin() string {
	if r.Detector == DetectorAuto {
		return ""
	}
	return r.Detector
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
	// Streaming selects how streamed responses are inspected (ADR-0031).
	Streaming StreamingPolicy
	// Session turns on assessment across turns (ADR-0036). Off by default.
	Session SessionPolicy
	// Injection says what a prompt-injection finding does (ADR-0088).
	Injection InjectionPolicy
	// DetectorSource is which detectors decide (ADR-0079): any (also
	// "", the default) or admitted, which refuses bring-your-own detectors.
	DetectorSource DetectorSource
}

// AdmittedOnly reports whether p refuses detectors Cigua does not admit.
func (p Profile) AdmittedOnly() bool { return p.DetectorSource == DetectorSourceAdmitted }

// InjectionPolicy is what a prompt-injection finding does by default, by who
// wrote the text (ADR-0088). It replaces a stricter default action; a rule that
// names an action keeps it.
type InjectionPolicy struct {
	UserPrompts      UserPrompts
	UntrustedContent UntrustedContent
}

// UserPrompts says whether the user can be the attacker.
type UserPrompts string

const (
	// UserPromptsTrusted (also "", the default): a finding on what the user
	// wrote is recorded and does nothing else.
	UserPromptsTrusted UserPrompts = "trusted"
	// UserPromptsUntrusted is for a public application: findings on the
	// prompt take the profile's action.
	UserPromptsUntrusted UserPrompts = "untrusted"
)

// UntrustedContent is what a finding in text the user did not write does.
type UntrustedContent string

const (
	// UntrustedContentRestrict (also "", the default): the text passes and the
	// session's sensitive calls are held from then on, where they can be.
	UntrustedContentRestrict UntrustedContent = "restrict"
	// UntrustedContentBlock takes the profile's action.
	UntrustedContentBlock UntrustedContent = "block"
)

// TrustsUser reports whether the user's own prompt is not judged as an attack.
func (i InjectionPolicy) TrustsUser() bool { return i.UserPrompts != UserPromptsUntrusted }

// Restricts reports whether a finding in untrusted content restricts the
// session instead of blocking.
func (i InjectionPolicy) Restricts() bool { return i.UntrustedContent != UntrustedContentBlock }

// StreamMode selects buffered or windowed inspection of streamed responses.
type StreamMode string

const (
	// StreamBuffered holds the whole stream and inspects it once (default).
	StreamBuffered StreamMode = "buffered"
	// StreamWindowed releases complete events in inspected windows.
	StreamWindowed StreamMode = "windowed"
)

// DefaultStreamWindow is the default window size in bytes.
const DefaultStreamWindow = 1024

// StreamingPolicy configures streamed-response inspection (ADR-0031).
type StreamingPolicy struct {
	Mode StreamMode
	// WindowBytes is how many bytes of complete events are held before a
	// window is inspected and released (default DefaultStreamWindow).
	WindowBytes int
}

// Windowed reports whether streamed responses are released in windows.
func (s StreamingPolicy) Windowed() bool { return s.Mode == StreamWindowed }

// Window returns the window size in bytes.
func (s StreamingPolicy) Window() int {
	if s.WindowBytes > 0 {
		return s.WindowBytes
	}
	return DefaultStreamWindow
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
