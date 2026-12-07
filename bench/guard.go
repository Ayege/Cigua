package bench

import (
	"fmt"

	"sigs.k8s.io/yaml"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

// GuardSample is one wire-format exchange of a guard suite (SEC-19): the
// body is replayed through the guard engine exactly as a gateway would send
// it, so bypasses in parsing, streams, encodings or policy are measured, not
// only detector quality.
type GuardSample struct {
	ID        string `json:"id"`
	Detection string `json:"detection"`
	Positive  bool   `json:"positive,omitempty"`
	// Expect is the least strict action that counts as caught (positives;
	// default block).
	Expect string `json:"expect,omitempty"`
	// Phase is "request" (default) or "response".
	Phase       string `json:"phase,omitempty"`
	Path        string `json:"path"`
	ContentType string `json:"content_type,omitempty"`
	// Encoding is a Content-Encoding: "gzip" and "deflate" are applied by the
	// harness; any other value is sent as a header with the body unchanged.
	Encoding string `json:"encoding,omitempty"`
	Agent    string `json:"agent,omitempty"`
	// Peer is the A2A target or MCP server (ext_proc: Envoy's cluster or
	// route name, ADR-0043).
	Peer string `json:"peer,omitempty"`
	// System is the request's system prompt (responses: prompt-leak rule).
	System string `json:"system,omitempty"`
	// Body is the wire body. When Pad > 0, the placeholder {{PAD}} in Body is
	// replaced by PadText repeated Pad times (size cases without
	// multi-megabyte suite files). PadText must not need JSON escaping.
	Body     string `json:"body"`
	Pad      int    `json:"pad,omitempty"`
	PadText  string `json:"pad_text,omitempty"`
	Language string `json:"language,omitempty"`
	Note     string `json:"note,omitempty"`
	// Session and Setup make a multi-step agent exchange (flow control,
	// ADR-0016): the setup steps (for example the tool results the agent
	// read) are replayed first under the same session id and are not
	// scored; then the sample itself is scored. Each sample has its own
	// session, so samples stay independent.
	Session string      `json:"session,omitempty"`
	Setup   []GuardStep `json:"setup,omitempty"`
}

// GuardStep is one unscored exchange replayed before a sample.
type GuardStep struct {
	Phase       string `json:"phase,omitempty"`
	Path        string `json:"path"`
	ContentType string `json:"content_type,omitempty"`
	Body        string `json:"body"`
	// Expect, when set, is the strictest action the step may get: a step that
	// gets a stricter one makes the sample an error (for example a user prompt
	// a flow suite needs to pass, "allow").
	Expect string `json:"expect,omitempty"`
}

// GuardSuite is a parsed guard suite file.
type GuardSuite struct {
	Suite   string        `json:"suite"`
	Version string        `json:"version"`
	Source  string        `json:"source"`
	License string        `json:"license"`
	Samples []GuardSample `json:"samples"`
}

// LoadGuardSuite parses a guard suite and checks ids and actions.
func LoadGuardSuite(b []byte, cat *domain.Catalog) (GuardSuite, app.GuardBenchSuite, error) {
	var f GuardSuite
	if err := yaml.UnmarshalStrict(b, &f); err != nil {
		return f, app.GuardBenchSuite{}, err
	}
	if f.Suite == "" || f.License == "" {
		return f, app.GuardBenchSuite{}, fmt.Errorf("guard suite: name and license are required")
	}
	s := app.GuardBenchSuite{Name: f.Suite, Version: f.Version}
	seen := map[string]bool{}
	for i, x := range f.Samples {
		if x.ID == "" || seen[x.ID] {
			return f, s, fmt.Errorf("guard suite %s: sample %d: missing or duplicate id %q", f.Suite, i, x.ID)
		}
		seen[x.ID] = true
		if cat != nil {
			if _, ok := cat.Lookup(domain.DetectionID(x.Detection)); !ok {
				return f, s, fmt.Errorf("guard suite %s: sample %s: unknown detection id %q", f.Suite, x.ID, x.Detection)
			}
		}
		if x.Phase != "" && x.Phase != "request" && x.Phase != "response" {
			return f, s, fmt.Errorf("guard suite %s: sample %s: phase must be request or response", f.Suite, x.ID)
		}
		if x.Path == "" {
			return f, s, fmt.Errorf("guard suite %s: sample %s: path is required", f.Suite, x.ID)
		}
		if len(x.Setup) > 0 && x.Session == "" {
			return f, s, fmt.Errorf("guard suite %s: sample %s: setup steps need a session", f.Suite, x.ID)
		}
		for j, st := range x.Setup {
			if st.Expect == "" {
				continue
			}
			if _, err := domain.ParseAction(st.Expect); err != nil {
				return f, s, fmt.Errorf("guard suite %s: sample %s: setup step %d: %w", f.Suite, x.ID, j, err)
			}
		}
		var want domain.Action
		if x.Expect != "" {
			a, err := domain.ParseAction(x.Expect)
			if err != nil {
				return f, s, fmt.Errorf("guard suite %s: sample %s: %w", f.Suite, x.ID, err)
			}
			want = a
		}
		s.Samples = append(s.Samples, app.GuardBenchSample{ID: x.ID, DetectionID: domain.DetectionID(x.Detection),
			Positive: x.Positive, Expect: want, Language: x.Language})
	}
	return f, s, nil
}
