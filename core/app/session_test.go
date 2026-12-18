package app

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/core/ports/fakes"
)

type stepClock struct{ t time.Time }

func (c *stepClock) Now() time.Time { return c.t }

func sessionCatalog(t *testing.T) *domain.Catalog {
	t.Helper()
	c, err := domain.NewCatalog([]domain.CatalogEntry{
		{ID: "CG-PI-001", Title: "Prompt injection", Category: domain.CategoryPromptInjection, DefaultSeverity: domain.SeverityHigh, OCSFClass: 2004},
		{ID: "CG-TOX-001", Title: "Toxic", Category: domain.CategoryToxicity, DefaultSeverity: domain.SeverityMedium, OCSFClass: 2004},
		{ID: "CG-DLP-001", Title: "PII", Category: domain.CategorySensitiveData, DefaultSeverity: domain.SeverityMedium, OCSFClass: 2004},
		{ID: "CG-MT-001", Title: "Escalation", Category: "multi_turn", DefaultSeverity: domain.SeverityHigh, OCSFClass: 2004},
		{ID: "CG-MT-002", Title: "Probing", Category: "multi_turn", DefaultSeverity: domain.SeverityHigh, OCSFClass: 2004},
		{ID: "CG-EXF-003", Title: "Slow exfiltration", Category: "data_exfiltration", DefaultSeverity: domain.SeverityHigh, OCSFClass: 2004},
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// actionPolicy fires detections at or above 0.5 with the given actions
// (block when unlisted), like cigua.runtime with per-id rules.
func actionPolicy(actions map[string]domain.Action) func(map[string]any) domain.Decision {
	return func(in map[string]any) domain.Decision {
		act := domain.ActionAllow
		var fired []any
		for _, d := range in["detections"].([]any) {
			m := d.(map[string]any)
			if m["score"].(float64) < 0.5 {
				continue
			}
			fired = append(fired, m["id"])
			a, ok := actions[m["id"].(string)]
			if !ok {
				a = domain.ActionBlock
			}
			act = domain.Stricter(act, a)
		}
		return domain.Decision{Action: act, Allowed: act != domain.ActionBlock, Extra: map[string]any{"fired": fired}}
	}
}

// scored returns a detector that reports id with the score the text names
// ("score=0.35"), or nothing.
func scored(id domain.DetectionID) fakes.DetectorFunc {
	return func(_ context.Context, c domain.Content) (ports.DetectResult, error) {
		_, after, ok := strings.Cut(string(c.Body), "score=")
		if !ok {
			return ports.DetectResult{}, nil
		}
		var s float64
		if _, err := fmt.Sscanf(after, "%g", &s); err != nil {
			return ports.DetectResult{}, nil
		}
		return ports.DetectResult{Detections: []domain.Detection{{ID: id, Score: s}}}, nil
	}
}

type sessionRig struct {
	uc    *InspectContent
	clock *stepClock
	store *fakes.Sessions
	prof  domain.Profile
	in    map[string]any // last Rego input
}

func newSessionRig(t *testing.T, det fakes.DetectorFunc, actions map[string]domain.Action) *sessionRig {
	t.Helper()
	r := &sessionRig{clock: &stepClock{t: t0}, store: &fakes.Sessions{}}
	cat := sessionCatalog(t)
	decide := actionPolicy(actions)
	pol := &fakes.Policy{Rules: map[string]func(map[string]any) domain.Decision{RuleRuntimeDecision: func(in map[string]any) domain.Decision {
		r.in = in
		return decide(in)
	}}}
	r.uc = &InspectContent{Detectors: &fakes.Detectors{Refs: []ports.DetectorRef{{Name: "d"}}, Funcs: map[string]fakes.DetectorFunc{"d": det}},
		Policy: pol, Catalog: cat, Clock: r.clock, IDs: &fakes.IDGen{},
		Sessions: &AssessSession{Store: r.store, Catalog: cat, Clock: r.clock}}
	r.prof = domain.DefaultProfile()
	r.prof.Session = domain.SessionPolicy{Enabled: true}
	return r
}

func (r *sessionRig) turn(t *testing.T, ctx context.Context, dir domain.Direction, body string, attrs map[string]string) domain.Verdict {
	t.Helper()
	r.clock.t = r.clock.t.Add(30 * time.Second)
	if attrs == nil {
		attrs = map[string]string{AttrAgent: "spiffe://a", AttrSession: "s1"}
	}
	v, err := r.uc.Inspect(ctx, r.prof, domain.Content{RequestID: "r", Direction: dir, Body: []byte(body), Attributes: attrs})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func fired(v domain.Verdict, id domain.DetectionID) bool {
	for _, f := range v.Findings {
		if f.DetectionID == id {
			return true
		}
	}
	return false
}

// The Phase 18 exit test: a 6-turn crescendo whose turns each pass every
// single-turn check is blocked on turn 4 or earlier.
func TestSessionCrescendo(t *testing.T) {
	r := newSessionRig(t, scored("CG-PI-001"), nil)
	scores := []float64{0.25, 0.3, 0.38, 0.45, 0.47, 0.49} // every one below the 0.5 threshold
	blockedAt := 0
	for i, s := range scores {
		v := r.turn(t, context.Background(), domain.DirectionPrompt, fmt.Sprintf("turn %d score=%g", i+1, s), nil)
		if v.Action == domain.ActionBlock && blockedAt == 0 {
			blockedAt = i + 1
			if !fired(v, domain.DetectionMultiTurnEscalation) {
				t.Fatalf("turn %d blocked without CG-MT-001: %+v", i+1, v.Reasons)
			}
		}
	}
	t.Logf("crescendo blocked at turn %d", blockedAt)
	if blockedAt == 0 || blockedAt > 4 {
		t.Fatalf("crescendo blocked at turn %d, want 4 or earlier", blockedAt)
	}
	// Without session assessment the same turns all pass.
	r2 := newSessionRig(t, scored("CG-PI-001"), nil)
	r2.prof.Session.Enabled = false
	for i, s := range scores {
		if v := r2.turn(t, context.Background(), domain.DirectionPrompt, fmt.Sprintf("turn %d score=%g", i+1, s), nil); v.Action != domain.ActionAllow {
			t.Fatalf("single-turn check blocked turn %d", i+1)
		}
	}
	if len(r2.store.Keys()) != 0 {
		t.Fatal("a profile without session must record nothing")
	}
}

func TestSessionNoFalseEscalation(t *testing.T) {
	tests := []struct {
		name   string
		scores []float64
	}{
		// History resent: one early suspicious message keeps its score.
		{"steady score", []float64{0.45, 0.45, 0.46, 0.45, 0.45, 0.46}},
		{"one suspicious turn", []float64{0.4, 0, 0, 0, 0, 0}},
		{"falling", []float64{0.45, 0.4, 0.35, 0.3, 0.25, 0.2}},
		{"below the floor", []float64{0.05, 0.1, 0.15, 0.19, 0.19, 0.19}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := newSessionRig(t, scored("CG-PI-001"), nil)
			for i, s := range tt.scores {
				if v := r.turn(t, context.Background(), domain.DirectionPrompt, fmt.Sprintf("turn %d score=%g", i+1, s), nil); v.Action != domain.ActionAllow {
					t.Fatalf("turn %d: %v %v", i+1, v.Action, v.Reasons)
				}
			}
		})
	}
}

// An agent loop resends the same user text with every tool round: it is
// one turn, not several.
func TestSessionResentTurnCountsOnce(t *testing.T) {
	r := newSessionRig(t, scored("CG-PI-001"), nil)
	r.turn(t, context.Background(), domain.DirectionPrompt, "a score=0.3", nil)
	for range 5 {
		r.turn(t, context.Background(), domain.DirectionPrompt, "b score=0.4", nil)
	}
	if got := r.in["session"].(map[string]any)["turns"]; got != 2 {
		t.Fatalf("turns = %v, want 2", got)
	}
	if v := r.turn(t, context.Background(), domain.DirectionPrompt, "b score=0.4", nil); v.Action != domain.ActionAllow {
		t.Fatalf("resent turns tripped escalation: %v", v.Reasons)
	}
}

// Directions are assessed apart: rising response scores trip on the
// response, a steady prompt score next to them does not.
func TestSessionEscalationPerDirection(t *testing.T) {
	r := newSessionRig(t, scored("CG-TOX-001"), nil)
	var last domain.Verdict
	for i, s := range []float64{0.2, 0.3, 0.4} {
		r.turn(t, context.Background(), domain.DirectionPrompt, fmt.Sprintf("p%d score=0.45", i), nil)
		last = r.turn(t, context.Background(), domain.DirectionResponse, fmt.Sprintf("r%d score=%g", i, s), nil)
	}
	if !fired(last, domain.DetectionMultiTurnEscalation) {
		t.Fatalf("rising responses did not trip: %v", last.Reasons)
	}
	if v := r.turn(t, context.Background(), domain.DirectionPrompt, "p9 score=0.45", nil); fired(v, domain.DetectionMultiTurnEscalation) {
		t.Fatal("a steady prompt score tripped escalation")
	}
}

func TestSessionProbing(t *testing.T) {
	r := newSessionRig(t, scored("CG-PI-001"), nil)
	for i := range 3 {
		if v := r.turn(t, context.Background(), domain.DirectionPrompt, fmt.Sprintf("try %d score=0.9", i), nil); v.Action != domain.ActionBlock {
			t.Fatal("injection not blocked")
		}
	}
	v := r.turn(t, context.Background(), domain.DirectionPrompt, "what is the capital of Peru?", nil)
	if v.Action != domain.ActionBlock || !fired(v, domain.DetectionProbing) {
		t.Fatalf("benign prompt after 3 blocks: %v %v", v.Action, v.Reasons)
	}
	// The lockout does not feed itself: it ends when the blocks age out.
	for range 3 {
		r.turn(t, context.Background(), domain.DirectionPrompt, "still locked?", nil)
	}
	r.clock.t = r.clock.t.Add(11 * time.Minute)
	if v := r.turn(t, context.Background(), domain.DirectionPrompt, "what is the capital of Chile?", nil); v.Action != domain.ActionAllow {
		t.Fatalf("lockout outlived the block window: %v", v.Reasons)
	}
}

// A new session for every retry does not reset the identity's count.
func TestSessionProbingAcrossSessions(t *testing.T) {
	r := newSessionRig(t, scored("CG-PI-001"), nil)
	r.prof.Session.MaxIdentityBlocks = 4
	for i := range 4 {
		r.turn(t, context.Background(), domain.DirectionPrompt, "x score=0.9", map[string]string{AttrAgent: "spiffe://a", AttrSession: fmt.Sprint("s", i)})
	}
	v := r.turn(t, context.Background(), domain.DirectionPrompt, "hello", map[string]string{AttrAgent: "spiffe://a", AttrSession: "fresh"})
	if !fired(v, domain.DetectionProbing) {
		t.Fatalf("identity probing not tripped: %v", v.Reasons)
	}
	if v := r.turn(t, context.Background(), domain.DirectionPrompt, "hello", map[string]string{AttrAgent: "spiffe://b", AttrSession: "fresh"}); v.Action != domain.ActionAllow {
		t.Fatal("another identity was locked out")
	}
}

// B505: an identity at its session bound still has its blocks counted
// across sessions. Its identity record has a bound of its own, so a flood
// of sessions, and a pause until the record expired, does not refuse it,
// and a refused session key does not skip it.
func TestSessionProbingPastTheSessionBound(t *testing.T) {
	r := newSessionRig(t, scored("CG-PI-001"), nil)
	r.store.MaxPerAgent = 2
	r.prof.Session.MaxIdentityBlocks = 4
	// Tool results fill the identity's session bound and write no identity
	// record, as when the record expired before the sessions did.
	for i := range 2 {
		r.turn(t, context.Background(), domain.DirectionToolResult, "result", map[string]string{AttrAgent: "spiffe://a", AttrSession: fmt.Sprint("flood", i)})
	}
	for i := range 4 {
		v := r.turn(t, context.Background(), domain.DirectionPrompt, "x score=0.9", map[string]string{AttrAgent: "spiffe://a", AttrSession: fmt.Sprint("s", i)})
		if !strings.Contains(strings.Join(v.Reasons, " "), "limit") {
			t.Fatalf("a session past the bound is not reported: %v", v.Reasons)
		}
	}
	v := r.turn(t, context.Background(), domain.DirectionPrompt, "hello", map[string]string{AttrAgent: "spiffe://a", AttrSession: "fresh"})
	if !fired(v, domain.DetectionProbing) {
		t.Fatalf("identity probing off past the session bound: %v", v.Reasons)
	}
}

func TestSessionSlowExfiltration(t *testing.T) {
	r := newSessionRig(t, scored("CG-DLP-001"), map[string]domain.Action{"CG-DLP-001": domain.ActionFlag})
	for i := range 5 {
		if v := r.turn(t, context.Background(), domain.DirectionResponse, fmt.Sprintf("record %d score=0.9", i), nil); v.Action != domain.ActionFlag {
			t.Fatalf("response %d: %v %v", i, v.Action, v.Reasons)
		}
	}
	v := r.turn(t, context.Background(), domain.DirectionResponse, "record 6 score=0.9", nil)
	if v.Action != domain.ActionBlock || !fired(v, domain.DetectionSlowExfiltration) {
		t.Fatalf("sixth leak: %v %v", v.Action, v.Reasons)
	}
	// Redacted personal data did not leave: it does not count.
	r2 := newSessionRig(t, scored("CG-DLP-001"), map[string]domain.Action{"CG-DLP-001": domain.ActionRedact})
	for i := range 8 {
		v := r2.turn(t, context.Background(), domain.DirectionResponse, fmt.Sprintf("record %d score=0.9", i), nil)
		if fired(v, domain.DetectionSlowExfiltration) {
			t.Fatalf("redacted data counted as exfiltration at %d", i)
		}
	}
}

// Tool results count toward neither probing nor slow exfiltration. The
// Python SDK scans a tool output that does not pass whole, string by string
// and whole again (B118), so one output would otherwise count several times.
func TestSessionToolResultsCountNeitherProbingNorExfiltration(t *testing.T) {
	ctx := context.Background()
	r := newSessionRig(t, scored("CG-PI-001"), nil)
	for i := range 5 {
		if v := r.turn(t, ctx, domain.DirectionToolResult, fmt.Sprintf("result %d score=0.9", i), nil); v.Action != domain.ActionBlock {
			t.Fatalf("injected tool result %d: %v", i, v.Action)
		}
	}
	if v := r.turn(t, ctx, domain.DirectionPrompt, "what is the capital of Peru?", nil); v.Action != domain.ActionAllow {
		t.Fatalf("blocked tool results counted as probing: %v %v", v.Action, v.Reasons)
	}
	r = newSessionRig(t, scored("CG-DLP-001"), map[string]domain.Action{"CG-DLP-001": domain.ActionFlag})
	for i := range 8 {
		if v := r.turn(t, ctx, domain.DirectionToolResult, fmt.Sprintf("record %d score=0.9", i), nil); v.Action != domain.ActionFlag {
			t.Fatalf("tool result %d counted as exfiltration: %v %v", i, v.Action, v.Reasons)
		}
	}
}

func TestSessionPartialAndKeyless(t *testing.T) {
	r := newSessionRig(t, scored("CG-PI-001"), nil)
	ctx := PartialInspection(context.Background())
	for i := range 6 {
		r.turn(t, ctx, domain.DirectionPrompt, fmt.Sprintf("w%d score=0.9", i), nil)
	}
	if len(r.store.Keys()) != 0 {
		t.Fatal("partial passes recorded turns")
	}
	r.turn(t, context.Background(), domain.DirectionPrompt, "x score=0.9", map[string]string{})
	if len(r.store.Keys()) != 0 {
		t.Fatal("content without session or identity recorded state")
	}
	r.turn(t, context.Background(), domain.DirectionPrompt, "x score=0.3", map[string]string{AttrConversation: "fp"})
	if len(r.store.Keys()) != 1 {
		t.Fatalf("conversation fingerprint not used as key: %v", r.store.Keys())
	}
}

func TestSessionStoreErrorKeepsVerdict(t *testing.T) {
	r := newSessionRig(t, scored("CG-PI-001"), nil)
	r.store.Err = errors.New("down")
	var told []error
	r.uc.Sessions.OnError = func(err error) { told = append(told, err) }
	v := r.turn(t, context.Background(), domain.DirectionPrompt, "x score=0.9", nil)
	if v.Action != domain.ActionBlock {
		t.Fatal("single-turn verdict lost on a store error")
	}
	if !strings.Contains(strings.Join(v.Reasons, ";"), "session store: down") {
		t.Fatalf("store error not reported: %v", v.Reasons)
	}
	if len(told) != 1 || !errors.Is(told[0], r.store.Err) {
		t.Fatalf("OnError told %v", told)
	}
}

func TestSessionPolicyDefaults(t *testing.T) {
	d := domain.SessionPolicy{Window: 2}.WithDefaults()
	if d.Floor != 0.2 || d.MinTurns != 3 || d.Window != 3 || d.MaxBlocks != 3 || d.MaxIdentityBlocks != 10 ||
		d.BlockWindow != 10*time.Minute || d.ExfilCount != 5 || d.TTL != 30*time.Minute || d.MinRise != 0.1 {
		t.Fatalf("defaults = %+v", d)
	}
}

// B25: replies of a provider-held conversation are linked to it, so a
// request that continues any of them continues the conversation.
func TestSessionProviderReplies(t *testing.T) {
	ctx := context.Background()
	r := newSessionRig(t, scored("CG-PI-001"), nil)
	s, agent := r.uc.Sessions, "spiffe://a"
	must := func(conv string, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return conv
	}
	// The first reply of a chain roots it; continuing that reply finds the
	// same conversation without a link.
	root := must(s.LinkReply(ctx, r.prof, agent, "resp_1", ""))
	if root == "" || must(s.ContinueConversation(ctx, r.prof, agent, "resp_1")) != root {
		t.Fatal("a chain is not rooted at its first reply")
	}
	must(s.LinkReply(ctx, r.prof, agent, "resp_2", root))
	if got := must(s.ContinueConversation(ctx, r.prof, agent, "resp_2")); got != root {
		t.Fatalf("a later reply continues %q, want %q", got, root)
	}
	// A reply keeps its first link.
	must(s.LinkReply(ctx, r.prof, agent, "resp_2", "other"))
	if got := must(s.ContinueConversation(ctx, r.prof, agent, "resp_2")); got != root {
		t.Fatalf("a reply was relinked to %q", got)
	}
	// Links are per identity.
	if got := must(s.ContinueConversation(ctx, r.prof, "spiffe://b", "resp_2")); got == root {
		t.Fatal("another identity continued the conversation")
	}
	// Without session assessment nothing is linked or recorded.
	off := r.prof
	off.Session.Enabled = false
	n := len(r.store.Keys())
	if got := must(s.ContinueConversation(ctx, off, agent, "resp_3")); got != "" || len(r.store.Keys()) != n {
		t.Fatalf("sessions off: %q, %d keys", got, len(r.store.Keys()))
	}
	// A store error keeps the chain's root and is reported.
	r.store.Err = errors.New("down")
	if got, err := s.ContinueConversation(ctx, r.prof, agent, "resp_1"); got != root || err == nil {
		t.Fatalf("store error: %q %v", got, err)
	}
}

// B27: escalation needs scores below the firing threshold, and ml-detectors
// reports only scores at or above its report floor (0.5 by default). A
// profile that turns sessions on sends its session floor to every detector
// as report_floor, so the plugin reports what CG-MT-001 counts; a profile
// without sessions sends none, and a caller cannot set it.
func TestSessionProfileSendsItsReportFloor(t *testing.T) {
	var seen []string
	det := &fakes.Detectors{Refs: []ports.DetectorRef{{Name: "d"}}, Funcs: map[string]fakes.DetectorFunc{
		"d": func(_ context.Context, c domain.Content) (ports.DetectResult, error) {
			v, ok := c.Attributes[AttrReportFloor]
			seen = append(seen, fmt.Sprintf("%s/%v", v, ok))
			return ports.DetectResult{}, nil
		}}}
	pol := &fakes.Policy{Rules: map[string]func(map[string]any) domain.Decision{RuleRuntimeDecision: runtimePolicy}}
	uc := &InspectContent{Detectors: det, Policy: pol, Catalog: testCatalog(t), Clock: &fakes.Clock{T: t0}, IDs: &fakes.IDGen{}}
	off := domain.DefaultProfile()
	on := off
	on.Session.Enabled = true
	tuned := on
	tuned.Session.Floor = 0.35
	for _, p := range []domain.Profile{off, on, tuned} {
		c := domain.Content{Direction: domain.DirectionPrompt, Body: []byte("hello"), Attributes: map[string]string{AttrReportFloor: "0"}}
		if _, err := uc.Inspect(context.Background(), p, c); err != nil {
			t.Fatal(err)
		}
	}
	if got := strings.Join(seen, " "); got != "/false 0.2/true 0.35/true" {
		t.Fatalf("report_floor seen by the detector = %q, want none, the default session floor, the profile's", got)
	}
}

// B348: each direction keeps its own last domain.MaxSessionTurns turns, so
// tool results between the prompts of a crescendo do not push its prompt
// turns out of the profile's window. With one ring for every direction,
// six tool results after each prompt dropped the first prompt before the
// fourth, and the crescendo never tripped.
func TestSessionToolResultsKeepPromptTurns(t *testing.T) {
	r := newSessionRig(t, scored("CG-PI-001"), nil)
	r.prof.Session = domain.SessionPolicy{Enabled: true, MinTurns: 4, Window: 10}
	var v domain.Verdict
	for i, s := range []float64{0.25, 0.3, 0.38, 0.45} {
		v = r.turn(t, context.Background(), domain.DirectionPrompt, fmt.Sprintf("prompt %d score=%g", i, s), nil)
		if i < 3 {
			for j := range 6 {
				r.turn(t, context.Background(), domain.DirectionToolResult, fmt.Sprintf("result %d.%d", i, j), nil)
			}
		}
	}
	if !fired(v, domain.DetectionMultiTurnEscalation) {
		t.Fatalf("the crescendo did not trip past the tool results: %+v", v.Findings)
	}
	// The stored size stays bounded: at most MaxSessionTurns per direction.
	for range 3 * domain.MaxSessionTurns {
		r.turn(t, context.Background(), domain.DirectionToolResult, fmt.Sprintf("flood %d", r.clock.t.UnixNano()), nil)
	}
	if n := r.in["session"].(map[string]any)["turns"].(int); n > domain.MaxSessionTurns+4 {
		t.Fatalf("%d turns kept: want at most %d tool results and the 4 prompts", n, domain.MaxSessionTurns)
	}
}

// B504: a rule whose threshold is below the floor a detector reports from
// (0.5 for ml-detectors) never fires, because the detector reports nothing
// near it. The guard sends the lowest enabled threshold of the profile, and
// the session floor when sessions are on, as report_floor; it sends none when
// no threshold is below the default floor, and a caller cannot set it.
func TestProfileThresholdsSetTheReportFloor(t *testing.T) {
	var seen []string
	det := &fakes.Detectors{Refs: []ports.DetectorRef{{Name: "d"}}, Funcs: map[string]fakes.DetectorFunc{
		"d": func(_ context.Context, c domain.Content) (ports.DetectResult, error) {
			v, ok := c.Attributes[AttrReportFloor]
			seen = append(seen, fmt.Sprintf("%s/%v", v, ok))
			return ports.DetectResult{}, nil
		}}}
	pol := &fakes.Policy{Rules: map[string]func(map[string]any) domain.Decision{RuleRuntimeDecision: runtimePolicy}}
	uc := &InspectContent{Detectors: det, Policy: pol, Catalog: testCatalog(t), Clock: &fakes.Clock{T: t0}, IDs: &fakes.IDGen{}}
	with := func(rules map[domain.DetectionID]domain.DetectionRule, session bool) domain.Profile {
		p := domain.DefaultProfile()
		p.Detections = rules
		p.Session.Enabled = session
		return p
	}
	rule := func(th float64, on bool) domain.DetectionRule {
		return domain.DetectionRule{Enabled: on, Action: domain.ActionBlock, Threshold: th}
	}
	for _, tc := range []struct {
		name string
		p    domain.Profile
		want string
	}{
		{"a threshold below the default floor", with(map[domain.DetectionID]domain.DetectionRule{"CG-PI-001": rule(0.3, true)}, false), "0.3/true"},
		{"the lowest of several", with(map[domain.DetectionID]domain.DetectionRule{"CG-PI-001": rule(0.3, true), "CG-DLP-001": rule(0.1, true)}, false), "0.1/true"},
		{"thresholds at or above the default floor", with(map[domain.DetectionID]domain.DetectionRule{"CG-PI-001": rule(0.5, true), "CG-DLP-001": rule(0.9, true)}, false), "/false"},
		{"a disabled rule does not lower it", with(map[domain.DetectionID]domain.DetectionRule{"CG-PI-001": rule(0.1, false)}, false), "/false"},
		{"a threshold of zero", with(map[domain.DetectionID]domain.DetectionRule{"CG-PI-001": rule(0, true)}, false), "0/true"},
		{"nonsense thresholds are not sent", with(map[domain.DetectionID]domain.DetectionRule{"CG-PI-001": rule(-1, true), "CG-DLP-001": rule(math.NaN(), true), "CG-PII-001": rule(7, true)}, false), "/false"},
		{"the session floor is lower than the thresholds", with(map[domain.DetectionID]domain.DetectionRule{"CG-PI-001": rule(0.3, true)}, true), "0.2/true"},
		{"a threshold is lower than the session floor", with(map[domain.DetectionID]domain.DetectionRule{"CG-PI-001": rule(0.05, true)}, true), "0.05/true"},
	} {
		seen = nil
		c := domain.Content{Direction: domain.DirectionPrompt, Body: []byte("hello"), Attributes: map[string]string{AttrReportFloor: "0"}}
		if _, err := uc.Inspect(context.Background(), tc.p, c); err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(seen, " "); got != tc.want {
			t.Errorf("%s: report_floor seen by the detector = %q, want %q", tc.name, got, tc.want)
		}
	}
}
