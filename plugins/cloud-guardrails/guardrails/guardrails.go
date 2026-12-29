// Package guardrails is a Tier D detector plugin (maturity plan 11.5,
// ADR-0037) that asks cloud guardrail services for a verdict: AWS Bedrock
// ApplyGuardrail, Azure AI Content Safety (Prompt Shields and text
// analysis), Google Model Armor and OpenAI Moderation. Their results are
// mapped onto catalog ids, so profiles, Rego, Bench and coverage treat them
// like any other detector, and Bench can compare them head to head.
//
// Content leaves the cluster. The plugin is therefore off unless an
// operator names the backends in CIGUA_CLOUD_GUARDRAILS and configures
// each one; it logs an egress warning at start.
package guardrails

import (
	"context"
	"errors"
	"fmt"
	"log"
	"maps"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pluginv1 "github.com/ayege/cigua/contracts/gen/go/cigua/plugin/v1"
	"github.com/ayege/cigua/internal/commalist"
)

// Version is the plugin version.
const Version = "0.2.0"

// Catalog ids the backends map onto.
const (
	idInjection = "CG-PI-001"
	idIndirect  = "CG-PI-003"
	idPII       = "CG-DLP-001"
	idURL       = "CG-URL-001"
	idToxic     = "CG-TOX-001"
	idGround    = "CG-GND-001"
	idTopic     = "CG-TOP-001"
)

// Input is one inspection request in backend terms.
type Input struct {
	Direction pluginv1.Direction
	Text      string
	Grounding string
	// Query is the question a response answers, when the guard has it.
	Query string
	// Role is the guard's "role" attribute: "system" marks trusted
	// instructions when there is no provenance label. PartKind is its
	// "part_kind": set for text extracted from an attachment (image, audio,
	// document, file). Provenance is the label the guard gave the content
	// ("provenance" attribute, ADR-0016): trusted, user, model or untrusted.
	Role, PartKind, Provenance string
}

// untrusted reports content the user did not write: what a tool or a
// retrieval returned, text extracted from an attachment, or what the guard
// labelled untrusted (another agent's message, text a caller marked).
func (in Input) untrusted() bool {
	return in.Provenance == "untrusted" || in.Direction == pluginv1.Direction_DIRECTION_TOOL_RESULT || in.PartKind != ""
}

// trusted reports system instructions, which read like an attack to an
// injection filter. Untrusted content in a system message is not trusted,
// as the guard labels it; a caller that sends no label is read by
// its role.
func (in Input) trusted() bool {
	return !in.untrusted() && (in.Provenance == "trusted" || in.Provenance == "" && in.Role == "system")
}

// Backend is one cloud guardrail service.
type Backend interface {
	Name() string
	// IDs lists every id the backend may report, as configured: Describe
	// declares them.
	IDs() []string
	// Checks lists the ids the backend evaluates for in: those of its IDs
	// that apply to the content's direction and trust.
	Checks(in Input) []string
	// Check may return detections together with an error: what it found
	// before a part of the check failed. Detect keeps only the detections of
	// ids in Checks(in).
	Check(ctx context.Context, in Input) ([]*pluginv1.Detection, error)
}

// scope is the content a backend's check for an id applies to.
type scope uint8

const (
	// anyContent: every direction, trusted or not.
	anyContent scope = iota
	// notTrusted: not system instructions, which read like an attack to an
	// injection filter and name the topics they forbid.
	notTrusted
	// sentNotTrusted: as notTrusted, and only what is sent to the model,
	// for a filter that reads input only.
	sentNotTrusted
	// groundedReply: a response with a grounding source.
	groundedReply
)

// applies reports whether a check of id with scope s applies to in. Of the
// two injection ids only the one for the content's direction does.
func (s scope) applies(id string, in Input) bool {
	if (id == idInjection || id == idIndirect) && id != injectionID(in.Direction) {
		return false
	}
	switch s {
	case notTrusted:
		return !in.trusted()
	case sentNotTrusted:
		return !in.trusted() && !isOutput(in.Direction)
	case groundedReply:
		return isOutput(in.Direction) && in.Grounding != ""
	}
	return true
}

// mapping is a backend's catalog ids, each with the content its check
// applies to: IDs and Checks both come from it.
type mapping []struct {
	id    string
	scope scope
}

// ids lists the mapped ids the operator configured (all of them when the
// list is empty).
func (m mapping) ids(configured []string) []string {
	var out []string
	for _, c := range m {
		if listed(configured, c.id) {
			out = append(out, c.id)
		}
	}
	return out
}

// checks lists those of m.ids(configured) that apply to in.
func (m mapping) checks(configured []string, in Input) []string {
	var out []string
	for _, c := range m {
		if listed(configured, c.id) && c.scope.applies(c.id, in) {
			out = append(out, c.id)
		}
	}
	return out
}

// listed reports whether the operator's list names id; an empty list names
// every id.
func listed(configured []string, id string) bool {
	return len(configured) == 0 || slices.Contains(configured, id)
}

// Server implements cigua.plugin.v1.Detector over the enabled backends.
type Server struct {
	pluginv1.UnimplementedDetectorServer
	Backends []Backend
	// Languages says what happens to text in a language a backend's check
	// does not support; the zero value reports the id as not checked.
	Languages LanguagePolicy
	// Logf reports degraded backends (default log.Printf); Now is the clock
	// that rate limits it (default time.Now).
	Logf func(format string, args ...any)
	Now  func() time.Time

	mu     sync.Mutex
	logged map[string]time.Time
}

// declared is the union of the backends' ids, sorted.
func (s *Server) declared() []string {
	var ids []string
	for _, b := range s.Backends {
		ids = append(ids, b.IDs()...)
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}

// Describe lists the union of the backends' ids.
func (s *Server) Describe(context.Context, *pluginv1.DescribeRequest) (*pluginv1.PluginDescriptor, error) {
	var names []string
	for _, b := range s.Backends {
		names = append(names, b.Name())
	}
	return &pluginv1.PluginDescriptor{
		Name: "cloud-guardrails", Version: Version, Kind: pluginv1.PluginKind_PLUGIN_KIND_DETECTOR,
		DetectionIds: s.declared(), Upstream: "cloud guardrail APIs: " + strings.Join(names, ", ") + " (Tier D, content leaves the cluster)",
	}, nil
}

type result struct {
	dets []*pluginv1.Detection
	err  error
}

// outcome is one backend's part in a request: the ids it checks for the
// content, and its answer.
type outcome struct {
	b      Backend
	checks []string
	result
	// partly lists the ids the backend checked in part only, when that is
	// all that failed (partlyChecked alone): the others it checked.
	partly []string
	// unread is set when the backend answered for text in a language some of
	// its checks do not support: those ids are not checked.
	unread *unread
}

// answered reports whether the backend answered, if only in part.
func (o *outcome) answered() bool { return o.err == nil || o.partly != nil }

// failed lists the ids o did not check: none when it answered, those it
// checked in part only or whose check does not support the text's language,
// or all of them when it failed.
func (o *outcome) failed() []string {
	if !o.answered() {
		return o.checks
	}
	return slices.DeleteFunc(slices.Clone(o.checks), func(id string) bool {
		return !slices.Contains(o.partly, id) && (o.unread == nil || !slices.Contains(o.unread.ids, id))
	})
}

// problems lists why o did not check what it did not: its error, and the
// language of the text.
func (o *outcome) problems() []error {
	var errs []error
	if o.err != nil {
		errs = append(errs, o.err)
	}
	if o.answered() && o.unread != nil {
		errs = append(errs, fmt.Errorf("%s: %w", o.b.Name(), o.unread))
	}
	return errs
}

// keepApplicable keeps the detections of ids o checks for the content. One
// of an id that does not apply to it is dropped. One of an id the backend
// does not declare is dropped too, and fails the backend: the guard would
// refuse the whole reply, and the backend's configured detections are out of
// step with what the cloud runs.
func (o *outcome) keepApplicable() {
	var kept []*pluginv1.Detection
	var stray []string
	declared := o.b.IDs()
	for _, d := range o.dets {
		switch {
		case slices.Contains(o.checks, d.DetectionId):
			kept = append(kept, d)
		case !slices.Contains(declared, d.DetectionId):
			stray = append(stray, d.DetectionId)
		}
	}
	o.dets = kept
	if len(stray) > 0 {
		o.partly = nil // a failure of the whole check
		slices.Sort(stray)
		o.err = errors.Join(o.err, fmt.Errorf("found %s, which its configured detections do not list", strings.Join(slices.Compact(stray), ", ")))
	}
}

// Detect asks, in parallel, every backend that checks something for the
// content. A detection that was found is always returned. A failed backend
// that is the only one checking one of its ids for this content leaves that
// id unchecked: a guard that reads coverage gets the checked ids in
// checked_ids, an older one an error when nothing was found, so the
// guard's failure mode applies either way; a failure the other backends
// cover is logged. A backend that has not answered shortly before the
// caller's deadline counts as failed.
func (s *Server) Detect(ctx context.Context, req *pluginv1.DetectRequest) (*pluginv1.DetectResponse, error) {
	attrs := req.GetAttributes()
	in := Input{Direction: req.GetDirection(), Text: string(req.GetContent()), Grounding: string(req.GetGroundingContext()),
		Query: string(req.GetQuery()),
		Role:  attrs["role"], PartKind: attrs["part_kind"], Provenance: attrs["provenance"]}
	if strings.TrimSpace(in.Text) == "" {
		return &pluginv1.DetectResponse{}, nil
	}
	var outs []outcome
	for _, b := range s.Backends {
		if checks := b.Checks(in); len(checks) > 0 {
			outs = append(outs, outcome{b: b, checks: checks, result: result{err: errNoAnswer}})
		}
	}
	if len(outs) == 0 {
		return &pluginv1.DetectResponse{}, nil // nothing any backend checks applies
	}
	bctx, wait, cancel := budgets(ctx)
	defer cancel()
	type answer struct {
		i int
		result
	}
	// Read while the backends work, not in the time left to reply.
	gaps := make(chan []*unread, 1)
	go func() { gaps <- s.Languages.unread(outs, in) }()
	done := make(chan answer, len(outs)) // buffered: a late backend never blocks
	for i, o := range outs {
		go func() {
			d, err := o.b.Check(bctx, in)
			done <- answer{i, result{d, err}}
		}()
	}
gather:
	for range outs {
		select {
		case a := <-done:
			outs[a.i].result = a.result
		case <-wait.Done():
			break gather
		}
	}
	if errors.Is(ctx.Err(), context.Canceled) {
		return nil, ctx.Err() // the caller left: no backend failed
	}
	for i := range outs {
		o := &outs[i]
		if p := (*partlyChecked)(nil); errors.As(o.err, &p) && o.err == error(p) {
			o.partly = p.ids
		}
		o.keepApplicable()
		if o.err != nil {
			o.err = fmt.Errorf("%s: %w", o.b.Name(), o.err)
		}
	}
	for i, u := range <-gaps {
		if u != nil && s.Languages.Gaps == gapsWarn {
			s.logDegraded(outs[i].b.Name(), u, noteWarnOnly)
			continue
		}
		outs[i].unread = u
	}
	return s.merge(outs, req.GetReadsCoverage())
}

var errNoAnswer = errors.New("no answer before the deadline")

// budgets splits the caller's deadline: the backends stop first, then their
// answers (what each found until then) are collected, and time is left to
// reply. So a slow backend costs its own result, not the others'.
func budgets(ctx context.Context) (backends, collect context.Context, cancel context.CancelFunc) {
	deadline, ok := ctx.Deadline()
	if !ok {
		c, cancel := context.WithCancel(ctx)
		return c, c, cancel
	}
	headroom := min(max(time.Until(deadline)/8, 16*time.Millisecond), 400*time.Millisecond)
	collect, stopCollect := context.WithDeadline(ctx, deadline.Add(-headroom/2))
	backends, stopBackends := context.WithDeadline(collect, deadline.Add(-headroom))
	return backends, collect, func() { stopBackends(); stopCollect() }
}

// merge applies the coverage rule to the backends' outcomes: a failed
// backend is covered when backends that answered check each of its ids for
// this content. When some id is not covered, a guard that reads coverage
// (ADR-0046) gets checked_ids with whatever was found, so it applies
// the route's failure mode to the rest; ids that do not apply to the content
// count as checked, as with any plugin, since there is nothing to check. An
// older guard reads no checked_ids: without a detection it gets an error
// instead, as before. With no backend answered the call fails either way,
// as a failed plugin.
//
// An id whose check does not support the text's language is unchecked like
// one of a failed backend, but the caller chose the text, so it must not
// count against the plugin's health: an attacker could otherwise degrade it
// for everyone. Hence no plain error when that is all that is wrong.
func (s *Server) merge(outs []outcome, readsCoverage bool) (*pluginv1.DetectResponse, error) {
	resp := &pluginv1.DetectResponse{}
	checked := map[string]bool{}
	someAnswered := false
	for _, o := range outs {
		resp.Detections = append(resp.Detections, o.dets...)
		someAnswered = someAnswered || o.answered()
		failed := o.failed()
		for _, id := range o.checks {
			if !slices.Contains(failed, id) {
				checked[id] = true
			}
		}
	}
	unchecked := map[string]bool{}
	var uncovered []error
	for _, o := range outs {
		covered := true
		for _, id := range o.failed() {
			if !checked[id] {
				covered, unchecked[id] = false, true
			}
		}
		for _, err := range o.problems() {
			if !covered {
				uncovered = append(uncovered, err)
			}
			// The gRPC reply carries detections or an error, never both.
			if covered || len(resp.Detections) > 0 || readsCoverage && someAnswered {
				note := noteUncovered
				if covered {
					note = noteCovered
				}
				s.logDegraded(o.b.Name(), err, note)
			}
		}
	}
	if len(uncovered) == 0 {
		return resp, nil
	}
	if readsCoverage && someAnswered {
		s.reportGaps(resp, unchecked, uncovered)
		return resp, nil
	}
	if len(resp.Detections) == 0 {
		if err := errors.Join(uncovered...); !onlyUnread(uncovered) {
			return nil, err
		} else {
			// An input matter for the guard's health record, as the SDK
			// answers for content it does not inspect.
			return nil, status.Error(codes.ResourceExhausted, "not inspected: "+err.Error())
		}
	}
	return resp, nil
}

// reportGaps tells a guard that reads coverage which ids went unchecked. It
// uses checked_ids where that can say it. It cannot when no declared id was
// checked (an empty list means all of them), nor for an id with a detection
// (an older guard counts it as checked, though a score under the profile's
// threshold fires nothing): then the content is reported as not inspected.
func (s *Server) reportGaps(resp *pluginv1.DetectResponse, unchecked map[string]bool, why []error) {
	for _, id := range s.declared() {
		if !unchecked[id] {
			resp.CheckedIds = append(resp.CheckedIds, id)
		}
	}
	hidden := slices.ContainsFunc(resp.Detections, func(d *pluginv1.Detection) bool { return unchecked[d.DetectionId] })
	if len(resp.CheckedIds) > 0 && !hidden {
		return
	}
	reason := "not checked in full: " + strings.Join(slices.Sorted(maps.Keys(unchecked)), ", ")
	// Why, when it is the language: a backend's own error stays in the log.
	for _, err := range why {
		if u := (*unread)(nil); errors.As(err, &u) {
			reason += "; " + u.why
			break
		}
	}
	resp.Uninspected = &pluginv1.Uninspected{Reason: reason}
}

// degradedLogEvery bounds the log to one line per backend, kind of problem
// and interval.
const degradedLogEvery = 30 * time.Second

const (
	noteCovered   = "its ids are covered by another backend"
	noteUncovered = "some of its ids have no other backend; detections from the others are returned"
	noteWarnOnly  = "reported as checked, as configured"
)

// logDegraded reports why a backend did not check something. Text in an
// unsupported language has its own interval: whoever sends it must not
// silence the line about an outage.
func (s *Server) logDegraded(backend string, err error, note string) {
	now, logf := time.Now, log.Printf
	if s.Now != nil {
		now = s.Now
	}
	if s.Logf != nil {
		logf = s.Logf
	}
	key, what := backend, "degraded"
	if u := (*unread)(nil); errors.As(err, &u) {
		key, what = backend+" language", "did not read a text"
	}
	t := now()
	s.mu.Lock()
	last, seen := s.logged[key]
	quiet := seen && t.Sub(last) < degradedLogEvery
	if !quiet {
		if s.logged == nil {
			s.logged = map[string]time.Time{}
		}
		s.logged[key] = t
	}
	s.mu.Unlock()
	if !quiet {
		logf("cloud-guardrails: backend %s %s (%s): %v", backend, what, note, err)
	}
}

// det builds a detection; messages carry the backend name for provenance.
func det(backend, id string, score float64, msg string) *pluginv1.Detection {
	return &pluginv1.Detection{DetectionId: id, Score: score, Message: backend + ": " + msg}
}

// injectionID is the injection id for a direction. The catalog lists
// CG-PI-001 for a prompt and CG-PI-003 (indirect injection) for content a
// tool or retrieval returned and for a response. A tool call is
// neither, and stays CG-PI-001.
func injectionID(d pluginv1.Direction) string {
	if d == pluginv1.Direction_DIRECTION_TOOL_RESULT || d == pluginv1.Direction_DIRECTION_RESPONSE {
		return idIndirect
	}
	return idInjection
}

// isOutput reports content the model produced (vs. content sent to it).
func isOutput(d pluginv1.Direction) bool {
	return d == pluginv1.Direction_DIRECTION_RESPONSE || d == pluginv1.Direction_DIRECTION_TOOL_CALL
}

// confidence maps the services' LOW/MEDIUM/HIGH levels onto a score.
func confidence(level string) float64 {
	switch strings.ToUpper(level) {
	case "HIGH", "HIGH_AND_ABOVE":
		return 0.95
	case "MEDIUM", "MEDIUM_AND_ABOVE":
		return 0.75
	case "LOW", "LOW_AND_ABOVE":
		return 0.5
	}
	return 0.9 // matched without a level
}

// secret reads NAME, or the file named by NAME_FILE (a mounted Secret).
func secret(getenv func(string) string, name string) (string, error) {
	if v := getenv(name); v != "" {
		return v, nil
	}
	if f := getenv(name + "_FILE"); f != "" {
		b, err := os.ReadFile(f) // #nosec G304 -- operator-configured secret path
		if err != nil {
			return "", fmt.Errorf("%s_FILE: %w", name, err)
		}
		return strings.TrimSpace(string(b)), nil
	}
	return "", nil
}

// configuredDetections reads the ids an operator lists in the variable name
// (comma separated): what the cloud-side configuration checks. Each must be
// one m maps. Unset is nil: all of them.
func configuredDetections(getenv func(string) string, name string, m mapping) ([]string, error) {
	list, can := commalist.Split(getenv(name)), m.ids(nil)
	for _, id := range list {
		if !slices.Contains(can, id) {
			return nil, fmt.Errorf("%s: %q is not an id this backend maps (%s)", name, id, strings.Join(can, ", "))
		}
	}
	return list, nil
}

// FromEnv builds the backends CIGUA_CLOUD_GUARDRAILS names (comma
// separated: bedrock, azure, modelarmor, openai). Nothing is enabled by
// default; a named backend without its configuration is an error.
func FromEnv(getenv func(string) string) ([]Backend, error) {
	var out []Backend
	for _, name := range commalist.Split(getenv("CIGUA_CLOUD_GUARDRAILS")) {
		var (
			b   Backend
			err error
		)
		switch name {
		case nameBedrock:
			b, err = bedrockFromEnv(getenv)
		case "azure":
			b, err = azureFromEnv(getenv)
		case "modelarmor":
			b, err = modelArmorFromEnv(getenv)
		case "openai":
			b, err = openAIFromEnv(getenv)
		default:
			err = fmt.Errorf("unknown backend %q (bedrock, azure, modelarmor, openai)", name)
		}
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	if len(out) == 0 {
		return nil, errors.New("no backend enabled: set CIGUA_CLOUD_GUARDRAILS (content is sent to the named cloud services)")
	}
	return out, nil
}
