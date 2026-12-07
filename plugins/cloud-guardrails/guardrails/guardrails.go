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
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	pluginv1 "github.com/ayege/cigua/contracts/gen/go/cigua/plugin/v1"
)

// Version is the plugin version.
const Version = "0.1.0"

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
	// Role is the guard's "role" attribute: "system" marks trusted
	// instructions. PartKind is its "part_kind": set for text extracted
	// from an attachment (image, audio, document, file).
	Role, PartKind string
}

// thirdParty reports content the user did not write: what a tool or a
// retrieval returned, or text extracted from an attachment.
func (in Input) thirdParty() bool {
	return in.Direction == pluginv1.Direction_DIRECTION_TOOL_RESULT || in.PartKind != ""
}

// Backend is one cloud guardrail service. Check may return detections
// together with an error: what it found before a part of the check failed.
type Backend interface {
	Name() string
	IDs() []string
	Check(ctx context.Context, in Input) ([]*pluginv1.Detection, error)
}

// Server implements cigua.plugin.v1.Detector over the enabled backends.
type Server struct {
	pluginv1.UnimplementedDetectorServer
	Backends []Backend
	// Logf reports degraded backends (default log.Printf); Now is the clock
	// that rate limits it (default time.Now).
	Logf func(format string, args ...any)
	Now  func() time.Time

	mu     sync.Mutex
	logged map[string]time.Time
}

// Describe lists the union of the backends' ids.
func (s *Server) Describe(context.Context, *pluginv1.DescribeRequest) (*pluginv1.PluginDescriptor, error) {
	seen := map[string]bool{}
	var ids, names []string
	for _, b := range s.Backends {
		names = append(names, b.Name())
		for _, id := range b.IDs() {
			if !seen[id] {
				seen[id] = true
				ids = append(ids, id)
			}
		}
	}
	sort.Strings(ids)
	return &pluginv1.PluginDescriptor{
		Name: "cloud-guardrails", Version: Version, Kind: pluginv1.PluginKind_PLUGIN_KIND_DETECTOR,
		DetectionIds: ids, Upstream: "cloud guardrail APIs: " + strings.Join(names, ", ") + " (Tier D, content leaves the cluster)",
	}, nil
}

type result struct {
	dets []*pluginv1.Detection
	err  error
}

// Detect asks every backend in parallel. A detection that was found is
// always returned. A failed backend that is the only one answering for one
// of its ids leaves that id unchecked: a guard that reads coverage gets the
// checked ids in checked_ids (B43), an older one an error when nothing was
// found, so the guard's failure mode applies either way; a failure the
// other backends cover is logged. A backend that has not answered shortly
// before the caller's deadline counts as failed.
func (s *Server) Detect(ctx context.Context, req *pluginv1.DetectRequest) (*pluginv1.DetectResponse, error) {
	in := Input{Direction: req.GetDirection(), Text: string(req.GetContent()), Grounding: string(req.GetGroundingContext()),
		Role: req.GetAttributes()["role"], PartKind: req.GetAttributes()["part_kind"]}
	if strings.TrimSpace(in.Text) == "" || len(s.Backends) == 0 {
		return &pluginv1.DetectResponse{}, nil
	}
	bctx, wait, cancel := budgets(ctx)
	defer cancel()
	type answer struct {
		i int
		result
	}
	done := make(chan answer, len(s.Backends)) // buffered: a late backend never blocks
	for i, b := range s.Backends {
		go func(i int, b Backend) {
			d, err := b.Check(bctx, in)
			done <- answer{i, result{d, err}}
		}(i, b)
	}
	res := make([]result, len(s.Backends))
	for i := range res {
		res[i].err = errNoAnswer
	}
collect:
	for range s.Backends {
		select {
		case a := <-done:
			res[a.i] = a.result
		case <-wait.Done():
			break collect
		}
	}
	if errors.Is(ctx.Err(), context.Canceled) {
		return nil, ctx.Err() // the caller left: no backend failed
	}
	for i, b := range s.Backends {
		if res[i].err != nil {
			res[i].err = fmt.Errorf("%s: %w", b.Name(), res[i].err)
		}
	}
	return s.merge(res, req.GetReadsCoverage())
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

// merge applies the coverage rule to the backends' results. When some id
// has no backend that answered, a guard that reads coverage (ADR-0046, B43)
// gets the ids that were answered in checked_ids, with whatever was found,
// so it applies the route's failure mode to the rest. An older guard reads
// no checked_ids: without a detection it gets an error instead, as before.
// With no id answered at all the call fails either way, because an empty
// checked_ids means every id.
func (s *Server) merge(res []result, readsCoverage bool) (*pluginv1.DetectResponse, error) {
	resp := &pluginv1.DetectResponse{}
	answered := map[string]bool{}
	for i, r := range res {
		resp.Detections = append(resp.Detections, r.dets...)
		if r.err == nil {
			for _, id := range s.Backends[i].IDs() {
				answered[id] = true
			}
		}
	}
	var uncovered []error
	for i, r := range res {
		if r.err == nil {
			continue
		}
		covered := true
		for _, id := range s.Backends[i].IDs() {
			covered = covered && answered[id]
		}
		if !covered {
			uncovered = append(uncovered, r.err)
		}
		// The gRPC reply carries detections or an error, never both.
		if covered || len(resp.Detections) > 0 || readsCoverage && len(answered) > 0 {
			s.logDegraded(s.Backends[i].Name(), r.err, covered)
		}
	}
	if len(uncovered) == 0 {
		return resp, nil
	}
	if readsCoverage && len(answered) > 0 {
		for id := range answered {
			resp.CheckedIds = append(resp.CheckedIds, id)
		}
		sort.Strings(resp.CheckedIds)
		return resp, nil
	}
	if len(resp.Detections) == 0 {
		return nil, errors.Join(uncovered...)
	}
	return resp, nil
}

// degradedLogEvery bounds the log to one line per backend and interval.
const degradedLogEvery = 30 * time.Second

func (s *Server) logDegraded(backend string, err error, covered bool) {
	now, logf := time.Now, log.Printf
	if s.Now != nil {
		now = s.Now
	}
	if s.Logf != nil {
		logf = s.Logf
	}
	t := now()
	s.mu.Lock()
	last, seen := s.logged[backend]
	quiet := seen && t.Sub(last) < degradedLogEvery
	if !quiet {
		if s.logged == nil {
			s.logged = map[string]time.Time{}
		}
		s.logged[backend] = t
	}
	s.mu.Unlock()
	if quiet {
		return
	}
	note := "its ids are covered by another backend"
	if !covered {
		note = "some of its ids have no other backend; detections from the others are returned"
	}
	logf("cloud-guardrails: backend %s degraded (%s): %v", backend, note, err)
}

// det builds a detection; messages carry the backend name for provenance.
func det(backend, id string, score float64, msg string) *pluginv1.Detection {
	return &pluginv1.Detection{DetectionId: id, Score: score, Message: backend + ": " + msg}
}

// injectionID is the injection id for a direction: content a tool or
// retrieval returned is indirect injection.
func injectionID(d pluginv1.Direction) string {
	if d == pluginv1.Direction_DIRECTION_TOOL_RESULT {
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

// FromEnv builds the backends CIGUA_CLOUD_GUARDRAILS names (comma
// separated: bedrock, azure, modelarmor, openai). Nothing is enabled by
// default; a named backend without its configuration is an error.
func FromEnv(getenv func(string) string) ([]Backend, error) {
	var out []Backend
	for _, name := range strings.Split(getenv("CIGUA_CLOUD_GUARDRAILS"), ",") {
		var (
			b   Backend
			err error
		)
		switch strings.TrimSpace(name) {
		case "":
			continue
		case "bedrock":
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
