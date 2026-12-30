package pluginrt

import (
	"context"
	"errors"
	"fmt"
	"math"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pluginv1 "github.com/ayege/cigua/contracts/gen/go/cigua/plugin/v1"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// GRPCDetectors implements ports.DetectorRunner over the Detector gRPC contract.
// Detectors that are not reachable at startup stay listed (so calls to them
// fail and the route's failure mode applies) and are described again in the
// background until they answer. A detector that has answered is described
// again when its connection is ready after a failure and on a slow timer, so
// a plugin that restarts as another version is not believed to be the old
// one.
type GRPCDetectors struct {
	set    *pluginSet[pluginv1.DetectorClient, ports.DetectorRef]
	health health
}

// Degraded lists detector plugins that are degraded (ADR-0019).
func (g *GRPCDetectors) Degraded() []string { return g.health.degraded() }

var _ ports.DetectorRunner = (*GRPCDetectors)(nil)

// DescribeName asks a Detector plugin for the name it reports in Describe.
// Tools that label output by plugin (cigua bench run) use it when the user
// gives no name. Routing keeps using the configured name.
func DescribeName(ctx context.Context, sp PluginSpec) (string, error) {
	conn, err := Dial(sp)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	desc, err := pluginv1.NewDetectorClient(conn).Describe(ctx, &pluginv1.DescribeRequest{})
	if err != nil {
		return "", fmt.Errorf("describe %s: %w", sp.Endpoint, err)
	}
	return desc.GetName(), nil
}

// NewGRPCDetectors dials every detector and calls Describe to learn the
// detection ids and directions it implements.
func NewGRPCDetectors(ctx context.Context, specs []PluginSpec) (*GRPCDetectors, error) {
	bySpec := map[string]PluginSpec{}
	for _, sp := range specs {
		bySpec[sp.Name] = sp
	}
	// Shadow mode comes from the plugins file, not from the plugin itself.
	// The input budget comes from the plugin's Describe, and the plugins
	// file overrides it.
	mode := func(r ports.DetectorRef) ports.DetectorRef {
		sp := bySpec[r.Name]
		r.Shadow, r.Replaces, r.ShadowPercent = sp.Shadow, sp.Replaces, sp.ShadowPercent
		r.NotAdmitted = sp.NotAdmitted
		if sp.MaxInputBytes > 0 {
			r.MaxInputBytes = sp.MaxInputBytes
		}
		return r
	}
	set, err := newPluginSet(ctx, "detector", specs, func(c grpc.ClientConnInterface) pluginv1.DetectorClient { return pluginv1.NewDetectorClient(c) },
		func(name string) ports.DetectorRef { return mode(ports.DetectorRef{Name: name}) },
		func(ctx context.Context, name string, c pluginv1.DetectorClient) (ports.DetectorRef, bool) {
			r, ok := describeDetector(ctx, name, c)
			return mode(r), ok
		})
	if err != nil {
		return nil, err
	}
	return &GRPCDetectors{set: set}, nil
}

// ref returns the current ref of a plugin.
func (g *GRPCDetectors) ref(name string) ports.DetectorRef {
	for _, r := range g.set.list() {
		if r.Name == name {
			return r
		}
	}
	return ports.DetectorRef{Name: name}
}

// oversized reports content past a plugin's input budget: the
// budget the plugin declares in Describe, the plugins file's maxInputBytes
// over it, or the guard's window.
func oversized(ref ports.DetectorRef, n int) bool {
	limit := ref.MaxInputBytes
	if limit <= 0 {
		limit = app.WindowBytes
	}
	return n > limit
}

// maxDeclaredBudget bounds a declared input budget (int64 on the wire).
const maxDeclaredBudget = 1 << 30

// describeDetector is the answer of a detector to Describe, at start and
// every time it is described again: the same check each time. An
// error, or an answer with no detection id, is no answer: the plugin stays
// not ready until it has one, and a plugin that has answered keeps the ref
// it has (an upgrade that names no id is not believed over the ids it
// declared).
func describeDetector(ctx context.Context, name string, c pluginv1.DetectorClient) (ports.DetectorRef, bool) {
	desc, err := c.Describe(ctx, &pluginv1.DescribeRequest{})
	if err != nil {
		return ports.DetectorRef{}, false
	}
	ref := detectorRef(name, desc)
	return ref, len(ref.Detections) > 0
}

// detectorRef is what a Detector plugin's Describe says about it.
func detectorRef(name string, desc *pluginv1.PluginDescriptor) ports.DetectorRef {
	ref := ports.DetectorRef{Name: name, Version: desc.GetVersion()}
	if b := desc.GetMaxInputBytes(); b > 0 {
		ref.MaxInputBytes = int(min(b, maxDeclaredBudget))
	}
	for _, id := range desc.GetDetectionIds() {
		ref.Detections = append(ref.Detections, domain.DetectionID(id))
	}
	for _, d := range desc.GetDirections() {
		ref.Directions = append(ref.Directions, DirectionFromProto(d))
	}
	return ref
}

// ProbeDetector asks a Detector plugin to describe itself, as the guard
// does, and returns what it says: its version, the detection ids and the
// directions it handles. An error means the plugin does not answer, or
// answers with no detection id (the guard treats that plugin as not ready
// too). The coverage review uses it to tell a plugin that answers from one
// that is only configured.
func ProbeDetector(ctx context.Context, sp PluginSpec) (ports.DetectorRef, error) {
	conn, err := Dial(sp)
	if err != nil {
		return ports.DetectorRef{}, err
	}
	defer conn.Close()
	desc, err := pluginv1.NewDetectorClient(conn).Describe(ctx, &pluginv1.DescribeRequest{})
	if err != nil {
		return ports.DetectorRef{}, fmt.Errorf("describe %s: %w", sp.Endpoint, err)
	}
	ref := detectorRef(sp.Name, desc)
	if len(ref.Detections) == 0 {
		return ports.DetectorRef{}, fmt.Errorf("describe %s: the plugin names no detection id", sp.Endpoint)
	}
	ref.NotAdmitted = sp.NotAdmitted
	return ref, nil
}

// Generation changes whenever a detector's answer to Describe changes what
// Detectors lists, so a caller that derives something from the refs (the
// guard's `detector: auto` choice) can tell when to derive it again without
// listing them on every request.
func (g *GRPCDetectors) Generation() uint64 { return g.set.gen.Load() }

// Ready reports whether every detector has answered Describe.
func (g *GRPCDetectors) Ready() bool { return len(g.Waiting()) == 0 }

// Waiting lists the detectors that have not answered Describe yet.
func (g *GRPCDetectors) Waiting() []string {
	var names []string
	for _, r := range g.set.list() {
		if len(r.Detections) == 0 {
			names = append(names, r.Name)
		}
	}
	return names
}

// SetClock sets the clock that schedules probes of degraded plugins
// (ADR-0019); the default is the system clock. A test moves it on to make
// a probe due instead of waiting ProbeEvery.
func (g *GRPCDetectors) SetClock(c ports.Clock) {
	g.health.mu.Lock()
	defer g.health.mu.Unlock()
	g.health.now = c.Now
}

// Answers lists the detectors that have answered Describe, with the ref of
// the answer and when it came. A detector that has not answered is
// not listed.
func (g *GRPCDetectors) Answers() []ports.DetectorAnswer {
	refs, at := g.set.answers()
	var out []ports.DetectorAnswer
	for i, r := range refs {
		if !at[i].IsZero() {
			out = append(out, ports.DetectorAnswer{Ref: r, At: at[i]})
		}
	}
	return out
}

// Detectors implements ports.DetectorRunner.
func (g *GRPCDetectors) Detectors() []ports.DetectorRef { return g.set.list() }

// Detect implements ports.DetectorRunner.
func (g *GRPCDetectors) Detect(ctx context.Context, name string, c domain.Content) (ports.DetectResult, error) {
	cl, ok := g.set.client(name)
	if !ok {
		return ports.DetectResult{}, fmt.Errorf("unknown detector %q", name)
	}
	measured := ports.OffTheLivePath(ctx) // bench, campaigns: outside plugin health
	if !measured && !g.health.allow(name) {
		return ports.DetectResult{}, fmt.Errorf("detector %s: %w", name, ErrDegraded)
	}
	resp, err := cl.Detect(ctx, detectRequest(c))
	err = lateIsTimeout(ctx, err)
	ref := g.ref(name)
	var out ports.DetectResult
	if err == nil {
		out, err = validate(ref, c.Body, resp)
	}
	// A call the caller cancelled (the client went away) says nothing about
	// plugin health. One that ran into the detector deadline does: a hung
	// plugin must degrade, or every request waits the full deadline for it.
	// Unless the content was past the plugin's input budget: then the input
	// caused the timeout; or a deadline of the caller's ended first.
	// An uninspected report is the input's doing too (ADR-0046): it
	// neither counts nor resets.
	if !measured && !errors.Is(ctx.Err(), context.Canceled) {
		cause := causeOf(err, oversized(ref, len(c.Body)))
		switch {
		case cause == causeTimeout && callerDeadline(ctx):
			cause = causeCaller
		case err == nil && len(out.Uninspected) > 0:
			cause = causeInput
		}
		if g.health.record(name, cause) {
			// The check outlives this call, which has run out of time.
			go g.checkAlive(context.WithoutCancel(ctx), cl, ref)
		}
	}
	if err != nil {
		return ports.DetectResult{}, err
	}
	return out, nil
}

// detectRequest is the wire request for content.
func detectRequest(c domain.Content) *pluginv1.DetectRequest {
	return &pluginv1.DetectRequest{
		RequestId:        c.RequestID,
		Direction:        DirectionToProto(c.Direction),
		Protocol:         ProtocolToProto(c.Protocol),
		Content:          c.Body,
		GroundingContext: c.Grounding,
		Query:            c.Query,
		Attributes:       c.Attributes,
		ReadsCoverage:    true, // checked_ids and uninspected are read (ADR-0046)
	}
}

// checkAlive asks a plugin whose calls keep running into the detector
// deadline for an answer to a few bytes within AliveWithin. Any
// answer in time, an error status too, says the plugin is slow, not hung.
func (g *GRPCDetectors) checkAlive(ctx context.Context, cl pluginv1.DetectorClient, ref ports.DetectorRef) {
	c := domain.Content{RequestID: "cigua-liveness-check", Direction: domain.DirectionPrompt,
		Protocol: domain.ProtocolLLMChat, Body: []byte("cigua liveness check")}
	if len(ref.Directions) > 0 {
		c.Direction = ref.Directions[0]
	}
	ctx, cancel := context.WithTimeout(ctx, g.health.aliveWithin())
	defer cancel()
	_, err := cl.Detect(ctx, detectRequest(c))
	switch status.Code(lateIsTimeout(ctx, err)) {
	case codes.DeadlineExceeded, codes.Unavailable, codes.Canceled:
		g.health.alive(ref.Name, false)
	default:
		g.health.alive(ref.Name, true)
	}
}

// lateIsTimeout turns a reply that raced the deadline (a plugin that gave
// up at its own deadline and answered empty) into a timeout: it is not a
// clean result.
func lateIsTimeout(ctx context.Context, err error) error {
	if dl, ok := ctx.Deadline(); err == nil && ok && !time.Now().Before(dl) {
		return status.Error(codes.DeadlineExceeded, "detector answered at or after its deadline")
	}
	return err
}

// maxMessageBytes caps a detection message from a plugin (ADR-0046).
const maxMessageBytes = 512

// validate turns a plugin reply into a result. Plugin output is untrusted
// (ADR-0046): an id the plugin did not declare in Describe, or a span
// outside the content, fails the call, so the route's failure mode applies
// as for an error or a timeout. Scores are clamped to [0, 1] (NaN reads as
// 1) and messages are cut to 512 bytes. Spans are UTF-8 byte offsets into
// the content, [start, end).
//
// Coverage (ADR-0046): a declared id missing from a non-empty checked_ids is
// unchecked, also when the plugin reports a detection for it: a finding under
// the threshold must not hide that the text was not read. A plugin that sends
// no list, as those from before the field do, checked every id. A checked id
// the plugin did not declare fails the call. Uninspected ranges are bounded
// like spans, no range means all of the content, and the reason is cut to
// 512 bytes.
func validate(ref ports.DetectorRef, body []byte, resp *pluginv1.DetectResponse) (ports.DetectResult, error) {
	name := ref.Name
	declared := map[domain.DetectionID]bool{}
	for _, id := range ref.Detections {
		declared[id] = true
	}
	out := ports.DetectResult{Redacted: resp.GetRedactedContent()}
	checked := map[domain.DetectionID]bool{}
	for _, s := range resp.GetCheckedIds() {
		id := domain.DetectionID(s)
		if !declared[id] {
			return ports.DetectResult{}, fmt.Errorf("detector %s listed %q in checked_ids, which it did not declare in Describe", name, id)
		}
		checked[id] = true
	}
	if u := resp.GetUninspected(); u != nil {
		reason := domain.CutUTF8(u.GetReason(), maxMessageBytes)
		if len(u.GetSpans()) == 0 {
			out.Uninspected = []domain.Uninspected{{Span: domain.Span{Start: 0, End: len(body)}, Reason: reason}}
		}
		for _, s := range u.GetSpans() {
			start, end := int(s.GetStart()), int(s.GetEnd())
			if start < 0 || start > end || end > len(body) {
				return ports.DetectResult{}, fmt.Errorf("detector %s reported uninspected range [%d, %d) outside the %d-byte content", name, start, end, len(body))
			}
			out.Uninspected = append(out.Uninspected, domain.Uninspected{Span: domain.Span{Start: start, End: end}, Reason: reason})
		}
	}
	for _, d := range resp.GetDetections() {
		id := domain.DetectionID(d.GetDetectionId())
		if !declared[id] {
			return ports.DetectResult{}, fmt.Errorf("detector %s returned %q, which it did not declare in Describe", name, id)
		}
		score := d.GetScore()
		if math.IsNaN(score) || score > 1 {
			score = 1
		} else if score < 0 {
			score = 0
		}
		det := domain.Detection{ID: id, Score: score, Message: domain.CutUTF8(d.GetMessage(), maxMessageBytes), Detector: name}
		for _, s := range d.GetSpans() {
			start, end := int(s.GetStart()), int(s.GetEnd())
			if start < 0 || start > end || end > len(body) {
				return ports.DetectResult{}, fmt.Errorf("detector %s returned span [%d, %d) for %s outside the %d-byte content", name, start, end, id, len(body))
			}
			det.Spans = append(det.Spans, domain.Span{Start: start, End: end})
		}
		out.Detections = append(out.Detections, det)
	}
	for _, id := range ref.Detections {
		if len(checked) == 0 || checked[id] {
			out.Checked = append(out.Checked, id)
		} else {
			out.Unchecked = append(out.Unchecked, id)
		}
	}
	return out, nil
}

// Close closes all connections.
func (g *GRPCDetectors) Close() { g.set.Close() }

// DirectionToProto maps a domain direction to the wire enum.
func DirectionToProto(d domain.Direction) pluginv1.Direction {
	switch d {
	case domain.DirectionPrompt:
		return pluginv1.Direction_DIRECTION_PROMPT
	case domain.DirectionResponse:
		return pluginv1.Direction_DIRECTION_RESPONSE
	case domain.DirectionToolCall:
		return pluginv1.Direction_DIRECTION_TOOL_CALL
	case domain.DirectionToolResult:
		return pluginv1.Direction_DIRECTION_TOOL_RESULT
	}
	return pluginv1.Direction_DIRECTION_UNSPECIFIED
}

// DirectionFromProto maps the wire enum to a domain direction.
func DirectionFromProto(d pluginv1.Direction) domain.Direction {
	switch d {
	case pluginv1.Direction_DIRECTION_PROMPT:
		return domain.DirectionPrompt
	case pluginv1.Direction_DIRECTION_RESPONSE:
		return domain.DirectionResponse
	case pluginv1.Direction_DIRECTION_TOOL_CALL:
		return domain.DirectionToolCall
	case pluginv1.Direction_DIRECTION_TOOL_RESULT:
		return domain.DirectionToolResult
	}
	return ""
}

// ProtocolToProto maps a domain protocol to the wire enum.
func ProtocolToProto(p domain.Protocol) pluginv1.Protocol {
	switch p {
	case domain.ProtocolLLMChat:
		return pluginv1.Protocol_PROTOCOL_LLM_CHAT
	case domain.ProtocolMCP:
		return pluginv1.Protocol_PROTOCOL_MCP
	case domain.ProtocolA2A:
		return pluginv1.Protocol_PROTOCOL_A2A
	}
	return pluginv1.Protocol_PROTOCOL_UNSPECIFIED
}
