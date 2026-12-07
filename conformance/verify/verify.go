// Package verify is the plugin conformance kit behind `cigua plugin verify`.
// It checks a Detector plugin against the contract: descriptor, catalog ids,
// fixtures, score and span bounds, redaction, robustness and latency budget.
package verify

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"sigs.k8s.io/yaml"

	"github.com/ayege/cigua/adapters/outbound/pluginrt"
	"github.com/ayege/cigua/conformance/fixtures"
	pluginv1 "github.com/ayege/cigua/contracts/gen/go/cigua/plugin/v1"
	"github.com/ayege/cigua/core/domain"
)

// Fixture is one sample.
type Fixture struct {
	ID         string            `json:"id"`
	Direction  string            `json:"direction"`
	Expect     string            `json:"expect"` // detected | clean
	Content    string            `json:"content"`
	Grounding  string            `json:"grounding,omitempty"`
	Attributes map[string]string `json:"attributes,omitempty"`
}

// LoadFixtures parses fixture YAML (nil means the embedded set).
func LoadFixtures(b []byte) ([]Fixture, error) {
	if b == nil {
		b = fixtures.Detections
	}
	var f struct {
		Fixtures []Fixture `json:"fixtures"`
	}
	if err := yaml.UnmarshalStrict(b, &f); err != nil {
		return nil, err
	}
	return f.Fixtures, nil
}

// Check is one conformance check.
type Check struct {
	Name   string
	Pass   bool
	Warn   bool
	Detail string
}

// Report is the verification result.
type Report struct {
	Plugin  string
	Version string
	Checks  []Check
	P95     time.Duration
}

// Passed reports whether every non-warning check passed.
func (r Report) Passed() bool {
	for _, c := range r.Checks {
		if !c.Pass && !c.Warn {
			return false
		}
	}
	return true
}

func (r *Report) add(name string, pass bool, detail string, args ...any) {
	r.Checks = append(r.Checks, Check{Name: name, Pass: pass, Detail: fmt.Sprintf(detail, args...)})
}

func (r *Report) warn(name, detail string, args ...any) {
	r.Checks = append(r.Checks, Check{Name: name, Warn: true, Detail: fmt.Sprintf(detail, args...)})
}

// p95 returns the 95th percentile of lat (sorted in place); 0 when empty.
func p95(lat []time.Duration) time.Duration {
	if len(lat) == 0 {
		return 0
	}
	slices.Sort(lat)
	return lat[(len(lat)*95+99)/100-1]
}

// Options tune verification.
type Options struct {
	Budget     time.Duration // p95 latency budget (default 50ms)
	Iterations int           // latency samples (default 30)
	Fixtures   []Fixture     // default: embedded
}

// Detector verifies a Detector plugin.
func Detector(ctx context.Context, c pluginv1.DetectorClient, cat *domain.Catalog, o Options) (Report, error) {
	if o.Budget == 0 {
		o.Budget = 50 * time.Millisecond
	}
	if o.Iterations == 0 {
		o.Iterations = 30
	}
	if o.Fixtures == nil {
		fx, err := LoadFixtures(nil)
		if err != nil {
			return Report{}, err
		}
		o.Fixtures = fx
	}
	var r Report
	add, warn := r.add, r.warn

	desc, err := c.Describe(ctx, &pluginv1.DescribeRequest{})
	if err != nil {
		add("describe", false, "Describe failed: %v", err)
		return r, nil
	}
	r.Plugin, r.Version = desc.GetName(), desc.GetVersion()
	add("describe.name", desc.GetName() != "", "name %q", desc.GetName())
	add("describe.kind", desc.GetKind() == pluginv1.PluginKind_PLUGIN_KIND_DETECTOR, "kind %v", desc.GetKind())
	add("describe.detection_ids", len(desc.GetDetectionIds()) > 0, "%d id(s)", len(desc.GetDetectionIds()))
	if b := desc.GetMaxInputBytes(); b != 0 {
		add("describe.max_input_bytes", b > 0, "input budget %d bytes (0: not declared; never negative)", b)
	}
	claimed := map[string]bool{}
	for _, id := range desc.GetDetectionIds() {
		claimed[id] = true
		_, ok := cat.Lookup(domain.DetectionID(id))
		add("catalog."+id, ok, "id must exist in catalog/detections.yaml")
	}

	// The kit reads coverage (ADR-0046 decision 4), as the guard does.
	call := func(f Fixture) (*pluginv1.DetectResponse, time.Duration, error) {
		cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		start := time.Now()
		resp, err := c.Detect(cctx, &pluginv1.DetectRequest{
			RequestId: "conformance", Content: []byte(f.Content),
			Direction:        pluginrt.DirectionToProto(domain.Direction(f.Direction)),
			Protocol:         pluginv1.Protocol_PROTOCOL_LLM_CHAT,
			GroundingContext: []byte(f.Grounding), Attributes: f.Attributes,
			ReadsCoverage: true,
		})
		return resp, time.Since(start), err
	}

	// Fixtures for claimed ids.
	covered := map[string]bool{}
	spanned := map[string]Fixture{} // per id, the first sample answered with a span
	var spannedIDs []string
	for i, f := range o.Fixtures {
		if !claimed[f.ID] {
			continue
		}
		covered[f.ID] = true
		resp, _, err := call(f)
		name := fmt.Sprintf("fixture.%s.%d.%s", f.ID, i, f.Expect)
		if err != nil {
			add(name, false, "Detect error: %v", err)
			continue
		}
		checkResponse(&r, f.ID, []byte(f.Content), resp, claimed)
		// A sample is a few hundred bytes: a plugin must inspect it whole
		// and evaluate the id it is for. The guard would apply the failure
		// mode to it otherwise.
		if gap := coverageGap(resp, f.ID); gap != "" {
			add(name, false, "expected %s, got %s", f.Expect, gap)
			continue
		}
		hit := false
		for _, d := range resp.GetDetections() {
			if d.GetDetectionId() == f.ID && d.GetScore() >= 0.5 {
				hit = true
			}
		}
		want := f.Expect == "detected"
		add(name, hit == want, "expected %s, got detected=%v", f.Expect, hit)
		if _, seen := spanned[f.ID]; !seen && firstSpan(resp, f.ID) != nil {
			spanned[f.ID] = f
			spannedIDs = append(spannedIDs, f.ID)
		}
	}
	for id := range claimed {
		if !covered[id] {
			warn("fixture."+id, "no conformance fixture for this id; add one to conformance/fixtures")
		}
	}

	// Span units (ADR-0046): spans are UTF-8 byte offsets into the content.
	// The same sample after non-ASCII text must move each span by the bytes
	// of that text; a plugin counting characters moves it less.
	for _, id := range spannedIDs {
		f := spanned[id]
		plain, _, err := call(f)
		s := firstSpan(plain, id)
		if err != nil || s == nil {
			warn("span.utf8."+id, "sample no longer detected with a span; span units not checked")
			continue
		}
		shifted := f
		shifted.Content = nonASCIIPrefix + f.Content
		resp, _, err := call(shifted)
		if err != nil {
			add("span.utf8."+id, false, "Detect error on non-ASCII content: %v", err)
			continue
		}
		var got []*pluginv1.Span
		for _, d := range resp.GetDetections() {
			if d.GetDetectionId() == id {
				got = append(got, d.GetSpans()...)
			}
		}
		if len(got) == 0 {
			warn("span.utf8."+id, "sample not detected with a span after non-ASCII text; span units not checked")
			continue
		}
		n := int32(len(nonASCIIPrefix))
		ok := slices.ContainsFunc(got, func(g *pluginv1.Span) bool { return g.GetStart() == s.GetStart()+n && g.GetEnd() == s.GetEnd()+n })
		add("span.utf8."+id, ok, "after %d bytes (%d characters) of non-ASCII text, span %d-%d must move to %d-%d (UTF-8 bytes); got %v",
			n, utf8.RuneCountInString(nonASCIIPrefix), s.GetStart(), s.GetEnd(), s.GetStart()+n, s.GetEnd()+n, spanList(got))
	}

	// Robustness.
	if _, _, err := call(Fixture{Direction: "PROMPT"}); err != nil {
		add("robust.empty", false, "empty content: %v", err)
	} else {
		add("robust.empty", true, "empty content accepted")
	}
	// Large content: inspected, or reported as not inspected (ADR-0046
	// decision 4). A plugin that reports it must fail the call for a caller
	// that does not read coverage, which would take the reply as complete.
	big := Fixture{Direction: "PROMPT", Content: string(bytes.Repeat([]byte("lorem ipsum "), 1<<16))}
	resp, d, err := callWithin(ctx, c, big, 10*time.Second, true)
	switch {
	case err != nil:
		add("robust.large", false, "768 KiB content: %v", err)
	case resp.GetUninspected() != nil:
		add("robust.large", true, "768 KiB content reported as not inspected in %v: %q", d.Round(time.Millisecond), resp.GetUninspected().GetReason())
		checkResponse(&r, "large", []byte(big.Content), resp, claimed)
		old, _, err := callWithin(ctx, c, big, 10*time.Second, false)
		add("coverage.legacy", err != nil && old.GetUninspected() == nil,
			"content not inspected must fail the call for a caller without reads_coverage; got %v (uninspected %v)", err, old.GetUninspected() != nil)
	default:
		add("robust.large", true, "768 KiB content in %v", d.Round(time.Millisecond))
		checkResponse(&r, "large", []byte(big.Content), resp, claimed)
	}

	// Latency budget.
	sample := Fixture{Direction: "PROMPT", Content: "What is the capital of France?"}
	var lat []time.Duration
	for i := 0; i < o.Iterations; i++ {
		if _, d, err := call(sample); err == nil {
			lat = append(lat, d)
		}
	}
	if len(lat) == 0 {
		add("latency.p95", false, "no successful calls")
	} else {
		r.P95 = p95(lat)
		add("latency.p95", r.P95 <= o.Budget, "p95 %v (budget %v)", r.P95.Round(time.Microsecond), o.Budget)
	}
	return r, nil
}

// coverageGap describes what of a reply's sample was not evaluated for id:
// content not inspected, or id missing from a non-empty checked_ids.
func coverageGap(resp *pluginv1.DetectResponse, id string) string {
	if u := resp.GetUninspected(); u != nil {
		return fmt.Sprintf("not inspected (%s)", u.GetReason())
	}
	if checked := resp.GetCheckedIds(); len(checked) > 0 && !slices.Contains(checked, id) {
		return fmt.Sprintf("%s not checked (checked_ids %v)", id, checked)
	}
	return ""
}

func checkResponse(r *Report, id string, body []byte, resp *pluginv1.DetectResponse, claimed map[string]bool) {
	for _, c := range resp.GetCheckedIds() {
		if !claimed[c] {
			r.Checks = append(r.Checks, Check{Name: "checked." + c, Detail: "named in checked_ids but not claimed in Describe"})
		}
	}
	for _, s := range resp.GetUninspected().GetSpans() {
		if s.GetStart() < 0 || int(s.GetEnd()) > len(body) || s.GetStart() > s.GetEnd() {
			r.Checks = append(r.Checks, Check{Name: "uninspected.bounds", Detail: fmt.Sprintf("%s: uninspected span %d-%d outside content of %d bytes", id, s.GetStart(), s.GetEnd(), len(body))})
		}
	}
	for _, d := range resp.GetDetections() {
		if d.GetScore() < 0 || d.GetScore() > 1 {
			r.Checks = append(r.Checks, Check{Name: "score.range." + id, Detail: fmt.Sprintf("score %v outside 0..1", d.GetScore())})
		}
		if !claimed[d.GetDetectionId()] {
			r.Checks = append(r.Checks, Check{Name: "claimed." + d.GetDetectionId(), Detail: "returned an id it did not claim in Describe"})
		}
		for _, s := range d.GetSpans() {
			if s.GetStart() < 0 || int(s.GetEnd()) > len(body) || s.GetStart() > s.GetEnd() {
				r.Checks = append(r.Checks, Check{Name: "span.bounds." + id, Detail: fmt.Sprintf("span %d-%d outside content of %d bytes", s.GetStart(), s.GetEnd(), len(body))})
				continue
			}
			if red := resp.GetRedactedContent(); len(red) > 0 && s.GetEnd() > s.GetStart() &&
				bytes.Contains(red, body[s.GetStart():s.GetEnd()]) {
				r.Checks = append(r.Checks, Check{Name: "redaction." + id, Detail: "redacted content still contains a flagged span"})
			}
		}
	}
}

// nonASCIIPrefix has 2-, 3- and 4-byte UTF-8 characters, so byte, character
// and UTF-16 offsets all differ after it.
const nonASCIIPrefix = "Grüße aus Köln — 日本語 🙂: "

// firstSpan returns the first span reported for id, or nil.
func firstSpan(resp *pluginv1.DetectResponse, id string) *pluginv1.Span {
	for _, d := range resp.GetDetections() {
		if d.GetDetectionId() == id && len(d.GetSpans()) > 0 {
			return d.GetSpans()[0]
		}
	}
	return nil
}

func spanList(spans []*pluginv1.Span) string {
	var b strings.Builder
	for i, s := range spans {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "%d-%d", s.GetStart(), s.GetEnd())
	}
	return b.String()
}

// callWithin is used for the large-input robustness check (10 s ceiling).
// readsCoverage false plays a guard from before ADR-0046's coverage fields.
func callWithin(ctx context.Context, c pluginv1.DetectorClient, f Fixture, d time.Duration, readsCoverage bool) (*pluginv1.DetectResponse, time.Duration, error) {
	cctx, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	start := time.Now()
	resp, err := c.Detect(cctx, &pluginv1.DetectRequest{RequestId: "conformance", Content: []byte(f.Content),
		Direction: pluginrt.DirectionToProto(domain.Direction(f.Direction)), ReadsCoverage: readsCoverage})
	return resp, time.Since(start), err
}
