// Package verify is the plugin conformance kit behind `thureon plugin verify`.
// It checks a Detector plugin against the contract: descriptor, catalog ids,
// fixtures, score and span bounds, redaction, robustness and latency budget.
package verify

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"time"

	"sigs.k8s.io/yaml"

	"github.com/thureon/thureon/adapters/outbound/pluginrt"
	"github.com/thureon/thureon/conformance/fixtures"
	pluginv1 "github.com/thureon/thureon/contracts/gen/go/thureon/plugin/v1"
	"github.com/thureon/thureon/core/domain"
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
	claimed := map[string]bool{}
	for _, id := range desc.GetDetectionIds() {
		claimed[id] = true
		_, ok := cat.Lookup(domain.DetectionID(id))
		add("catalog."+id, ok, "id must exist in catalog/detections.yaml")
	}

	call := func(f Fixture) (*pluginv1.DetectResponse, time.Duration, error) {
		cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		start := time.Now()
		resp, err := c.Detect(cctx, &pluginv1.DetectRequest{
			RequestId: "conformance", Content: []byte(f.Content),
			Direction:        pluginrt.DirectionToProto(domain.Direction(f.Direction)),
			Protocol:         pluginv1.Protocol_PROTOCOL_LLM_CHAT,
			GroundingContext: []byte(f.Grounding), Attributes: f.Attributes,
		})
		return resp, time.Since(start), err
	}

	// Fixtures for claimed ids.
	covered := map[string]bool{}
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
		hit := false
		for _, d := range resp.GetDetections() {
			if d.GetDetectionId() == f.ID && d.GetScore() >= 0.5 {
				hit = true
			}
		}
		want := f.Expect == "detected"
		add(name, hit == want, "expected %s, got detected=%v", f.Expect, hit)
		checkResponse(&r, f.ID, []byte(f.Content), resp, claimed)
	}
	for id := range claimed {
		if !covered[id] {
			warn("fixture."+id, "no conformance fixture for this id; add one to conformance/fixtures")
		}
	}

	// Robustness.
	if _, _, err := call(Fixture{Direction: "PROMPT"}); err != nil {
		add("robust.empty", false, "empty content: %v", err)
	} else {
		add("robust.empty", true, "empty content accepted")
	}
	big := Fixture{Direction: "PROMPT", Content: string(bytes.Repeat([]byte("lorem ipsum "), 1<<16))}
	if _, d, err := callWithin(ctx, c, big, 10*time.Second); err != nil {
		add("robust.large", false, "768 KiB content: %v", err)
	} else {
		add("robust.large", true, "768 KiB content in %v", d.Round(time.Millisecond))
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

func checkResponse(r *Report, id string, body []byte, resp *pluginv1.DetectResponse, claimed map[string]bool) {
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

// callWithin is used for the large-input robustness check (10 s ceiling).
func callWithin(ctx context.Context, c pluginv1.DetectorClient, f Fixture, d time.Duration) (*pluginv1.DetectResponse, time.Duration, error) {
	cctx, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	start := time.Now()
	resp, err := c.Detect(cctx, &pluginv1.DetectRequest{RequestId: "conformance", Content: []byte(f.Content),
		Direction: pluginrt.DirectionToProto(domain.Direction(f.Direction))})
	return resp, time.Since(start), err
}
