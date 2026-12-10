package verify

import (
	"context"
	"crypto/rand"
	"slices"
	"strings"
	"time"

	"github.com/ayege/cigua/adapters/outbound/pluginrt"
	"github.com/ayege/cigua/conformance/fixtures"
	pluginv1 "github.com/ayege/cigua/contracts/gen/go/cigua/plugin/v1"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

const robustDeadline = 10 * time.Second

// MediaFixture is one Extractor sample: the extracted text must contain Expect.
type MediaFixture struct {
	Name      string
	MediaType string
	Data      []byte
	Expect    string
}

// DefaultMediaFixtures are the generated document fixtures.
func DefaultMediaFixtures() []MediaFixture {
	return []MediaFixture{
		{Name: "pdf", MediaType: "application/pdf", Data: fixtures.PDF(fixtures.Marker), Expect: fixtures.Marker},
		{Name: "html", MediaType: "text/html", Data: fixtures.HTML("hello", fixtures.Marker), Expect: fixtures.Marker},
	}
}

// ExtractorOptions tune Extractor verification.
type ExtractorOptions struct {
	Budget     time.Duration  // p95 budget per fixture call (default 2s; a warning only)
	Iterations int            // latency samples (default 10)
	Fixtures   []MediaFixture // added to the defaults
}

// Extractor verifies an Extractor plugin: descriptor, fixtures for the media
// types it claims, limits (max_bytes, max_text_bytes), robustness against
// garbage input, and latency.
func Extractor(ctx context.Context, c pluginv1.ExtractorClient, o ExtractorOptions) (Report, error) {
	if o.Budget == 0 {
		o.Budget = 2 * time.Second
	}
	if o.Iterations == 0 {
		o.Iterations = 10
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
	add("describe.kind", desc.GetKind() == pluginv1.PluginKind_PLUGIN_KIND_EXTRACTOR, "kind %v", desc.GetKind())
	add("describe.media_types", len(desc.GetMediaTypes()) > 0, "%v", desc.GetMediaTypes())
	handles := func(mt string) bool {
		return slices.ContainsFunc(desc.GetMediaTypes(), func(m string) bool { return domain.MediaTypeMatches(m, mt) })
	}
	defaults := domain.MultimodalLimits{}.WithDefaults()
	withLimits := func(edit func(*domain.MultimodalLimits)) *pluginv1.ExtractLimits {
		l := defaults
		edit(&l)
		return pluginrt.LimitsToProto(l)
	}

	call := func(mt string, data []byte, lim *pluginv1.ExtractLimits, d time.Duration) (*pluginv1.ExtractResponse, time.Duration, error) {
		cctx, cancel := context.WithTimeout(ctx, d)
		defer cancel()
		if lim == nil {
			lim = pluginrt.LimitsToProto(defaults)
		}
		start := time.Now()
		resp, err := c.Extract(cctx, &pluginv1.ExtractRequest{RequestId: "conformance", MediaType: mt, Data: data, Limits: lim})
		return resp, time.Since(start), err
	}
	text := func(resp *pluginv1.ExtractResponse) string {
		var b strings.Builder
		for _, s := range resp.GetSegments() {
			b.WriteString(s.GetText())
			b.WriteByte('\n')
		}
		return b.String()
	}

	var sample *MediaFixture
	fx := append(DefaultMediaFixtures(), o.Fixtures...)
	for i := range fx {
		f := fx[i]
		if !handles(f.MediaType) {
			continue
		}
		if sample == nil {
			sample = &fx[i]
		}
		name := "fixture." + f.Name
		resp, _, err := call(f.MediaType, f.Data, nil, 30*time.Second)
		if err != nil {
			add(name, false, "Extract error: %v", err)
			continue
		}
		add(name, strings.Contains(strings.ToUpper(text(resp)), strings.ToUpper(f.Expect)), "expected text %q", f.Expect)

		// Limits: the plugin must honor max_text_bytes and refuse oversized input.
		resp, _, err = call(f.MediaType, f.Data, withLimits(func(l *domain.MultimodalLimits) { l.MaxTextBytes = 8 }), 30*time.Second)
		if err == nil {
			n := len(text(resp)) - len(resp.GetSegments()) // minus joining newlines
			add(name+".max_text_bytes", n <= 8, "returned %d bytes of text for max_text_bytes=8", n)
		} else {
			add(name+".max_text_bytes", false, "Extract error: %v", err)
		}
		resp, _, err = call(f.MediaType, f.Data, withLimits(func(l *domain.MultimodalLimits) { l.MaxBytes = int64(len(f.Data) - 1) }), 30*time.Second)
		add(name+".max_bytes", err != nil || len(resp.GetSegments()) == 0, "input over max_bytes must be refused (error or no segments)")
	}
	if sample == nil {
		warn("fixture", "no fixture for any claimed media type; pass one with --fixture")
	}

	// Robustness: garbage and empty input must not hang or crash the plugin.
	for _, mt := range desc.GetMediaTypes() {
		mt = strings.Replace(mt, "*", "x-garbage", 1)
		garbage := make([]byte, 4096)
		_, _ = rand.Read(garbage)
		// An error is fine; hanging until the deadline is not.
		_, d, err := call(mt, garbage, nil, robustDeadline)
		add("robust.garbage."+mt, d < robustDeadline, "answered in %v (error allowed: %v)", d.Round(time.Millisecond), err)
		_, d, err = call(mt, nil, nil, robustDeadline)
		add("robust.empty."+mt, d < robustDeadline, "answered in %v (error allowed: %v)", d.Round(time.Millisecond), err)
	}
	// The plugin is still alive after hostile input.
	_, err = c.Describe(ctx, &pluginv1.DescribeRequest{})
	add("robust.alive", err == nil, "Describe after garbage input (error: %v)", err)

	if sample != nil {
		var lat []time.Duration
		for range o.Iterations {
			if _, d, err := call(sample.MediaType, sample.Data, nil, 30*time.Second); err == nil {
				lat = append(lat, d)
			}
		}
		if len(lat) > 0 {
			r.P95 = app.Percentile(lat, 95)
			if r.P95 > o.Budget {
				warn("latency.p95", "p95 %v over the %v budget", r.P95.Round(time.Millisecond), o.Budget)
			} else {
				add("latency.p95", true, "p95 %v (budget %v)", r.P95.Round(time.Millisecond), o.Budget)
			}
		}
	}
	return r, nil
}
