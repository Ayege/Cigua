package guard

import (
	"context"
	"fmt"
	"math"
	"strconv"
	"strings"
	"testing"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/core/ports/fakes"
	"github.com/prometheus/client_golang/prometheus"
)

// modelSeries returns the model label values of a metric family.
func modelSeries(t *testing.T, reg *prometheus.Registry, family string) map[string]int {
	t.Helper()
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]int{}
	for _, mf := range mfs {
		if mf.GetName() != family {
			continue
		}
		for _, m := range mf.GetMetric() {
			for _, l := range m.GetLabel() {
				if l.GetName() == "model" {
					out[l.GetValue()]++
				}
			}
		}
	}
	return out
}

// The model name comes from the request, so the label it becomes is bounded:
// a client cannot create time series without limit.
func TestModelLabelCardinalityIsBounded(t *testing.T) {
	for name, send := range map[string]func(e *Engine, i int){
		"model in the path": func(e *Engine, i int) {
			e.Response(context.Background(), Meta{Path: fmt.Sprintf("/model/m-%d/converse", i), Route: "r"}, FormatBedrockConverse, "application/json",
				[]byte(`{"message":"The provided model identifier is invalid."}`))
		},
		"model in the body": func(e *Engine, i int) {
			e.Response(context.Background(), Meta{Path: "/v1/chat/completions", Route: "r"}, FormatChatCompletions, "application/json",
				[]byte(fmt.Sprintf(`{"model":"m-%d","choices":[{"message":{"content":"hello"}}],"usage":{"prompt_tokens":1,"completion_tokens":1}}`, i)))
		},
	} {
		e, _ := newEngine(t)
		reg := prometheus.NewRegistry()
		e.Metrics = NewMetrics(reg)
		e.Prices = map[string]Price{"priced-model": {In: 1, Out: 1}}
		for i := range 1000 {
			send(e, i)
		}
		got := modelSeries(t, reg, "cigua_llm_tokens_total")
		if len(got) != MaxModelLabels+1 || got["other"] != 2 || got["m-0"] != 2 || got["m-999"] != 0 {
			t.Errorf("%s: %d model label values (other=%d), want %d and other", name, len(got), got["other"], MaxModelLabels)
		}
		// A model the operator priced keeps its own label after the cap.
		e.Response(context.Background(), Meta{Path: "/v1/chat/completions", Route: "r"}, FormatChatCompletions, "application/json",
			[]byte(`{"model":"priced-model","choices":[{"message":{"content":"hello"}}],"usage":{"prompt_tokens":1,"completion_tokens":1}}`))
		if got := modelSeries(t, reg, "cigua_llm_cost_usd_total"); got["priced-model"] != 1 {
			t.Errorf("%s: a priced model must keep its label: %v", name, got)
		}
	}
}

// TestRouteLabelIsCapped (B174): extproc takes the route from x-cigua-route
// or :authority, so a client can choose it. The verdict and token metrics
// carry it capped by domain.CapField. Cardinality stays open as B57.
func TestRouteLabelIsCapped(t *testing.T) {
	e, _ := newEngine(t)
	reg := prometheus.NewRegistry()
	e.Metrics = NewMetrics(reg)
	route := strings.Repeat("r", 3000) + "\n# HELP forged"
	e.Request(context.Background(), Meta{Path: "/v1/chat/completions", Route: route},
		[]byte(`{"model":"m","messages":[{"role":"user","content":"hello"}]}`))
	e.Response(context.Background(), Meta{Path: "/v1/chat/completions", Route: route}, FormatChatCompletions, "application/json",
		[]byte(`{"model":"m","choices":[{"message":{"content":"hello"}}],"usage":{"prompt_tokens":1,"completion_tokens":1}}`))
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Repeat("r", 253) + "…"
	seen := map[string]bool{}
	for _, mf := range mfs {
		for _, m := range mf.GetMetric() {
			for _, l := range m.GetLabel() {
				if l.GetName() != "route" {
					continue
				}
				seen[mf.GetName()] = true
				if l.GetValue() != want {
					t.Errorf("%s: route label %.40q (%d bytes)", mf.GetName(), l.GetValue(), len(l.GetValue()))
				}
			}
		}
	}
	if !seen["cigua_verdicts_total"] || !seen["cigua_llm_tokens_total"] {
		t.Fatalf("route-labelled families seen: %v", seen)
	}
}

func TestModelLabelIsSanitized(t *testing.T) {
	m := NewMetrics(nil)
	for in, want := range map[string]string{
		"gpt-4o": "gpt-4o",
		"anthropic.claude-3-5-sonnet-20240620-v1:0": "anthropic.claude-3-5-sonnet-20240620-v1:0",
		"accounts/fireworks/models/llama-v3p1":      "accounts/fireworks/models/llama-v3p1",
		"m\n# HELP x\"{}":                           "m___HELP_x___",
		"modèle":                                    "mod__le",
		strings.Repeat("x", 2000):                   strings.Repeat("x", 128),
		"arn:aws:bedrock:us-east-1:1:inference-profile/us.nova-pro": "arn:aws:bedrock:us-east-1:1:inference-profile/us.nova-pro",
	} {
		if got := m.modelLabel(in, false); got != want {
			t.Errorf("%q -> %q, want %q", in, got, want)
		}
	}
}

// A path names the model only on a provider route read as that provider's
// format: elsewhere the segment is whatever the client typed.
func TestModelComesFromProviderPathsOnly(t *testing.T) {
	for path, want := range map[string]string{
		"/mcp/models/m7":                   "",
		"/x/model/m7/y":                    "",
		"/deployments/m7":                  "",
		"/v1/threads/models/messages":      "",
		"/model/m7/converse":               "m7",
		"/v1beta/models/g:generateContent": "g",
	} {
		if got := modelFromPath(path); got != want {
			t.Errorf("%s -> %q, want %q", path, got, want)
		}
	}
	e, _ := newEngine(t)
	for _, c := range []struct{ path, body string }{
		{"/mcp/models/m7", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`},
		{"/mcp/model/m7/invoke", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`},
		{"/api/models/m7", `{"prompt":"hi"}`},
		{"/api/models/m7", `hello`},
	} {
		if out := e.Request(context.Background(), Meta{Path: c.path}, []byte(c.body)); out.Model != "" {
			t.Errorf("%s (%s): model %q taken from the path", c.path, out.Format, out.Model)
		}
	}
	if out := e.Request(context.Background(), Meta{Path: "/model/m7/invoke"}, []byte(`{"prompt":"hi"}`)); out.Model != "m7" {
		t.Errorf("bedrock model %q, want m7", out.Model)
	}
	// The reply follows the request's format: a JSON-RPC reply on a
	// provider path names no model either (B56).
	for _, f := range []Format{FormatMCP, FormatA2A} {
		out := e.Response(context.Background(), Meta{Path: "/mcp/model/m7/invoke"}, f, "application/json", []byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
		if out.Model != "" {
			t.Errorf("%s reply: model %q taken from the path", f, out.Model)
		}
	}
	if out := e.Response(context.Background(), Meta{Path: "/model/m7/invoke"}, FormatBedrockInvoke, "application/json", []byte(`{"completion":"hi"}`)); out.Model != "m7" {
		t.Errorf("bedrock reply model %q, want m7", out.Model)
	}
}

// scoreSeries returns the sample count and sum of cigua_detection_score per
// "detection_id route" pair.
func scoreSeries(t *testing.T, reg *prometheus.Registry) map[string][2]float64 {
	t.Helper()
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][2]float64{}
	for _, mf := range mfs {
		if mf.GetName() != "cigua_detection_score" {
			continue
		}
		for _, m := range mf.GetMetric() {
			l := map[string]string{}
			for _, p := range m.GetLabel() {
				l[p.GetName()] = p.GetValue()
			}
			out[l["detection_id"]+" "+l["route"]] = [2]float64{float64(m.GetHistogram().GetSampleCount()), m.GetHistogram().GetSampleSum()}
		}
	}
	return out
}

// TestDetectionScoreHistogram (B280): every score a detector reports is
// observed per catalog id and route, whether it fired or not, so a shift of
// the distribution shows before the verdicts change. An id outside the
// catalog is "other", and so is every route after MaxScoreRoutes (T202).
func TestDetectionScoreHistogram(t *testing.T) {
	e, _ := newEngine(t)
	e.Inspect.Detectors = &fakes.Detectors{Refs: []ports.DetectorRef{{Name: "sc"}}, Funcs: map[string]fakes.DetectorFunc{
		"sc": func(_ context.Context, c domain.Content) (ports.DetectResult, error) {
			s, err := strconv.ParseFloat(strings.Fields(string(c.Body))[0], 64)
			return ports.DetectResult{Detections: []domain.Detection{{ID: "CG-PI-001", Score: s}, {ID: "CG-UNKNOWN-9", Score: s}}}, err
		}}}
	reg := prometheus.NewRegistry()
	e.Metrics = NewMetrics(reg)
	ask := func(route, text string) {
		e.Request(context.Background(), Meta{Path: "/v1/chat/completions", Route: route},
			[]byte(`{"model":"m","messages":[{"role":"user","content":"`+text+`"}]}`))
	}
	for _, s := range []string{"0.2", "0.45", "0.95"} {
		ask("chat", s)
	}
	got := scoreSeries(t, reg)
	if c := got["CG-PI-001 chat"]; c[0] != 3 || math.Abs(c[1]-1.6) > 1e-9 {
		t.Fatalf("CG-PI-001 on chat: count %v sum %v, want 3 and 1.6 (all: %v)", c[0], c[1], got)
	}
	if got["other chat"][0] != 3 {
		t.Fatalf("an id outside the catalog must be other: %v", got)
	}
	for i := range 2 * MaxScoreRoutes {
		ask(fmt.Sprintf("r-%d", i), "0.1 x")
	}
	routes := map[string]bool{}
	for k := range scoreSeries(t, reg) {
		routes[strings.Fields(k)[1]] = true
	}
	if len(routes) != MaxScoreRoutes+1 || !routes["other"] || !routes["chat"] {
		t.Fatalf("%d route label values, want %d and other", len(routes), MaxScoreRoutes)
	}
}
