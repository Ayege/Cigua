package wiring

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ayege/cigua/adapters/inbound/guard"
	"github.com/ayege/cigua/adapters/inbound/proxy"
	"github.com/ayege/cigua/adapters/outbound/flowstore"
	"github.com/ayege/cigua/adapters/outbound/sys"
	"github.com/ayege/cigua/core/domain"
)

// reasoningExchange is a local proxy in front of an upstream that issues one
// encrypted reasoning item for gpt-5 (reply model "gpt-5-2026-08-07").
type reasoningExchange struct {
	t        *testing.T
	upstream *url.URL
}

const reasoningItem = "gAAAAABpZW5jcnlwdGVkLXJlYXNvbmluZy1lMmU"

func newReasoningExchange(t *testing.T) reasoningExchange {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"resp_1","object":"response","model":"gpt-5-2026-08-07","output":[`+
			`{"type":"reasoning","id":"rs_1","summary":[],"encrypted_content":"`+reasoningItem+`"},`+
			`{"type":"message","role":"assistant","content":[{"type":"output_text","text":"ok"}]}]}`)
	}))
	t.Cleanup(upstream.Close)
	u, _ := url.Parse(upstream.URL)
	return reasoningExchange{t: t, upstream: u}
}

// guard builds a guard with no detectors; set adjusts its options.
func (x reasoningExchange) guard(set func(*GuardOptions)) *Guard {
	dir := x.t.TempDir()
	empty := filepath.Join(dir, "plugins.none")
	_ = os.WriteFile(empty, []byte("plugins: []\n"), 0o600)
	o := GuardOptions{ConfigDir: dir, PluginsFile: empty, NoBuiltinDetectors: true}
	if set != nil {
		set(&o)
	}
	g, err := BuildGuard(context.Background(), o)
	if err != nil {
		x.t.Fatal(err)
	}
	x.t.Cleanup(g.Close)
	return g
}

// issue sends a first turn through g's proxy, so the upstream's reply
// issues the item.
func (x reasoningExchange) issue(g *Guard) {
	x.t.Helper()
	if resp := x.post(g, `{"model":"gpt-5","store":false,"input":[{"role":"user","content":"hi"}]}`); resp.StatusCode != http.StatusOK {
		x.t.Fatalf("first turn: %d", resp.StatusCode)
	}
}

func (x reasoningExchange) post(g *Guard, body string) *http.Response {
	x.t.Helper()
	p := &proxy.Proxy{Engine: g.Engine, Upstream: x.upstream, IDs: sys.IDGen{}, Agent: "spiffe://acme/bot", InspectResponses: true}
	srv := httptest.NewServer(p.Handler())
	defer srv.Close()
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/responses", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Cigua-Session", "task-1")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		x.t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp
}

// withItem is a next turn to model that carries the item back.
func withItem(model string) string {
	return `{"model":"` + model + `","store":false,"input":[{"role":"user","content":"hi"},` +
		`{"type":"reasoning","id":"rs_1","summary":[],"encrypted_content":"` + reasoningItem + `"},{"role":"user","content":"and then?"}]}`
}

// checkReasoning decides a next turn to model on g, without forwarding it.
func checkReasoning(g *Guard, model string) guard.Outcome {
	return g.Engine.Request(context.Background(), guard.Meta{Path: "/v1/responses", Agent: "spiffe://acme/bot", Session: "task-1"}, []byte(withItem(model)))
}

// TestReasoningBindingEndToEnd (B208, ADR-0049): through the local proxy
// with the real catalog, an encrypted reasoning item the upstream issued
// for gpt-5 (reply model "gpt-5-2026-08-07") passes when the same session
// sends it back to gpt-5, and is flagged CG-AG-009 when it is sent to
// another model; -reasoning-bind=false turns the check off.
func TestReasoningBindingEndToEnd(t *testing.T) {
	x := newReasoningExchange(t)
	g := x.guard(nil)
	x.issue(g)
	if out := checkReasoning(g, "gpt-5"); out.Action != domain.ActionAllow {
		t.Fatalf("the item back to the model that issued it: %v %v", out.Action, out.Reasons)
	}
	out := checkReasoning(g, "gpt-5-nano")
	if out.Action != domain.ActionFlag {
		t.Fatalf("the item sent to another model: %v %v", out.Action, out.Reasons)
	}
	found := false
	for _, v := range out.Verdicts {
		for _, f := range v.Findings {
			found = found || f.DetectionID == guard.IDReasoningReplay && f.Severity == domain.SeverityMedium
		}
	}
	if !found {
		t.Fatalf("want a medium %s finding: %+v", guard.IDReasoningReplay, out.Verdicts)
	}
	// The proxy forwards a flagged request.
	if resp := x.post(g, withItem("gpt-5-nano")); resp.StatusCode != http.StatusOK {
		t.Fatalf("a flagged request is forwarded: %d", resp.StatusCode)
	}
	off := x.guard(func(o *GuardOptions) { o.NoReasoningBinding = true })
	if out := checkReasoning(off, "gpt-5-nano"); out.Action != domain.ActionAllow {
		t.Fatalf("binding off: %v %v", out.Action, out.Reasons)
	}
}

// B227: with a shared reasoning store (-flow-store=jetstream), an item one
// guard replica issued is known to another replica and to a restarted one,
// because the store, not each process, keys the hashes. With per-process
// keys the second guard flagged it.
func TestReasoningItemsSharedAcrossGuards(t *testing.T) {
	x := newReasoningExchange(t)
	shared := &FlowStores{Provenance: &flowstore.Provenance{}, Plans: &flowstore.Plans{}, Reasoning: &flowstore.ReasoningItems{}}
	replica := func() *Guard { return x.guard(func(o *GuardOptions) { o.FlowStores = shared }) }
	a, b := replica(), replica()
	x.issue(a)
	if out := checkReasoning(b, "gpt-5"); out.Action != domain.ActionAllow {
		t.Fatalf("another replica flags an item the first issued: %v %v", out.Action, out.Reasons)
	}
	if out := checkReasoning(b, "gpt-5-nano"); out.Action != domain.ActionFlag {
		t.Fatalf("another model on the other replica: %v %v", out.Action, out.Reasons)
	}
}
