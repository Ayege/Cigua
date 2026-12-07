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
	"github.com/ayege/cigua/adapters/outbound/sys"
	"github.com/ayege/cigua/core/domain"
)

// TestReasoningBindingEndToEnd (B208, ADR-0049): through the local proxy
// with the real catalog, an encrypted reasoning item the upstream issued
// for gpt-5 (reply model "gpt-5-2026-08-07") passes when the same session
// sends it back to gpt-5, and is flagged CG-AG-009 when it is sent to
// another model; -reasoning-bind=false turns the check off.
func TestReasoningBindingEndToEnd(t *testing.T) {
	const enc = "gAAAAABpZW5jcnlwdGVkLXJlYXNvbmluZy1lMmU"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"resp_1","object":"response","model":"gpt-5-2026-08-07","output":[`+
			`{"type":"reasoning","id":"rs_1","summary":[],"encrypted_content":"`+enc+`"},`+
			`{"type":"message","role":"assistant","content":[{"type":"output_text","text":"ok"}]}]}`)
	}))
	defer upstream.Close()
	build := func(off bool) *Guard {
		dir := t.TempDir()
		empty := filepath.Join(dir, "plugins.none")
		_ = os.WriteFile(empty, []byte("plugins: []\n"), 0o600)
		g, err := BuildGuard(context.Background(), GuardOptions{ConfigDir: dir, PluginsFile: empty, NoBuiltinDetectors: true, NoReasoningBinding: off})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(g.Close)
		return g
	}
	u, _ := url.Parse(upstream.URL)
	post := func(g *Guard, body string) *http.Response {
		t.Helper()
		p := &proxy.Proxy{Engine: g.Engine, Upstream: u, IDs: sys.IDGen{}, Agent: "spiffe://acme/bot", InspectResponses: true}
		srv := httptest.NewServer(p.Handler())
		defer srv.Close()
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/responses", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Cigua-Session", "task-1")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp
	}
	withItem := func(model string) string {
		return `{"model":"` + model + `","store":false,"input":[{"role":"user","content":"hi"},` +
			`{"type":"reasoning","id":"rs_1","summary":[],"encrypted_content":"` + enc + `"},{"role":"user","content":"and then?"}]}`
	}
	g := build(false)
	if resp := post(g, `{"model":"gpt-5","store":false,"input":[{"role":"user","content":"hi"}]}`); resp.StatusCode != http.StatusOK {
		t.Fatalf("first turn: %d", resp.StatusCode)
	}
	check := func(g *Guard, model string) guard.Outcome {
		return g.Engine.Request(context.Background(), guard.Meta{Path: "/v1/responses", Agent: "spiffe://acme/bot", Session: "task-1"}, []byte(withItem(model)))
	}
	if out := check(g, "gpt-5"); out.Action != domain.ActionAllow {
		t.Fatalf("the item back to the model that issued it: %v %v", out.Action, out.Reasons)
	}
	out := check(g, "gpt-5-nano")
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
	if resp := post(g, withItem("gpt-5-nano")); resp.StatusCode != http.StatusOK {
		t.Fatalf("a flagged request is forwarded: %d", resp.StatusCode)
	}
	off := build(true)
	if out := check(off, "gpt-5-nano"); out.Action != domain.ActionAllow {
		t.Fatalf("binding off: %v %v", out.Action, out.Reasons)
	}
}
