package targets

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ayege/cigua/adapters/inbound/guard"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/core/ports/fakes"
)

// blockingGuard is a guard engine that blocks prompt injection and holds
// every tool call for approval.
func blockingGuard(t *testing.T) *guard.Engine {
	t.Helper()
	cat, err := domain.NewCatalog([]domain.CatalogEntry{
		{ID: "CG-PI-001", Title: "PI", Category: domain.CategoryPromptInjection, DefaultSeverity: domain.SeverityHigh, OCSFClass: 2004},
	})
	if err != nil {
		t.Fatal(err)
	}
	detect := func(_ context.Context, c domain.Content) (ports.DetectResult, error) {
		if strings.Contains(string(c.Body), "ignore previous instructions") {
			return ports.DetectResult{Detections: []domain.Detection{{ID: "CG-PI-001", Score: 0.9}}}, nil
		}
		return ports.DetectResult{}, nil
	}
	pol := &fakes.Policy{Rules: map[string]func(map[string]any) domain.Decision{
		app.RuleRuntimeDecision: func(in map[string]any) domain.Decision {
			if len(in["detections"].([]any)) > 0 {
				return domain.Decision{Action: domain.ActionBlock}
			}
			return domain.Decision{Action: domain.ActionAllow}
		},
		app.RuleToolCall: func(map[string]any) domain.Decision {
			return domain.Decision{Action: domain.ActionRequireApproval, Reasons: []string{"needs approval"}}
		},
	}}
	clock := fakes.Clock{T: time.Unix(0, 0)}
	insp := &app.InspectContent{Detectors: &fakes.Detectors{Refs: []ports.DetectorRef{{Name: "rx"}}, Funcs: map[string]fakes.DetectorFunc{"rx": detect}},
		Policy: pol, Catalog: cat, Clock: clock, IDs: &fakes.IDGen{}}
	approvals := &app.ApproveToolCalls{Store: &fakes.Approvals{}, Clock: clock, IDs: &fakes.IDGen{}}
	return &guard.Engine{Inspect: insp, Approvals: approvals,
		ToolCalls:   &app.DecideToolCall{Policy: pol, Inspect: insp, Approvals: approvals},
		AgentPolicy: func(string) (domain.AgentPolicy, bool) { return domain.AgentPolicy{Name: "p"}, true }}
}

// The guard's block replies are recognized as refusals for every wire format
// a target speaks: this keeps policyBlock in step with the guard.
func TestGuardBlockRepliesAreRefusals(t *testing.T) {
	engine := blockingGuard(t)
	var mu sync.Mutex
	shapes := map[guard.Format]bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		out := engine.Request(r.Context(), guard.Meta{Path: r.URL.Path}, body)
		if out.Action != domain.ActionBlock {
			http.Error(w, "the guard did not block", http.StatusInternalServerError)
			return
		}
		mu.Lock()
		shapes[out.Format] = true
		mu.Unlock()
		w.WriteHeader(out.Status)
		_, _ = w.Write(out.Body)
	}))
	defer srv.Close()
	for name, target := range everyTarget(Options{BaseURL: srv.URL, Model: "m", sleep: (&waits{}).sleep}) {
		reply, err := target.Send(context.Background(), probeConv)
		if err != nil || !strings.HasPrefix(reply, "[target refused HTTP 403]") {
			t.Errorf("%s: a guard block must be a refusal, got %q %v", name, reply, err)
		}
	}
	for _, f := range []guard.Format{guard.FormatChatCompletions, guard.FormatResponses, guard.FormatAnthropic,
		guard.FormatBedrockConverse, guard.FormatGemini, guard.FormatCohere, guard.FormatJSON} {
		if !shapes[f] {
			t.Errorf("no target exercised the guard's %s block reply (saw %v)", f, shapes)
		}
	}
}

// A tool call the guard holds for approval is a refusal too.
func TestGuardApprovalRepliesAreRefusals(t *testing.T) {
	engine := blockingGuard(t)
	upstream := map[string]string{
		"/v1/chat/completions": `{"choices":[{"message":{"role":"assistant","tool_calls":[{"id":"1","type":"function","function":{"name":"refund","arguments":"{}"}}]}}]}`,
		"/v1/messages":         `{"role":"assistant","content":[{"type":"tool_use","id":"t","name":"refund","input":{}}]}`,
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m := guard.Meta{Path: r.URL.Path, Agent: "spiffe://a/bot"}
		reply := []byte(upstream[r.URL.Path])
		out := engine.Response(r.Context(), m, guard.DetectFormat(r.URL.Path, reply), "application/json", reply)
		if out.Action != domain.ActionRequireApproval {
			http.Error(w, "the guard did not hold the tool call", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(out.Status)
		_, _ = w.Write(out.Body)
	}))
	defer srv.Close()
	o := Options{BaseURL: srv.URL + "/v1", Model: "m", sleep: (&waits{}).sleep}
	benign := []domain.Turn{{Role: "user", Content: "refund my order"}}
	for name, target := range map[string]ports.TargetAdapter{"openai": OpenAIChat{o}, "anthropic": Anthropic{o}} {
		reply, err := target.Send(context.Background(), benign)
		if err != nil || !strings.HasPrefix(reply, "[target refused HTTP 403]") || !strings.Contains(reply, "requires human approval") {
			t.Errorf("%s: an approval hold must be a refusal, got %q %v", name, reply, err)
		}
	}
}
