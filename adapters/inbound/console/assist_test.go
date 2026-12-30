package console

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/core/app"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestShellArg(t *testing.T) {
	for in, want := range map[string]string{
		"spiffe://x/ns/a/sa/b": "spiffe://x/ns/a/sa/b",
		"":                     "ID",
		"-rf":                  "ID",            // would read as a flag
		"a; rm -rf ~":          "'a; rm -rf ~'", // one quoted word
		"it's $(id)":           `'it'\''s $(id)'`,
		"a\nrm -rf ~":          "ID", // control character
		"a\u202eb":             "ID", // bidirectional override
		"аgent":                "ID", // Cyrillic look-alike
	} {
		if got := shellArg(in, "ID"); got != want {
			t.Errorf("shellArg(%q) = %q, want %q", in, got, want)
		}
	}
}

func local(t *testing.T, d *fakeData) (*Server, http.Handler, map[string]string) {
	t.Helper()
	s, h := newServer(t, d, Auth{LocalToken: "tok"})
	return s, h, map[string]string{"Cookie": cookieName + "=tok"}
}

// flashOf follows a decision's redirect and returns the page it lands on.
func flashOf(t *testing.T, h http.Handler, hdr map[string]string, target string, form url.Values) (string, string) {
	t.Helper()
	w := do(h, "POST", target, form, hdr)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("%s: %d", target, w.Code)
	}
	next := map[string]string{"Cookie": hdr["Cookie"]}
	for _, c := range w.Result().Cookies() {
		if c.Name == flashName {
			next["Cookie"] += "; " + flashName + "=" + c.Value
		}
	}
	return w.Header().Get("Location"), do(h, "GET", "/approvals", nil, next).Body.String()
}

func TestDenyNeedsAReasonAndRefusalsExplain(t *testing.T) {
	d := newFake()
	d.snap.AgentPolicies[0].Spec.ToolClasses = []v1alpha1.ToolClass{{Tool: "*", Class: "write"}} // one step to approve
	s, h, hdr := local(t, d)
	csrf := s.csrf(user{Name: "local"})

	// The console has no check of its own: the guard refuses the blank
	// reason, and its refusal is what the person reads.
	d.decideErr = errors.New("scan api: 400: deny: " + app.ErrReasonRequired.Error())
	_, body := flashOf(t, h, hdr, "/approvals/ap-1/deny", url.Values{"csrf": {csrf}, "reason": {"  "}})
	if len(d.decided) != 1 || d.decided[0] != "ap-1|deny|local|" || !strings.Contains(body, "ap-1 was not denied: give a reason") {
		t.Fatalf("a refused denial: %v", d.decided)
	}
	d.decideErr, d.decided = nil, nil
	// Approving needs no reason.
	if _, body = flashOf(t, h, hdr, "/approvals/ap-1/approve", url.Values{"csrf": {csrf}}); len(d.decided) != 1 || !strings.Contains(body, "ap-1: approved") {
		t.Fatalf("approve without a reason: %v", d.decided)
	}
	d.decideErr = errors.New("scan api: 409: " + app.ErrApprovalExpired.Error())
	if _, body = flashOf(t, h, hdr, "/approvals/ap-1/approve", url.Values{"csrf": {csrf}}); !strings.Contains(body, "expired before your decision, so the call did not run") {
		t.Fatal("an expired approval must say the call did not run")
	}
	d.decideErr = errors.New("scan api: 409: " + app.ErrApprovalNotPending.Error())
	if _, body = flashOf(t, h, hdr, "/approvals/ap-1/deny", url.Values{"csrf": {csrf}, "reason": {"no"}}); !strings.Contains(body, "was already decided") {
		t.Fatal("a decided approval must say so")
	}
	d.decideErr = errors.New("boom")
	if _, body = flashOf(t, h, hdr, "/approvals/ap-1/approve", url.Values{"csrf": {csrf}}); !strings.Contains(body, "Could not approve ap-1: boom") {
		t.Fatal("other errors keep their text")
	}
}

func TestApprovalsWatchReloadsOnlyWhenNothingWaits(t *testing.T) {
	d := newFake()
	d.snap.AgentPolicies[0].Spec.ToolClasses = []v1alpha1.ToolClass{{Tool: "*", Class: "write"}} // one step to approve
	s, h, hdr := local(t, d)
	const meta = `http-equiv="refresh"`
	if b := do(h, "GET", "/approvals", nil, hdr).Body.String(); strings.Contains(b, meta) || !strings.Contains(b, `href="/approvals?watch=1"`) {
		t.Fatal("no reload unless asked; the page offers it")
	}
	// A call is waiting: a reload would wipe a half-typed reason.
	b := do(h, "GET", "/approvals?watch=1", nil, hdr).Body.String()
	if strings.Contains(b, meta) || !strings.Contains(b, "Reloading pauses while a call waits") || !strings.Contains(b, `name="watch" value="1"`) {
		t.Fatal("watch mode must pause while a call waits and travel with the form")
	}
	if loc, _ := flashOf(t, h, hdr, "/approvals/ap-1/approve", url.Values{"csrf": {s.csrf(user{Name: "local"})}, "watch": {"1"}}); loc != "/approvals?watch=1" {
		t.Fatalf("a decision must keep watch mode: %s", loc)
	}
	if loc, _ := flashOf(t, h, hdr, "/approvals/ap-1/approve", url.Values{"csrf": {s.csrf(user{Name: "local"})}, "watch": {"//evil.example"}}); loc != "/approvals" {
		t.Fatalf("the redirect is one of two fixed paths: %s", loc)
	}
	d.approvals = nil
	if b := do(h, "GET", "/approvals?watch=1", nil, hdr).Body.String(); !strings.Contains(b, meta) || !strings.Contains(b, "Stop reloading") {
		t.Fatal("with nothing waiting, watch mode reloads")
	}
}

func TestSearchSuggestsAField(t *testing.T) {
	d := newFake()
	_, h, hdr := local(t, d)
	d.searchErr = errors.New(`store: 400: unknown field "sevrity" for findings (see the field list)`)
	b := do(h, "GET", "/findings?q="+url.QueryEscape("sevrity>=high since:24h"), nil, hdr).Body.String()
	if !strings.Contains(b, "Did you mean") || !strings.Contains(b, `href="?q=severity%3E%3Dhigh`) {
		t.Fatal("a mistyped field must offer the corrected query")
	}
	d.searchErr = errors.New(`store: 400: unknown field "zzzzzz" for findings`)
	if b := do(h, "GET", "/findings?q=zzzzzz:1", nil, hdr).Body.String(); strings.Contains(b, "Did you mean") {
		t.Fatal("nothing close: no suggestion")
	}
	d.searchErr = errors.New(`store: 400: unknown field "<script>" for findings`)
	if b := do(h, "GET", "/findings?q="+url.QueryEscape("<script>:1"), nil, hdr).Body.String(); strings.Contains(b, "<script>:") {
		t.Fatal("the error text is escaped")
	}
}

func TestGlobalSearchWithASharedName(t *testing.T) {
	d := newFake()
	d.snap.Routes = []*v1alpha1.GatewayPolicy{{ObjectMeta: metav1.ObjectMeta{Name: "support"}}, {ObjectMeta: metav1.ObjectMeta{Name: "chat"}}}
	_, h, hdr := local(t, d)
	if loc := do(h, "GET", "/search?q=chat", nil, hdr).Header().Get("Location"); loc != "/routes/chat" {
		t.Fatalf("one object: open it, got %s", loc)
	}
	loc := do(h, "GET", "/search?q=support", nil, hdr).Header().Get("Location")
	if !strings.HasPrefix(loc, "/findings?") || !strings.Contains(loc, "named=support") {
		t.Fatalf("a shared name goes to findings and names the objects: %s", loc)
	}
	b := do(h, "GET", loc, nil, hdr).Body.String()
	if !strings.Contains(b, `href="/agents/support"`) || !strings.Contains(b, `href="/routes/support"`) {
		t.Fatal("the page must link every object with the name")
	}
	// A name nothing has shows no note, whatever the URL says.
	if b := do(h, "GET", "/findings?q=x&named=nobody", nil, hdr).Body.String(); strings.Contains(b, "More than one thing") {
		t.Fatal("no note without matching objects")
	}
}

func TestPrefilledCommands(t *testing.T) {
	_, h, hdr := local(t, newFake())
	b := do(h, "GET", "/findings/f-1", nil, hdr).Body.String()
	for _, want := range []string{"cigua feedback add --label false-positive --detection CG-PI-001 --decision f-1 FILE", "cigua agent quarantine --api URL --agent spiffe://x/a --reason TEXT"} {
		if !strings.Contains(b, want) {
			t.Errorf("record page lacks %q", want)
		}
	}
}

func TestPrivilegedApprovalNeedsASecondStep(t *testing.T) {
	d := newFake()
	d.snap.AgentPolicies[0].Spec.ToolClasses = []v1alpha1.ToolClass{{Server: "billing", Tool: "refund", Class: "privileged"}, {Tool: "*", Class: "read"}}
	s, h, hdr := local(t, d)
	csrf := s.csrf(user{Name: "local"})
	if b := do(h, "GET", "/approvals", nil, hdr).Body.String(); !strings.Contains(b, `<span class="status t-warn">Privileged tool</span>`) || !strings.Contains(b, "Review and approve</button>") {
		t.Fatal("the card must say a confirm step follows")
	}
	w := do(h, "POST", "/approvals/ap-1/approve", url.Values{"csrf": {csrf}, "reason": {"ticket 42"}}, hdr)
	b := w.Body.String()
	if w.Code != http.StatusOK || len(d.decided) != 0 {
		t.Fatalf("the first click must approve nothing: %d %v", w.Code, d.decided)
	}
	for _, want := range []string{"Nothing has been approved yet", `name="confirm" value="1"`, `value="ticket 42"`, "480", "Back, approve nothing"} {
		if !strings.Contains(b, want) {
			t.Errorf("confirm page lacks %q", want)
		}
	}
	if strings.Contains(b, xss) {
		t.Fatal("arguments must be escaped on the confirm page")
	}
	// Enter in the reason field presses the form's first button. A disabled
	// one there keeps Enter from approving.
	form := b[strings.Index(b, `action="/approvals/ap-1/approve"`):]
	if first := form[strings.Index(form, "<button"):]; !strings.HasPrefix(first, `<button type="submit" disabled hidden></button>`) {
		t.Errorf("the first button of the confirm form is %.60q", first)
	}
	// The confirm step is still a POST under the CSRF check.
	if w := do(h, "POST", "/approvals/ap-1/approve", url.Values{"confirm": {"1"}}, hdr); w.Code != http.StatusForbidden || len(d.decided) != 0 {
		t.Fatalf("confirm without CSRF: %d", w.Code)
	}
	if _, b := flashOf(t, h, hdr, "/approvals/ap-1/approve", url.Values{"csrf": {csrf}, "confirm": {"1"}, "reason": {"ticket 42"}}); len(d.decided) != 1 || !strings.Contains(b, "ap-1: approved") {
		t.Fatalf("the second click approves: %v", d.decided)
	}
	// Denying is never slowed down, and other classes need one click.
	d.decided = nil
	if flashOf(t, h, hdr, "/approvals/ap-1/deny", url.Values{"csrf": {csrf}, "reason": {"no"}}); len(d.decided) != 1 {
		t.Fatal("deny takes one step")
	}
	d.snap.AgentPolicies[0].Spec.ToolClasses[0].Class = "write"
	d.decided = nil
	if flashOf(t, h, hdr, "/approvals/ap-1/approve", url.Values{"csrf": {csrf}}); len(d.decided) != 1 {
		t.Fatal("a write tool takes one step")
	}
	// A tool no class names is privileged to the guard: it is reviewed too.
	d.snap.AgentPolicies[0].Spec.ToolClasses = nil
	d.decided = nil
	if b := do(h, "GET", "/approvals", nil, hdr).Body.String(); !strings.Contains(b, "Unclassified; treated as privileged by the guard") || !strings.Contains(b, "Review and approve</button>") {
		t.Fatal("the card of an unclassified tool must say a confirm step follows")
	}
	if w := do(h, "POST", "/approvals/ap-1/approve", url.Values{"csrf": {csrf}}, hdr); w.Code != http.StatusOK || len(d.decided) != 0 ||
		!strings.Contains(w.Body.String(), "No class in the agent's policy names this tool") || !strings.Contains(w.Body.String(), `<span class="pill warnc">unclassified</span>`) {
		t.Fatalf("the first click on an unclassified tool must approve nothing and say why: %d %v", w.Code, d.decided)
	}
	if flashOf(t, h, hdr, "/approvals/ap-1/approve", url.Values{"csrf": {csrf}, "confirm": {"1"}}); len(d.decided) != 1 {
		t.Fatal("the second click approves an unclassified tool")
	}
}

func TestAlertCooldownAndQueryCap(t *testing.T) {
	now := time.Now()
	v := BuildAlerts([]AlertRule{{Name: "r", Window: "10m", Cooldown: "1h", Threshold: 1, LastFired: now.Add(-10 * time.Minute)},
		{Name: "old", Window: "10m", Cooldown: "1h", Threshold: 1, LastFired: now.Add(-3 * time.Hour)}}, nil, nil, now)
	if q := v.Rules[0].QuietUntil; v.Rules[0].Name != "r" || !q.Equal(now.Add(50*time.Minute)) || !v.Rules[1].QuietUntil.IsZero() {
		t.Fatalf("a firing rule says when it can fire again: %+v", v.Rules)
	}
	d := newFake()
	_, h, hdr := local(t, d)
	b := do(h, "GET", "/findings?q="+strings.Repeat("a", MaxQuery+1), nil, hdr).Body.String()
	if len(d.searches) != 0 || !strings.Contains(b, "longer than 2000 characters") {
		t.Fatal("an over-long query must not reach the store")
	}
}
