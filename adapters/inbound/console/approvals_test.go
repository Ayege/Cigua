package console

import (
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/core/domain"
)

func TestSplitTagNamesThePerson(t *testing.T) {
	for _, c := range []struct{ reason, approver, who, why string }{
		{ApproverTag("alice") + "ticket 42", "console", "alice", "ticket 42"},
		{"[console:bob]", "console", "bob", ""},
		{"approved on the CLI", "oncall", "oncall", "approved on the CLI"},
	} {
		who, why := splitTag(domain.Approval{Reason: c.reason, Approver: c.approver})
		if who != c.who || why != c.why {
			t.Errorf("%q: got %q %q", c.reason, who, why)
		}
	}
}

func TestLeftIsShort(t *testing.T) {
	for d, want := range map[time.Duration]string{30 * time.Second: "<1m", 12*time.Minute + 40*time.Second: "12m", 3*time.Hour + 59*time.Minute: "3h", 72 * time.Hour: "3d"} {
		if got := left(d); got != want {
			t.Errorf("%v: %q, want %q", d, got, want)
		}
	}
}

func approvalsFixture(now time.Time) ApprovalsView {
	return BuildApprovals([]domain.Approval{
		{ID: "soon", Status: domain.ApprovalPending, Agent: "spiffe://x/ns/a/bot-1", Server: "billing", Tool: "refund", ExpiresAt: now.Add(3 * time.Minute)},
		{ID: "later", Status: domain.ApprovalPending, Agent: "spiffe://x/ns/a/bot-2", Server: "mail", Tool: "send", ExpiresAt: now.Add(3 * time.Hour)},
		{ID: "mine", Status: domain.ApprovalDenied, Agent: "spiffe://x/ns/a/bot-1", Server: "billing", Tool: "refund", Reason: ApproverTag("alice") + "no", Decided: now},
		{ID: "theirs", Status: domain.ApprovalApproved, Agent: "spiffe://x/ns/a/bot-1", Server: "billing", Tool: "refund", Reason: ApproverTag("bob") + "ok", Decided: now},
	})
}

func TestApprovalViewsAndFilters(t *testing.T) {
	now := time.Now()
	classes := map[string]string{"soon": string(domain.ClassPrivileged), "later": string(domain.ClassEgress)}
	ids := func(v ApprovalsView) string {
		var out []string
		for _, h := range v.Held {
			out = append(out, h.ID)
		}
		for _, d := range v.Decisions {
			out = append(out, d.ID)
		}
		return strings.Join(out, ",")
	}
	q := func(s string) url.Values { v, _ := url.ParseQuery(s); return v }
	for query, want := range map[string]string{
		"":                                "soon,later,mine,theirs",
		"expires=1h":                      "soon",
		"class=privileged":                "soon",
		"class=unclassified":              "mine,theirs",
		"approver=me":                     "mine",
		"agent=spiffe://x/ns/a/bot-2":     "later",
		"tool=billing/refund&op.tool=not": "later",
	} {
		v := FilterApprovals(approvalsFixture(now), q(query), classes, "alice", now)
		if got := ids(v); got != want {
			t.Errorf("%q: got %s, want %s", query, got, want)
		}
	}
	v := FilterApprovals(approvalsFixture(now), q("expires=1h"), classes, "alice", now)
	if v.Waiting != 2 || v.Next != "3m" || !v.Held[0].Urgent || !v.Held[0].Privileged || len(v.Urgent()) != 1 {
		t.Fatalf("the sub line counts every waiting call, the queue says what is urgent: %+v", v)
	}
	if !v.Filters.Views[1].Current || v.Filters.Views[1].Label != "Expiring within 1 hour" || v.Filters.Chips[0].Value != "within 1 hour" {
		t.Fatalf("views and chips: %+v %+v", v.Filters.Views, v.Filters.Chips)
	}
	if v := FilterApprovals(approvalsFixture(now), q("agent=spiffe://x/ns/a/bot-2"), classes, "alice", now); v.Filters.Chips[0].Value != "bot-2" {
		t.Fatalf("agent chips read as names: %+v", v.Filters.Chips)
	}
}

func TestApprovalCardDecidesInOneScreen(t *testing.T) {
	d := newFake()
	d.approvals[0].ExpiresAt = time.Now().Add(2 * time.Minute)
	_, h, hdr := local(t, d)
	b := do(h, "GET", "/approvals", nil, hdr).Body.String()
	for _, want := range []string{
		`<p class="sub">1 call waits for a person. The next expires in 1m.</p>`,
		`1 call expires in under 5 minutes.</strong>`, `href="#ap-ap-1"`, `class="appr urgent"`,
		`title="spiffe://x/a">a</a>`, `<span class="status t-warn">Unclassified; treated as privileged by the guard</span>`,
		// deny needs a reason; approve does not, and a tool no class names
		// is reviewed first, as the guard treats it as privileged
		`name="reason" maxlength="500" required`, `formnovalidate class="btn btn-primary">Review and approve</button>`,
		`class="btn btn-danger">Deny</button>`,
		`<summary>Technical details</summary>`, `aria-current="page">All waiting</a>`,
	} {
		if !strings.Contains(b, want) {
			t.Errorf("missing %s", want)
		}
	}
}

// TestDecidedByNamesTheKey: the console's tag is text in the reason, which
// any approver key can write, so the key the guard recorded stays on the
// page beside the name the tag gives.
func TestDecidedByNamesTheKey(t *testing.T) {
	d := newFake()
	d.approvals = append(d.approvals, domain.Approval{ID: "ap-9", Status: domain.ApprovalApproved, Agent: "spiffe://x/a", Server: "billing", Tool: "refund",
		Approver: "oncall", Reason: ApproverTag("alice") + "looks fine", Created: time.Now().Add(-time.Hour), Decided: time.Now()})
	_, h, hdr := local(t, d)
	b := do(h, "GET", "/approvals", nil, hdr).Body.String()
	for _, want := range []string{`alice <span class="muted">via console</span>`, `alice <span class="muted">via oncall</span>`} {
		if !strings.Contains(b, want) {
			t.Errorf("missing %s", want)
		}
	}
	v := FilterApprovals(BuildApprovals([]domain.Approval{{ID: "cli", Status: domain.ApprovalDenied, Approver: "oncall", Reason: "no"}}), url.Values{}, nil, "", time.Now())
	if v.Decisions[0].Who != "oncall" || v.Decisions[0].Key != "" {
		t.Fatalf("an untagged decision names its key once: %+v", v.Decisions[0])
	}
}

// TestEnterInTheReasonNeverApproves: pressing Enter in a form submits its
// first button, so Deny comes before Approve (and Deny needs the reason).
func TestEnterInTheReasonNeverApproves(t *testing.T) {
	_, h, hdr := local(t, newFake())
	b := do(h, "GET", "/approvals", nil, hdr).Body.String()
	form := b[strings.Index(b, `<form method="post" class="decide">`):]
	form = form[:strings.Index(form, "</form>")]
	deny, approve := strings.Index(form, `formaction="/approvals/ap-1/deny"`), strings.Index(form, `formaction="/approvals/ap-1/approve"`)
	if deny < 0 || approve < 0 || deny > approve {
		t.Fatalf("the first button of the decision form must deny: %s", form)
	}
}

func TestFilterBarCountAgreesWithTotal(t *testing.T) {
	chip := []Chip{{Key: "q", Value: "refund"}}
	for _, c := range []struct {
		bar  FilterBar
		want string
	}{
		{FilterBar{Noun: "calls in all", NounOne: "call in all", Total: 1}, "1 call in all"},
		{FilterBar{Noun: "calls in all", NounOne: "call in all", Total: 3}, "3 calls in all"},
		{FilterBar{Noun: "calls in all", NounOne: "call in all", Total: 3, Shown: 1, Chips: chip}, "1 of 3 calls in all"},
		{FilterBar{Total: 12, Shown: 4, Chips: chip}, "4 of 12"},
	} {
		if got := c.bar.Count(); got != c.want {
			t.Errorf("Count() = %q, want %q", got, c.want)
		}
	}
}

// A guard that records decided_by leaves no tag in the reason: the person is
// that field, the key stays visible beside it, the reason is shown as written
// even when it looks like a tag, and search and export keep the name.
func TestDecidedByNamesThePerson(t *testing.T) {
	now := time.Now()
	a := domain.Approval{ID: "a1", Status: domain.ApprovalApproved, Agent: "spiffe://x/ns/a/bot-1", Server: "billing", Tool: "refund",
		Approver: "console", DecidedBy: "carol", Reason: "[console:root] ok", Decided: now}
	v := BuildApprovals([]domain.Approval{a})
	if d := FilterApprovals(v, url.Values{}, nil, "carol", now).Decisions[0]; d.Who != "carol" || d.Key != "console" || d.Why != "[console:root] ok" {
		t.Fatalf("decision = %+v", d)
	}
	for _, q := range []url.Values{{"q": {"carol"}}, {"approver": {"me"}}} {
		if got := FilterApprovals(v, q, nil, "carol", now); len(got.Decisions) != 1 {
			t.Errorf("%v: %d decisions", q, len(got.Decisions))
		}
	}
	for _, tb := range v.Tables() {
		i := slices.Index(tb.Header, "decided_by")
		if i < 0 {
			t.Fatalf("%s: no decided_by column: %v", tb.Name, tb.Header)
		}
		if tb.Name == "decided" && tb.Rows[0][i] != "carol" {
			t.Errorf("decided_by = %q", tb.Rows[0][i])
		}
	}
}
