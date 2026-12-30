package console

import (
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/core/domain"
)

// defaultSnap holds a profile named default and one named strict, which
// turns CG-TOX-001 off, a route that names no profile, one that names
// default, one that names strict, and an agent policy.
func defaultSnap(guardDefault string) Snapshot {
	off := false
	s := newFake().snap
	s.Profiles = []*v1alpha1.SecurityProfile{
		{ObjectMeta: metav1.ObjectMeta{Name: "default"}},
		{ObjectMeta: metav1.ObjectMeta{Name: "strict"}, Spec: v1alpha1.SecurityProfileSpec{Detections: []v1alpha1.DetectionRule{{ID: "CG-TOX-001", Enabled: &off}}}},
	}
	route := func(name, profile string) *v1alpha1.GatewayPolicy {
		return &v1alpha1.GatewayPolicy{ObjectMeta: metav1.ObjectMeta{Name: name}, Spec: v1alpha1.GatewayPolicySpec{TargetRef: name, Profile: profile, RequestsPerMinute: 1}}
	}
	s.Routes = []*v1alpha1.GatewayPolicy{route("bare", ""), route("named-default", "default"), route("named-strict", "strict")}
	if guardDefault != "" {
		g := safeGuard()
		g.DefaultProfile = guardDefault
		s.Guard = g
	}
	return s
}

// The console reads the guard's default profile from its status: a route
// that names none, the catalog view and an agent's coverage are rated under
// it, not under the profile named default.
func TestGuardDefaultProfileRatesRoutesAndAgents(t *testing.T) {
	cat := newServerCatalog(t)
	for _, tc := range []struct {
		guard           string // "": no status
		bare, named     string // the profile each route runs
		agent           string // the profile agent coverage is rated under
		disabled        int    // ids the profile of the bare route turns off
		catalogNotRated bool
	}{
		{"", "default", "default", "default", 0, false},
		{"default", "default", "default", "default", 0, false},
		{"strict", "strict", "default", "strict", 1, false},
	} {
		s := defaultSnap(tc.guard)
		bare, _ := BuildRoute(cat, s, "bare")
		named, _ := BuildRoute(cat, s, "named-default")
		if bare.Profile == nil || bare.Profile.Name != tc.bare || named.Profile.Name != tc.named || bare.Counts["disabled"] != tc.disabled || bare.ProfileMissing {
			t.Errorf("guard %q: bare %+v named %+v counts %v", tc.guard, bare.Profile, named.Profile, bare.Counts)
		}
		d, ok := BuildAgentDetail(cat, s, "support", nil, nil)
		if !ok || d.CoverageProfile != tc.agent || d.BuiltinProfile || d.Coverage.Counts["disabled"] != tc.disabled {
			t.Errorf("guard %q: agent rated under %q (built in %v) %v", tc.guard, d.CoverageProfile, d.BuiltinProfile, d.Coverage.Counts)
		}
		// Routes that run another profile for tool calls are listed.
		var other []string
		for _, r := range d.ToolRoutes {
			other = append(other, r.Name)
		}
		want := "named-strict"
		if tc.guard == "strict" {
			want = "named-default"
		}
		if strings.Join(other, ",") != want {
			t.Errorf("guard %q: tool routes %v, want %s", tc.guard, other, want)
		}
	}
}

// A guard whose default profile the console's configuration does not hold
// is rated as nothing: not as the built-in profile and not as the profile
// named default.
func TestGuardDefaultProfileNotHeld(t *testing.T) {
	cat := newServerCatalog(t)
	s := defaultSnap("hardened")
	for _, r := range BuildCoverage(cat, s).Rows {
		// Posture rules are not rated from what runs: they carry no reason.
		if r.Status != StatusUnmeasured || runtimeCategory(r.Category) && !strings.Contains(r.Reason, "hardened") {
			t.Fatalf("catalog row %s is %s (%q)", r.ID, r.Status, r.Reason)
		}
	}
	bare, _ := BuildRoute(cat, s, "bare")
	if !bare.ProfileMissing || bare.Profile != nil || bare.Counts[StatusMeets]+bare.Counts[StatusDeterministic] != 0 || len(bare.ProfileRisks) != 0 {
		t.Errorf("bare: %+v counts %v risks %v", bare.Profile, bare.Counts, bare.ProfileRisks)
	}
	if msgs := strings.Join(bare.RiskMessages(), "; "); !strings.Contains(msgs, "profile hardened is not loaded") {
		t.Errorf("bare risks: %s", msgs)
	}
	// A route that names a loaded profile is rated as that profile.
	strict, _ := BuildRoute(cat, s, "named-strict")
	if strict.ProfileMissing || strict.Counts[StatusMeets]+strict.Counts[StatusDeterministic] == 0 {
		t.Errorf("named-strict: %v", strict.Counts)
	}
	d, _ := BuildAgentDetail(cat, s, "support", nil, nil)
	if d.CoverageProfile != "hardened" || d.BuiltinProfile || d.Coverage.Counts[StatusMeets]+d.Coverage.Counts[StatusDeterministic] != 0 {
		t.Errorf("agent: %q %v %v", d.CoverageProfile, d.BuiltinProfile, d.Coverage.Counts)
	}
}

// Every page rated under the default profile says which one, and whether it
// read it or assumed it.
func TestPagesSayTheDefaultProfile(t *testing.T) {
	pages := []string{"/routes", "/routes/bare", "/agents/support", "/detectors", "/detectors/CG-TOX-001", "/sources"}
	for _, tc := range []struct{ guard, want, not string }{
		{"", "Assumed default profile", "read from the guard"},
		{"strict", "read from the guard", "Assumed"},
		{"hardened", "which this configuration does not hold", "Assumed"},
	} {
		f := newFake()
		f.snap = defaultSnap(tc.guard)
		_, h := newServer(t, f, Auth{LocalToken: "tok"})
		for _, p := range pages {
			body := do(h, "GET", p, nil, cookie).Body.String()
			if !strings.Contains(body, tc.want) || strings.Contains(body, tc.not) {
				t.Errorf("guard %q %s: want %q and no %q", tc.guard, p, tc.want, tc.not)
			}
		}
	}
	// The overview's coverage says why nothing in it is measured.
	held := newFake()
	held.snap = defaultSnap("hardened")
	_, hh := newServer(t, held, Auth{LocalToken: "tok"})
	if body := do(hh, "GET", "/", nil, cookie).Body.String(); !strings.Contains(body, "which this configuration does not hold") {
		t.Error("/ does not say why nothing is measured")
	}
	// A route that names a profile does not run the default.
	f := newFake()
	f.snap = defaultSnap("")
	_, h := newServer(t, f, Auth{LocalToken: "tok"})
	if body := do(h, "GET", "/routes/named-strict", nil, cookie).Body.String(); strings.Contains(body, "Assumed default profile") {
		t.Error("/routes/named-strict claims the default profile")
	}
}

func newServerCatalog(t *testing.T) *domain.Catalog {
	t.Helper()
	s, _ := newServer(t, newFake(), Auth{LocalToken: "tok"})
	return s.Catalog
}
