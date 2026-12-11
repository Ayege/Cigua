package k8s

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/ayege/cigua/api/v1alpha1"
)

// testChecks mirrors the guard's checks (internal/wiring.ConfigChecks, whose
// agreement with loadSnapshot is tested there) closely enough for these
// tests: the conversions, a GatewayPolicy's profile reference, and a
// quarantine's until.
type testChecks struct{}

func (testChecks) SecurityProfile(p *v1alpha1.SecurityProfile) error {
	_, err := p.ToDomain()
	return err
}
func (testChecks) AgentPolicy(p *v1alpha1.AgentPolicy) error { _, err := p.ToDomain(); return err }
func (testChecks) GatewayPolicy(gp *v1alpha1.GatewayPolicy, profiles map[string]bool) error {
	if gp.Spec.Profile != "" && !profiles[gp.Spec.Profile] {
		return fmt.Errorf("references unknown profile %q", gp.Spec.Profile)
	}
	return nil
}
func (testChecks) AgentQuarantine(q *v1alpha1.AgentQuarantine) error {
	if q.Spec.Until == "" {
		return nil
	}
	_, err := time.Parse(time.RFC3339, q.Spec.Until)
	return err
}

func (testChecks) ResponsePlaybook(p *v1alpha1.ResponsePlaybook) error {
	_, err := p.ToDomain()
	return err
}

// eventLog records events (events.EventRecorder).
type eventLog struct {
	mu   sync.Mutex
	list []string // "Kind ns/name type reason: note"
}

func (l *eventLog) Eventf(regarding, _ runtime.Object, eventtype, reason, _, note string, args ...any) {
	o := regarding.(client.Object)
	l.mu.Lock()
	defer l.mu.Unlock()
	l.list = append(l.list, fmt.Sprintf("%T %s/%s %s %s: %s", o, o.GetNamespace(), o.GetName(), eventtype, reason, fmt.Sprintf(note, args...)))
}

func (l *eventLog) about(name string) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []string
	for _, e := range l.list {
		if strings.Contains(e, "/"+name+" ") {
			out = append(out, e)
		}
	}
	return out
}

// B307: an AgentPolicy that sets the deprecated spec.profile is still
// rendered, with a Warning event on it (a CRD cannot warn per field,
// ADR-0066); one without the field gets none.
func TestGuardConfigWarnsOnDeprecatedProfile(t *testing.T) {
	ctx := context.Background()
	const ns = "cigua-system"
	with := &v1alpha1.AgentPolicy{ObjectMeta: metav1.ObjectMeta{Name: "with", Namespace: ns},
		Spec: v1alpha1.AgentPolicySpec{Agents: []string{"*"}, Profile: "strict"}}
	without := &v1alpha1.AgentPolicy{ObjectMeta: metav1.ObjectMeta{Name: "without", Namespace: ns}, Spec: v1alpha1.AgentPolicySpec{Agents: []string{"*"}}}
	c := fake.NewClientBuilder().WithScheme(podScheme(t)).WithObjects(with, without).Build()
	ev := &eventLog{}
	r := &GuardConfigReconciler{Client: c, Namespace: ns, Name: "cfg", Checks: testChecks{}, Recorder: ev}
	if _, err := r.Reconcile(ctx, ctrl.Request{}); err != nil {
		t.Fatal(err)
	}
	var cm corev1.ConfigMap
	if err := c.Get(ctx, client.ObjectKey{Namespace: ns, Name: "cfg"}, &cm); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cm.Data["agentpolicy.cigua-system.with.yaml"], "profile: strict") {
		t.Errorf("the policy was not rendered as written:\n%s", cm.Data["agentpolicy.cigua-system.with.yaml"])
	}
	got := ev.about("with")
	if len(got) != 1 || !strings.Contains(got[0], "Warning DeprecatedField") || !strings.Contains(got[0], "spec.profile") {
		t.Errorf("events on the policy with spec.profile: %q", got)
	}
	if got := ev.about("without"); len(got) != 0 {
		t.Errorf("events on the policy without it: %q", got)
	}
}

// B194 (S-OP-4): one invalid object no longer stops every guard's config
// update. The operator renders the rest, leaves the invalid object out (or
// keeps its last valid version, so a typo never lifts a quarantine or drops
// a policy), and records a Warning event on it.
func TestGuardConfigSkipsInvalidObjects(t *testing.T) {
	ctx := context.Background()
	const ns = "cigua-system"
	m := func(name string) metav1.ObjectMeta { return metav1.ObjectMeta{Name: name, Namespace: ns} }
	good := &v1alpha1.AgentPolicy{ObjectMeta: m("good"), Spec: v1alpha1.AgentPolicySpec{Agents: []string{"spiffe://acme.dev/ns/a/*"}}}
	edited := &v1alpha1.AgentPolicy{ObjectMeta: m("edited"), Spec: v1alpha1.AgentPolicySpec{Agents: []string{"spiffe://acme.dev/ns/b/*"}, DefaultAction: "block"}}
	q := &v1alpha1.AgentQuarantine{ObjectMeta: m("q"), Spec: v1alpha1.AgentQuarantineSpec{Agent: "spiffe://acme.dev/ns/b/sa/x", Reason: "hijack"}}
	prof := &v1alpha1.SecurityProfile{ObjectMeta: m("default"), Spec: v1alpha1.SecurityProfileSpec{DefaultAction: "block"}}
	c := fake.NewClientBuilder().WithScheme(podScheme(t)).WithObjects(good, edited, q, prof).Build()
	ev := &eventLog{}
	r := &GuardConfigReconciler{Client: c, Namespace: ns, Name: "cfg", Checks: testChecks{}, Recorder: ev}
	data := func() map[string]string {
		t.Helper()
		if _, err := r.Reconcile(ctx, ctrl.Request{}); err != nil {
			t.Fatal(err)
		}
		var cm corev1.ConfigMap
		if err := c.Get(ctx, client.ObjectKey{Namespace: ns, Name: "cfg"}, &cm); err != nil {
			t.Fatal(err)
		}
		return cm.Data
	}
	first := data()
	if len(first) != 4 || len(ev.list) != 0 {
		t.Fatalf("all valid: %d documents, events %v", len(first), ev.list)
	}

	// Break three objects, add an invalid new one, and change a valid one.
	update := func(o client.Object, mutate func()) {
		t.Helper()
		if err := c.Get(ctx, client.ObjectKeyFromObject(o), o); err != nil {
			t.Fatal(err)
		}
		mutate()
		if err := c.Update(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	update(edited, func() { edited.Spec.Agents = []string{"spiffe://acme.dev/ns/*/sa/x"} }) // a glob in the middle (B192)
	update(q, func() { q.Spec.Until = "tomorrow" })
	update(prof, func() { prof.Spec.DefaultAction = "deny" })
	update(good, func() { good.Spec.DefaultAction = "flag" })
	fresh := &v1alpha1.AgentPolicy{ObjectMeta: m("fresh"), Spec: v1alpha1.AgentPolicySpec{Agents: []string{}}}
	route := &v1alpha1.GatewayPolicy{ObjectMeta: m("route"), Spec: v1alpha1.GatewayPolicySpec{TargetRef: "chat", Profile: "default"}}
	orphan := &v1alpha1.GatewayPolicy{ObjectMeta: m("orphan"), Spec: v1alpha1.GatewayPolicySpec{TargetRef: "mcp", Profile: "missing"}}
	for _, o := range []client.Object{fresh, route, orphan} {
		if err := c.Create(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	got := data()

	// The valid change is rendered: updates are not frozen.
	if !strings.Contains(got["agentpolicy.cigua-system.good.yaml"], "defaultAction: flag") {
		t.Errorf("a valid change was not rendered:\n%s", got["agentpolicy.cigua-system.good.yaml"])
	}
	// Invalid edits keep the last valid version: the quarantine stays, the
	// policy keeps its agents, the profile keeps blocking.
	for _, key := range []string{"agentpolicy.cigua-system.edited.yaml", "agentquarantine.cigua-system.q.yaml", "securityprofile.cigua-system.default.yaml"} {
		if got[key] != first[key] {
			t.Errorf("%s: want the last valid version kept\nhave:\n%s\nwant:\n%s", key, got[key], first[key])
		}
	}
	// A new invalid object never had a valid version: it is left out. A
	// GatewayPolicy naming a kept profile is rendered; one naming no
	// profile is left out.
	if _, ok := got["agentpolicy.cigua-system.fresh.yaml"]; ok {
		t.Error("an invalid new AgentPolicy was rendered")
	}
	if _, ok := got["gatewaypolicy.cigua-system.route.yaml"]; !ok {
		t.Error("a GatewayPolicy naming a kept profile was left out")
	}
	if _, ok := got["gatewaypolicy.cigua-system.orphan.yaml"]; ok {
		t.Error("a GatewayPolicy naming an unknown profile was rendered")
	}
	// One Warning event per invalid object, naming the error and the outcome.
	for name, want := range map[string]string{
		"edited": "last valid version stays in effect", "q": "last valid version stays in effect", "default": "last valid version stays in effect",
		"fresh": "not in effect", "orphan": "not in effect",
	} {
		es := ev.about(name)
		if len(es) != 1 || !strings.Contains(es[0], "Warning InvalidConfig") || !strings.Contains(es[0], want) {
			t.Errorf("events about %s: %v (want one Warning InvalidConfig saying %q)", name, es, want)
		}
	}
	if es := ev.about("good"); len(es) != 0 {
		t.Errorf("a valid object got events: %v", es)
	}

	// What the operator renders, the guard loads.
	dir := t.TempDir()
	for k, v := range got {
		if err := os.WriteFile(filepath.Join(dir, k), []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	b, err := v1alpha1.LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, ap := range b.AgentPolicies {
		if _, err := ap.ToDomain(); err != nil {
			t.Errorf("rendered AgentPolicy %s does not load: %v", ap.Name, err)
		}
	}
}

// Phase 18.6: ResponsePlaybooks reach every guard through the rendered
// config, and one that would act without bounds is left out with an event.
func TestGuardConfigRendersPlaybooks(t *testing.T) {
	ctx := context.Background()
	const ns = "cigua-system"
	spec := func(seconds int) v1alpha1.ResponsePlaybookSpec {
		return v1alpha1.ResponsePlaybookSpec{Detections: []string{"CG-MT-002"}, Agents: []string{"spiffe://acme.dev/ns/support/*"},
			Actions: v1alpha1.PlaybookActions{Quarantine: &v1alpha1.PlaybookQuarantine{DurationSeconds: seconds}}}
	}
	ok := &v1alpha1.ResponsePlaybook{ObjectMeta: metav1.ObjectMeta{Name: "probe", Namespace: ns}, Spec: spec(3600)}
	week := &v1alpha1.ResponsePlaybook{ObjectMeta: metav1.ObjectMeta{Name: "week", Namespace: ns}, Spec: spec(7 * 86400)}
	// Outside the policy namespaces a playbook counts for nothing (ADR-0047, T200).
	tenant := &v1alpha1.ResponsePlaybook{ObjectMeta: metav1.ObjectMeta{Name: "tenant", Namespace: "team-a"}, Spec: spec(3600)}
	c := fake.NewClientBuilder().WithScheme(podScheme(t)).WithObjects(ok, week, tenant).Build()
	ev := &eventLog{}
	r := &GuardConfigReconciler{Client: c, Namespace: ns, Name: "cfg", Checks: testChecks{}, Recorder: ev}
	if _, err := r.Reconcile(ctx, ctrl.Request{}); err != nil {
		t.Fatal(err)
	}
	var cm corev1.ConfigMap
	if err := c.Get(ctx, client.ObjectKey{Namespace: ns, Name: "cfg"}, &cm); err != nil {
		t.Fatal(err)
	}
	if _, found := cm.Data["responseplaybook.cigua-system.week.yaml"]; found || len(ev.about("week")) != 1 {
		t.Fatalf("a week-long quarantine was rendered (events %v)", ev.about("week"))
	}
	if _, found := cm.Data["responseplaybook.team-a.tenant.yaml"]; found {
		t.Fatal("a playbook outside the policy namespaces was rendered")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "p.yaml"), []byte(cm.Data["responseplaybook.cigua-system.probe.yaml"]), 0o600); err != nil {
		t.Fatal(err)
	}
	b, err := v1alpha1.LoadDir(dir)
	if err != nil || len(b.Playbooks) != 1 {
		t.Fatalf("the rendered playbook does not load: %v, %d", err, len(b.Playbooks))
	}
	if p, err := b.Playbooks[0].ToDomain(); err != nil || p.Quarantine != time.Hour || p.Enforce || p.MaxRuns != 5 {
		t.Fatalf("rendered playbook = %+v, %v; want a one-hour dry run with the default rate limit", p, err)
	}
}

// An API server whose CRDs predate ResponsePlaybook (the CRDs were not
// applied before the upgrade) holds no playbooks: the other kinds still
// render, rather than every guard's config freezing.
func TestGuardConfigRendersWithoutThePlaybookCRD(t *testing.T) {
	ctx := context.Background()
	const ns = "cigua-system"
	prof := &v1alpha1.SecurityProfile{ObjectMeta: metav1.ObjectMeta{Name: "default", Namespace: ns}, Spec: v1alpha1.SecurityProfileSpec{DefaultAction: "block"}}
	c := fake.NewClientBuilder().WithScheme(podScheme(t)).WithObjects(prof).WithInterceptorFuncs(interceptor.Funcs{
		List: func(ctx context.Context, cl client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			if _, ok := list.(*v1alpha1.ResponsePlaybookList); ok {
				return &meta.NoKindMatchError{GroupKind: v1alpha1.GroupVersion.WithKind("ResponsePlaybook").GroupKind(), SearchedVersions: []string{"v1beta1"}}
			}
			return cl.List(ctx, list, opts...)
		}}).Build()
	r := &GuardConfigReconciler{Client: c, Namespace: ns, Name: "cfg", Checks: testChecks{}}
	if _, err := r.Reconcile(ctx, ctrl.Request{}); err != nil {
		t.Fatalf("reconcile without the playbook CRD: %v", err)
	}
	var cm corev1.ConfigMap
	if err := c.Get(ctx, client.ObjectKey{Namespace: ns, Name: "cfg"}, &cm); err != nil {
		t.Fatal(err)
	}
	if _, ok := cm.Data["securityprofile.cigua-system.default.yaml"]; !ok || len(cm.Data) != 1 {
		t.Fatalf("data = %v, want the profile", cm.Data)
	}
}

// A ConfigMap written before B194 can hold an invalid object (that froze
// every guard). Its old version is checked too, and dropped when invalid.
func TestGuardConfigDropsAnInvalidOldVersion(t *testing.T) {
	ctx := context.Background()
	const ns = "cigua-system"
	bad := &v1alpha1.AgentPolicy{ObjectMeta: metav1.ObjectMeta{Name: "bad", Namespace: ns}, Spec: v1alpha1.AgentPolicySpec{Agents: []string{"bot"}}}
	old := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "cfg", Namespace: ns}, Data: map[string]string{
		"agentpolicy.cigua-system.bad.yaml": "apiVersion: cigua.dev/v1beta1\nkind: AgentPolicy\nmetadata: {name: bad, namespace: cigua-system}\nspec:\n  agents: [bot]\n",
	}}
	c := fake.NewClientBuilder().WithScheme(podScheme(t)).WithObjects(bad, old).Build()
	ev := &eventLog{}
	r := &GuardConfigReconciler{Client: c, Namespace: ns, Name: "cfg", Checks: testChecks{}, Recorder: ev}
	if _, err := r.Reconcile(ctx, ctrl.Request{}); err != nil {
		t.Fatal(err)
	}
	var cm corev1.ConfigMap
	if err := c.Get(ctx, client.ObjectKey{Namespace: ns, Name: "cfg"}, &cm); err != nil {
		t.Fatal(err)
	}
	if len(cm.Data) != 0 {
		t.Errorf("an invalid old version was kept: %v", cm.Data)
	}
	if es := ev.about("bad"); len(es) != 1 || !strings.Contains(es[0], "not in effect") {
		t.Errorf("events: %v", es)
	}
}

// Without checks (nil), every object is rendered as before.
func TestGuardConfigWithoutChecksRendersEverything(t *testing.T) {
	ctx := context.Background()
	bad := &v1alpha1.AgentPolicy{ObjectMeta: metav1.ObjectMeta{Name: "bad", Namespace: "cigua-system"}}
	c := fake.NewClientBuilder().WithScheme(podScheme(t)).WithObjects(bad).Build()
	r := &GuardConfigReconciler{Client: c, Namespace: "cigua-system", Name: "cfg"}
	if _, err := r.Reconcile(ctx, ctrl.Request{}); err != nil {
		t.Fatal(err)
	}
	var cm corev1.ConfigMap
	if err := c.Get(ctx, client.ObjectKey{Namespace: "cigua-system", Name: "cfg"}, &cm); err != nil || len(cm.Data) != 1 {
		t.Fatalf("data %v err %v", cm.Data, err)
	}
}
