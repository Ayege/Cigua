package wiring

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/ayege/cigua/adapters/inbound/httpapi"
	"github.com/ayege/cigua/adapters/outbound/attest"
	"github.com/ayege/cigua/adapters/outbound/opa"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/core/ports/fakes"
)

func policyRule(reason string) string {
	return "package custom.bundle\n\nimport rego.v1\n\ndecision := {\"action\": \"block\", \"reasons\": [\"" + reason + "\"]}\n"
}

// policyFixture is a policy directory and the key pair that signs it.
type policyFixture struct {
	t       *testing.T
	dir     string
	signer  *attest.Signer
	pubFile string
	tick    time.Time
}

func newPolicyFixture(t *testing.T) *policyFixture {
	t.Helper()
	priv, pub, err := attest.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	k, err := attest.ParsePrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	f := &policyFixture{t: t, dir: t.TempDir(), signer: &attest.Signer{Private: k},
		pubFile: filepath.Join(t.TempDir(), "policy.pub"), tick: time.Now().Add(time.Minute)}
	if err := os.WriteFile(f.pubFile, pub, 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

// write writes the rule file; each write gets a later mtime so the reload
// fingerprint changes even within one second.
func (f *policyFixture) write(name, content string) {
	f.t.Helper()
	p := filepath.Join(f.dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		f.t.Fatal(err)
	}
	f.tick = f.tick.Add(time.Second)
	if err := os.Chtimes(p, f.tick, f.tick); err != nil {
		f.t.Fatal(err)
	}
}

// sign writes bundle.dsse signed at signedAt and returns it.
func (f *policyFixture) sign(signedAt time.Time) []byte {
	f.t.Helper()
	pd, err := attest.ReadPolicyDir(f.dir)
	if err != nil {
		f.t.Fatal(err)
	}
	e, err := f.signer.Sign(context.Background(), attest.PolicyStatement(pd, signedAt))
	if err != nil {
		f.t.Fatal(err)
	}
	b, _ := attest.MarshalEnvelope(e)
	f.write(attest.PolicyEnvelopeFile, string(b))
	return b
}

func emptyPlugins(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "plugins.yaml")
	if err := os.WriteFile(p, []byte("plugins: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func decisionReason(t *testing.T, g *Guard) string {
	t.Helper()
	dec, err := g.Inspect.Policy.Decide(context.Background(), "custom/bundle/decision", map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	return strings.Join(dec.Reasons, ",")
}

// counter returns the value of a counter or gauge with one label pair
// (or none when label is "").
func counter(t *testing.T, reg *prometheus.Registry, name, label, value string) float64 {
	t.Helper()
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range mfs {
		if mf.GetName() != name {
			continue
		}
		for _, m := range mf.GetMetric() {
			match := label == ""
			for _, lp := range m.GetLabel() {
				if lp.GetName() == label && lp.GetValue() == value {
					match = true
				}
			}
			if match && m.GetCounter() != nil {
				return m.GetCounter().GetValue()
			}
			if match && m.GetGauge() != nil {
				return m.GetGauge().GetValue()
			}
		}
	}
	return 0
}

// TestGuardPolicyReloadKeepsLastGood (ADR-0045): a newer signed bundle is
// swapped in on reload; a changed byte, a replayed older bundle or a
// removed envelope is refused, the bundle in effect keeps deciding, and the
// refusal shows in the status, the readiness details and the metric.
func TestGuardPolicyReloadKeepsLastGood(t *testing.T) {
	f := newPolicyFixture(t)
	t0 := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	f.write("bundle.rego", policyRule("v1"))
	v1Env := f.sign(t0)
	reg := prometheus.NewRegistry()
	g, err := BuildGuard(context.Background(), GuardOptions{PluginsFile: emptyPlugins(t), NoBuiltinDetectors: true, Registry: reg,
		PolicyDirs: []string{f.dir}, PolicyTrust: PolicyTrust{Keys: []string{f.pubFile}}})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	if r := decisionReason(t, g); r != "v1" {
		t.Fatalf("initial decision %q", r)
	}
	if changed, err := g.ReloadPolicy(); changed || err != nil {
		t.Fatalf("reload without a change: %v %v", changed, err)
	}

	// A newer signed bundle is swapped in.
	f.write("bundle.rego", policyRule("v2"))
	f.sign(t0.Add(time.Hour))
	if changed, err := g.ReloadPolicy(); !changed || err != nil {
		t.Fatalf("reload of a newer signed bundle: %v %v", changed, err)
	}
	if r := decisionReason(t, g); r != "v2" {
		t.Fatalf("decision after reload %q, want v2", r)
	}

	refused := []struct {
		name   string
		change func()
		reason string
	}{
		{"one changed byte", func() { f.write("bundle.rego", policyRule("v3")) }, opa.ReasonContents},
		{"replayed older bundle", func() {
			f.write("bundle.rego", policyRule("v1"))
			f.write(attest.PolicyEnvelopeFile, string(v1Env))
		}, opa.ReasonRollback},
		{"envelope removed", func() {
			if err := os.Remove(filepath.Join(f.dir, attest.PolicyEnvelopeFile)); err != nil {
				t.Fatal(err)
			}
		}, opa.ReasonUnsigned},
	}
	for i, tt := range refused {
		tt.change()
		changed, err := g.ReloadPolicy()
		if changed || err == nil || !strings.Contains(err.Error(), f.dir) {
			t.Fatalf("%s: reload changed=%v err=%v, want refused", tt.name, changed, err)
		}
		if r := decisionReason(t, g); r != "v2" {
			t.Fatalf("%s: decision %q, want the bundle in effect (v2)", tt.name, r)
		}
		st := g.PolicyStatus()
		if st.LastReason != tt.reason || len(st.Bundles) != 1 || !st.Bundles[0].Signed || !st.Bundles[0].SignedAt.Equal(t0.Add(time.Hour)) {
			t.Fatalf("%s: status %+v", tt.name, st)
		}
		if n := counter(t, reg, "cigua_policy_bundle_rejected_total", "reason", tt.reason); n != 1 {
			t.Fatalf("%s: rejected{reason=%s} = %v, want 1", tt.name, tt.reason, n)
		}
		// The refusal is on /v1/status as a reason code, with no file;
		// /readyz, which needs no key, still says only "ready".
		ready, status := readyAndStatus(t, g)
		if ready != `{"status":"ready"}` {
			t.Fatalf("%s: readyz %s", tt.name, ready)
		}
		var st2 httpapi.DeploymentStatus
		if err := json.Unmarshal([]byte(status), &st2); err != nil || st2.Policy.LastRejected == nil ||
			st2.Policy.LastRejected.Reason != tt.reason || len(st2.Policy.Bundles) != 1 || !st2.Policy.Bundles[0].Signed {
			t.Fatalf("%s: status %v %s", tt.name, err, status)
		}
		noFiles(t, tt.name, status, f.dir, "bundle.rego", attest.PolicyEnvelopeFile, f.pubFile)
		// The same refused contents are not retried or counted again.
		if changed, err := g.ReloadPolicy(); changed || err != nil {
			t.Fatalf("%s: second reload of the same contents: %v %v", tt.name, changed, err)
		}
		if i == 0 {
			// Restore v2 for the next case.
			f.write("bundle.rego", policyRule("v2"))
		}
	}
}

// TestGuardRefusesUnsignedPolicyAtStart: without --allow-unsigned-policy an
// unsigned directory stops the guard at start.
func TestGuardRefusesUnsignedPolicyAtStart(t *testing.T) {
	f := newPolicyFixture(t)
	f.write("bundle.rego", policyRule("v1"))
	_, err := BuildGuard(context.Background(), GuardOptions{PluginsFile: emptyPlugins(t), NoBuiltinDetectors: true,
		PolicyDirs: []string{f.dir}, PolicyTrust: PolicyTrust{Keys: []string{f.pubFile}}})
	if err == nil || !strings.Contains(err.Error(), "--allow-unsigned-policy") {
		t.Fatalf("unsigned dir at start: %v", err)
	}
}

// TestPolicyKeyFileHoldsTheRotation: during a key rotation the trust file
// (--policy-key, chart guard.policyBundle.publicKey) holds the old and the
// new key; a bundle signed by either one loads, and once the old key is
// removed its bundles are refused.
func TestPolicyKeyFileHoldsTheRotation(t *testing.T) {
	f := newPolicyFixture(t) // f.signer is the old key
	f.write("bundle.rego", policyRule("v1"))
	f.sign(time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC))
	oldPub, err := os.ReadFile(f.pubFile)
	if err != nil {
		t.Fatal(err)
	}
	_, newPub, err := attest.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	trust := filepath.Join(t.TempDir(), "policy.pub")
	if err := os.WriteFile(trust, append(append([]byte{}, newPub...), oldPub...), 0o600); err != nil {
		t.Fatal(err)
	}
	d, err := LoadPolicy([]string{f.dir}, PolicyTrust{Keys: []string{trust}})
	if err != nil {
		t.Fatalf("old key second in the trust file: %v", err)
	}
	if bs := d.Bundles(); len(bs) != 1 || !bs[0].Signed {
		t.Fatalf("bundles %+v", bs)
	}
	if err := os.WriteFile(trust, newPub, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPolicy([]string{f.dir}, PolicyTrust{Keys: []string{trust}}); err == nil ||
		!strings.Contains(err.Error(), "signature not verified") {
		t.Fatalf("old key removed: %v", err)
	}
}

// TestGuardUnsignedPolicyIsACoverageGap (ADR-0018): with
// --allow-unsigned-policy the directory runs, and the deployment status,
// the gauge and the published posture findings show CG-POS-027.
func TestGuardUnsignedPolicyIsACoverageGap(t *testing.T) {
	f := newPolicyFixture(t)
	f.write("bundle.rego", policyRule("dev"))
	reg := prometheus.NewRegistry()
	g, err := BuildGuard(context.Background(), GuardOptions{PluginsFile: emptyPlugins(t), NoBuiltinDetectors: true, Registry: reg,
		PolicyDirs: []string{f.dir}, PolicyTrust: PolicyTrust{AllowUnsigned: true}})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	if r := decisionReason(t, g); r != "dev" {
		t.Fatalf("decision %q", r)
	}
	// CG-POS-027 is read from /v1/status: an unsigned bundle and
	// allow_unsigned, without the directory or the reason's file name.
	ready, status := readyAndStatus(t, g)
	var st httpapi.DeploymentStatus
	if err := json.Unmarshal([]byte(status), &st); err != nil || ready != `{"status":"ready"}` || !st.Policy.AllowUnsigned ||
		len(st.Policy.Bundles) != 1 || st.Policy.Bundles[0].Signed || st.Policy.Bundles[0].SignedAt != nil || st.Policy.LastRejected != nil {
		t.Fatalf("readyz %s, status %v %s", ready, err, status)
	}
	noFiles(t, "unsigned", status, f.dir, "bundle.rego", attest.PolicyEnvelopeFile)
	if gaps := PolicyGaps(g.PolicyStatus().Bundles); len(gaps) != 1 || gaps[0].DetectionID != "CG-POS-027" {
		t.Fatalf("gaps %+v", gaps)
	}
	if n := counter(t, reg, "cigua_policy_bundles_unsigned", "", ""); n != 1 {
		t.Fatalf("unsigned gauge = %v, want 1", n)
	}

	pub := &chanPublisher{ch: make(chan []domain.Finding, 1)}
	publishGaps(pub, fixedIDs{}, fixedClock{}, g.PolicyStatus().Bundles)
	select {
	case got := <-pub.ch:
		if len(got) != 1 || got[0].DetectionID != "CG-POS-027" || got[0].ID != "id-1" || got[0].Resource.Name != f.dir {
			t.Fatalf("published %+v", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the coverage gap was not published")
	}
}

type chanPublisher struct{ ch chan []domain.Finding }

func (p *chanPublisher) Publish(_ context.Context, fs ...domain.Finding) error {
	p.ch <- fs
	return nil
}

type fixedIDs struct{}

func (fixedIDs) NewID() string { return "id-1" }

type fixedClock struct{}

func (fixedClock) Now() time.Time { return time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC) }

// TestGuardRestartRefusesOlderPolicy: with a policy state file the
// newest signed_at loaded for each directory outlives the guard, at start
// and on reload, so a guard restarted on an older, validly signed directory
// refuses it as a rollback. A newer bundle still starts and raises the
// mark, a corrupt file stops the start, and without the file the mark is
// the process's own.
func TestGuardRestartRefusesOlderPolicy(t *testing.T) {
	f := newPolicyFixture(t)
	t0 := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	f.write("bundle.rego", policyRule("v1"))
	v1Env := f.sign(t0)
	state := filepath.Join(t.TempDir(), "state", "policy-marks.json")
	start := func(state string) (*Guard, error) {
		return BuildGuard(context.Background(), GuardOptions{PluginsFile: emptyPlugins(t), NoBuiltinDetectors: true,
			PolicyDirs: []string{f.dir}, PolicyTrust: PolicyTrust{Keys: []string{f.pubFile}}, PolicyState: state})
	}
	g, err := start(state)
	if err != nil {
		t.Fatal(err)
	}
	// The newer bundle arrives on reload; its mark is persisted then.
	f.write("bundle.rego", policyRule("v2"))
	f.sign(t0.Add(time.Hour))
	if changed, err := g.ReloadPolicy(); !changed || err != nil {
		t.Fatalf("reload of a newer signed bundle: %v %v", changed, err)
	}
	g.Close()

	// The older envelope and its rule are put back while the guard is down.
	f.write("bundle.rego", policyRule("v1"))
	f.write(attest.PolicyEnvelopeFile, string(v1Env))
	_, err = start(state)
	var be *opa.BundleError
	if !errors.As(err, &be) || be.Reason != opa.ReasonRollback || !strings.Contains(err.Error(), "2026-12-07T11:00:00Z") {
		t.Fatalf("restart on an older bundle: %v, want a rollback refusal", err)
	}
	// Without the state file the restarted guard has no mark of its own.
	g, err = start("")
	if err != nil {
		t.Fatalf("restart without a state file: %v", err)
	}
	g.Close()

	// A bundle signed later than the mark starts, and raises it.
	f.write("bundle.rego", policyRule("v3"))
	f.sign(t0.Add(2 * time.Hour))
	g, err = start(state)
	if err != nil {
		t.Fatalf("restart on a newer bundle: %v", err)
	}
	g.Close()
	f.write("bundle.rego", policyRule("v2b"))
	f.sign(t0.Add(time.Hour + time.Minute))
	if _, err := start(state); !errors.As(err, &be) || be.Reason != opa.ReasonRollback {
		t.Fatalf("restart below the raised mark: %v, want a rollback refusal", err)
	}
	// A state file that cannot be read stops the start rather than
	// dropping the marks.
	if err := os.WriteFile(state, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := start(state); err == nil || !strings.Contains(err.Error(), "policy state") {
		t.Fatalf("restart with a corrupt state file: %v", err)
	}
}

// The rollback marks are shared. A pod that starts later, with no state
// file of its own, refuses a bundle older than the one any pod loaded; a
// pod's reload counts the marks of the others; an older bundle written to
// the directory never lowers the mark; and a mark that cannot be read or
// written fails closed.
func TestGuardSharedPolicyMarks(t *testing.T) {
	t0 := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	f := newPolicyFixture(t)
	f.write("bundle.rego", policyRule("v1"))
	v1Env := f.sign(t0)
	v1 := func() { // the older bundle, validly signed, put back
		f.write("bundle.rego", policyRule("v1"))
		f.write(attest.PolicyEnvelopeFile, string(v1Env))
	}
	newer := func(rule string, at time.Time) {
		f.write("bundle.rego", policyRule(rule))
		f.sign(at)
	}
	marks := &fakes.PolicyMarks{}
	start := func(m ports.PolicyMarkStore) (*Guard, error) {
		return BuildGuard(context.Background(), GuardOptions{PluginsFile: emptyPlugins(t), NoBuiltinDetectors: true,
			PolicyDirs: []string{f.dir}, PolicyTrust: PolicyTrust{Keys: []string{f.pubFile}},
			Shared: &SharedState{PolicyMarks: m}})
	}
	mark := func() time.Time {
		t.Helper()
		got, err := marks.Marks(context.Background(), []string{f.dir})
		if err != nil {
			t.Fatal(err)
		}
		return got[f.dir]
	}

	podA, err := start(marks)
	if err != nil {
		t.Fatal(err)
	}
	defer podA.Close()
	if !mark().Equal(t0) {
		t.Fatalf("pod A did not raise the shared mark: %v", mark())
	}
	newer("v2", t0.Add(time.Hour))
	if changed, err := podA.ReloadPolicy(); !changed || err != nil {
		t.Fatalf("reload of a newer bundle: %v %v", changed, err)
	}
	if !mark().Equal(t0.Add(time.Hour)) {
		t.Fatalf("the reload did not raise the shared mark: %v", mark())
	}

	t.Run("a new pod refuses an older bundle", func(t *testing.T) {
		v1()
		var be *opa.BundleError
		if _, err := start(marks); !errors.As(err, &be) || be.Reason != opa.ReasonRollback {
			t.Fatalf("a new pod on the older bundle: %v, want a rollback refusal", err)
		}
		// The same pod without the shared store has no mark.
		g, err := start(nil)
		if err != nil {
			t.Fatalf("a pod without a shared store: %v", err)
		}
		g.Close()
		if !mark().Equal(t0.Add(time.Hour)) {
			t.Fatalf("the older bundle lowered the mark to %v", mark())
		}
	})
	t.Run("a running pod counts the marks of the others", func(t *testing.T) {
		newer("v3", t0.Add(2*time.Hour))
		podB, err := start(marks)
		if err != nil {
			t.Fatal(err)
		}
		defer podB.Close()
		// A bundle newer than pod A's, older than pod B's, arrives at pod A.
		newer("v2b", t0.Add(90*time.Minute))
		var be *opa.BundleError
		if changed, err := podA.ReloadPolicy(); changed || !errors.As(err, &be) || be.Reason != opa.ReasonRollback {
			t.Fatalf("pod A reloads a bundle below pod B's mark: %v %v", changed, err)
		}
		if got := decisionReason(t, podA); got != "v2" {
			t.Fatalf("pod A runs %q after the refusal, want v2", got)
		}
	})
	t.Run("a mark that cannot be read fails closed", func(t *testing.T) {
		newer("v4", t0.Add(3*time.Hour))
		broken := &fakes.PolicyMarks{ReadErr: errors.New("api down")}
		if _, err := start(broken); err == nil {
			t.Fatal("a pod started without being able to read the marks")
		}
		// A running pod refuses the reload, keeps its bundle, and loads the
		// bundle once the marks can be read again.
		marksFail := &fakes.PolicyMarks{}
		reg := prometheus.NewRegistry()
		pod, err := BuildGuard(context.Background(), GuardOptions{PluginsFile: emptyPlugins(t), NoBuiltinDetectors: true, Registry: reg,
			PolicyDirs: []string{f.dir}, PolicyTrust: PolicyTrust{Keys: []string{f.pubFile}}, Shared: &SharedState{PolicyMarks: marksFail}})
		if err != nil {
			t.Fatal(err)
		}
		defer pod.Close()
		newer("v5", t0.Add(4*time.Hour))
		marksFail.ReadErr = errors.New("api down")
		if changed, err := pod.ReloadPolicy(); changed || err == nil {
			t.Fatalf("a reload with unreadable marks: %v %v", changed, err)
		}
		if got := decisionReason(t, pod); got != "v4" {
			t.Fatalf("the pod runs %q after the failed read, want v4", got)
		}
		if n := counter(t, reg, "cigua_policy_bundle_rejected_total", "reason", reasonState); n != 1 {
			t.Fatalf("rejected{reason=state} = %v, want 1", n)
		}
		marksFail.ReadErr = nil
		if changed, err := pod.ReloadPolicy(); !changed || err != nil {
			t.Fatalf("the reload is not retried once the marks can be read: %v %v", changed, err)
		}
	})
	t.Run("a mark that cannot be written is written again", func(t *testing.T) {
		flaky := &fakes.PolicyMarks{}
		pod, err := start(flaky)
		if err != nil {
			t.Fatal(err)
		}
		defer pod.Close()
		newer("v6", t0.Add(5*time.Hour))
		flaky.RaiseErr = errors.New("api down")
		if changed, err := pod.ReloadPolicy(); !changed || err != nil {
			t.Fatalf("the verified, newer bundle is loaded although its mark was not written: %v %v", changed, err)
		}
		flaky.RaiseErr = nil
		if _, err := pod.ReloadPolicy(); err != nil {
			t.Fatal(err)
		}
		if got, _ := flaky.Marks(context.Background(), []string{f.dir}); !got[f.dir].Equal(t0.Add(5 * time.Hour)) {
			t.Fatalf("the mark was not written at the next reload: %v", got[f.dir])
		}
	})
}

// overtakingMarks is a shared mark store in which another pod raises the
// mark to at between this pod's read and its raise, once.
type overtakingMarks struct {
	ports.PolicyMarkStore
	at   time.Time
	done bool
}

func (s *overtakingMarks) Raise(ctx context.Context, dir string, at time.Time) (time.Time, error) {
	if !s.done && !s.at.IsZero() {
		s.done = true
		if _, err := s.PolicyMarkStore.Raise(ctx, dir, s.at); err != nil {
			return time.Time{}, err
		}
	}
	return s.PolicyMarkStore.Raise(ctx, dir, at)
}

// Two guards that load at once. A pod that read the marks
// before another pod raised them refuses its bundle when its raise answers
// with the later mark, at start and on reload; and a shared store that lost
// its marks (the ConfigMap deleted and created again) gets a running pod's
// marks back at its next reload, so a new pod refuses the older bundle too.
func TestGuardPolicyMarksRaisedMeanwhile(t *testing.T) {
	t0 := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	f := newPolicyFixture(t)
	f.write("bundle.rego", policyRule("v1"))
	v1Env := f.sign(t0)
	start := func(m ports.PolicyMarkStore) (*Guard, error) {
		return BuildGuard(context.Background(), GuardOptions{PluginsFile: emptyPlugins(t), NoBuiltinDetectors: true,
			PolicyDirs: []string{f.dir}, PolicyTrust: PolicyTrust{Keys: []string{f.pubFile}},
			Shared: &SharedState{PolicyMarks: m}})
	}
	var be *opa.BundleError

	t.Run("at start", func(t *testing.T) {
		m := &overtakingMarks{PolicyMarkStore: &fakes.PolicyMarks{}, at: t0.Add(time.Hour)}
		if _, err := start(m); !errors.As(err, &be) || be.Reason != opa.ReasonRollback {
			t.Fatalf("a pod whose raise answers with a later mark started: %v", err)
		}
	})
	t.Run("on reload", func(t *testing.T) {
		m := &overtakingMarks{PolicyMarkStore: &fakes.PolicyMarks{}}
		pod, err := start(m)
		if err != nil {
			t.Fatal(err)
		}
		defer pod.Close()
		f.write("bundle.rego", policyRule("v2"))
		f.sign(t0.Add(time.Hour))
		m.at = t0.Add(2 * time.Hour)
		if changed, err := pod.ReloadPolicy(); changed || !errors.As(err, &be) || be.Reason != opa.ReasonRollback {
			t.Fatalf("a reload overtaken by another pod's mark: %v %v", changed, err)
		}
		if got := decisionReason(t, pod); got != "v1" {
			t.Fatalf("the pod runs %q, want v1", got)
		}
	})
	t.Run("a store that lost its marks is filled again", func(t *testing.T) {
		shared := &overtakingMarks{PolicyMarkStore: &fakes.PolicyMarks{}}
		f.write("bundle.rego", policyRule("v3"))
		f.sign(t0.Add(3 * time.Hour))
		pod, err := start(shared)
		if err != nil {
			t.Fatal(err)
		}
		defer pod.Close()
		shared.PolicyMarkStore = &fakes.PolicyMarks{} // deleted and created empty
		f.write("bundle.rego", policyRule("v1"))
		f.write(attest.PolicyEnvelopeFile, string(v1Env))
		if changed, err := pod.ReloadPolicy(); changed || !errors.As(err, &be) || be.Reason != opa.ReasonRollback {
			t.Fatalf("the running pod reloads the older bundle: %v %v", changed, err)
		}
		if _, err := start(shared); !errors.As(err, &be) || be.Reason != opa.ReasonRollback {
			t.Fatalf("a new pod on the older bundle after the store lost its marks: %v", err)
		}
	})
}

// readyAndStatus serves g's Scan API with a query key and returns the
// bodies of /readyz without a key and /v1/status with the key.
func readyAndStatus(t *testing.T, g *Guard) (ready, status string) {
	t.Helper()
	api := &httpapi.API{Engine: g.Engine, Principals: httpapi.ParsePrincipals("bot=apptok", "", "soc=qtok"),
		Status: func() httpapi.DeploymentStatus { return g.Status(httpapi.DeploymentStatus{}) }}
	srv := httptest.NewServer(api.Handler())
	defer srv.Close()
	get := func(path, key string, want int) string {
		req, _ := http.NewRequest(http.MethodGet, srv.URL+path, nil)
		if key != "" {
			req.Header.Set("Authorization", "Bearer "+key)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != want {
			t.Fatalf("%s: %d, want %d: %s", path, resp.StatusCode, want, b)
		}
		return strings.TrimSpace(string(b))
	}
	if body := get("/v1/status", "apptok", http.StatusForbidden); strings.Contains(body, "policy") {
		t.Fatalf("an application key read the status: %s", body)
	}
	return get("/readyz", "", http.StatusOK), get("/v1/status", "qtok", http.StatusOK)
}

// noFiles fails when body names one of the paths or file names, or its
// base name.
func noFiles(t *testing.T, name, body string, paths ...string) {
	t.Helper()
	for _, p := range paths {
		for _, s := range []string{p, filepath.Base(p)} {
			// A t.TempDir ends in "001": three digits also occur by chance
			// in a digest, a key id or a timestamp, so only the whole path
			// of such a directory is looked for.
			if len(s) <= 3 {
				continue
			}
			if strings.Contains(body, s) {
				t.Errorf("%s: the status names %q: %s", name, s, body)
			}
		}
	}
}
