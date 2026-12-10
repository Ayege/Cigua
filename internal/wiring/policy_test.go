package wiring

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/ayege/cigua/adapters/outbound/attest"
	"github.com/ayege/cigua/adapters/outbound/opa"
	"github.com/ayege/cigua/core/domain"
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
		rej, _ := g.Readiness()["policy"].(map[string]any)["last_rejected"].(map[string]any)
		if rej["reason"] != tt.reason || !strings.Contains(rej["error"].(string), f.dir) {
			t.Fatalf("%s: readiness last_rejected %v", tt.name, rej)
		}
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
// --allow-unsigned-policy the directory runs, and the readiness details,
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
	rd := g.Readiness()
	gaps, _ := rd["coverage_gaps"].([]map[string]any)
	pol, _ := rd["policy"].(map[string]any)
	dirs, _ := pol["directories"].([]map[string]any)
	if len(gaps) != 1 || gaps[0]["id"] != "CG-POS-027" || pol["allow_unsigned"] != true ||
		len(dirs) != 1 || dirs[0]["signed"] != false || dirs[0]["unsigned"] != "no bundle.dsse" {
		t.Fatalf("readiness %v", rd)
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

// TestGuardRestartRefusesOlderPolicy (B232): with a policy state file the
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
