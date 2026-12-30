package v1alpha1

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"sigs.k8s.io/yaml"

	"github.com/ayege/cigua/core/domain"
)

// The CRD schemas the API server enforces. These tests read the
// generated CRDs (make crds), so a marker removed from the Go types fails here.

const crdDir = "../../deploy/helm/cigua/crds"

// crdSpec returns the openAPIV3Schema of .spec in the stored version.
func crdSpec(t *testing.T, file string) map[string]any {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(crdDir, file)) // #nosec G304 -- test fixture
	if err != nil {
		t.Fatal(err)
	}
	var crd struct {
		Spec struct {
			Versions []struct {
				Name   string
				Schema struct {
					OpenAPIV3Schema map[string]any `json:"openAPIV3Schema"`
				}
			}
		}
	}
	if err := yaml.Unmarshal(b, &crd); err != nil {
		t.Fatal(err)
	}
	for _, v := range crd.Spec.Versions {
		if v.Name == GroupVersion.Version {
			return child(v.Schema.OpenAPIV3Schema, "spec")
		}
	}
	t.Fatalf("%s: no %s schema", file, GroupVersion.Version)
	return nil
}

func child(s map[string]any, name string) map[string]any {
	props, _ := s["properties"].(map[string]any)
	c, _ := props[name].(map[string]any)
	return c
}

func items(s map[string]any) map[string]any {
	c, _ := s["items"].(map[string]any)
	return c
}

// TestCRDIdentityPatternsAgreeWithTheGoValidation checks the API server's
// patterns for agents, allowedPeers, a2a.delegates and
// AgentQuarantine.spec.agent against hand-built expectations, and that the
// guard's own validation agrees.
func TestCRDIdentityPatternsAgreeWithTheGoValidation(t *testing.T) {
	ap := crdSpec(t, "cigua.dev_agentpolicies.yaml")
	agents, _ := items(child(ap, "agents"))["pattern"].(string)
	peers, _ := items(child(ap, "allowedPeers"))["pattern"].(string)
	if agents == "" || agents != peers {
		t.Fatalf("agents pattern %q, allowedPeers pattern %q: want one non-empty pattern", agents, peers)
	}
	delegates := child(child(ap, "a2a"), "delegates")
	delegate, _ := items(delegates)["pattern"].(string)
	if n, _ := delegates["maxItems"].(float64); delegate == "" || n != 256 {
		t.Fatalf("a2a.delegates: pattern %q, maxItems %v (ADR-0048 amendment 3)", delegate, delegates["maxItems"])
	}
	delegateRE := regexp.MustCompile(delegate)
	// A delegate pattern stays within one trust domain (ADR-0048 amendment 3).
	crossDomain := map[string]bool{"*": true, "spiffe://*": true, "spiffe://acme.dev*": true}
	if n, _ := child(ap, "agents")["minItems"].(float64); n != 1 {
		t.Fatalf("agents minItems = %v, want 1", child(ap, "agents")["minItems"])
	}
	exact, _ := child(crdSpec(t, "cigua.dev_agentquarantines.yaml"), "agent")["pattern"].(string)
	if exact == "" {
		t.Fatal("AgentQuarantine spec.agent has no pattern")
	}
	patternRE, exactRE := regexp.MustCompile(agents), regexp.MustCompile(exact)

	longTD := "spiffe://" + strings.Repeat("a", 256) + "/x"
	cases := []struct {
		in          string
		pattern, id bool // valid as an AgentPolicy pattern, as an exact id
	}{
		{"spiffe://acme.dev/ns/support/sa/bot", true, true},
		{"spiffe://acme.dev", true, true},
		{"spiffe://acme.dev/ns/...", true, true},
		{"spiffe://acme.dev/.well-known/x_y-z", true, true},
		{"spiffe://acme.dev/..x", true, true},
		{"*", true, false},
		{"spiffe://*", true, false},
		{"spiffe://acme.dev/*", true, false},
		{"spiffe://acme.dev/ns/support/*", true, false},
		{"spiffe://acme.dev/ns/sup*", true, false},
		{"spiffe://acme.dev*", true, false},
		{"", false, false},
		{"spiffe://", false, false},
		{"spiffe:///x", false, false},
		{"SPIFFE://acme.dev/x", false, false},
		{"spiffe://Acme.dev/x", false, false},
		{"spiffe://acme.dev/ns/", false, false},
		{"spiffe://acme.dev//x", false, false},
		{"spiffe://acme.dev/./x", false, false},
		{"spiffe://acme.dev/ns/../x", false, false},
		{"spiffe://acme.dev/ns/..", false, false},
		{"spiffe://acme.dev/ns/.*", false, false},
		{"spiffe://acme.dev/a%2Fb", false, false},
		{"spiffe://acme.dev/x?y=1", false, false},
		{"spiffe://acme.dev/x#f", false, false},
		{"spiffe://user@acme.dev/x", false, false},
		{"spiffe://acme.dev:443/x", false, false},
		{"spiffe://acme.dev/*/x", false, false},
		{"spiffe://acme.dev/a?", false, false},
		{"spiffe://acme.dev/[ab]", false, false},
		{"**", false, false},
		{"spiffe://acme.dev/x y", false, false},
		{longTD, false, false},
	}
	for _, c := range cases {
		if got := patternRE.MatchString(c.in); got != c.pattern {
			t.Errorf("CRD agents pattern on %q = %v, want %v", c.in, got, c.pattern)
		}
		if got := domain.ValidateSPIFFEPattern(c.in) == nil; got != c.pattern {
			t.Errorf("domain.ValidateSPIFFEPattern(%q) ok = %v, want %v", c.in, got, c.pattern)
		}
		if got := exactRE.MatchString(c.in); got != c.id {
			t.Errorf("CRD quarantine agent pattern on %q = %v, want %v", c.in, got, c.id)
		}
		if got := domain.ValidSPIFFEID(c.in); got != c.id {
			t.Errorf("domain.ValidSPIFFEID(%q) = %v, want %v", c.in, got, c.id)
		}
		want := c.pattern && !crossDomain[c.in]
		if got := delegateRE.MatchString(c.in); got != want {
			t.Errorf("CRD a2a.delegates pattern on %q = %v, want %v", c.in, got, want)
		}
		if got := domain.ValidateTrustDomainPattern(c.in) == nil; got != want {
			t.Errorf("domain.ValidateTrustDomainPattern(%q) ok = %v, want %v", c.in, got, want)
		}
	}
}

// TestCRDSessionIdentityAgreesWithTheGoValidation (ADR-0044): the API server
// refuses the session sources and key names the guard refuses.
func TestCRDSessionIdentityAgreesWithTheGoValidation(t *testing.T) {
	ap := crdSpec(t, "cigua.dev_agentpolicies.yaml")
	enum, _ := child(ap, "sessionSource")["enum"].([]any)
	if fmt.Sprint(enum) != "[verified client]" {
		t.Fatalf("sessionSource enum = %v, want [verified client]", enum)
	}
	if enum, _ := child(ap, "a2aBinding")["enum"].([]any); fmt.Sprint(enum) != "[identity session]" {
		t.Fatalf("a2aBinding enum = %v, want [identity session] (B236)", enum)
	}
	keys := child(ap, "sessionKeys")
	if n, _ := keys["maxItems"].(float64); n != 8 {
		t.Fatalf("sessionKeys maxItems = %v, want 8", keys["maxItems"])
	}
	pattern, _ := items(keys)["pattern"].(string)
	if pattern == "" {
		t.Fatal("sessionKeys items have no pattern")
	}
	re := regexp.MustCompile(pattern)
	for in, ok := range map[string]bool{"hook-2026": true, "k_1.v2": true, "K": true, "..data": false, ".k": false, "-k": false, "a/b": false, "": false, "a b": false} {
		if got := re.MatchString(in); got != ok {
			t.Errorf("CRD sessionKeys pattern on %q = %v, want %v", in, got, ok)
		}
		if got := domain.ValidSessionKeyName(in); got != ok {
			t.Errorf("domain.ValidSessionKeyName(%q) = %v, want %v", in, got, ok)
		}
	}
}

// userKinds are the CRDs people write. AIAsset and the guard state kinds
// (ToolApproval, AgentGrant, GrantUsage) are written by Cigua itself and are
// not bounded here, so a long discovered value never fails a write.
var userKinds = []string{
	"cigua.dev_agentpolicies.yaml", "cigua.dev_agentquarantines.yaml", "cigua.dev_ciguaplugins.yaml",
	"cigua.dev_gatewaypolicies.yaml", "cigua.dev_redteamcampaigns.yaml", "cigua.dev_scanpolicies.yaml",
	"cigua.dev_responseplaybooks.yaml", "cigua.dev_securityprofiles.yaml", "cigua.dev_skilltrusts.yaml",
}

// TestCRDFieldsAreBounded: every string in the spec of a user-written kind
// has a maxLength or an enum, every list a maxItems, and every map a
// maxProperties, so the API server refuses an oversized object before
// the operator renders it into the guard ConfigMap.
func TestCRDFieldsAreBounded(t *testing.T) {
	for _, f := range userKinds {
		var missing []string
		walkBounds(crdSpec(t, f), "spec", &missing)
		if len(missing) > 0 {
			sort.Strings(missing)
			t.Errorf("%s: unbounded fields:\n  %s", f, strings.Join(missing, "\n  "))
		}
	}
}

func walkBounds(s map[string]any, path string, missing *[]string) {
	switch s["type"] {
	case "string":
		_, hasMax := s["maxLength"]
		_, hasEnum := s["enum"]
		_, hasFormat := s["format"]
		if !hasMax && !hasEnum && !hasFormat {
			*missing = append(*missing, path+": maxLength")
		}
	case "array":
		if _, ok := s["maxItems"]; !ok {
			*missing = append(*missing, path+": maxItems")
		}
		walkBounds(items(s), path+"[]", missing)
	case "object":
		if ap, ok := s["additionalProperties"].(map[string]any); ok {
			if _, ok := s["maxProperties"]; !ok {
				*missing = append(*missing, path+": maxProperties")
			}
			if ap["type"] == "object" {
				walkBounds(ap, path+"{}", missing)
			}
		}
		props, _ := s["properties"].(map[string]any)
		for name, p := range props {
			walkBounds(p.(map[string]any), path+"."+name, missing)
		}
	}
}

// TestExamplesFitTheCRDBounds checks every cigua.dev document in the repo
// (examples, deploy, e2e manifests, test data) against the length, item and
// pattern bounds of its CRD, so the bounds stay generous enough for them.
func TestExamplesFitTheCRDBounds(t *testing.T) {
	schemas := map[string]map[string]any{}
	files, _ := filepath.Glob(filepath.Join(crdDir, "*.yaml"))
	for _, f := range files {
		b, err := os.ReadFile(f) // #nosec G304 -- test fixture
		if err != nil {
			t.Fatal(err)
		}
		var crd struct {
			Spec struct{ Names struct{ Kind string } }
		}
		if err := yaml.Unmarshal(b, &crd); err != nil {
			t.Fatal(err)
		}
		schemas[crd.Spec.Names.Kind] = crdSpec(t, filepath.Base(f))
	}
	checked := 0
	err := filepath.WalkDir("../..", func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", "bin", ".claude", "site", "vendor", "crds":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".yaml") && !strings.HasSuffix(p, ".yml") {
			return nil
		}
		raw, err := os.ReadFile(p) // #nosec G304 -- repository file
		if err != nil {
			return err
		}
		for _, doc := range docSep.Split(string(raw), -1) {
			var obj struct {
				APIVersion string         `json:"apiVersion"`
				Kind       string         `json:"kind"`
				Spec       map[string]any `json:"spec"`
			}
			if yaml.Unmarshal([]byte(doc), &obj) != nil || !strings.HasPrefix(obj.APIVersion, GroupVersion.Group+"/") {
				continue
			}
			s, ok := schemas[obj.Kind]
			if !ok || obj.Spec == nil {
				continue
			}
			checked++
			for _, e := range fitBounds(s, obj.Spec, "spec") {
				t.Errorf("%s %s: %s", p, obj.Kind, e)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if checked < 10 {
		t.Fatalf("only %d cigua.dev documents found", checked)
	}
}

func fitBounds(s map[string]any, v any, path string) []string {
	var errs []string
	num := func(k string) (int, bool) { f, ok := s[k].(float64); return int(f), ok }
	switch x := v.(type) {
	case string:
		if n, ok := num("maxLength"); ok && len(x) > n {
			errs = append(errs, fmt.Sprintf("%s: %d bytes, maxLength %d", path, len(x), n))
		}
		if p, ok := s["pattern"].(string); ok && !regexp.MustCompile(p).MatchString(x) {
			errs = append(errs, fmt.Sprintf("%s: %q does not match %s", path, x, p))
		}
	case []any:
		if n, ok := num("maxItems"); ok && len(x) > n {
			errs = append(errs, fmt.Sprintf("%s: %d items, maxItems %d", path, len(x), n))
		}
		if n, ok := num("minItems"); ok && len(x) < n {
			errs = append(errs, fmt.Sprintf("%s: %d items, minItems %d", path, len(x), n))
		}
		for i, e := range x {
			errs = append(errs, fitBounds(items(s), e, fmt.Sprintf("%s[%d]", path, i))...)
		}
	case map[string]any:
		if n, ok := num("maxProperties"); ok && len(x) > n {
			errs = append(errs, fmt.Sprintf("%s: %d keys, maxProperties %d", path, len(x), n))
		}
		ap, _ := s["additionalProperties"].(map[string]any)
		for k, e := range x {
			if c := child(s, k); c != nil {
				errs = append(errs, fitBounds(c, e, path+"."+k)...)
			} else if ap != nil {
				errs = append(errs, fitBounds(ap, e, path+"."+k)...)
			}
		}
	}
	return errs
}

// TestCRDCampaignImageIsPinnedByDigest: the API server refuses a
// RedTeamCampaign image that is not pinned by digest (ADR-0051). The
// operator checks the same form and its image list (argo.Images.Check).
func TestCRDCampaignImageIsPinnedByDigest(t *testing.T) {
	const pattern = `^[^@]+@sha256:[0-9a-f]{64}$`
	img := child(crdSpec(t, "cigua.dev_redteamcampaigns.yaml"), "image")
	rules, _ := img["x-kubernetes-validations"].([]any)
	if len(rules) != 1 || rules[0].(map[string]any)["rule"] != "self == '' || self.matches('"+pattern+"')" {
		t.Fatalf("spec.image rules: %v", rules)
	}
	re := regexp.MustCompile(pattern) // CEL matches() is RE2, as Go
	d := strings.Repeat("ab", 32)
	for img, ok := range map[string]bool{
		"ghcr.io/ayege/cigua@sha256:" + d:       true,
		"ghcr.io/ayege/cigua:0.5.0@sha256:" + d: true,
		"ghcr.io/ayege/cigua":                   false,
		"ghcr.io/ayege/cigua:latest":            false,
		"ghcr.io/ayege/cigua@sha256:abc":        false,
		"@sha256:" + d:                          false,
		"x@sha256:" + strings.ToUpper(d):        false,
	} {
		if re.MatchString(img) != ok {
			t.Errorf("%q: want accepted=%v", img, ok)
		}
	}
}

// TestCRDCampaignGateFieldsAreBounded: the API server bounds a
// campaign's error allowance and refusal statuses. The statuses that cannot
// mark a refusal are checked against the CLI in adapters/outbound/targets.
func TestCRDCampaignGateFieldsAreBounded(t *testing.T) {
	spec := crdSpec(t, "cigua.dev_redteamcampaigns.yaml")
	mpe := child(spec, "maxProbeErrors")
	if mpe["type"] != "integer" || mpe["minimum"] != float64(0) || mpe["maximum"] == nil {
		t.Fatalf("maxProbeErrors: %v, want an integer from 0 with a maximum", mpe)
	}
	rs := child(spec, "refusalStatuses")
	if it := items(rs); it["minimum"] != float64(400) || it["maximum"] != float64(499) || rs["maxItems"] == nil {
		t.Fatalf("refusalStatuses: %v, want at most maxItems statuses from 400 to 499", rs)
	}
}

// TestCRDCampaignTargetRules: a campaign names a URL or a TargetAdapter
// plugin, and the API server refuses an API kind without what it needs. The
// operator checks the same rules (argo.CheckCampaign, TestCheckCampaign).
func TestCRDCampaignTargetRules(t *testing.T) {
	spec := crdSpec(t, "cigua.dev_redteamcampaigns.yaml")
	if _, ok := spec["required"]; ok {
		t.Errorf("spec.required %v: a plugin campaign has no target", spec["required"])
	}
	plugin, _ := child(spec, "targetPlugin")["pattern"].(string)
	if plugin == "" || !regexp.MustCompile(plugin).MatchString("my-agent") || regexp.MustCompile(plugin).MatchString("-x") {
		t.Errorf("targetPlugin pattern %q", plugin)
	}
	for _, f := range []string{"target", "targetPlugin", "awsCredentialsSecret", "region", "bodyTemplate", "responsePath", "pluginTLSSecret"} {
		if m := child(spec, f); m["minLength"] != float64(1) || m["maxLength"] == nil {
			t.Errorf("%s: %v, want a length of at least 1 and a maximum, so has() means a value", f, m)
		}
	}
	var got []string
	for _, r := range spec["x-kubernetes-validations"].([]any) {
		got = append(got, r.(map[string]any)["message"].(string))
	}
	for _, want := range []string{"set exactly one of target and targetPlugin", "set judgePluginsConfigMap", "pluginTLSSecret is the certificate", "set awsCredentialsSecret", "set bodyTemplate",
		"awsCredentialsSecret and region apply to api bedrock only", "bodyTemplate and responsePath apply to api http only"} {
		if !slices.ContainsFunc(got, func(m string) bool { return strings.Contains(m, want) }) {
			t.Errorf("no rule says %q; rules: %q", want, got)
		}
	}
}

// TestCRDFailureModesRules: the API server refuses a failureModes key
// that is not one of the four directions, spelled as the domain spells them,
// and a value other than open or closed. ToDomain refuses the same, so the
// file loaders agree (TestSecurityProfileFailureModes).
func TestCRDFailureModesRules(t *testing.T) {
	fm := child(crdSpec(t, "cigua.dev_securityprofiles.yaml"), "failureModes")
	if n, _ := fm["maxProperties"].(float64); int(n) != len(domain.Directions()) {
		t.Fatalf("maxProperties %v, want %d", fm["maxProperties"], len(domain.Directions()))
	}
	quoted := func(dirs []domain.Direction) string {
		q := make([]string, len(dirs))
		for i, d := range dirs {
			q[i] = "'" + string(d) + "'"
		}
		return strings.Join(q, ", ")
	}
	want := []string{
		"self.all(k, k in [" + quoted(domain.Directions()) + "])",
		"self.all(k, self[k] in ['" + string(domain.FailOpen) + "', '" + string(domain.FailClosed) + "'])",
	}
	rules, _ := fm["x-kubernetes-validations"].([]any)
	var got []string
	for _, r := range rules {
		got = append(got, r.(map[string]any)["rule"].(string))
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("failureModes rules:\n  %s\nwant:\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

// The API server refuses the a2a.delegateTTL values the guard refuses: the
// pattern leaves only what time.ParseDuration reads, as CEL's duration() does,
// and the rule states the bounds.
func TestCRDDelegateTTLAgreesWithTheGoValidation(t *testing.T) {
	ttl := child(child(crdSpec(t, "cigua.dev_agentpolicies.yaml"), "a2a"), "delegateTTL")
	pattern, _ := ttl["pattern"].(string)
	if pattern != domain.A2ADelegateTTLPattern {
		t.Fatalf("pattern %q, want %q", pattern, domain.A2ADelegateTTLPattern)
	}
	rules, _ := ttl["x-kubernetes-validations"].([]any)
	want := fmt.Sprintf("duration(self) >= duration('%dm') && duration(self) <= duration('%dh')",
		int(domain.MinA2ADelegateTTL.Minutes()), int(domain.MaxA2ADelegateTTL.Hours()))
	if len(rules) != 1 || rules[0].(map[string]any)["rule"] != want {
		t.Fatalf("rules %v, want %q", rules, want)
	}
	re := regexp.MustCompile(pattern)
	for in, ok := range map[string]bool{
		"1m": true, "60s": true, "8h": true, "1h30m": true, "720h": true, "0h1m": true,
		"59s": false, "0s": false, "720h1s": false, "999999h": false, "999999h999999h999999h": false,
		"-1h": false, "+1h": false, "1.5h": false, "90": false, "1d": false, "1000ms": false, " 1h": false, "1h\n": false, "inf": false, "": false,
	} {
		if _, err := domain.ParseA2ADelegateTTL(in); (err == nil) != ok {
			t.Errorf("domain.ParseA2ADelegateTTL(%q): %v, want ok=%v", in, err, ok)
		}
		// What the API server does with the pattern and the rule.
		d, err := time.ParseDuration(in)
		if got := re.MatchString(in) && err == nil && d >= domain.MinA2ADelegateTTL && d <= domain.MaxA2ADelegateTTL; got != ok {
			t.Errorf("CRD on %q = %v, want %v", in, got, ok)
		}
	}
}

// The API server accepts only detector auto, and refuses it with a
// quorum, as ToDomain does on a laptop.
func TestCRDDetectorAgreesWithTheGoValidation(t *testing.T) {
	rule := items(child(crdSpec(t, "cigua.dev_securityprofiles.yaml"), "detections"))
	if enum, _ := child(rule, "detector")["enum"].([]any); len(enum) != 1 || enum[0] != domain.DetectorAuto {
		t.Fatalf("detector enum %v, want [%s]", enum, domain.DetectorAuto)
	}
	rules, _ := rule["x-kubernetes-validations"].([]any)
	if len(rules) != 1 || !strings.Contains(rules[0].(map[string]any)["rule"].(string), "self.minDetectors <= 1") {
		t.Fatalf("detection rule CEL rules %v, want one that keeps minDetectors at 1 with a detector", rules)
	}
}

// The API server accepts the severities that ToDomain does.
func TestCRDSeverityAgreesWithTheGoValidation(t *testing.T) {
	rule := items(child(crdSpec(t, "cigua.dev_securityprofiles.yaml"), "detections"))
	enum, _ := child(rule, "severity")["enum"].([]any)
	var got []string
	for _, e := range enum {
		got = append(got, e.(string))
	}
	if want := "info,low,medium,high,critical"; strings.Join(got, ",") != want {
		t.Fatalf("severity enum %v, want %s", got, want)
	}
}
