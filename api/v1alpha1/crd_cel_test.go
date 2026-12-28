package v1alpha1

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"k8s.io/apiextensions-apiserver/pkg/apis/apiextensions"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	crdvalidation "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/validation"
	structural "k8s.io/apiextensions-apiserver/pkg/apiserver/schema"
	celschema "k8s.io/apiextensions-apiserver/pkg/apiserver/schema/cel"
	"k8s.io/apiextensions-apiserver/pkg/apiserver/schema/defaulting"
	"k8s.io/apiextensions-apiserver/pkg/apiserver/schema/pruning"
	"k8s.io/apiextensions-apiserver/pkg/apiserver/validation"
	celconfig "k8s.io/apiserver/pkg/apis/cel"
	"sigs.k8s.io/yaml"
)

// The CEL rules of the chart's CRDs, run by the validators the API server
// runs them with: one accepted and one refused object a rule, in every
// version that has it. hack/e2e/crd-rules.sh checks them on a cluster.

// celCase is what one rule accepts and refuses: the spec of an object, as
// YAML. The refused spec breaks that rule and nothing else.
type celCase struct{ accept, reject string }

// celRule is one x-kubernetes-validations entry of one served version.
type celRule struct {
	key  string // Kind.path: message, the key of its case
	rule string
	path []string // property names from the root; [] steps into a list
}

type servedCRD struct {
	file, kind, group, version string
	raw                        map[string]any // the version's openAPIV3Schema
	internal                   *apiextensions.JSONSchemaProps
}

// servedCRDs reads every CRD of the chart, one entry a served version, and
// refuses one the API server would not install: a rule that does not compile
// or whose estimated cost is over the limit.
func servedCRDs(t *testing.T) []servedCRD {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(crdDir, "*.yaml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no CRDs in %s: %v", crdDir, err)
	}
	var out []servedCRD
	for _, f := range files {
		b, err := os.ReadFile(f) // #nosec G304 -- test fixture
		if err != nil {
			t.Fatal(err)
		}
		var v1 apiextensionsv1.CustomResourceDefinition
		if err := yaml.UnmarshalStrict(b, &v1); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		var raw struct {
			Spec struct {
				Versions []struct {
					Name   string
					Schema struct {
						OpenAPIV3Schema map[string]any `json:"openAPIV3Schema"`
					}
				}
			}
		}
		if err := yaml.Unmarshal(b, &raw); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		var internal apiextensions.CustomResourceDefinition
		apiextensionsv1.SetObjectDefaults_CustomResourceDefinition(&v1)
		if err := apiextensionsv1.Convert_v1_CustomResourceDefinition_To_apiextensions_CustomResourceDefinition(&v1, &internal, nil); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		// The server records the stored version on create.
		for _, v := range v1.Spec.Versions {
			if v.Storage {
				internal.Status.StoredVersions = []string{v.Name}
			}
		}
		if errs := crdvalidation.ValidateCustomResourceDefinition(context.Background(), &internal); len(errs) != 0 {
			t.Errorf("%s: the API server would refuse the CRD: %v", filepath.Base(f), errs.ToAggregate())
		}
		for i, v := range v1.Spec.Versions {
			if !v.Served {
				continue
			}
			s, err := apiextensions.GetSchemaForVersion(&internal, v.Name)
			if err != nil || s == nil || raw.Spec.Versions[i].Name != v.Name {
				t.Fatalf("%s: no schema for %s: %v", f, v.Name, err)
			}
			out = append(out, servedCRD{file: filepath.Base(f), kind: v1.Spec.Names.Kind, group: v1.Spec.Group, version: v.Name,
				raw: raw.Spec.Versions[i].Schema.OpenAPIV3Schema, internal: s.OpenAPIV3Schema})
		}
	}
	return out
}

// celRules walks the schema as written, so that a rule is found wherever it
// is, also where the validators would not look.
func celRules(t *testing.T, kind string, node any, path []string) []celRule {
	t.Helper()
	var out []celRule
	switch n := node.(type) {
	case map[string]any:
		for k, v := range n {
			next := path
			switch k {
			case "x-kubernetes-validations":
				for _, e := range v.([]any) {
					r := e.(map[string]any)
					rule, _ := r["rule"].(string)
					msg, _ := r["message"].(string)
					at := kind + "." + strings.Join(path, ".")
					if msg == "" {
						t.Errorf("%s: rule %q has no message", at, rule)
					}
					if strings.Contains(rule, "oldSelf") {
						t.Errorf("%s: rule %q is a transition rule; these cases only create", at, rule)
					}
					out = append(out, celRule{key: at + ": " + msg, rule: rule, path: path})
				}
				continue
			case "properties":
				for name, p := range v.(map[string]any) {
					out = append(out, celRules(t, kind, p, append(slices.Clone(path), name))...)
				}
				continue
			case "items":
				next = append(slices.Clone(path), "[]")
			case "additionalProperties":
				next = append(slices.Clone(path), "{}")
			}
			out = append(out, celRules(t, kind, v, next)...)
		}
	case []any:
		for _, v := range n {
			out = append(out, celRules(t, kind, v, path)...)
		}
	}
	return out
}

// reaches reports whether obj has a value at path, without which a rule there
// is not run and an accepted object proves nothing.
func reaches(obj any, path []string) bool {
	if len(path) == 0 {
		return obj != nil
	}
	switch path[0] {
	case "[]":
		l, _ := obj.([]any)
		return slices.ContainsFunc(l, func(v any) bool { return reaches(v, path[1:]) })
	case "{}":
		m, _ := obj.(map[string]any)
		for _, v := range m {
			if reaches(v, path[1:]) {
				return true
			}
		}
		return false
	}
	m, _ := obj.(map[string]any)
	return reaches(m[path[0]], path[1:])
}

// admit is what the API server does with a new object: unknown fields are
// found, defaults are set, then the schema and the CEL rules are checked.
// It returns the messages of what it refuses.
func (c servedCRD) admit(t *testing.T, spec string) (obj map[string]any, refused []string) {
	t.Helper()
	var s map[string]any
	if err := yaml.UnmarshalStrict([]byte(spec), &s); err != nil {
		t.Fatalf("%s: %v\n%s", c.kind, err, spec)
	}
	obj = map[string]any{"apiVersion": c.group + "/" + c.version, "kind": c.kind, "metadata": map[string]any{"name": "x", "namespace": "default"}, "spec": s}
	// Numbers as the server decodes them: int64 where they are whole.
	integers(obj)
	st, err := structural.NewStructural(c.internal)
	if err != nil {
		t.Fatal(err)
	}
	if unknown := pruning.PruneWithOptions(obj, st, true, structural.UnknownFieldPathOptions{TrackUnknownFieldPaths: true}); len(unknown) != 0 {
		t.Fatalf("%s %s: the schema has no field %v", c.kind, c.version, unknown)
	}
	defaulting.Default(obj, st)
	sv, _, err := validation.NewSchemaValidator(c.internal)
	if err != nil {
		t.Fatal(err)
	}
	errs := validation.ValidateCustomResource(nil, obj, sv)
	cel := celschema.NewValidator(st, true, celconfig.PerCallLimit)
	if cel != nil {
		celErrs, _ := cel.Validate(context.Background(), nil, st, obj, nil, celconfig.RuntimeCELCostBudget)
		errs = append(errs, celErrs...)
	}
	for _, e := range errs {
		refused = append(refused, e.Detail)
	}
	return obj, refused
}

func integers(v any) any {
	switch n := v.(type) {
	case map[string]any:
		for k, e := range n {
			n[k] = integers(e)
		}
	case []any:
		for i, e := range n {
			n[i] = integers(e)
		}
	case float64:
		if n == float64(int64(n)) {
			return int64(n)
		}
	}
	return v
}

func TestCRDCELRules(t *testing.T) {
	cases := celCases()
	used := map[string]bool{}
	for _, c := range servedCRDs(t) {
		rules := celRules(t, c.kind, c.raw, nil)
		seen := map[string]bool{}
		for _, r := range rules {
			if seen[r.key] {
				t.Errorf("%s: two rules at %q: give each its own message, so each has its own case", c.file, r.key)
			}
			seen[r.key] = true
		}
		sort.Slice(rules, func(i, j int) bool { return rules[i].key < rules[j].key })
		for i, r := range rules {
			name := fmt.Sprintf("%s/%s/%d", c.version, r.key, i)
			cs, ok := cases[r.key]
			if !ok {
				t.Errorf("%s: %s: a CEL rule with no case (%s); add one to celCases", c.file, name, r.rule)
				continue
			}
			used[r.key] = true
			message := r.key[strings.Index(r.key, ": ")+2:]
			obj, refused := c.admit(t, cs.accept)
			if len(refused) != 0 || !reaches(obj, r.path) {
				t.Errorf("%s: the accepted object: refused %q, has a value at %q: %v", name, refused, r.path, reaches(obj, r.path))
			}
			if _, refused := c.admit(t, cs.reject); len(refused) != 1 || refused[0] != message {
				t.Errorf("%s: the refused object: got %q, want only %q", name, refused, message)
			}
		}
	}
	for key := range cases {
		if !used[key] {
			t.Errorf("case %q matches no rule of any CRD", key)
		}
	}
}

// playbook is a ResponsePlaybook spec with the given actions.
func playbook(actions string) string {
	return "{detections: [CG-MT-002], agents: ['*'], actions: " + actions + "}"
}

// scan is a ScanPolicy spec with the given fields.
func scan(fields string) string {
	return "{imageReferences: ['registry.example/models/*'], " + fields + "}"
}

// campaign is a RedTeamCampaign spec for a URL target with the given fields.
func campaign(fields string) string {
	return "{target: 'http://t.example/v1', " + fields + "}"
}

func celCases() map[string]celCase {
	const identity = "keylessIdentities: [{issuer: 'https://issuer.example', subject: s}]"
	digest := "sha256:" + strings.Repeat("ab", 32)
	return map[string]celCase{
		"AgentPolicy.spec.a2a.delegateTTL: delegateTTL must be from 1m to 720h": {
			"{agents: ['spiffe://example.org/ns/a/sa/agent'], a2a: {delegateTTL: 8h}}",
			"{agents: ['spiffe://example.org/ns/a/sa/agent'], a2a: {delegateTTL: 30s}}",
		},
		"RedTeamCampaign.spec.image: image must be pinned by digest: name@sha256:<64 lowercase hex>": {
			campaign("image: 'ghcr.io/ayege/cigua@" + digest + "'"),
			campaign("image: 'ghcr.io/ayege/cigua:latest'"),
		},
		"RedTeamCampaign.spec.refusalStatuses: refusalStatuses cannot list 401, 404, 405, 407, 408, 410 or 429: they mean the target is unusable or busy": {
			campaign("refusalStatuses: [422, 451]"), campaign("refusalStatuses: [422, 401]"),
		},
		"RedTeamCampaign.spec: api bedrock signs requests with AWS credentials: set awsCredentialsSecret": {
			campaign("api: bedrock, awsCredentialsSecret: aws, region: eu-west-1"), campaign("api: bedrock"),
		},
		"RedTeamCampaign.spec: api http needs the request body: set bodyTemplate": {
			campaign("api: http, bodyTemplate: '{}', responsePath: reply"), campaign("api: http"),
		},
		"RedTeamCampaign.spec: awsCredentialsSecret and region apply to api bedrock only, without targetPlugin": {
			campaign("api: bedrock, awsCredentialsSecret: aws"), campaign("awsCredentialsSecret: aws"),
		},
		"RedTeamCampaign.spec: baselineLibrary names the attack library of baseline: set baseline too": {
			campaign("baseline: 10, baselineLibrary: v1"), campaign("baselineLibrary: v1"),
		},
		"RedTeamCampaign.spec: bodyTemplate and responsePath apply to api http only, without targetPlugin": {
			campaign("api: http, bodyTemplate: '{}'"), campaign("responsePath: reply"),
		},
		"RedTeamCampaign.spec: pluginTLSSecret is the certificate of the plugins file's tls block: set judgePluginsConfigMap": {
			campaign("judgePluginsConfigMap: plugins, pluginTLSSecret: client"), campaign("pluginTLSSecret: client"),
		},
		"RedTeamCampaign.spec: set exactly one of target and targetPlugin": {
			campaign("model: m"), "{model: m}",
		},
		"RedTeamCampaign.spec: targetPlugin is an entry of the plugins file: set judgePluginsConfigMap": {
			"{targetPlugin: my-agent, judgePluginsConfigMap: plugins}", "{targetPlugin: my-agent}",
		},
		"ResponsePlaybook.spec.actions: set quarantine, ticket or both": {
			playbook("{ticket: {channel: soc}}"), playbook("{}"),
		},
		"ScanPolicy.spec.keylessIdentities.[]: set exactly one of subject (exact) or subjectRegExp": {
			scan("requireSignature: true, " + identity),
			scan("requireSignature: true, keylessIdentities: [{issuer: 'https://issuer.example', subject: s, subjectRegExp: s}]"),
		},
		// The API server's defaults do not include requireSignature, so
		// the refused object leaves it out as a user would.
		"ScanPolicy.spec: nothing to enforce: set requireSignature or requiredAttestations": {
			scan("requiredAttestations: ['https://cosign.sigstore.dev/attestation/vuln/v1'], " + identity),
			scan(identity),
		},
		"ScanPolicy.spec: set publicKeys or keylessIdentities": {
			scan("requireSignature: true, publicKeys: [k]"), scan("requireSignature: true"),
		},
		"SecurityProfile.spec.detections.[]: detector: auto counts one detector, so minDetectors must be 1": {
			"{detections: [{id: CG-PI-001, detector: auto, minDetectors: 1}]}",
			"{detections: [{id: CG-PI-001, detector: auto, minDetectors: 2}]}",
		},
		"SecurityProfile.spec.failureModes: failureModes keys are PROMPT, RESPONSE, TOOL_CALL and TOOL_RESULT, in upper case": {
			"{failureModes: {PROMPT: closed, RESPONSE: open, TOOL_CALL: closed, TOOL_RESULT: closed}}",
			"{failureModes: {prompt: closed}}",
		},
		"SecurityProfile.spec.failureModes: failureModes values are open or closed": {
			"{failureModes: {PROMPT: open}}", "{failureModes: {PROMPT: fail-closed}}",
		},
		"SecurityProfile.spec.session: minTurns must not exceed window": {
			"{session: {minTurns: 4, window: 4}}", "{session: {minTurns: 8, window: 4}}",
		},
	}
}
