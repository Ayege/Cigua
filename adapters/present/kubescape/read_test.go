package kubescape

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/core/ports/fakes"
)

var _ ports.FindingImporter = Importer{}

// B273: each control that failed on an object is one finding: the control
// id as the rule id and in the title, the severity from the report (or from
// the score factor in an older one), the object at the location Cigua's
// inventory gives it, and the paths and fixes Kubescape names. Passed,
// skipped and excepted controls are left out, and no value from the
// objects reaches a finding.
func TestImport(t *testing.T) {
	b, err := os.ReadFile("testdata/report.json")
	if err != nil {
		t.Fatal(err)
	}
	got, err := Importer{}.Import(context.Background(), bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	type row struct {
		rule, title, kind, name, loc string
		sev                          domain.Severity
		msg                          string
	}
	want := []row{
		{"C-0034", "C-0034 Automatic mapping of service account", "ServiceAccount", "chat", "team-a/serviceaccount/chat", domain.SeverityMedium,
			"Kubescape control C-0034 failed on /v1/team-a/ServiceAccount/chat; fix: automountServiceAccountToken=false"},
		{"C-0009", "C-0009 Resource limits", "Deployment", "chat", "team-a/deployment/chat", domain.SeverityHigh,
			"Kubescape control C-0009 failed on apps/v1/team-a/Deployment/chat; fix: spec.template.spec.containers[0].resources.limits.cpu=YOUR_VALUE"},
		{"C-0013", "C-0013 Non-root containers", "Deployment", "chat", "team-a/deployment/chat", domain.SeverityMedium,
			"Kubescape control C-0013 failed on apps/v1/team-a/Deployment/chat at spec.template.spec.containers[0].securityContext.runAsNonRoot; fix: spec.template.spec.containers[0].securityContext.runAsNonRoot=true"},
		{"C-0017", "C-0017 Immutable container filesystem", "Deployment", "chat", "team-a/deployment/chat", domain.SeverityLow,
			"Kubescape control C-0017 failed on apps/v1/team-a/Deployment/chat at spec.template.spec.containers[0].env[0].value; fix: spec.template.spec.containers[0].securityContext.readOnlyRootFilesystem=true"},
		{"C-0057", "C-0057 Privileged container", "Deployment", "vllm", "team-a/deployment/vllm", domain.SeverityHigh,
			"Kubescape control C-0057 failed on apps/v1/team-a/Deployment/vllm at spec.template.spec.containers[0].securityContext.privileged"},
		{"C-0013", "C-0013 Non-root containers", "Deployment", "shop", "web/deployment/shop", domain.SeverityMedium,
			"Kubescape control C-0013 failed on apps/v1/web/Deployment/shop; fix: spec.template.spec.securityContext.runAsNonRoot=true"},
		{"C-0035", "C-0035 Cluster-admin binding", "ClusterRoleBinding", "ml-admins", "clusterrolebinding/ml-admins", domain.SeverityMedium,
			"Kubescape control C-0035 failed on rbac.authorization.k8s.io/v1//ClusterRoleBinding/ml-admins at subjects[0]"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d findings, want %d: %+v", len(got), len(want), got)
	}
	for i, w := range want {
		g := got[i]
		f := g.Finding
		r := row{g.RuleID, f.Title, f.Resource.Kind, f.Resource.Name, f.Resource.Location, f.Severity, f.Message}
		if r != w {
			t.Errorf("finding %d:\n got %+v\nwant %+v", i, r, w)
		}
		if f.Category != domain.CategoryPosture || f.Remediation == "" || g.Tool != "" || len(g.Tags) != 0 {
			t.Errorf("finding %d: category %q, remediation %q, tool %q, tags %v", i, f.Category, f.Remediation, g.Tool, g.Tags)
		}
		if js, _ := json.Marshal(g); bytes.Contains(js, []byte("value-from-the-object")) {
			t.Errorf("finding %d carries a value from the object: %s", i, js)
		}
	}
}

func TestResource(t *testing.T) {
	for _, tc := range []struct {
		id   string
		want domain.Resource
	}{
		{"apps/v1/team-a/Deployment/chat", domain.Resource{Kind: "Deployment", Name: "chat", Location: "team-a/deployment/chat"}},
		{"/v1/team-a/Pod/chat-0", domain.Resource{Kind: "Pod", Name: "chat-0", Location: "team-a/pod/chat-0"}},
		{"v1/team-a/Pod/chat-0", domain.Resource{Kind: "Pod", Name: "chat-0", Location: "team-a/pod/chat-0"}},
		{"rbac.authorization.k8s.io/v1//ClusterRole/admin", domain.Resource{Kind: "ClusterRole", Name: "admin", Location: "clusterrole/admin"}},
		{"path=1234/api=apps/v1/team-a/Deployment/chat", domain.Resource{Kind: "Deployment", Name: "chat", Location: "team-a/deployment/chat"}},
		{"chat", domain.Resource{Location: "chat"}},
		{"apps/v1/team-a/Deployment/", domain.Resource{Location: "apps/v1/team-a/Deployment/"}},
		{"", domain.Resource{}},
	} {
		if got := resource(tc.id); got != tc.want {
			t.Errorf("%q: %+v, want %+v", tc.id, got, tc.want)
		}
	}
}

// T257: a document that is not a Kubescape report, is cut short, has data
// after it, or is larger than the limits is refused, not read in part.
func TestImportRefuses(t *testing.T) {
	defer func(b int64, n int) { maxReportBytes, maxFindings = b, n }(maxReportBytes, maxFindings)
	maxReportBytes, maxFindings = 4096, 2
	failed := `{"controlID":"C-1","status":{"status":"failed"}}`
	for _, tc := range []struct{ name, doc, want string }{
		{"sarif", `{"version":"2.1.0","runs":[]}`, "no summaryDetails"},
		{"array", `[]`, "kubescape:"},
		{"cut", `{"summaryDetails":{}`, "kubescape:"},
		{"trailing", `{"summaryDetails":{}} {}`, "kubescape:"},
		{"status as a string", `{"summaryDetails":{},"results":[{"resourceID":"a","controls":[{"controlID":"C-1","status":"failed"}]}]}`, "kubescape:"},
		{"too large", `{"summaryDetails":{},"x":"` + strings.Repeat("a", 4096) + `"}`, "larger than 4096 bytes"},
		{"too many", `{"summaryDetails":{},"results":[{"resourceID":"a","controls":[` + failed + `,` + failed + `,` + failed + `]}]}`, "more than 2 failed controls"},
	} {
		if _, err := (Importer{}).Import(context.Background(), strings.NewReader(tc.doc)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", tc.name, err, tc.want)
		}
	}
	got, err := Importer{}.Import(context.Background(), strings.NewReader(`{"summaryDetails":{"controls":{}}}`))
	if err != nil || len(got) != 0 {
		t.Errorf("a report without results: %v %+v", err, got)
	}
}

// Severities: the report's, else the score factor's, else unknown (the
// catalog's default applies in app.ImportFindings).
func TestSeverity(t *testing.T) {
	doc := `{"summaryDetails":{"controls":{"C-1":{"scoreFactor":9},"C-2":{"scoreFactor":7.5},"C-3":{"scoreFactor":4},"C-4":{"scoreFactor":1},"C-5":{"scoreFactor":0.5}}},
	"results":[{"resourceID":"a/b/c","controls":[
	{"controlID":"C-1","status":{"status":"failed"}},{"controlID":"C-2","status":{"status":"failed"},"severity":"Unknown"},
	{"controlID":"C-3","status":{"status":"failed"}},{"controlID":"C-4","status":{"status":"failed"}},
	{"controlID":"C-5","status":{"status":"failed"}},{"controlID":"C-6","status":{"status":"failed"}},
	{"controlID":"C-5","status":{"status":"failed"},"severity":"critical"}]}]}`
	got, err := Importer{}.Import(context.Background(), strings.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	want := []domain.Severity{domain.SeverityCritical, domain.SeverityHigh, domain.SeverityMedium, domain.SeverityLow,
		domain.SeverityUnknown, domain.SeverityUnknown, domain.SeverityCritical}
	for i, w := range want {
		if got[i].Finding.Severity != w {
			t.Errorf("%s: %v, want %v", got[i].RuleID, got[i].Finding.Severity, w)
		}
	}
}

// At most maxPaths paths and maxPaths fixes are named, each once.
func TestMessageBoundsPaths(t *testing.T) {
	var c control
	if err := json.Unmarshal([]byte(`{"controlID":"C-1","rules":[{"paths":[
	{"failedPath":"a"},{"failedPath":"a"},{"reviewPath":"b"},{"deletePath":"c"},{"failedPath":"d"},{"failedPath":"e"},{"failedPath":"f"},
	{"fixPath":{"path":"x","value":"1"}},{"fixPath":{"path":"x","value":"1"}},{"fixPath":{"path":"","value":"2"}}]}]}`), &c); err != nil {
		t.Fatal(err)
	}
	if got, want := c.message("r"), "Kubescape control C-1 failed on r at a, b, c, d, e; fix: x=1"; got != want {
		t.Errorf("%q, want %q", got, want)
	}
}

func FuzzImport(f *testing.F) {
	if b, err := os.ReadFile("testdata/report.json"); err == nil {
		f.Add(b)
	}
	f.Add([]byte(`{"summaryDetails":{},"results":[{"resourceID":"a/b/c/d/e","controls":[{"controlID":"C-1","status":{"status":"failed"}}]}]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		got, err := Importer{}.Import(context.Background(), bytes.NewReader(b))
		if err != nil {
			return
		}
		for _, x := range got {
			if x.Finding.Category != domain.CategoryPosture || x.Finding.Remediation != remediation {
				t.Fatalf("finding %+v", x)
			}
		}
	})
}

// B533: a failed control on an object with a long name (a Kubernetes name is
// at most 253 bytes, so the location is past a record's 256-byte field) is
// still joined to the inventoried asset, and the asset's texts are bounded.
func TestLongObjectNameStillJoinsItsAsset(t *testing.T) {
	b, err := os.ReadFile("testdata/report.json")
	if err != nil {
		t.Fatal(err)
	}
	name := strings.Repeat("v", 253)
	b = bytes.ReplaceAll(b, []byte("Deployment/vllm"), []byte("Deployment/"+name))
	uc := &app.ImportFindings{Importer: Importer{}, Catalog: testCatalog(t), Clock: fakes.Clock{T: time.Unix(0, 0)}, IDs: &fakes.IDGen{}}
	fs, err := uc.Import(context.Background(), bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	loc := app.ObjectLocation("team-a", "Deployment", name)
	asset := domain.Asset{ID: "agent-1", Kind: domain.AssetAgent, Name: name, Location: loc}
	kept, _ := app.FindingsOnAssets(fs, []domain.Asset{asset})
	if len(kept) != 1 || kept[0].Attributes[app.AttrAssetID] != "agent-1" || kept[0].Attributes["rule_id"] != "C-0057" {
		t.Fatalf("the C-0057 finding on the long-named object was left out: %d kept of %d", len(kept), len(fs))
	}
	for _, f := range fs {
		if len(f.Remediation) > domain.MaxTextBytes {
			t.Fatalf("remediation of %d bytes", len(f.Remediation))
		}
	}
}

func testCatalog(t *testing.T) *domain.Catalog {
	t.Helper()
	c, err := domain.NewCatalog([]domain.CatalogEntry{{ID: app.DetectionImported, Title: "Imported", Category: domain.CategoryPosture, DefaultSeverity: domain.SeverityMedium, OCSFClass: 2003}})
	if err != nil {
		t.Fatal(err)
	}
	return c
}
