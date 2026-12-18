package httpapi

import (
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"

	"github.com/ayege/cigua/adapters/inbound/guard"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/ports/fakes"
)

// specPath is the OpenAPI description the clients are generated from.
const specPath = "../../../api/openapi.yaml"

// fullAPI has every optional feature present, so every route is registered.
// The features are empty: a handler that gets past authentication may fail,
// which the tests below do not look at.
func fullAPI() *API {
	return &API{
		Engine: &guard.Engine{Quarantine: &app.Quarantines{}, Approvals: &app.ApproveToolCalls{},
			ToolCalls: &app.DecideToolCall{Plans: &app.PlanRegistry{Store: &fakes.Plans{}}, Grants: &app.GrantLedger{}}},
		Status: func() DeploymentStatus { return DeploymentStatus{} },
		Query:  &QueryAPI{Alerts: &app.Alerts{}, Suppressions: &app.Suppressions{}, Feedback: &app.Feedback{}},
	}
}

type specOp struct {
	method, path string
	id           string
	pathParams   []string
	// roles are the bearer-key kinds the operation admits; public is true
	// when it needs no key at all (security: []).
	roles  map[string]bool
	public bool
}

func (o specOp) pattern() string { return o.method + " " + o.path }

func readSpec(t *testing.T) []specOp {
	t.Helper()
	raw, err := os.ReadFile(specPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Security []map[string][]string `json:"security"`
		Paths    map[string]map[string]struct {
			OperationID string                 `json:"operationId"`
			Security    *[]map[string][]string `json:"security"`
			Parameters  []struct {
				Name string `json:"name"`
				In   string `json:"in"`
			} `json:"parameters"`
		} `json:"paths"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("%s: %v", specPath, err)
	}
	var ops []specOp
	for path, item := range doc.Paths {
		for method, op := range item {
			o := specOp{method: strings.ToUpper(method), path: path, id: op.OperationID, roles: map[string]bool{}}
			for _, p := range op.Parameters {
				if p.In == "path" {
					o.pathParams = append(o.pathParams, p.Name)
				}
			}
			sec := doc.Security
			if op.Security != nil {
				sec = *op.Security
				o.public = len(sec) == 0
			}
			for _, alt := range sec {
				for _, role := range alt["bearerAuth"] {
					o.roles[role] = true
				}
			}
			ops = append(ops, o)
		}
	}
	sort.Slice(ops, func(i, j int) bool { return ops[i].pattern() < ops[j].pattern() })
	return ops
}

// The spec lists every route the mux registers, and no other.
func TestOpenAPIMatchesRoutes(t *testing.T) {
	registered := map[string]bool{}
	for _, r := range fullAPI().routes() {
		if registered[r.pattern] {
			t.Errorf("route %q is registered twice", r.pattern)
		}
		registered[r.pattern] = true
	}
	// A process without an engine or a store serves a subset of the same table.
	for _, a := range []*API{{}, {Engine: &guard.Engine{}}, {Query: &QueryAPI{}}, {Engine: &guard.Engine{}, Status: fullAPI().Status}} {
		for _, r := range a.routes() {
			if !registered[r.pattern] {
				t.Errorf("route %q is not registered by the full API", r.pattern)
			}
		}
	}

	ids, inSpec := map[string]string{}, map[string]bool{}
	braces := regexp.MustCompile(`\{([^}]+)\}`)
	for _, op := range readSpec(t) {
		inSpec[op.pattern()] = true
		if !registered[op.pattern()] {
			t.Errorf("%s lists %q, which the API does not register", specPath, op.pattern())
		}
		if op.id == "" {
			t.Errorf("%q has no operationId", op.pattern())
		} else if other, dup := ids[op.id]; dup {
			t.Errorf("operationId %q is used by %q and %q", op.id, other, op.pattern())
		}
		ids[op.id] = op.pattern()
		var want []string
		for _, m := range braces.FindAllStringSubmatch(op.path, -1) {
			want = append(want, m[1])
		}
		got := append([]string(nil), op.pathParams...)
		sort.Strings(want)
		sort.Strings(got)
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("%q declares path parameters %v, its path has %v", op.pattern(), got, want)
		}
	}
	for p := range registered {
		if !inSpec[p] {
			t.Errorf("route %q is registered but missing from %s", p, specPath)
		}
	}
}

// The key kinds an operation names in the spec are the ones the route
// admits: any other kind is answered 403, and no key 401.
func TestOpenAPIMatchesKeyKinds(t *testing.T) {
	a := fullAPI()
	a.Principals = ParsePrincipals("bot=apptok", "alice=atok", "soc=qtok")
	h := a.Handler()
	status := func(op specOp, token string) (code int) {
		path := strings.ReplaceAll(op.path, "{decision}", "approve")
		path = regexp.MustCompile(`\{[^}]+\}`).ReplaceAllString(path, "x")
		req := httptest.NewRequest(op.method, path, strings.NewReader(""))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		defer func() {
			// The features are empty, so an admitted request may panic in
			// its handler: it got past authentication, which is the question.
			if recover() != nil {
				code = http.StatusInternalServerError
			}
		}()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	for _, op := range readSpec(t) {
		if op.public {
			if code := status(op, ""); code != http.StatusOK {
				t.Errorf("%q is public in the spec, without a key it answers %d", op.pattern(), code)
			}
			continue
		}
		if code := status(op, ""); code != http.StatusUnauthorized {
			t.Errorf("%q without a key = %d, want 401", op.pattern(), code)
		}
		for role, token := range map[string]string{"application": "apptok", "approver": "atok", "query": "qtok"} {
			refused := status(op, token) == http.StatusForbidden
			if refused == op.roles[role] {
				t.Errorf("%q: the spec admits %s keys = %v, the route refused one = %v", op.pattern(), role, op.roles[role], refused)
			}
		}
	}
}
