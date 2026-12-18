package credentials

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

type domainAuditRecord = domain.AuditRecord

const (
	agentSVID  = "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJzcGlmZmU6Ly9hY21lL2FnZW50In0.c2ln"
	brokerSVID = "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJzcGlmZmU6Ly9hY21lL2Jyb2tlciJ9.c2ln"
	minted     = "minted-access-token-123"
)

var mreq = ports.MintRequest{Agent: "spiffe://acme/agent", Audience: "api.example", Tool: "t", Task: "k", TTL: 10 * time.Minute, SubjectToken: agentSVID}

var fixedNow = time.Unix(2_000_000_000, 0)

func clock() time.Time { return fixedNow }

// stub answers each request with handler, recording the form it got.
func stub(t *testing.T, h func(w http.ResponseWriter, r *http.Request, form url.Values)) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		form, _ := url.ParseQuery(string(b))
		h(w, r, form)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func okToken(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"access_token":"` + minted + `","token_type":"Bearer","expires_in":600}`))
}

// errorsNeverEcho: no error message may carry a secret the request sent.
func errorsNeverEcho(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("want an error")
	}
	for _, s := range []string{agentSVID, brokerSVID, minted, "client-secret"} {
		if strings.Contains(err.Error(), s) {
			t.Fatalf("error leaks a secret: %v", err)
		}
	}
}

func TestTokenExchange(t *testing.T) {
	var got url.Values
	var auth string
	srv := stub(t, func(w http.ResponseWriter, r *http.Request, form url.Values) {
		got, auth = form, r.Header.Get("Authorization")
		okToken(w)
	})
	te := &TokenExchange{Endpoint: srv.URL, ClientID: "broker", Secret: "client-secret", Resource: "https://api.example/", Scopes: []string{"read", "write"},
		Actor: StaticJWT(brokerSVID), Now: clock}
	c, err := te.Mint(context.Background(), mreq)
	if err != nil {
		t.Fatal(err)
	}
	if c.Header != "Authorization" || c.Value != "Bearer "+minted || !c.ExpiresAt.Equal(fixedNow.Add(600*time.Second)) || c.Audience != "api.example" {
		t.Fatalf("credential %+v", c)
	}
	want := map[string]string{"grant_type": grantTokenExchange, "subject_token": agentSVID, "subject_token_type": tokenTypeJWT,
		"requested_token_type": tokenTypeAccess, "audience": "api.example", "resource": "https://api.example/", "scope": "read write",
		"actor_token": brokerSVID, "actor_token_type": tokenTypeJWT}
	for k, v := range want {
		if got.Get(k) != v {
			t.Errorf("form %s = %q, want %q", k, got.Get(k), v)
		}
	}
	if !strings.HasPrefix(auth, "Basic ") {
		t.Errorf("client authentication missing: %q", auth)
	}
}

func TestTokenExchangeErrors(t *testing.T) {
	cases := map[string]func(w http.ResponseWriter, r *http.Request, f url.Values){
		"oauth error": func(w http.ResponseWriter, _ *http.Request, f url.Values) {
			w.WriteHeader(400)
			_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"bad ` + f.Get("subject_token") + `"}`))
		},
		"malformed": func(w http.ResponseWriter, _ *http.Request, _ url.Values) {
			_, _ = w.Write([]byte(`not json ` + agentSVID))
		},
		"no token": func(w http.ResponseWriter, _ *http.Request, _ url.Values) {
			_, _ = w.Write([]byte(`{"token_type":"Bearer"}`))
		},
		"server error": func(w http.ResponseWriter, _ *http.Request, _ url.Values) { w.WriteHeader(500) },
	}
	for name, h := range cases {
		t.Run(name, func(t *testing.T) {
			srv := stub(t, h)
			_, err := (&TokenExchange{Endpoint: srv.URL, Secret: "client-secret"}).Mint(context.Background(), mreq)
			errorsNeverEcho(t, err)
		})
	}
	r := mreq
	r.SubjectToken = ""
	if _, err := (&TokenExchange{Endpoint: "http://127.0.0.1:1"}).Mint(context.Background(), r); err == nil {
		t.Fatal("no subject token must fail")
	}
	_, err := (&TokenExchange{Endpoint: "http://127.0.0.1:1/?token=" + agentSVID}).Mint(context.Background(), mreq)
	errorsNeverEcho(t, err)
}

const awsOK = `<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult><Credentials>
<AccessKeyId>ASIAEXAMPLE</AccessKeyId><SecretAccessKey>s3cr3t</SecretAccessKey><SessionToken>sess</SessionToken>
<Expiration>2033-05-18T03:48:20Z</Expiration></Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>`

func TestAWSWebIdentity(t *testing.T) {
	var got url.Values
	srv := stub(t, func(w http.ResponseWriter, _ *http.Request, f url.Values) { got = f; _, _ = w.Write([]byte(awsOK)) })
	a := &AWSWebIdentity{Endpoint: srv.URL, RoleARN: "arn:aws:iam::1:role/agent", Region: "eu-west-1", JWT: StaticJWT(brokerSVID)}
	c, err := a.Mint(context.Background(), mreq)
	if err != nil {
		t.Fatal(err)
	}
	if c.Fields["access_key_id"] != "ASIAEXAMPLE" || c.Fields["secret_access_key"] != "s3cr3t" || c.Fields["session_token"] != "sess" || c.Fields["region"] != "eu-west-1" || c.Header != "" {
		t.Fatalf("credential %+v", c)
	}
	if got.Get("Action") != "AssumeRoleWithWebIdentity" || got.Get("WebIdentityToken") != brokerSVID || got.Get("DurationSeconds") != "900" ||
		!strings.HasPrefix(got.Get("RoleSessionName"), "cigua-") || strings.Contains(got.Get("RoleSessionName"), "spiffe") {
		t.Fatalf("form %v", got)
	}
	for name, h := range map[string]func(w http.ResponseWriter, r *http.Request, f url.Values){
		"sts error": func(w http.ResponseWriter, _ *http.Request, _ url.Values) {
			w.WriteHeader(403)
			_, _ = w.Write([]byte(`<ErrorResponse><Error><Code>AccessDenied</Code><Message>` + brokerSVID + `</Message></Error></ErrorResponse>`))
		},
		"malformed": func(w http.ResponseWriter, _ *http.Request, _ url.Values) { _, _ = w.Write([]byte(`<x/>`)) },
	} {
		t.Run(name, func(t *testing.T) {
			srv := stub(t, h)
			_, err := (&AWSWebIdentity{Endpoint: srv.URL, RoleARN: "r", JWT: StaticJWT(brokerSVID)}).Mint(context.Background(), mreq)
			errorsNeverEcho(t, err)
		})
	}
}

func TestGCPWorkloadIdentity(t *testing.T) {
	var sts url.Values
	var impAuth, impBody string
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/token", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		sts, _ = url.ParseQuery(string(b))
		_, _ = w.Write([]byte(`{"access_token":"federated","expires_in":3600}`))
	})
	mux.HandleFunc("/v1/projects/-/serviceAccounts/", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		impAuth, impBody = r.Header.Get("Authorization"), string(b)
		_, _ = w.Write([]byte(`{"accessToken":"` + minted + `","expireTime":"2033-05-18T03:48:20Z"}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	g := &GCPWorkloadIdentity{STSEndpoint: srv.URL + "/v1/token", IAMEndpoint: srv.URL, Audience: "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/spire",
		ServiceAccount: "agent@p.iam.gserviceaccount.com", JWT: StaticJWT(brokerSVID), Now: clock}
	c, err := g.Mint(context.Background(), mreq)
	if err != nil {
		t.Fatal(err)
	}
	if c.Value != "Bearer "+minted || c.ExpiresAt.Year() != 2033 {
		t.Fatalf("credential %+v", c)
	}
	if sts.Get("subject_token") != brokerSVID || sts.Get("grant_type") != grantTokenExchange || impAuth != "Bearer federated" || !strings.Contains(impBody, `"lifetime":"10m0s"`) {
		t.Fatalf("sts %v imp %q %q", sts, impAuth, impBody)
	}
	// Without impersonation the federated token is used directly.
	g.ServiceAccount = ""
	if c, err := g.Mint(context.Background(), mreq); err != nil || c.Value != "Bearer federated" {
		t.Fatalf("federated only: %+v %v", c, err)
	}
	g.STSEndpoint = srv.URL + "/missing"
	_, err = g.Mint(context.Background(), mreq)
	errorsNeverEcho(t, err)
}

func TestAzureFederated(t *testing.T) {
	var got url.Values
	var path string
	srv := stub(t, func(w http.ResponseWriter, r *http.Request, f url.Values) { got, path = f, r.URL.Path; okToken(w) })
	a := &AzureFederated{Authority: srv.URL, TenantID: "tenant-1", ClientID: "app-1", Scope: "https://management.azure.com/.default", JWT: StaticJWT(brokerSVID), Now: clock}
	c, err := a.Mint(context.Background(), mreq)
	if err != nil || c.Value != "Bearer "+minted {
		t.Fatalf("%+v %v", c, err)
	}
	if path != "/tenant-1/oauth2/v2.0/token" || got.Get("client_assertion") != brokerSVID || got.Get("grant_type") != "client_credentials" ||
		got.Get("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" {
		t.Fatalf("request %s %v", path, got)
	}
	srv2 := stub(t, func(w http.ResponseWriter, _ *http.Request, _ url.Values) {
		w.WriteHeader(401)
		_, _ = w.Write([]byte(`{"error":"invalid_client"}`))
	})
	_, err = (&AzureFederated{Authority: srv2.URL, TenantID: "t", ClientID: "c", Scope: "s", JWT: StaticJWT(brokerSVID)}).Mint(context.Background(), mreq)
	errorsNeverEcho(t, err)
	if !strings.Contains(err.Error(), "invalid_client") {
		t.Fatalf("the OAuth error code helps operators: %v", err)
	}
}

func TestKubernetesSecret(t *testing.T) {
	kube := fake.NewClientset(&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "cigua", Name: "github"}, Data: map[string][]byte{"token": []byte("ghs_abc")}})
	k := &KubernetesSecret{Client: kube, Namespace: "cigua", Name: "github", Key: "token"}
	c, err := k.Mint(context.Background(), mreq)
	if err != nil || c.Header != "Authorization" || c.Value != "Bearer ghs_abc" || !c.ExpiresAt.IsZero() {
		t.Fatalf("%+v %v", c, err)
	}
	k2 := &KubernetesSecret{Client: kube, Namespace: "cigua", Name: "github", Key: "token", Header: "X-Api-Key"}
	if c, _ := k2.Mint(context.Background(), mreq); c.Header != "X-Api-Key" || c.Value != "ghs_abc" {
		t.Fatalf("custom header: %+v", c)
	}
	for _, bad := range []*KubernetesSecret{{Client: kube, Namespace: "cigua", Name: "missing", Key: "token"}, {Client: kube, Namespace: "cigua", Name: "github", Key: "nope"}, {}} {
		if _, err := bad.Mint(context.Background(), mreq); err == nil || strings.Contains(err.Error(), "ghs_abc") {
			t.Fatalf("want an error without the secret, got %v", err)
		}
	}
}

func TestFileJWTSource(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "default.jwt"), []byte(brokerSVID+"\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "sts.amazonaws.com.jwt"), []byte(agentSVID), 0o600)
	f := FileJWTSource{Path: filepath.Join(dir, "default.jwt"), Dir: dir}
	if tok, _ := f.FetchJWT(context.Background(), "sts.amazonaws.com"); tok != agentSVID {
		t.Fatal("per-audience file must win")
	}
	if tok, _ := f.FetchJWT(context.Background(), "other"); tok != brokerSVID {
		t.Fatal("fallback to the single file")
	}
	if _, err := f.FetchJWT(context.Background(), "../etc/passwd"); err != nil {
		t.Fatalf("path-like audiences fall back to Path: %v", err)
	}
	_ = os.WriteFile(filepath.Join(dir, "bad"), []byte("not a jwt"), 0o600)
	if _, err := (FileJWTSource{Path: filepath.Join(dir, "bad")}).FetchJWT(context.Background(), ""); err == nil {
		t.Fatal("non-JWT content must fail")
	}
	if _, err := (FileJWTSource{}).FetchJWT(context.Background(), ""); err == nil {
		t.Fatal("unconfigured must fail")
	}
}

func TestConfigBuildAndGrants(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(dir, "client")
	_ = os.WriteFile(secret, []byte("client-secret\n"), 0o600)
	cfg := filepath.Join(dir, "broker.yaml")
	_ = os.WriteFile(cfg, []byte(`maxTTL: 10m
ratePerMinute: 30
jwtSVID: {path: /var/run/spiffe/jwt}
grants:
  - agents: ["spiffe://acme/ns/support/*"]
    audiences: [api.github.com]
    tools: ["lookup_*"]
sources:
  - audience: api.github.com
    type: kubernetesSecret
    kubernetesSecret: {namespace: cigua, name: github, key: token}
  - audience: keycloak
    type: tokenExchange
    tokenExchange: {endpoint: "https://kc/token", clientID: broker, clientSecretFile: `+secret+`, actorToken: true}
  - audience: s3
    type: awsWebIdentity
    aws: {roleARN: "arn:aws:iam::1:role/r"}
  - audience: gcs
    type: gcpWorkloadIdentity
    gcp: {audience: "//iam.googleapis.com/x"}
  - audience: arm
    type: azureFederated
    azure: {tenantID: t, clientID: c, scope: s}
`), 0o600)
	c, err := LoadConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if time.Duration(c.MaxTTL) != 10*time.Minute || c.RatePerMinute != 30 {
		t.Fatalf("config %+v", c)
	}
	srcs, err := c.Build(Deps{Kube: fake.NewClientset()})
	if err != nil || len(srcs) != 5 {
		t.Fatalf("build: %v %d", err, len(srcs))
	}
	if te := srcs["keycloak"].(*TokenExchange); te.Secret != "client-secret" || te.Actor == nil {
		t.Fatalf("token exchange settings: %+v", te)
	}
	g := c.GrantCheck()
	ok := ports.MintRequest{Agent: "spiffe://acme/ns/support/bot", Audience: "api.github.com", Tool: "lookup_issue"}
	if err := g(context.Background(), ok); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []ports.MintRequest{
		{Agent: "spiffe://acme/ns/other/bot", Audience: "api.github.com", Tool: "lookup_issue"},
		{Agent: ok.Agent, Audience: "s3", Tool: "lookup_issue"},
		{Agent: ok.Agent, Audience: "api.github.com", Tool: "delete_repo"},
	} {
		if g(context.Background(), bad) == nil {
			t.Fatalf("grant must not cover %+v", bad)
		}
	}
	if (Config{}).GrantCheck()(context.Background(), ok) == nil {
		t.Fatal("no grants: deny")
	}
	for name, y := range map[string]string{
		"duplicate audience": "sources: [{audience: a, type: tokenExchange}, {audience: a, type: tokenExchange}]",
		"unknown field":      "sources: []\nsecret: inline",
		"missing type":       "sources: [{audience: a}]",
	} {
		_ = os.WriteFile(cfg, []byte(y), 0o600)
		if _, err := LoadConfig(cfg); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
	if _, err := (Config{Sources: []Source{{Audience: "a", Type: "tokenExchange"}}}).Build(Deps{}); err == nil {
		t.Fatal("type without settings must fail")
	}
	if _, err := (Config{Sources: []Source{{Audience: "a", Type: "kubernetesSecret", KubernetesSecret: &SecretSource{Name: "x"}}}}).Build(Deps{}); err == nil {
		t.Fatal("kubernetesSecret without a client must fail")
	}
}

func TestFileAuditor(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	a, err := NewFileAuditor(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = a.Close() }()
	if err := a.Record(context.Background(), auditRec("credential.mint")); err != nil {
		t.Fatal(err)
	}
	_ = a.Record(context.Background(), auditRec("credential.deny"))
	b, _ := os.ReadFile(path)
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	var first map[string]any
	if len(lines) != 2 || json.Unmarshal([]byte(lines[0]), &first) != nil || first["action"] != "credential.mint" {
		t.Fatalf("audit file: %s", b)
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
		t.Fatalf("audit file mode %v", st.Mode())
	}
}

func TestClientCallsBroker(t *testing.T) {
	var got MintRequestJSON
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
		switch got.Agent {
		case "spiffe://acme/denied":
			w.WriteHeader(403)
			_ = json.NewEncoder(w).Encode(MintResponseJSON{Error: "no grant"})
		case "spiffe://acme/wrong-aud":
			_ = json.NewEncoder(w).Encode(MintResponseJSON{Audience: "evil", Value: "x"})
		case "spiffe://acme/broken":
			_, _ = w.Write([]byte("{"))
		default:
			_ = json.NewEncoder(w).Encode(MintResponseJSON{ID: "c1", Audience: got.Audience, Header: "Authorization", Value: "Bearer " + minted, ExpiresAt: fixedNow})
		}
	}))
	defer srv.Close()
	cl := &Client{Endpoint: srv.URL}
	c, err := cl.Mint(context.Background(), mreq)
	if err != nil || c.Value != "Bearer "+minted || got.TTLSeconds != 600 || got.SubjectToken != agentSVID {
		t.Fatalf("%+v %v %+v", c, err, got)
	}
	for agent, want := range map[string]string{"spiffe://acme/denied": "denied", "spiffe://acme/wrong-aud": "another audience", "spiffe://acme/broken": "malformed"} {
		r := mreq
		r.Agent = agent
		if _, err := cl.Mint(context.Background(), r); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", agent, err)
		}
	}
}

func auditRec(action string) domainAuditRecord {
	return domainAuditRecord{Time: fixedNow, Actor: "cigua-broker", Action: action, Subject: "spiffe://acme/agent", Detail: map[string]string{"audience": "a"}}
}

// B524: a secret or token read from a file loses only the ASCII white space
// around it (keyfile.Trim). strings.TrimSpace also strips U+00A0 or U+3000,
// which would shorten a client secret that ends in such a character and make
// the token exchange fail.
func TestFileSecretsLoseOnlyASCIISpace(t *testing.T) {
	for name, tc := range map[string]struct{ in, want string }{
		"newline":                        {"s3cret\n", "s3cret"},
		"ASCII space around":             {" \t s3cret \r\n", "s3cret"},
		"no-break space at end":          {"s3cret\u00a0", "s3cret\u00a0"},
		"no-break space, then a newline": {"s3cret\u00a0\n", "s3cret\u00a0"},
		"no-break space at start":        {"\u00a0s3cret\n", "\u00a0s3cret"},
		"ideographic space at end":       {"s3cret\u3000\n", "s3cret\u3000"},
		"next line (U+0085) at end":      {"s3cret\u0085", "s3cret\u0085"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			secret := filepath.Join(dir, "client")
			if err := os.WriteFile(secret, []byte(tc.in), 0o600); err != nil {
				t.Fatal(err)
			}
			c := Config{Sources: []Source{{Audience: "kc", Type: "tokenExchange",
				TokenExchange: &TokenExchangeSrc{Endpoint: "https://kc/token", ClientID: "b", ClientSecretFile: secret}}}}
			srcs, err := c.Build(Deps{})
			if err != nil {
				t.Fatal(err)
			}
			if got := srcs["kc"].(*TokenExchange).Secret; got != tc.want {
				t.Errorf("client secret %q, want %q", got, tc.want)
			}
			jwt := filepath.Join(dir, "svid.jwt")
			if err := os.WriteFile(jwt, []byte(strings.Replace(tc.in, "s3cret", "h.p.s3cret", 1)), 0o600); err != nil {
				t.Fatal(err)
			}
			want := strings.Replace(tc.want, "s3cret", "h.p.s3cret", 1)
			tok, err := FileJWTSource{Path: jwt}.FetchJWT(context.Background(), "")
			if err != nil || tok != want {
				t.Errorf("token %q, %v, want %q", tok, err, want)
			}
		})
	}
}
