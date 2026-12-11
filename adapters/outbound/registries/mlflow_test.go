package registries

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// mlflowFake is shaped after the MLflow REST API 2.0 replies:
// registered-models/alias, model-versions/get,
// model-versions/get-download-uri and the mlflow-artifacts proxy (list with
// ?path=, download under /artifacts/).
type mlflowFake struct {
	status  string
	uri     string
	alias   string            // registered-models/alias reply for alias "champion" ("" = the version 3 reply)
	lists   map[string]string // listed path -> JSON
	files   map[string]string // artifact path -> body
	mu      sync.Mutex
	sawAuth []string
}

func (f *mlflowFake) server(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.sawAuth = append(f.sawAuth, r.Header.Get(hdrAuth))
		f.mu.Unlock()
		q := r.URL.Query()
		w.Header().Set("Content-Type", mimeJSON)
		switch {
		case r.URL.Path == "/api/2.0/mlflow/registered-models/alias":
			if q.Get("name") != "fraud model" || q.Get("alias") != "champion" {
				http.Error(w, `{"error_code":"RESOURCE_DOES_NOT_EXIST"}`, http.StatusNotFound)
				return
			}
			reply := f.alias
			if reply == "" {
				reply = `{"model_version":{"name":"fraud model","version":"3","aliases":["champion"],"status":"READY"}}`
			}
			_, _ = w.Write([]byte(reply))
		case r.URL.Path == "/api/2.0/mlflow/model-versions/get":
			if q.Get("name") != "fraud model" || q.Get("version") != "3" {
				http.Error(w, `{"error_code":"RESOURCE_DOES_NOT_EXIST"}`, http.StatusNotFound)
				return
			}
			_, _ = w.Write([]byte(`{"model_version":{"name":"fraud model","version":"3","current_stage":"None","source":"` + f.uri + `","run_id":"abc","status":"` + f.status + `"}}`))
		case r.URL.Path == "/api/2.0/mlflow/model-versions/get-download-uri":
			_, _ = w.Write([]byte(`{"artifact_uri":"` + f.uri + `"}`))
		case r.URL.Path == mlflowArtifacts:
			body, ok := f.lists[q.Get("path")]
			if !ok {
				body = `{"files":[]}`
			}
			_, _ = w.Write([]byte(body))
		case strings.HasPrefix(r.URL.Path, mlflowArtifacts+"/"):
			body, ok := f.files[strings.TrimPrefix(r.URL.Path, mlflowArtifacts+"/")]
			if !ok {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write([]byte(body))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

const mlRoot = "1/abc123/artifacts/model"

func TestMLflowFetch(t *testing.T) {
	fake := &mlflowFake{
		status: "READY", uri: "mlflow-artifacts:/" + mlRoot,
		lists: map[string]string{
			mlRoot:           `{"files":[{"path":"MLmodel","is_dir":false,"file_size":7},{"path":"data","is_dir":true},{"path":"model.pkl","is_dir":false,"file_size":"6"}]}`,
			mlRoot + "/data": `{"files":[{"path":"weights.bin","is_dir":false,"file_size":3}]}`,
		},
		files: map[string]string{mlRoot + "/MLmodel": "flavors", mlRoot + "/model.pkl": "pickle", mlRoot + "/data/weights.bin": "www"},
	}
	srv := fake.server(t)
	var log logBuf
	o := testOpts(t)
	o.Log = log.logf
	m := &MLflow{BaseURL: srv.URL + "/", TokenEnv: "TOK", Getenv: env("TOK", secretToken), Options: o}
	// An alias is resolved to its version, and the version is what the
	// artifact is pinned to.
	for _, ref := range []string{"mlflow://fraud%20model/3", "models:/fraud%20model/3", "models:/fraud%20model@champion", "mlflow://fraud%20model@champion"} {
		art, err := m.Fetch(context.Background(), ref)
		if err != nil {
			t.Fatal(ref, err)
		}
		got := readTree(t, art.Path)
		if len(got) != 3 || got["MLmodel"] != "flavors" || got["data/weights.bin"] != "www" || got["model.pkl"] != "pickle" {
			t.Errorf("tree = %v", got)
		}
		if art.Ref != "mlflow://fraud%20model/3" || !strings.HasPrefix(art.Digest, digestPrefix) {
			t.Errorf("artifact = %+v", art)
		}
	}
	for _, a := range fake.sawAuth {
		if a != bearer+secretToken {
			t.Fatalf("request without the bearer token: %q", a)
		}
	}
	if !strings.Contains(log.String(), "champion") || !strings.Contains(log.String(), "3") {
		t.Errorf("the alias and its version are not logged: %s", log.String())
	}
	// Basic auth when no token is set.
	fake.sawAuth = nil
	m = &MLflow{BaseURL: srv.URL, TokenEnv: "TOK", UserEnv: "U", PasswordEnv: "P", Getenv: env("U", "alice", "P", "pw"), Options: o}
	if _, err := m.Fetch(context.Background(), "mlflow://fraud%20model/3"); err != nil {
		t.Fatal(err)
	}
	if fake.sawAuth[0] != basicAuth("alice", "pw") {
		t.Errorf("Authorization = %q", fake.sawAuth[0])
	}
}

func TestMLflowHostileReplies(t *testing.T) {
	big := strings.Repeat("B", 3000)
	list := func(entries string) map[string]string {
		return map[string]string{mlRoot: `{"files":[` + entries + `]}`}
	}
	cases := []struct {
		name   string
		status string
		uri    string
		lists  map[string]string
		files  map[string]string
		want   error
	}{
		{name: "traversal name", lists: list(`{"path":"../../../etc/passwd","is_dir":false}`), want: ErrUnsafePath},
		{name: "absolute name", lists: list(`{"path":"/tmp/x","is_dir":false}`), want: ErrUnsafePath},
		{name: "backslash name", lists: list(`{"path":"a\\b","is_dir":false}`), want: ErrUnsafePath},
		{name: "traversal directory", lists: list(`{"path":"..","is_dir":true}`), want: ErrUnsafePath},
		{name: "oversized file", lists: list(`{"path":"m","is_dir":false}`), files: map[string]string{mlRoot + "/m": big}, want: ErrLimit},
		{name: "announced oversize", lists: list(`{"path":"m","is_dir":false,"file_size":99999}`), want: ErrLimit},
		{name: "size mismatch", lists: list(`{"path":"m","is_dir":false,"file_size":2}`), files: map[string]string{mlRoot + "/m": "abc"}, want: ErrDigestMismatch},
		{name: "directory that lists itself", lists: map[string]string{
			mlRoot: `{"files":[{"path":"d","is_dir":true}]}`, mlRoot + "/d": `{"files":[{"path":"d","is_dir":true},{"path":"e","is_dir":true},{"path":"f","is_dir":true}]}`,
			mlRoot + "/d/d": `{"files":[{"path":"d","is_dir":true},{"path":"e","is_dir":true},{"path":"f","is_dir":true}]}`,
			mlRoot + "/d/e": `{"files":[{"path":"d","is_dir":true},{"path":"e","is_dir":true},{"path":"f","is_dir":true}]}`}, want: ErrLimit},
		{name: "empty model", lists: list(``), want: ErrBadResponse},
		{name: "missing file", lists: list(`{"path":"m","is_dir":false}`), want: ErrNotFound},
		{name: "not ready", status: "PENDING_REGISTRATION", want: ErrBadResponse},
		{name: "s3 store nobody owns", uri: "s3://bucket/model", want: ErrUnownedScheme},
		{name: "local file store", uri: "file:///etc", want: ErrUnownedScheme},
		{name: "another artifact server", uri: "mlflow-artifacts://169.254.169.254/1/x", want: ErrBlockedAddress},
		{name: "traversal root", uri: "mlflow-artifacts:/../../secrets", want: ErrUnsafePath},
		{name: "bad json list", lists: map[string]string{mlRoot: `{"files":[{"path":5}]}`}, want: ErrBadResponse},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &mlflowFake{status: "READY", uri: "mlflow-artifacts:/" + mlRoot, lists: tc.lists, files: tc.files}
			if tc.status != "" {
				fake.status = tc.status
			}
			if tc.uri != "" {
				fake.uri = tc.uri
			}
			o := testOpts(t)
			m := &MLflow{BaseURL: fake.server(t).URL, TokenEnv: "TOK", Getenv: env("TOK", secretToken), Options: o}
			_, err := m.Fetch(context.Background(), "mlflow://fraud%20model/3")
			wantErr(t, err, tc.want)
			assertNoSecret(t, err)
			assertClean(t, o)
		})
	}
}

func TestMLflowHostileAliasReplies(t *testing.T) {
	for name, tc := range map[string]struct {
		alias, reply string
		want         error
	}{
		"version not a number":    {alias: "champion", reply: `{"model_version":{"version":"../3"}}`, want: ErrBadResponse},
		"version with a slash":    {alias: "champion", reply: `{"model_version":{"version":"3/4"}}`, want: ErrBadResponse},
		"version empty":           {alias: "champion", reply: `{"model_version":{"version":""}}`, want: ErrBadResponse},
		"version too long":        {alias: "champion", reply: `{"model_version":{"version":"99999999999999999999"}}`, want: ErrBadResponse},
		"no model_version":        {alias: "champion", reply: `{}`, want: ErrBadResponse},
		"not json":                {alias: "champion", reply: `<html>`, want: ErrBadResponse},
		"alias that is not there": {alias: "other", want: ErrNotFound},
	} {
		t.Run(name, func(t *testing.T) {
			fake := &mlflowFake{status: "READY", uri: "mlflow-artifacts:/" + mlRoot, alias: tc.reply}
			o := testOpts(t)
			m := &MLflow{BaseURL: fake.server(t).URL, TokenEnv: "TOK", Getenv: env("TOK", secretToken), Options: o}
			_, err := m.Fetch(context.Background(), "models:/fraud%20model@"+tc.alias)
			wantErr(t, err, tc.want)
			assertNoSecret(t, err)
			assertClean(t, o)
		})
	}
}

func TestMLflowStatusAndConfig(t *testing.T) {
	for _, sc := range statusCases {
		o := testOpts(t)
		m := &MLflow{BaseURL: statusServer(t, sc.code).URL, TokenEnv: "TOK", Getenv: env("TOK", secretToken), Options: o}
		_, err := m.Fetch(context.Background(), "mlflow://m/1")
		wantErr(t, err, sc.want)
		assertNoSecret(t, err)
		assertClean(t, o)
	}
	_, err := (&MLflow{Options: testOpts(t)}).Fetch(context.Background(), "mlflow://m/1")
	wantErr(t, err, ErrNotConfigured)
	_, err = (&MLflow{BaseURL: "http://mlflow.internal:5000", Options: testOpts(t)}).Fetch(context.Background(), "mlflow://m/1")
	wantErr(t, err, ErrInsecureURL)
	_, err = (&MLflow{BaseURL: "https://user:" + secretToken + "@mlflow.example", Options: testOpts(t)}).Fetch(context.Background(), "mlflow://m/1")
	wantErr(t, err, ErrInsecureURL)
	assertNoSecret(t, err)
}

func TestParseModelVersionRefs(t *testing.T) {
	for ref, want := range map[string]ModelVersionRef{
		"mlflow://fraud/12":             {Model: "fraud", Version: "12"},
		"models:/fraud%20model/1":       {Model: "fraud model", Version: "1"},
		"MLflow://Fraud.Model-v2/007":   {Model: "Fraud.Model-v2", Version: "007"},
		"models:/fraud@champion":        {Model: "fraud", Alias: "champion"},
		"mlflow://fraud%20model@prod_2": {Model: "fraud model", Alias: "prod_2"},
		"models:/a%40b@Prod-1":          {Model: "a@b", Alias: "Prod-1"},
		"models:/a@b@c":                 {Model: "a@b", Alias: "c"},
	} {
		if got, err := ParseMLflowRef(ref); err != nil || got != want {
			t.Errorf("ParseMLflowRef(%q) = %+v, %v", ref, got, err)
		}
	}
	for _, ref := range []string{"mlflow://", "mlflow://m", "mlflow://m/", "mlflow:///1", "mlflow://m/latest", "mlflow://m/1/2", "mlflow://m/-1",
		"mlflow://m/1?x", "mlflow://a%2Fb/1", "mlflow://a%00/1", "mlflow://m/99999999999999999999", "models://m/1", "mlflow://m /1",
		"mlflow://https:%2F%2Fevil/1/1", "hf://m/1", "models:/m@", "models:/@prod", "models:/m@pr%20od", "models:/m@a%2Fb", "models:/m@a.b",
		"models:/m@" + strings.Repeat("a", 300), "models:/m@prod#x"} {
		if got, err := ParseMLflowRef(ref); err == nil {
			t.Errorf("ParseMLflowRef(%q) accepted: %+v", ref, got)
		} else {
			wantErr(t, err, ErrBadReference)
		}
	}
	if got, err := ParseKubeflowRef("kfmr://fraud%20model/v1.2"); err != nil || got != (ModelVersionRef{Model: "fraud model", Version: "v1.2"}) {
		t.Errorf("ParseKubeflowRef = %+v, %v", got, err)
	}
	for _, ref := range []string{"kfmr://", "kfmr://m", "kfmr://m/", "kfmr://m/a/b", "kfmr://m%2F../v", "kfmr://m/v#x", "mlflow://m/1"} {
		if _, err := ParseKubeflowRef(ref); err == nil {
			t.Errorf("ParseKubeflowRef(%q) accepted", ref)
		}
	}
}
