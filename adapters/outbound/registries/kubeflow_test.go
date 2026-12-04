package registries

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// kfFake is shaped after the Kubeflow Model Registry REST API v1alpha3:
// findRegisteredModel, findModelVersion and getModelVersionArtifacts.
func kfFake(t *testing.T, artifacts string, sawAuth *[]string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if sawAuth != nil {
			*sawAuth = append(*sawAuth, r.Header.Get(hdrAuth))
		}
		q := r.URL.Query()
		w.Header().Set("Content-Type", mimeJSON)
		switch r.URL.Path {
		case kfAPI + "/registered_model":
			if q.Get("name") != "fraud" {
				http.Error(w, `{"code":"404","message":"not found"}`, http.StatusNotFound)
				return
			}
			_, _ = w.Write([]byte(`{"id":"1","name":"fraud","state":"LIVE","createTimeSinceEpoch":"1700000000000"}`))
		case kfAPI + "/model_version":
			if q.Get("name") != "v2" || q.Get("parentResourceId") != "1" {
				http.Error(w, `{"code":"404"}`, http.StatusNotFound)
				return
			}
			_, _ = w.Write([]byte(`{"id":"7","name":"v2","registeredModelId":"1","state":"LIVE"}`))
		case kfAPI + "/model_versions/7/artifacts":
			_, _ = w.Write([]byte(artifacts))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func kfItems(uris ...string) string {
	var items []string
	for _, u := range uris {
		items = append(items, `{"artifactType":"model-artifact","id":"9","name":"model","uri":"`+u+`","state":"LIVE","modelFormatName":"onnx"}`)
	}
	return `{"items":[` + strings.Join(items, ",") + `],"nextPageToken":"","pageSize":100,"size":` + string(rune('0'+len(uris))) + `}`
}

// The artifact URI is handed to the fetcher that owns its scheme.
func TestKubeflowResolvesToOwningFetcher(t *testing.T) {
	const weights = "ONNX"
	hub := (&hfFake{info: hfInfo(hfLFS("model.onnx", weights, sha(weights))), files: map[string]string{"model.onnx": weights}}).server(t)
	var sawAuth []string
	kf := kfFake(t, kfItems("hf://acme/model"), &sawAuth)
	var log logBuf
	o := testOpts(t)
	o.Log = log.logf
	d := New(Config{Options: o, Getenv: env("KT", secretToken), KubeflowURL: kf.URL, KubeflowTokenEnv: "KT", HFEndpoint: hub.URL})
	art, err := d.Fetch(context.Background(), "kfmr://fraud/v2")
	if err != nil {
		t.Fatal(err)
	}
	if art.Ref != "hf://acme/model@"+hfCommit || art.Digest != digestPrefix+sha(weights) {
		t.Errorf("artifact = %+v", art)
	}
	if got := readTree(t, art.Path); got["model.onnx"] != weights {
		t.Errorf("tree = %v", got)
	}
	for _, a := range sawAuth {
		if a != bearer+secretToken {
			t.Errorf("registry request without the token: %q", a)
		}
	}
	assertNoSecret(t, nil, log.String())
	if err := d.Remove(art); err != nil {
		t.Fatal(err)
	}
	assertClean(t, o)
}

// A registry reply is attacker-controlled: its URI may not reach private
// addresses and may only use a scheme some fetcher owns.
func TestKubeflowHostileURIs(t *testing.T) {
	file := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("x")) }))
	defer file.Close()
	loopback := strings.TrimPrefix(file.URL, "https://")
	cases := []struct {
		name      string
		artifacts string
		want      error
	}{
		{"metadata address", kfItems("https://169.254.169.254/latest/meta-data/iam"), ErrBlockedAddress},
		{"private address", kfItems("https://10.0.0.5/model.bin?sig=" + secretToken), ErrBlockedAddress},
		{"ipv6 loopback", kfItems("https://[::1]/model.bin"), ErrBlockedAddress},
		{"loopback https", kfItems(file.URL + "/model.bin"), ErrBlockedAddress},
		{"localhost name", kfItems("https://localhost:" + loopback[strings.LastIndex(loopback, ":")+1:] + "/m"), ErrBlockedAddress},
		{"plain http", kfItems("http://example.com/model.bin"), ErrUnownedScheme},
		{"plain http loopback", kfItems("http://127.0.0.1:1/model.bin"), ErrUnownedScheme},
		{"private oci registry", kfItems("oci://" + loopback + "/models/fraud:v1"), ErrBlockedAddress},
		{"private oci registry by ip", kfItems("oci://192.168.1.10/models/fraud:v1"), ErrBlockedAddress},
		{"s3 nobody owns", kfItems("s3://bucket/model"), ErrUnownedScheme},
		{"local file", kfItems("file:///etc/passwd"), ErrUnownedScheme},
		{"registry loop", kfItems("kfmr://fraud/v2"), ErrUnownedScheme},
		{"mlflow hop", kfItems("mlflow://fraud/1"), ErrUnownedScheme},
		{"no scheme", kfItems("/etc/passwd"), ErrUnownedScheme},
		{"hostile hf path", kfItems("hf://acme/model/../../x"), ErrBadReference},
		{"two artifacts", kfItems("hf://a/b", "hf://c/d"), ErrBadResponse},
		{"no artifact", `{"items":[]}`, ErrBadResponse},
		{"doc artifact only", `{"items":[{"artifactType":"doc-artifact","uri":"https://example.com/x"}]}`, ErrBadResponse},
		{"more pages", `{"items":[],"nextPageToken":"abc"}`, ErrLimit},
		{"not json", `[`, ErrBadResponse},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			o := testOpts(t)
			d := New(Config{Options: o, Getenv: env(), KubeflowURL: kfFake(t, tc.artifacts, nil).URL})
			_, err := d.Fetch(context.Background(), "kfmr://fraud/v2")
			wantErr(t, err, tc.want)
			assertNoSecret(t, err)
			assertClean(t, o)
		})
	}
	// A public name that resolves to a private address (DNS rebinding).
	o := testOpts(t)
	o.resolver = fakeResolver{netipMust("10.0.0.9")}
	d := New(Config{Options: o, Getenv: env(), KubeflowURL: kfFake(t, kfItems("https://models.example.com/m.bin"), nil).URL})
	_, err := d.Fetch(context.Background(), "kfmr://fraud/v2")
	wantErr(t, err, ErrBlockedAddress)

	// The explicit option allows a private artifact host.
	o = testOpts(t)
	o.AllowPrivateNetworks = true
	o.transport = func(tr *http.Transport) {
		tr.TLSClientConfig = file.Client().Transport.(*http.Transport).TLSClientConfig
	}
	d = New(Config{Options: o, Getenv: env(), KubeflowURL: kfFake(t, kfItems(file.URL+"/model.bin"), nil).URL})
	art, err := d.Fetch(context.Background(), "kfmr://fraud/v2")
	if err != nil {
		t.Fatal(err)
	}
	if got := readTree(t, art.Path); got["model.bin"] != "x" {
		t.Errorf("tree = %v", got)
	}
}

func TestKubeflowStatusAndConfig(t *testing.T) {
	for _, sc := range statusCases {
		o := testOpts(t)
		d := New(Config{Options: o, Getenv: env("KT", secretToken), KubeflowTokenEnv: "KT", KubeflowURL: statusServer(t, sc.code).URL})
		_, err := d.Fetch(context.Background(), "kfmr://fraud/v2")
		wantErr(t, err, sc.want)
		assertNoSecret(t, err)
		assertClean(t, o)
	}
	_, err := New(Config{Options: testOpts(t)}).Fetch(context.Background(), "kfmr://fraud/v2")
	wantErr(t, err, ErrNotConfigured)
	// Unknown model and bad ids.
	d := New(Config{Options: testOpts(t), KubeflowURL: kfFake(t, kfItems("hf://a/b"), nil).URL})
	_, err = d.Fetch(context.Background(), "kfmr://other/v2")
	wantErr(t, err, ErrNotFound)
	if _, _, err := decodeKFResource([]byte(`{"id":"../../admin"}`)); err == nil {
		t.Error("an id with a path was accepted")
	}
}

func TestDispatcher(t *testing.T) {
	for ref, want := range map[string]string{
		"hf://a/b": SchemeHF, "HF://a/b": SchemeHF, "mlflow://m/1": SchemeMLflow, "models:/m/1": SchemeModels, "kfmr://m/v": SchemeKubeflow,
		"oci://r/x": SchemeOCI, "https://h/x": SchemeHTTPS,
		"./model": "", "/abs/model.bin": "", "model.bin": "", `C:\models\m`: "", "": "", "http://h/x": "", "s3://b/k": "", "hf:model": "",
		"file:///etc/passwd": "", "models:m": "",
	} {
		if got := SchemeOf(ref); got != want {
			t.Errorf("SchemeOf(%q) = %q, want %q", ref, got, want)
		}
	}
	d := New(Config{Options: testOpts(t)})
	_, err := d.Fetch(context.Background(), "s3://user:"+secretToken+"@bucket/key")
	wantErr(t, err, ErrUnownedScheme)
	assertNoSecret(t, err)
	// Remove only deletes what the dispatcher fetched.
	keep := t.TempDir()
	if err := d.Remove(portsArtifact(keep)); err != nil {
		t.Fatal(err)
	}
	if _, err := readDirCount(keep); err != nil {
		t.Errorf("Remove deleted a directory it did not create: %v", err)
	}
}
