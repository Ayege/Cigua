package audit

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/xml"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ayege/cigua/adapters/outbound/attest"
	"github.com/ayege/cigua/adapters/outbound/credentials"
	"github.com/ayege/cigua/adapters/outbound/credentials/credtest"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports/fakes"
)

var testCreds = credentials.AWSCredentials{AccessKeyID: "AKIDTEST", SecretAccessKey: credtest.AWSSecret, SessionToken: "tok"}

// fakeS3 is an in-process S3 bucket with Object Lock in compliance mode:
// conditional writes only, a retention date and checksum on every write, no
// overwrite and no delete before the retention date. It verifies every
// request's SigV4 signature with the shared signer.
type fakeS3 struct {
	mu      sync.Mutex
	objects map[string][]byte
	retain  map[string]time.Time
	now     time.Time
	t       testing.TB
}

func (f *fakeS3) verify(r *http.Request, body []byte) bool {
	auth := r.Header.Get("Authorization")
	i := strings.Index(auth, "SignedHeaders=")
	if i < 0 {
		return false
	}
	names := strings.Split(strings.SplitN(auth[i+len("SignedHeaders="):], ",", 2)[0], ";")
	h := http.Header{}
	for _, n := range names {
		if n != "host" && n != "x-amz-date" {
			h.Set(n, r.Header.Get(n))
		}
	}
	at, err := time.Parse("20060102T150405Z", r.Header.Get("X-Amz-Date"))
	if err != nil {
		return false
	}
	u := &url.URL{Scheme: "https", Host: r.Host, Path: r.URL.Path, RawQuery: r.URL.RawQuery}
	err = credentials.SigV4{Region: "eu-west-1", Service: "s3", S3: true}.Sign(r.Method, u, h, body, testCreds, at)
	return err == nil && h.Get("Authorization") == auth
}

func (f *fakeS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.verify(r, body) {
		http.Error(w, "<Error><Code>SignatureDoesNotMatch</Code></Error>", http.StatusForbidden)
		return
	}
	key := strings.TrimPrefix(r.URL.Path, "/bucket/")
	switch r.Method {
	case http.MethodPut:
		if r.Header.Get("X-Amz-Object-Lock-Mode") != "COMPLIANCE" || r.Header.Get("X-Amz-Checksum-Sha256") == "" {
			http.Error(w, "<Error><Code>InvalidRequest</Code></Error>", http.StatusBadRequest)
			return
		}
		until, err := time.Parse(time.RFC3339, r.Header.Get("X-Amz-Object-Lock-Retain-Until-Date"))
		if err != nil {
			http.Error(w, "<Error><Code>InvalidRequest</Code></Error>", http.StatusBadRequest)
			return
		}
		if _, exists := f.objects[key]; exists {
			if r.Header.Get("If-None-Match") == "*" {
				http.Error(w, "<Error><Code>PreconditionFailed</Code></Error>", http.StatusPreconditionFailed)
				return
			}
			if f.now.Before(f.retain[key]) {
				http.Error(w, "<Error><Code>AccessDenied</Code></Error>", http.StatusForbidden)
				return
			}
		}
		f.objects[key], f.retain[key] = body, until
	case http.MethodDelete:
		if f.now.Before(f.retain[key]) {
			http.Error(w, "<Error><Code>AccessDenied</Code></Error>", http.StatusForbidden)
			return
		}
		delete(f.objects, key)
	case http.MethodGet:
		if r.URL.Query().Get("list-type") == "2" {
			prefix := r.URL.Query().Get("prefix")
			var keys []string
			for k := range f.objects {
				if strings.HasPrefix(k, prefix) {
					keys = append(keys, k)
				}
			}
			sort.Strings(keys)
			// Two keys per page, to exercise pagination.
			start := 0
			if tok := r.URL.Query().Get("continuation-token"); tok != "" {
				for i, k := range keys {
					if k == tok {
						start = i
					}
				}
			}
			type content struct {
				Key string `xml:"Key"`
			}
			res := struct {
				XMLName               xml.Name  `xml:"ListBucketResult"`
				Contents              []content `xml:"Contents"`
				IsTruncated           bool      `xml:"IsTruncated"`
				NextContinuationToken string    `xml:"NextContinuationToken,omitempty"`
			}{}
			end := min(start+2, len(keys))
			for _, k := range keys[start:end] {
				res.Contents = append(res.Contents, content{k})
			}
			if end < len(keys) {
				res.IsTruncated, res.NextContinuationToken = true, keys[end]
			}
			_ = xml.NewEncoder(w).Encode(res)
			return
		}
		b, ok := f.objects[key]
		if !ok {
			http.Error(w, "<Error><Code>NoSuchKey</Code></Error>", http.StatusNotFound)
			return
		}
		_, _ = w.Write(b)
	}
}

func newS3(t *testing.T) (*fakeS3, *S3Objects) {
	f := &fakeS3{objects: map[string][]byte{}, retain: map[string]time.Time{}, now: time.Unix(1_800_000_000, 0), t: t}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return f, &S3Objects{Endpoint: srv.URL, Bucket: "bucket", Region: "eu-west-1", PathStyle: true,
		Credentials: func(context.Context) (credentials.AWSCredentials, error) { return testCreds, nil }}
}

// G10: the audit log on S3 Object Lock. Entries and checkpoints are written
// once; the bucket refuses to overwrite or delete them; every checkpoint is
// anchored in a transparency log and verifies.
func TestWORMOnS3ObjectLockWithAnchors(t *testing.T) {
	f, objs := newS3(t)
	clock := &fakes.Clock{T: f.now}
	store := &WORMStore{Objects: objs, Prefix: "cigua-audit/pod-a/", Clock: clock}
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	signer := &attest.Signer{Private: priv, Trusted: []*ecdsa.PublicKey{&priv.PublicKey}}
	anchor := &memAnchor{}
	trail := &app.AuditTrail{Store: store, Signer: signer, Clock: clock, Anchor: anchor}
	ctx := context.Background()
	for i := 0; i < 5; i++ {
		if _, err := trail.Append(ctx, domain.AuditRecord{Actor: "alice", Action: "agent.quarantine", Subject: "spiffe://a/b"}); err != nil {
			t.Fatal(err)
		}
		if i%2 == 1 {
			if _, err := trail.Checkpoint(ctx); err != nil {
				t.Fatal(err)
			}
		}
	}
	v, err := trail.Verify(ctx)
	if err != nil || !v.OK() || v.Entries != 5 || v.Checkpoints != 2 || v.Anchored != 2 {
		t.Fatalf("verification %+v err %v", v, err)
	}
	// The bucket refuses to overwrite an entry, even through the store API.
	if err := objs.PutIfAbsent(ctx, "cigua-audit/pod-a/entries/00000000000000000001.json", []byte("{}"), f.now.Add(time.Hour)); err != ErrExists {
		t.Fatalf("overwrite: %v", err)
	}
	// ...and to delete one before the retention date.
	code, _, _ := objs.do(ctx, http.MethodDelete, "cigua-audit/pod-a/entries/00000000000000000001.json", nil, nil, nil)
	if code != http.StatusForbidden {
		t.Fatalf("delete within retention answered %d", code)
	}
	// A tampered receipt is reported.
	anchor.broken = true
	if v, _ := trail.Verify(ctx); v.OK() {
		t.Fatal("a receipt that does not verify must be reported")
	}
}

func TestS3SignatureIsRequired(t *testing.T) {
	_, objs := newS3(t)
	objs.Credentials = func(context.Context) (credentials.AWSCredentials, error) {
		return credentials.AWSCredentials{AccessKeyID: "AKIDTEST", SecretAccessKey: "wrong-secret-access-key"}, nil
	}
	if err := objs.PutIfAbsent(context.Background(), "k", []byte("x"), time.Now().Add(time.Hour)); err == nil || !strings.Contains(err.Error(), "SignatureDoesNotMatch") {
		t.Fatalf("a bad signature must be refused: %v", err)
	}
}

// B427: AWS credentials too short for strict FIPS mode stop Open, so the
// guard refuses to start instead of panicking at the first audit write.
func TestOpenRefusesAShortSecretUnderFIPSOnly(t *testing.T) {
	if !credtest.FIPSOnly(t) {
		return
	}
	env := map[string]string{"AWS_ACCESS_KEY_ID": "a", "AWS_SECRET_ACCESS_KEY": "minio123"}
	if _, err := Open("s3://my-bucket/cigua?region=eu-west-1", "pod-7", func(k string) string { return env[k] }, &fakes.Clock{}); err == nil ||
		!strings.Contains(err.Error(), "FIPS 140-only") {
		t.Fatalf("Open: %v", err)
	}
	objs := &S3Objects{Endpoint: "https://s3.eu-west-1.amazonaws.com", Bucket: "b", Region: "eu-west-1",
		Credentials: func(context.Context) (credentials.AWSCredentials, error) {
			return credentials.AWSCredentials{AccessKeyID: "a", SecretAccessKey: "minio123"}, nil
		}}
	if err := objs.PutIfAbsent(context.Background(), "k", []byte("x"), time.Now().Add(time.Hour)); err == nil ||
		!strings.Contains(err.Error(), "FIPS 140-only") {
		t.Fatalf("PutIfAbsent: %v", err)
	}
}

func TestOpen(t *testing.T) {
	env := map[string]string{"AWS_ACCESS_KEY_ID": "a", "AWS_SECRET_ACCESS_KEY": credtest.AWSSecret}
	st, err := Open("s3://my-bucket/cigua/prod?region=eu-west-1&retention=30", "pod-7", func(k string) string { return env[k] }, &fakes.Clock{})
	if err != nil {
		t.Fatal(err)
	}
	w := st.(*WORMStore)
	o := w.Objects.(*S3Objects)
	if w.Prefix != "cigua/prod/pod-7/" || w.Retention != 30*24*time.Hour || o.Bucket != "my-bucket" || o.Endpoint != "https://s3.eu-west-1.amazonaws.com" || o.PathStyle {
		t.Fatalf("%+v %+v", w, o)
	}
	if st, _ := Open("/var/log/cigua", "pod-7", nil, nil); st.(*FileStore).Dir != "/var/log/cigua" {
		t.Fatal("a directory is a file store")
	}
	for _, bad := range []string{"s3://b/p", "s3:///p?region=x", "s3://b?region=x&retention=forever", ""} {
		if _, err := Open(bad, "", func(string) string { return "" }, nil); err == nil {
			t.Errorf("%q must be rejected", bad)
		}
	}
}

// memAnchor is a CheckpointAnchor that records digests.
type memAnchor struct{ broken bool }

func (m *memAnchor) Anchor(_ context.Context, env domain.Envelope) (domain.AnchorReceipt, error) {
	return domain.AnchorReceipt{Digest: string(env.Payload[:8]), EntryID: "e"}, nil
}

func (m *memAnchor) VerifyReceipt(_ context.Context, env domain.Envelope, r domain.AnchorReceipt) error {
	if m.broken || r.Digest != string(env.Payload[:8]) {
		return io.ErrUnexpectedEOF
	}
	return nil
}
