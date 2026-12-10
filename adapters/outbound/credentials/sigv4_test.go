package credentials

import (
	"crypto/fips140"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/adapters/outbound/credentials/credtest"
)

// AWS Signature Version 4 test suite, as published by AWS and shipped in
// botocore (tests/unit/auth/aws4_testsuite, Apache-2.0), fetched 2026-12-02
// from https://github.com/boto/botocore. Credentials, date, region and
// service are the suite's: AKIDEXAMPLE, 20150830T123600Z, us-east-1, service.
func TestSigV4AWSTestSuite(t *testing.T) {
	creds := AWSCredentials{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"}
	now := time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC)
	cases := []struct {
		name, method, target, body string
		headers                    map[string]string
		want                       string
	}{
		{"get-vanilla", "GET", "/", "", nil,
			"AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"},
		{"get-vanilla-query-order-key-case", "GET", "/?Param2=value2&Param1=value1", "", nil,
			"AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500"},
		{"post-vanilla-query", "POST", "/?Param1=value1", "", nil,
			"AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=28038455d6de14eafc1f9222cf5aa6f1a96197d7deb8263271d420d138af7f11"},
		{"post-x-www-form-urlencoded", "POST", "/", "Param1=value1", map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
			"AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=ff11897932ad3f4e8b18135d722051e5ac45fc38421b1da7b9d196a0fe09473a"},
		{"get-header-value-trim", "GET", "/", "", map[string]string{"My-Header1": " value1", "My-Header2": ` "a   b   c"`},
			"AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;my-header1;my-header2;x-amz-date, Signature=acc3ed3afb60bb290fc8d2dd0098b9911fcaa05412b367055dee359757a9c736"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			u, _ := url.Parse("https://example.amazonaws.com" + c.target)
			h := http.Header{}
			for k, v := range c.headers {
				h.Set(k, v)
			}
			if err := (SigV4{Region: "us-east-1", Service: "service"}).Sign(c.method, u, h, []byte(c.body), creds, now); err != nil {
				t.Fatal(err)
			}
			if got := h.Get("Authorization"); got != c.want {
				t.Fatalf("authorization:\n got %s\nwant %s", got, c.want)
			}
		})
	}
}

func TestSigV4SessionTokenAndS3(t *testing.T) {
	u, _ := url.Parse("https://bucket.s3.eu-west-1.amazonaws.com/audit/a%20b.json")
	h := http.Header{}
	if err := (SigV4{Region: "eu-west-1", Service: "s3", S3: true}).Sign("PUT", u, h, []byte("x"), AWSCredentials{AccessKeyID: "A", SecretAccessKey: credtest.AWSSecret, SessionToken: "T"}, time.Unix(0, 0)); err != nil {
		t.Fatal(err)
	}
	auth := h.Get("Authorization")
	if h.Get(headerAmzToken) != "T" || h.Get(headerAmzContent) != hashHex([]byte("x")) ||
		!strings.Contains(auth, "SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-security-token") {
		t.Fatalf("headers %v", h)
	}
	if got := (SigV4{S3: true}).canonicalURI(u); got != "/audit/a%20b.json" {
		t.Fatalf("S3 path is encoded once: %s", got)
	}
	if got := (SigV4{}).canonicalURI(u); got != "/audit/a%2520b.json" {
		t.Fatalf("other services encode the escaped path again: %s", got)
	}
}

func TestAWSHelpers(t *testing.T) {
	for host, want := range map[string][2]string{
		"bedrock-runtime.us-east-1.amazonaws.com": {"bedrock", "us-east-1"},
		"s3.eu-west-1.amazonaws.com":              {"s3", "eu-west-1"},
		"sts.amazonaws.com":                       {"sts", ""},
		"":                                        {"", ""},
		"api.example.com":                         {"", ""},
	} {
		if s, r := AWSService(host); s != want[0] || r != want[1] {
			t.Errorf("AWSService(%q) = %s %s", host, s, r)
		}
	}
	if _, ok := AWSCredentialsFrom(map[string]string{"access_key_id": "a"}); ok {
		t.Fatal("a secret key is required")
	}
	if c, ok := AWSCredentialsFrom(map[string]string{"access_key_id": "a", "secret_access_key": "s", "session_token": "t"}); !ok || c.SessionToken != "t" {
		t.Fatal("fields")
	}
}

// B427: under GODEBUG=fips140=only crypto/hmac panics on a key under 112
// bits, and SigV4's first key is "AWS4" and the secret, so a secret under 10
// characters (MinIO accepts 8) crashed the process. Sign now returns an
// error and sets no Authorization.
func TestSigV4ShortSecretUnderFIPSOnly(t *testing.T) {
	if !credtest.FIPSOnly(t) {
		return
	}
	u, _ := url.Parse("https://s3.us-east-1.amazonaws.com/b/k")
	for _, c := range []struct {
		secret string
		ok     bool
	}{{"minio123", false}, {"123456789", false}, {"1234567890", true}, {credtest.AWSSecret, true}} {
		creds := AWSCredentials{AccessKeyID: "A", SecretAccessKey: c.secret}
		h := http.Header{}
		err := (SigV4{Region: "us-east-1", Service: "s3", S3: true}).Sign("GET", u, h, nil, creds, time.Unix(0, 0))
		if c.ok != (err == nil) || c.ok != (creds.CheckSecret() == nil) || c.ok != (h.Get("Authorization") != "") {
			t.Errorf("%d-character secret: Sign %v, CheckSecret %v, Authorization %q", len(c.secret), err, creds.CheckSecret(), h.Get("Authorization"))
		}
		if !c.ok && !errors.Is(err, ErrSecretTooShortForFIPS) {
			t.Errorf("%d-character secret: %v, want ErrSecretTooShortForFIPS", len(c.secret), err)
		}
	}
}

// Outside strict FIPS mode a short secret still signs: S3-compatible stores
// such as MinIO accept 8 characters.
func TestSigV4ShortSecretOutsideStrictMode(t *testing.T) {
	if fips140.Enforced() {
		t.Skip("strict FIPS mode: TestSigV4ShortSecretUnderFIPSOnly covers it")
	}
	u, _ := url.Parse("https://s3.us-east-1.amazonaws.com/b/k")
	h := http.Header{}
	if err := (SigV4{Region: "us-east-1", Service: "s3", S3: true}).Sign("GET", u, h, nil, AWSCredentials{AccessKeyID: "A", SecretAccessKey: "minio123"}, time.Unix(0, 0)); err != nil || h.Get("Authorization") == "" {
		t.Fatalf("err %v, Authorization %q", err, h.Get("Authorization"))
	}
}
