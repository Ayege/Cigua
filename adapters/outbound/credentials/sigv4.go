package credentials

import (
	"crypto/fips140"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// AWS Signature Version 4, standard library only. This is the one SigV4
// implementation in Cigua: the guard signs forwarded AWS requests with it
// (credentials from awsWebIdentity never reach the agent), and the S3 WORM
// audit store signs its own calls with it.

// AWSCredentials are temporary AWS credentials (from STS).
type AWSCredentials struct {
	AccessKeyID, SecretAccessKey, SessionToken string
}

// sigV4KeyPrefix makes SigV4's first HMAC key: "AWS4" and the secret.
const sigV4KeyPrefix = "AWS4"

// minFIPSHMACKey is the shortest HMAC key, in bytes, that strict FIPS 140
// mode (GODEBUG=fips140=only) accepts: 112 bits. crypto/hmac panics on a
// shorter one.
const minFIPSHMACKey = 112 / 8

// ErrSecretTooShortForFIPS is a secret access key that SigV4 cannot sign
// with in strict FIPS 140 mode (B427). Real AWS secrets have 40 characters;
// S3-compatible stores such as MinIO accept 8.
var ErrSecretTooShortForFIPS = fmt.Errorf("the AWS secret access key is shorter than %d characters, which FIPS 140-only mode (GODEBUG=fips140=only) refuses as an HMAC key",
	minFIPSHMACKey-len(sigV4KeyPrefix))

// CheckSecret returns ErrSecretTooShortForFIPS when this process runs in
// strict FIPS 140 mode and "AWS4" and the secret are under 112 bits. Callers
// that load credentials at start call it there, so the process refuses to
// start instead of failing on its first signed request.
func (c AWSCredentials) CheckSecret() error {
	if fips140.Enforced() && len(sigV4KeyPrefix)+len(c.SecretAccessKey) < minFIPSHMACKey {
		return ErrSecretTooShortForFIPS
	}
	return nil
}

// AWSCredentialsFrom reads the Credential.Fields that AWSWebIdentity fills.
func AWSCredentialsFrom(fields map[string]string) (AWSCredentials, bool) {
	c := AWSCredentials{AccessKeyID: fields["access_key_id"], SecretAccessKey: fields["secret_access_key"], SessionToken: fields["session_token"]}
	return c, c.AccessKeyID != "" && c.SecretAccessKey != ""
}

// SigV4 signs requests for one region and service.
type SigV4 struct {
	Region, Service string
	// S3 selects S3's rules: the path is encoded once (not normalized) and
	// the payload hash is sent in x-amz-content-sha256.
	S3 bool
}

const (
	sigV4Algorithm   = "AWS4-HMAC-SHA256"
	amzDateFormat    = "20060102T150405Z"
	headerAmzDate    = "X-Amz-Date"
	headerAmzToken   = "X-Amz-Security-Token" // #nosec G101 -- a header name, not a credential
	headerAmzContent = "X-Amz-Content-Sha256"
)

// Sign adds X-Amz-Date, X-Amz-Security-Token (when the credentials carry a
// session token), X-Amz-Content-Sha256 (S3) and Authorization to h. Every
// header in h, plus host, is signed; callers put in h only the headers the
// upstream will receive unchanged. It returns CheckSecret's error, and then
// leaves h unchanged.
func (s SigV4) Sign(method string, u *url.URL, h http.Header, body []byte, c AWSCredentials, now time.Time) error {
	if err := c.CheckSecret(); err != nil {
		return err
	}
	now = now.UTC()
	payload := hashHex(body)
	h.Set(headerAmzDate, now.Format(amzDateFormat))
	if c.SessionToken != "" {
		h.Set(headerAmzToken, c.SessionToken)
	}
	if s.S3 {
		h.Set(headerAmzContent, payload)
	}
	h.Del("Authorization")
	names, canonHeaders := canonicalHeaders(u.Host, h)
	creq := strings.Join([]string{method, s.canonicalURI(u), canonicalQuery(u.Query()), canonHeaders, names, payload}, "\n")
	day := now.Format("20060102")
	scope := day + "/" + s.Region + "/" + s.Service + "/aws4_request"
	sts := strings.Join([]string{sigV4Algorithm, now.Format(amzDateFormat), scope, hashHex([]byte(creq))}, "\n")
	key := hmacSHA256([]byte(sigV4KeyPrefix+c.SecretAccessKey), day)
	for _, part := range []string{s.Region, s.Service, "aws4_request"} {
		key = hmacSHA256(key, part)
	}
	sig := hex.EncodeToString(hmacSHA256(key, sts))
	h.Set("Authorization", sigV4Algorithm+" Credential="+c.AccessKeyID+"/"+scope+", SignedHeaders="+names+", Signature="+sig)
	return nil
}

func (s SigV4) canonicalURI(u *url.URL) string {
	p := u.EscapedPath()
	if p == "" {
		return "/"
	}
	if s.S3 {
		// S3: the path as sent, each segment encoded once.
		raw, _ := url.PathUnescape(p)
		return encodePath(raw)
	}
	// Other services: the escaped path is encoded again ("twice").
	return encodePath(p)
}

func encodePath(p string) string {
	segs := strings.Split(p, "/")
	for i, seg := range segs {
		segs[i] = uriEncode(seg)
	}
	return strings.Join(segs, "/")
}

func canonicalQuery(q url.Values) string {
	type kv struct{ k, v string }
	var pairs []kv
	for k, vs := range q {
		for _, v := range vs {
			pairs = append(pairs, kv{uriEncode(k), uriEncode(v)})
		}
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].k != pairs[j].k {
			return pairs[i].k < pairs[j].k
		}
		return pairs[i].v < pairs[j].v
	})
	out := make([]string, len(pairs))
	for i, p := range pairs {
		out[i] = p.k + "=" + p.v
	}
	return strings.Join(out, "&")
}

// canonicalHeaders returns the signed header names and the canonical block:
// lower-case names, sorted, values trimmed with inner spaces collapsed.
func canonicalHeaders(host string, h http.Header) (string, string) {
	vals := map[string]string{"host": host}
	for k, vs := range h {
		lk := strings.ToLower(k)
		if lk == "authorization" {
			continue
		}
		parts := make([]string, len(vs))
		for i, v := range vs {
			parts[i] = strings.Join(strings.Fields(v), " ")
		}
		vals[lk] = strings.Join(parts, ",")
	}
	names := make([]string, 0, len(vals))
	for k := range vals {
		names = append(names, k)
	}
	sort.Strings(names)
	var b strings.Builder
	for _, n := range names {
		b.WriteString(n + ":" + vals[n] + "\n")
	}
	return strings.Join(names, ";"), b.String()
}

// uriEncode encodes everything but RFC 3986 unreserved characters.
func uriEncode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
			continue
		}
		b.WriteString("%" + strings.ToUpper(hex.EncodeToString([]byte{c})))
	}
	return b.String()
}

func hashHex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func hmacSHA256(key []byte, msg string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(msg))
	return m.Sum(nil)
}

// AWSService derives the SigV4 service and region from an AWS endpoint host
// ("bedrock-runtime.us-east-1.amazonaws.com" -> "bedrock", "us-east-1").
// Signing names that differ from the host prefix are mapped.
// A host outside amazonaws.com yields nothing: the caller must then name the
// service explicitly (Credential.Fields["service"]).
func AWSService(host string) (service, region string) {
	host = strings.ToLower(host)
	base, ok := strings.CutSuffix(host, ".amazonaws.com")
	if !ok {
		if base, ok = strings.CutSuffix(host, ".amazonaws.com.cn"); !ok {
			return "", ""
		}
	}
	parts := strings.Split(base, ".")
	if len(parts) == 0 || parts[0] == "" {
		return "", ""
	}
	service = parts[0]
	if len(parts) > 1 {
		region = parts[len(parts)-1]
	}
	switch service {
	case "bedrock-runtime", "bedrock-agent-runtime", "bedrock-agent":
		service = "bedrock"
	}
	if strings.HasPrefix(service, "s3") {
		service = "s3"
	}
	return service, region
}

// AWSCredentialsFromEnv reads the standard AWS environment variables
// (AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, AWS_SESSION_TOKEN), for
// Cigua's own calls such as the S3 WORM audit store.
func AWSCredentialsFromEnv(getenv func(string) string) (AWSCredentials, bool) {
	c := AWSCredentials{AccessKeyID: getenv("AWS_ACCESS_KEY_ID"), SecretAccessKey: getenv("AWS_SECRET_ACCESS_KEY"), SessionToken: getenv("AWS_SESSION_TOKEN")}
	return c, c.AccessKeyID != "" && c.SecretAccessKey != ""
}
