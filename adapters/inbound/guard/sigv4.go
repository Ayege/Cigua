package guard

import (
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ayege/cigua/adapters/outbound/credentials"
	"github.com/ayege/cigua/core/ports"
)

// signAWS signs the forwarded request with AWS credentials the broker minted
// (awsWebIdentity), so AWS upstreams work through the guard while the agent
// never holds a key (Phase 17.2, G7). It returns a refusal reason, or "" when
// the signing headers are set. The upstream must receive the request with
// host = the route's audience (Envoy host rewrite) and the exact body that
// was signed: a decoded body is forwarded identity-encoded.
func (e *Engine) signAWS(m Meta, audience string, cred ports.Credential, body []byte, out *Outcome) string {
	c, ok := credentials.AWSCredentialsFrom(cred.Fields)
	if !ok {
		return "the broker returned no usable credential for " + audience
	}
	host := strings.TrimPrefix(strings.TrimPrefix(audience, "https://"), "http://")
	host, _, _ = strings.Cut(host, "/")
	service, region := credentials.AWSService(host)
	if v := cred.Fields["service"]; v != "" {
		service = v
	}
	if v := cred.Fields["region"]; v != "" && service != "" {
		region = v
	}
	if service == "" || region == "" {
		return "cannot tell the AWS service and region of " + audience
	}
	path := m.Path
	if path == "" {
		path = "/"
	}
	u, err := url.Parse("https://" + host + path)
	if err != nil {
		return "unparseable request path for AWS signing"
	}
	method := m.Method
	if method == "" {
		method = http.MethodPost
	}
	if out.Mutated {
		body = out.Body
	} else if out.Decoded {
		// The guard decoded a compressed body for inspection; the signature
		// covers the decoded bytes, so those are forwarded.
		out.Body, out.Mutated = body, true
	}
	h := http.Header{}
	now := time.Now()
	if e.Now != nil {
		now = e.Now()
	}
	if err := (credentials.SigV4{Region: region, Service: service, S3: service == "s3"}).Sign(method, u, h, body, c, now); err != nil {
		return "cannot sign for " + audience + ": " + err.Error()
	}
	dropAgentCredentials(out)
	for k := range h {
		out.SetHeaders[strings.ToLower(k)] = h.Get(k)
	}
	return ""
}
