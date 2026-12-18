package wiring

import (
	"fmt"
	"net/textproto"
	"net/url"
	"strings"

	"github.com/ayege/cigua/adapters/outbound/credentials/mtls"
	"github.com/ayege/cigua/adapters/outbound/events"
	"github.com/ayege/cigua/adapters/present/ocsf"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/internal/commalist"
)

// SinkHeadersEnv names the headers the K_SINK publishers (guard, worker,
// bench) send with every event and the variable that holds each value,
// "Header=VARIABLE" comma-separated, as headersEnv does for an alert
// channel (B46). The chart fills the variables from a Secret, so a sink
// credential no longer has to sit in the sink URL.
const SinkHeadersEnv = "CIGUA_SINK_HEADERS_ENV"

// SinkCAEnv is a PEM file of the CAs that sign an https sink's certificate
// (B128), such as the SIEM collector's from cert-manager. Set, the
// publishers trust only these CAs for the sink, not the system roots, and
// read the file again for each new connection.
const SinkCAEnv = "CIGUA_SINK_CA_FILE"

// SinkCertEnv and SinkKeyEnv are the PEM files of the client certificate the
// publishers present to an https sink that requires one (B370: mTLS on the
// SIEM collector's receiver, deploy/otel/siem/mtls.yaml), such as a
// cert-manager Secret's tls.crt and tls.key. Both or neither; they need the
// sink's CA (SinkCAEnv). The files are read again for each new connection.
const (
	SinkCertEnv = "CIGUA_SINK_CERT_FILE"
	SinkKeyEnv  = "CIGUA_SINK_KEY_FILE"
)

// SinkPublisher is the CloudEvents publisher for a K_SINK URL. getenv
// resolves SinkHeadersEnv, SinkCAEnv, SinkCertEnv and SinkKeyEnv. It refuses, at start, a variable
// that is named but empty, a header named twice, a CA file without a
// certificate or for a plain http sink, a half-set or unusable client
// certificate pair, one without the CA or for a plain http sink, and an invalid sink
// (events.CloudEvents Validate); no error shows a header value or the URL.
func SinkPublisher(sink, source string, getenv func(string) string, cat *domain.Catalog, product ocsf.Product) (*events.CloudEvents, error) {
	headers := map[string]string{}
	for _, kv := range commalist.Split(getenv(SinkHeadersEnv)) {
		h, v, ok := strings.Cut(kv, "=")
		h, v = strings.TrimSpace(h), strings.TrimSpace(v)
		if !ok || h == "" || v == "" {
			return nil, fmt.Errorf("%s: %q is not Header=VARIABLE", SinkHeadersEnv, kv)
		}
		key := textproto.CanonicalMIMEHeaderKey(h)
		if _, dup := headers[key]; dup {
			return nil, fmt.Errorf("%s: header %s is named twice", SinkHeadersEnv, h)
		}
		val, err := envValue(getenv, v)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", SinkHeadersEnv, err)
		}
		headers[key] = val
	}
	p := &events.CloudEvents{Sink: sink, Source: source, Catalog: cat, Product: product, Headers: headers}
	if err := p.Validate(); err != nil {
		return nil, fmt.Errorf("K_SINK: %w", err)
	}
	cert, key := getenv(SinkCertEnv), getenv(SinkKeyEnv)
	switch {
	case (cert == "") != (key == ""):
		return nil, fmt.Errorf("%s and %s are set together: a client certificate needs its key", SinkCertEnv, SinkKeyEnv)
	case cert != "" && getenv(SinkCAEnv) == "":
		return nil, fmt.Errorf("%s needs %s: the client certificate goes only to a sink whose CA is pinned", SinkCertEnv, SinkCAEnv)
	}
	if ca := getenv(SinkCAEnv); ca != "" {
		u, _ := url.Parse(sink) // Validate parsed it
		if u.Scheme != "https" {
			return nil, fmt.Errorf("%s is set but the sink is not https: events and headers would travel in clear", SinkCAEnv)
		}
		cfg, err := mtls.BundleTLS(ca, u.Hostname())
		if err != nil {
			return nil, fmt.Errorf("%s: %w", SinkCAEnv, err)
		}
		if cert != "" {
			if err := mtls.PresentCertificate(cfg, cert, key); err != nil {
				return nil, fmt.Errorf("%s: %w", SinkCertEnv, err)
			}
		}
		p.Client = events.TLSClient(cfg)
	}
	return p, nil
}

// envValue is the secret held by the variable name: "" names none, and a
// variable that is named but empty is an error.
func envValue(getenv func(string) string, name string) (string, error) {
	if name == "" {
		return "", nil
	}
	if v := getenv(name); v != "" {
		return v, nil
	}
	return "", fmt.Errorf("%s is not set", name)
}
