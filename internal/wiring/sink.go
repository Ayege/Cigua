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

// SinkPublisher is the CloudEvents publisher for a K_SINK URL. getenv
// resolves SinkHeadersEnv and SinkCAEnv. It refuses, at start, a variable
// that is named but empty, a header named twice, a CA file without a
// certificate or for a plain http sink, and an invalid sink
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
	if ca := getenv(SinkCAEnv); ca != "" {
		u, _ := url.Parse(sink) // Validate parsed it
		if u.Scheme != "https" {
			return nil, fmt.Errorf("%s is set but the sink is not https: events and headers would travel in clear", SinkCAEnv)
		}
		cfg, err := mtls.BundleTLS(ca, u.Hostname())
		if err != nil {
			return nil, fmt.Errorf("%s: %w", SinkCAEnv, err)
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
