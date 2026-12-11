package registries

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/http/httpproxy"
)

// Errors a caller can test with errors.Is. Messages never hold a token or a
// query string.
var (
	ErrBadReference   = errors.New("bad artifact reference")
	ErrNotConfigured  = errors.New("registry is not configured")
	ErrInsecureURL    = errors.New("URL is not https")
	ErrBlockedAddress = errors.New("address is private, loopback, link-local or metadata")
	ErrRedirect       = errors.New("redirect refused")
	ErrLimit          = errors.New("fetch limit exceeded")
	ErrUnsafePath     = errors.New("unsafe file name from registry")
	ErrDigestMismatch = errors.New("digest mismatch")
	ErrUnauthorized   = errors.New("registry refused the credentials (401)")
	ErrForbidden      = errors.New("registry denied access (403)")
	ErrNotFound       = errors.New("not found in registry (404)")
	ErrRateLimited    = errors.New("registry rate limit (429)")
	ErrUpstream       = errors.New("registry error")
	ErrBadResponse    = errors.New("unexpected registry response")
	ErrUnownedScheme  = errors.New("no fetcher owns this scheme")
)

const (
	schemeHTTPS = "https"
	schemeHTTP  = "http"
	hdrAuth     = "Authorization"
	hdrAccept   = "Accept"
	mimeJSON    = "application/json"
	bearer      = "Bearer "
)

// blockedNets are ranges that IsPrivate and friends do not cover.
var blockedNets = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{
		"0.0.0.0/8",      // "this network"
		"100.64.0.0/10",  // CGNAT; cloud metadata on some providers
		"192.0.0.0/24",   // IETF protocol assignments
		"198.18.0.0/15",  // benchmarking
		"240.0.0.0/4",    // reserved
		"64:ff9b::/96",   // NAT64: can map to a private IPv4 address
		"64:ff9b:1::/48", // local-use NAT64
		"2002::/16",      // 6to4: embeds an IPv4 address
		"2001::/32",      // Teredo
		"fec0::/10",      // deprecated site-local
		"169.254.0.0/16", // link-local, cloud metadata
		"fd00:ec2::/32",  // AWS IMDS over IPv6
		"192.168.0.0/16", // RFC 1918 (also covered by IsPrivate)
		"255.255.255.255/32",
	} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// blockedIP reports whether a fetch must not connect to ip (SEC-05).
func blockedIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return true
	}
	ip = ip.Unmap().WithZone("")
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() || ip.IsMulticast() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() {
		return true
	}
	for _, p := range blockedNets {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// isLoopbackHost reports whether host (no port) is a loopback literal or
// "localhost". Plain http is accepted for these hosts only.
func isLoopbackHost(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(strings.Trim(host, "[]"))
	return err == nil && ip.Unmap().IsLoopback()
}

// checkScheme accepts https, and http for loopback hosts only.
func checkScheme(u *url.URL) error {
	if u == nil || u.Host == "" || u.Hostname() == "" {
		return fmt.Errorf("%w: no host", ErrInsecureURL)
	}
	if u.User != nil {
		return fmt.Errorf("%w: credentials in a URL are not accepted", ErrInsecureURL)
	}
	switch strings.ToLower(u.Scheme) {
	case schemeHTTPS:
		return nil
	case schemeHTTP:
		if isLoopbackHost(u.Hostname()) {
			return nil
		}
	}
	return fmt.Errorf("%w: %s", ErrInsecureURL, redactURL(u))
}

// hostPort is the dial address of u, lower-cased, with the default port.
func hostPort(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = "443"
		if strings.EqualFold(u.Scheme, schemeHTTP) {
			port = "80"
		}
	}
	return strings.ToLower(net.JoinHostPort(u.Hostname(), port))
}

// redactURL renders scheme, host and path only: never user info, a query or a
// fragment (signed CDN URLs carry credentials in the query).
func redactURL(u *url.URL) string {
	if u == nil {
		return ""
	}
	return strings.ToLower(u.Scheme) + "://" + u.Host + u.EscapedPath()
}

// redactErr rewrites a *url.Error so that its URL has no query string.
func redactErr(err error) error {
	var ue *url.Error
	if !errors.As(err, &ue) {
		return err
	}
	shown := "(unparsable URL)"
	if u, perr := url.Parse(ue.URL); perr == nil {
		shown = redactURL(u)
	}
	return fmt.Errorf("%s %s: %w", strings.ToLower(ue.Op), shown, ue.Err)
}

// resolver is the part of net.Resolver the guard uses (a test can replace it).
type resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// guardDialer refuses connections to blocked addresses. The check runs on the
// resolved address that is then dialled, so a DNS answer cannot change between
// the check and the connection (DNS rebinding).
type guardDialer struct {
	trusted      map[string]bool // host:port the operator configured or typed
	allowPrivate bool
	resolver     resolver
	dialer       *net.Dialer
}

func (g *guardDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	ips, err := g.allowed(ctx, addr)
	if err != nil {
		return nil, err
	}
	if ips == nil {
		return g.dialer.DialContext(ctx, network, addr)
	}
	_, port, _ := net.SplitHostPort(addr)
	var last error
	for _, ip := range ips {
		c, derr := g.dialer.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
		if derr == nil {
			return c, nil
		}
		last = derr
	}
	return nil, last
}

// allowed checks that a fetch may connect to addr (host:port) and returns
// the resolved addresses to dial. A trusted host, or any host when private
// networks are allowed, is not resolved: it returns nil and no error.
func (g *guardDialer) allowed(ctx context.Context, addr string) ([]netip.Addr, error) {
	if g.allowPrivate || g.trusted[strings.ToLower(addr)] {
		return nil, nil
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	var ips []netip.Addr
	if ip, perr := netip.ParseAddr(host); perr == nil {
		ips = []netip.Addr{ip}
	} else if ips, err = g.resolver.LookupNetIP(ctx, "ip", host); err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("%w: %s has no address", ErrBlockedAddress, host)
	}
	for _, ip := range ips {
		if blockedIP(ip) {
			return nil, fmt.Errorf("%w: %s", ErrBlockedAddress, host)
		}
	}
	return ips, nil
}

// proxyFor returns the Transport's Proxy function (nil without a proxy). A
// request the proxy would carry is checked against the same address rules
// first, on the client's own DNS answer, because the proxy, not this dialer,
// then connects to the target. The proxy itself was configured by the
// operator, so newClient trusts its address.
func (g *guardDialer) proxyFor(p *Proxy) func(*http.Request) (*url.URL, error) {
	if p == nil || p.URL == nil {
		return nil
	}
	proxyURL := p.proxyFunc()
	return func(req *http.Request) (*url.URL, error) {
		pu, err := proxyURL(req.URL)
		if err != nil || pu == nil {
			return nil, err
		}
		if _, err := g.allowed(req.Context(), hostPort(req.URL)); err != nil {
			return nil, err
		}
		return pu, nil
	}
}

// Proxy is the proxy https fetches go through (HTTPS_PROXY, NO_PROXY), as a
// CONNECT tunnel, so TLS stays end to end with the registry. Plain http is
// accepted for loopback hosts only, which are never proxied, so HTTP_PROXY
// is not used.
type Proxy struct {
	URL     *url.URL // http or https; user info is sent as Proxy-Authorization
	NoProxy string   // NO_PROXY syntax: hosts, .domains, CIDR ranges, "*"
}

// ProxyFromEnv reads HTTPS_PROXY (or https_proxy) and NO_PROXY (or
// no_proxy), with the same parsing as Go's net/http. It returns nil when no
// proxy is set. An error never shows the proxy's credentials.
func ProxyFromEnv(getenv func(string) string) (*Proxy, error) {
	first := func(names ...string) string {
		for _, n := range names {
			if v := getenv(n); v != "" {
				return v
			}
		}
		return ""
	}
	raw := first("HTTPS_PROXY", "https_proxy")
	if raw == "" {
		return nil, nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		if u, err = url.Parse("http://" + raw); err != nil {
			return nil, fmt.Errorf("%w: HTTPS_PROXY is not a URL", ErrNotConfigured)
		}
	}
	scheme := strings.ToLower(u.Scheme)
	if (scheme != schemeHTTP && scheme != schemeHTTPS) || u.Hostname() == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("%w: HTTPS_PROXY must be an http or https proxy URL with no path, not %s", ErrNotConfigured, redactURL(u))
	}
	return &Proxy{URL: u, NoProxy: first("NO_PROXY", "no_proxy")}, nil
}

// proxyFunc applies NO_PROXY and Go's rules (loopback is never proxied).
func (p *Proxy) proxyFunc() func(*url.URL) (*url.URL, error) {
	return (&httpproxy.Config{HTTPSProxy: p.URL.String(), NoProxy: p.NoProxy}).ProxyFunc()
}

// client is the one HTTP client every fetcher uses.
type client struct {
	hc  *http.Client
	lim Limits
	ua  string
}

// newClient builds a client. The hosts of the trusted URLs may be on a private
// network (an operator's own registry); every other host, including every
// redirect target, must have a public address unless o.AllowPrivateNetworks.
func newClient(o Options, trusted ...*url.URL) *client {
	lim := o.Limits.withDefaults()
	g := &guardDialer{
		trusted:      map[string]bool{},
		allowPrivate: o.AllowPrivateNetworks,
		resolver:     net.DefaultResolver,
		dialer:       &net.Dialer{Timeout: lim.RequestTimeout},
	}
	if o.resolver != nil {
		g.resolver = o.resolver
	}
	if o.Proxy != nil && o.Proxy.URL != nil {
		trusted = append(trusted, o.Proxy.URL)
	}
	for _, u := range trusted {
		if u != nil {
			g.trusted[hostPort(u)] = true
		}
	}
	tr := &http.Transport{
		Proxy:                  g.proxyFor(o.Proxy),
		DialContext:            g.DialContext,
		TLSHandshakeTimeout:    lim.RequestTimeout,
		ResponseHeaderTimeout:  lim.RequestTimeout,
		ExpectContinueTimeout:  time.Second,
		MaxResponseHeaderBytes: 64 << 10,
		DisableCompression:     true, // sizes and digests are of the bytes on the wire
		MaxIdleConns:           4,
		IdleConnTimeout:        30 * time.Second,
		ForceAttemptHTTP2:      true,
	}
	if o.transport != nil {
		o.transport(tr)
	}
	maxRedirects := lim.MaxRedirects
	hc := &http.Client{
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			// A POST is a token request: its form holds a refresh token,
			// which a redirect would send again, to whatever host.
			if via[0].Method != http.MethodGet {
				return fmt.Errorf("%w: a %s is not redirected", ErrRedirect, via[0].Method)
			}
			if len(via) > maxRedirects {
				return fmt.Errorf("%w: more than %d redirects", ErrRedirect, maxRedirects)
			}
			if err := checkScheme(req.URL); err != nil {
				return fmt.Errorf("%w: %w", ErrRedirect, err)
			}
			prev := via[len(via)-1].URL
			if strings.EqualFold(prev.Scheme, schemeHTTPS) && !strings.EqualFold(req.URL.Scheme, schemeHTTPS) {
				return fmt.Errorf("%w: https to http", ErrRedirect)
			}
			// Credentials belong to the first host only.
			if !strings.EqualFold(hostPort(req.URL), hostPort(via[0].URL)) {
				req.Header.Del(hdrAuth)
				req.Header.Del("Cookie")
				req.Header.Del("Proxy-Authorization")
			}
			return nil
		},
	}
	ua := o.UserAgent
	if ua == "" {
		ua = "cigua"
	}
	return &client{hc: hc, lim: lim, ua: ua}
}

func (c *client) close() { c.hc.CloseIdleConnections() }

// get sends a GET. auth, when not empty, is the whole Authorization value.
// The caller closes the body.
func (c *client) get(ctx context.Context, u *url.URL, auth string, hdr http.Header) (*http.Response, error) {
	return c.send(ctx, http.MethodGet, u, "", auth, hdr)
}

// send sends a request with body (none when ""). The caller closes the
// reply's body.
func (c *client) send(ctx context.Context, method string, u *url.URL, body, auth string, hdr http.Header) (*http.Response, error) {
	if err := checkScheme(u); err != nil {
		return nil, err
	}
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), rd)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrBadReference, redactURL(u))
	}
	for k, vs := range hdr {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	req.Header.Set("User-Agent", c.ua)
	if auth != "" {
		req.Header.Set(hdrAuth, auth)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, redactErr(err)
	}
	return resp, nil
}

// statusErr maps a non-2xx reply to a sentinel error. It reads no body: a
// registry's error text is attacker-controlled and may echo credentials.
func statusErr(resp *http.Response) error {
	where := redactURL(resp.Request.URL)
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return nil
	case resp.StatusCode == http.StatusUnauthorized:
		return fmt.Errorf("%w: %s", ErrUnauthorized, where)
	case resp.StatusCode == http.StatusForbidden:
		return fmt.Errorf("%w: %s", ErrForbidden, where)
	case resp.StatusCode == http.StatusNotFound:
		return fmt.Errorf("%w: %s", ErrNotFound, where)
	case resp.StatusCode == http.StatusTooManyRequests:
		return fmt.Errorf("%w: %s", ErrRateLimited, where)
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		return fmt.Errorf("%w: status %d without a usable Location: %s", ErrRedirect, resp.StatusCode, where)
	default:
		return fmt.Errorf("%w: status %d: %s", ErrUpstream, resp.StatusCode, where)
	}
}

// getBody fetches one bounded API reply within the per-request timeout.
func (c *client) getBody(ctx context.Context, u *url.URL, auth string, hdr http.Header) ([]byte, http.Header, error) {
	if hdr == nil {
		hdr = http.Header{hdrAccept: {mimeJSON}}
	}
	return c.reply(ctx, http.MethodGet, u, "", auth, hdr)
}

// postForm posts form (an OAuth2 token request) and returns the bounded
// JSON reply. The form is never redirected (newClient).
func (c *client) postForm(ctx context.Context, u *url.URL, form url.Values) ([]byte, error) {
	b, _, err := c.reply(ctx, http.MethodPost, u, form.Encode(), "",
		http.Header{hdrAccept: {mimeJSON}, "Content-Type": {"application/x-www-form-urlencoded"}})
	return b, err
}

// reply sends one request and reads its bounded reply within the
// per-request timeout.
func (c *client) reply(ctx context.Context, method string, u *url.URL, body, auth string, hdr http.Header) ([]byte, http.Header, error) {
	ctx, cancel := context.WithTimeout(ctx, c.lim.RequestTimeout)
	defer cancel()
	resp, err := c.send(ctx, method, u, body, auth, hdr)
	if err != nil {
		return nil, nil, err
	}
	defer drainClose(resp.Body)
	if err := statusErr(resp); err != nil {
		return nil, resp.Header, err
	}
	b, err := readBounded(resp.Body, c.lim.MaxAPIBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %s", err, redactURL(u))
	}
	return b, resp.Header, nil
}

// decodeJSON decodes an API reply; the error never quotes the reply.
func decodeJSON(b []byte, v any, what string) error {
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("%w: invalid JSON in %s", ErrBadResponse, what)
	}
	return nil
}

// readBounded reads at most limit bytes; a longer body is an error, never a
// silent truncation.
func readBounded(r io.Reader, limit int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, fmt.Errorf("%w: read failed", ErrBadResponse)
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%w: reply is larger than %d bytes", ErrLimit, limit)
	}
	return b, nil
}

// drainClose closes a body after reading a little of it so the connection can
// be reused; it never reads an unbounded amount.
func drainClose(body io.ReadCloser) {
	_, _ = io.CopyN(io.Discard, body, 64<<10)
	_ = body.Close()
}

// parseBaseURL validates an operator-configured base URL.
func parseBaseURL(raw, what string) (*url.URL, error) {
	if raw == "" {
		return nil, fmt.Errorf("%w: %s", ErrNotConfigured, what)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %s is not a URL", ErrNotConfigured, what)
	}
	if err := checkScheme(u); err != nil {
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("%w: %s must not have a query or fragment", ErrNotConfigured, what)
	}
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawPath = ""
	return u, nil
}

// join returns base with the already-escaped path appended and the query set.
func join(base *url.URL, escapedPath string, q url.Values) (*url.URL, error) {
	raw := base.Scheme + "://" + base.Host + base.EscapedPath() + escapedPath
	if len(q) > 0 {
		raw += "?" + q.Encode()
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: cannot build a URL under %s", ErrBadReference, redactURL(base))
	}
	return u, nil
}

// escapePath escapes each segment of a slash-separated path.
func escapePath(p string) string {
	segs := strings.Split(p, "/")
	for i, s := range segs {
		segs[i] = url.PathEscape(s)
	}
	return strings.Join(segs, "/")
}
