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
	if g.allowPrivate || g.trusted[strings.ToLower(addr)] {
		return g.dialer.DialContext(ctx, network, addr)
	}
	host, port, err := net.SplitHostPort(addr)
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
	for _, u := range trusted {
		if u != nil {
			g.trusted[hostPort(u)] = true
		}
	}
	tr := &http.Transport{
		// No proxy: the address check must see the real destination.
		Proxy:                  nil,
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
	if err := checkScheme(u); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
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
	ctx, cancel := context.WithTimeout(ctx, c.lim.RequestTimeout)
	defer cancel()
	if hdr == nil {
		hdr = http.Header{hdrAccept: {mimeJSON}}
	}
	resp, err := c.get(ctx, u, auth, hdr)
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
