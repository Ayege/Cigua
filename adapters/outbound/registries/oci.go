package registries

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/ayege/cigua/core/ports"
)

// OCI pulls one artifact from an OCI registry (distribution API v2) with the
// standard library and a zstd decoder (ADR-0084): manifest by tag or digest,
// then every layer blob, each checked against its sha256 digest. ECR, Artifact
// Registry, ACR and Harbor are plain OCI registries; they differ only in how
// the user name and password are obtained.
//
// Reference: oci://HOST[:PORT]/REPOSITORY[:TAG][@sha256:HEX].
//
// Tar layers (container images such as KServe modelcars, KitOps ModelKits,
// ModelPack) are unpacked into one tree, a raw layer is written under its
// org.cncf.model.filepath, a layer with an org.opencontainers.image.title
// annotation under that name, and any other layer as blobs/sha256/HEX
// (planLayer in ocilayer.go).
type OCI struct {
	AuthFile    string // docker-config-style JSON: credHelpers, credsStore, auths (credhelper.go)
	UserEnv     string // variables for references the user typed
	PasswordEnv string
	Platform    string // "os/arch" picked from an index ("" = linux/amd64)
	Getenv      func(string) string
	Options
}

var _ ports.ArtifactFetcher = (*OCI)(nil)

// OCIRef is a parsed oci:// reference.
type OCIRef struct {
	Host   string // as written, with port
	Repo   string
	Tag    string // "" when only a digest is given
	Digest string // "sha256:<hex>" or ""
}

const (
	ociPrefix       = "oci://"
	ociTitle        = "org.opencontainers.image.title"
	ociDefaultPlat  = "linux/amd64"
	ociMaxAuthFile  = 1 << 20
	dockerHubHost   = "docker.io"
	dockerHubAPI    = "registry-1.docker.io"
	dockerHubAuth   = "index.docker.io"
	hdrWWWAuth      = "WWW-Authenticate"
	ociClientID     = "cigua" // OAuth2 client_id of a refresh-token request
	hdrContentDgst  = "Docker-Content-Digest"
	mtOCIManifest   = "application/vnd.oci.image.manifest.v1+json"
	mtOCIIndex      = "application/vnd.oci.image.index.v1+json"
	mtDockerMan     = "application/vnd.docker.distribution.manifest.v2+json"
	mtDockerList    = "application/vnd.docker.distribution.manifest.list.v2+json"
	ociAcceptHeader = mtOCIManifest + ", " + mtOCIIndex + ", " + mtDockerMan + ", " + mtDockerList
)

// String renders the pinned form when Digest is set.
func (r OCIRef) String() string {
	s := ociPrefix + r.Host + "/" + r.Repo
	if r.Digest != "" {
		return s + "@" + r.Digest
	}
	return s + ":" + r.Tag
}

// ParseOCIRef parses oci://HOST[:PORT]/REPOSITORY[:TAG][@sha256:HEX].
func ParseOCIRef(ref string) (OCIRef, error) {
	bad := func(why string) (OCIRef, error) {
		return OCIRef{}, fmt.Errorf("%w: %s (want oci://HOST/REPOSITORY[:TAG][@sha256:HEX])", ErrBadReference, why)
	}
	if len(ref) > maxPathLen {
		return bad("reference too long")
	}
	if !hasPrefixFold(ref, ociPrefix) {
		return bad("not an oci:// reference")
	}
	rest := ref[len(ociPrefix):]
	if hasBadRefChar(rest) {
		return bad("reference has a space, control character, backslash, '?' or '#'")
	}
	host, rest, ok := strings.Cut(rest, "/")
	if !ok || !validRegistryHost(host) {
		return bad("invalid registry host")
	}
	out := OCIRef{Host: strings.ToLower(host)}
	if i := strings.LastIndex(rest, "@"); i >= 0 {
		out.Digest = strings.ToLower(rest[i+1:])
		rest = rest[:i]
		if !validDigest(out.Digest) {
			return bad("digest must be sha256:<64 hex>")
		}
	}
	if i := strings.LastIndex(rest, ":"); i > strings.LastIndex(rest, "/") {
		out.Tag = rest[i+1:]
		rest = rest[:i]
		if !validTag(out.Tag) {
			return bad("invalid tag")
		}
	}
	if !validRepository(rest) {
		return bad("invalid repository")
	}
	out.Repo = rest
	if out.Tag == "" && out.Digest == "" {
		out.Tag = "latest"
	}
	return out, nil
}

func validRegistryHost(h string) bool {
	if h == "" || len(h) > 255 {
		return false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if !isAlnum(c) && c != '.' && c != '-' && c != ':' && c != '[' && c != ']' {
			return false
		}
	}
	u, err := url.Parse("https://" + h)
	return err == nil && u.Host == h && u.Hostname() != "" && u.User == nil
}

func validRepository(s string) bool {
	if s == "" || len(s) > 255 || strings.Contains(s, "//") || strings.Contains(s, "..") ||
		s[0] == '/' || s[len(s)-1] == '/' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '.' && c != '_' && c != '-' && c != '/' {
			return false
		}
	}
	return true
}

func validTag(s string) bool {
	if s == "" || len(s) > 128 || s[0] == '.' || s[0] == '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; !isAlnum(c) && c != '.' && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

func validDigest(s string) bool {
	return strings.HasPrefix(s, digestPrefix) && isHex(s[len(digestPrefix):], 64) && s == strings.ToLower(s)
}

type ociDescriptor struct {
	MediaType   string            `json:"mediaType"`
	Digest      string            `json:"digest"`
	Size        int64             `json:"size"`
	Annotations map[string]string `json:"annotations"`
	Platform    *struct {
		Architecture string `json:"architecture"`
		OS           string `json:"os"`
	} `json:"platform"`
}

type ociManifest struct {
	MediaType string          `json:"mediaType"`
	Layers    []ociDescriptor `json:"layers"`
	Manifests []ociDescriptor `json:"manifests"`
}

// decodeOCIManifest validates an image manifest or index: every descriptor
// has a sha256 digest and a size that is not negative.
func decodeOCIManifest(b []byte) (m ociManifest, isIndex bool, err error) {
	if err := decodeJSON(b, &m, "OCI manifest"); err != nil {
		return m, false, err
	}
	isIndex = len(m.Manifests) > 0 || m.MediaType == mtOCIIndex || m.MediaType == mtDockerList
	if isIndex && len(m.Layers) > 0 {
		return m, false, fmt.Errorf("%w: OCI manifest has both layers and manifests", ErrBadResponse)
	}
	if !isIndex && len(m.Layers) == 0 {
		return m, false, fmt.Errorf("%w: OCI manifest has no layers (schema 1 is not supported)", ErrBadResponse)
	}
	for _, d := range append(append([]ociDescriptor{}, m.Layers...), m.Manifests...) {
		if !validDigest(d.Digest) {
			return m, false, fmt.Errorf("%w: OCI descriptor without a sha256 digest", ErrBadResponse)
		}
		if d.Size < 0 {
			return m, false, fmt.Errorf("%w: OCI descriptor with a negative size", ErrBadResponse)
		}
	}
	return m, isIndex, nil
}

// parseChallenge parses a WWW-Authenticate value into its scheme (lower case)
// and parameters.
func parseChallenge(h string) (scheme string, params map[string]string) {
	params = map[string]string{}
	if len(h) > 4096 {
		return "", params
	}
	h = strings.TrimSpace(h)
	scheme, rest, _ := strings.Cut(h, " ")
	scheme = strings.ToLower(scheme)
	for rest != "" {
		rest = strings.TrimLeft(rest, " ,")
		key, after, ok := strings.Cut(rest, "=")
		if !ok {
			break
		}
		key = strings.ToLower(strings.TrimSpace(key))
		var val string
		if strings.HasPrefix(after, `"`) {
			end := strings.Index(after[1:], `"`)
			if end < 0 {
				break
			}
			val, rest = after[1:1+end], after[end+2:]
		} else {
			val, rest, _ = strings.Cut(after, ",")
			val = strings.TrimSpace(val)
		}
		if key != "" {
			params[key] = val
		}
	}
	return scheme, params
}

// decodeOCIToken reads a token-service reply.
func decodeOCIToken(b []byte) (string, error) {
	var v struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err := decodeJSON(b, &v, "registry token reply"); err != nil {
		return "", err
	}
	t := v.Token
	if t == "" {
		t = v.AccessToken
	}
	if t == "" || len(t) > 64<<10 {
		return "", fmt.Errorf("%w: registry token reply has no token", ErrBadResponse)
	}
	for i := 0; i < len(t); i++ {
		if t[i] <= 0x20 || t[i] >= 0x7f {
			return "", fmt.Errorf("%w: registry token is not a header-safe string", ErrBadResponse)
		}
	}
	return t, nil
}

// ociCred is a user name and password, or an identity token: a refresh
// token, exchanged at the registry's token service.
type ociCred struct{ user, pass, token string }

// cred finds credentials for host. Environment credentials are for the
// registry the user named, so they are not offered to a registry that another
// registry's reply pointed to. From the auth file, the host's credential
// helper (credHelpers, else credsStore) is asked first, as Docker does, then
// its "auths" entry.
func (o *OCI) cred(ctx context.Context, host string, untrusted bool) (ociCred, error) {
	if !untrusted && o.Getenv != nil && o.UserEnv != "" {
		if user := o.Getenv(o.UserEnv); user != "" {
			return ociCred{user: user, pass: o.Getenv(o.PasswordEnv)}, nil
		}
	}
	if o.AuthFile == "" {
		return ociCred{}, nil
	}
	f, err := os.Open(o.AuthFile) // #nosec G304 -- operator-configured credentials file
	if err != nil {
		return ociCred{}, fmt.Errorf("%w: cannot read the registry auth file", ErrNotConfigured)
	}
	defer f.Close()
	b, err := readBounded(f, ociMaxAuthFile)
	if err != nil {
		return ociCred{}, fmt.Errorf("registry auth file: %w", err)
	}
	cfg, err := decodeDockerConfig(b)
	if err != nil {
		return ociCred{}, err
	}
	if host == dockerHubHost || host == dockerHubAPI {
		host = dockerHubAuth
	}
	if helper := cfg.helperFor(host); helper != "" {
		c, found, err := runCredentialHelper(ctx, helper, credServerURL(host), o.Limits.withDefaults().RequestTimeout)
		if err != nil || found {
			return c, err
		}
	}
	return cfg.auths[host], nil
}

// ociSession is one pull from one repository.
type ociSession struct {
	c    *client
	base *url.URL
	repo string
	cred ociCred
	auth string // Authorization value once known
}

// get requests a repository path and answers one authentication challenge.
func (s *ociSession) get(ctx context.Context, escapedPath, accept string) (*http.Response, error) {
	u, err := join(s.base, "/v2/"+s.repo+escapedPath, nil)
	if err != nil {
		return nil, err
	}
	var hdr http.Header
	if accept != "" {
		hdr = http.Header{hdrAccept: {accept}}
	}
	resp, err := s.c.get(ctx, u, s.auth, hdr)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusUnauthorized || s.auth != "" {
		return resp, nil
	}
	challenge := resp.Header.Get(hdrWWWAuth)
	drainClose(resp.Body)
	if s.auth, err = s.authenticate(ctx, challenge); err != nil {
		return nil, err
	}
	return s.c.get(ctx, u, s.auth, hdr)
}

// authenticate turns a challenge into an Authorization value. The scope is
// always "pull" on this repository, whatever the registry asks for. An
// identity token goes only to a token service (Bearer), in an OAuth2 POST
// (Docker registry token spec: grant_type=refresh_token), so it is never
// in a URL or a header; user name and password go in a GET with Basic.
func (s *ociSession) authenticate(ctx context.Context, challenge string) (string, error) {
	scheme, p := parseChallenge(challenge)
	basic := ""
	if s.cred.user != "" {
		basic = basicAuth(s.cred.user, s.cred.pass)
	}
	switch scheme {
	case "basic":
		if basic == "" {
			return "", fmt.Errorf("%w: %s needs credentials (an identity token needs a token service)", ErrUnauthorized, s.base.Host)
		}
		return basic, nil
	case "bearer":
		realm, err := url.Parse(p["realm"])
		if err != nil || checkScheme(realm) != nil {
			return "", fmt.Errorf("%w: registry token realm is not an https URL", ErrBadResponse)
		}
		realm.Fragment = ""
		form := url.Values{"scope": {"repository:" + s.repo + ":pull"}}
		if svc := p["service"]; svc != "" {
			form.Set("service", svc)
		}
		var b []byte
		if s.cred.token != "" {
			form.Set("grant_type", "refresh_token")
			form.Set("refresh_token", s.cred.token)
			form.Set("client_id", ociClientID)
			b, err = s.c.postForm(ctx, realm, form)
		} else {
			q := realm.Query()
			for k, v := range form {
				q[k] = v
			}
			realm.RawQuery = q.Encode()
			b, _, err = s.c.getBody(ctx, realm, basic, nil)
		}
		if err != nil {
			return "", fmt.Errorf("registry token service: %w", err)
		}
		token, err := decodeOCIToken(b)
		if err != nil {
			return "", err
		}
		return bearer + token, nil
	}
	return "", fmt.Errorf("%w: %s sent no usable authentication challenge", ErrUnauthorized, s.base.Host)
}

// manifest fetches a manifest and returns its bytes and verified digest.
func (s *ociSession) manifest(ctx context.Context, reference, wantDigest string) ([]byte, string, error) {
	ctx, cancel := context.WithTimeout(ctx, s.c.lim.RequestTimeout)
	defer cancel()
	resp, err := s.get(ctx, "/manifests/"+url.PathEscape(reference), ociAcceptHeader)
	if err != nil {
		return nil, "", err
	}
	defer drainClose(resp.Body)
	if err := statusErr(resp); err != nil {
		return nil, "", err
	}
	b, err := readBounded(resp.Body, s.c.lim.MaxAPIBytes)
	if err != nil {
		return nil, "", fmt.Errorf("OCI manifest: %w", err)
	}
	sum := sha256.Sum256(b)
	got := digestPrefix + hex.EncodeToString(sum[:])
	if wantDigest == "" {
		// A tag: the registry's own header, when it is a sha256, must agree.
		if h := strings.ToLower(resp.Header.Get(hdrContentDgst)); validDigest(h) {
			wantDigest = h
		}
	}
	if wantDigest != "" && got != wantDigest {
		return nil, "", fmt.Errorf("%w: manifest is %s, expected %s", ErrDigestMismatch, got, wantDigest)
	}
	return b, got, nil
}

// Fetch implements ports.ArtifactFetcher.
func (o *OCI) Fetch(ctx context.Context, ref string) (ports.Artifact, error) {
	ctx, cancel := withTotal(ctx, o.Options)
	defer cancel()
	return o.fetch(ctx, ref, false)
}

func (o *OCI) fetch(ctx context.Context, ref string, untrusted bool) (art ports.Artifact, err error) {
	r, err := ParseOCIRef(ref)
	if err != nil {
		return art, err
	}
	apiHost, repo := r.Host, r.Repo
	if apiHost == dockerHubHost || apiHost == dockerHubAuth {
		apiHost = dockerHubAPI
		if !strings.Contains(repo, "/") {
			repo = "library/" + repo
		}
	}
	scheme := schemeHTTPS
	if h, perr := url.Parse("//" + apiHost); perr == nil && isLoopbackHost(h.Hostname()) {
		scheme = schemeHTTP // loopback only: local test registries
	}
	base, err := parseBaseURL(scheme+"://"+apiHost, "OCI registry")
	if err != nil {
		return art, fmt.Errorf("%w: %w", ErrBadReference, err)
	}
	cred, err := o.cred(ctx, r.Host, untrusted)
	if err != nil {
		return art, err
	}
	var trusted []*url.URL
	if !untrusted {
		trusted = append(trusted, base)
	}
	c := newClient(o.Options, trusted...)
	defer c.close()
	s := &ociSession{c: c, base: base, repo: repo, cred: cred}

	reference := r.Digest
	if reference == "" {
		reference = r.Tag
	}
	body, top, err := s.manifest(ctx, reference, r.Digest)
	if err != nil {
		return art, fmt.Errorf("oci %s/%s: %w", r.Host, r.Repo, err)
	}
	m, isIndex, err := decodeOCIManifest(body)
	if err != nil {
		return art, err
	}
	o.logf("oci://%s/%s reference %q pinned to %s", r.Host, r.Repo, reference, top)
	if isIndex {
		child, perr := pickPlatform(m.Manifests, o.Platform)
		if perr != nil {
			return art, perr
		}
		if body, _, err = s.manifest(ctx, child, child); err != nil {
			return art, fmt.Errorf("oci %s/%s: %w", r.Host, r.Repo, err)
		}
		if m, isIndex, err = decodeOCIManifest(body); err != nil {
			return art, err
		}
		if isIndex {
			return art, fmt.Errorf("%w: nested OCI index", ErrBadResponse)
		}
	}
	if len(m.Layers) > c.lim.MaxFiles {
		return art, fmt.Errorf("%w: artifact has %d layers, limit %d", ErrLimit, len(m.Layers), c.lim.MaxFiles)
	}
	var announced int64
	for _, l := range m.Layers {
		if announced += l.Size; announced > c.lim.MaxTotalBytes || announced < 0 {
			return art, fmt.Errorf("%w: artifact is larger than %d bytes", ErrLimit, c.lim.MaxTotalBytes)
		}
	}

	dst, err := newDest(c.lim, o.TempDir)
	if err != nil {
		return art, err
	}
	defer func() {
		if err != nil {
			dst.discard()
		}
	}()
	for _, l := range m.Layers {
		p, perr := planLayer(l)
		if perr != nil {
			return art, perr
		}
		if _, dup := dst.sums[p.name]; dup && p.blob {
			continue // the same untitled blob listed twice
		}
		var u unpacked
		if p.tar || p.gzip || p.zstd {
			u, err = s.unpack(ctx, dst, l, p)
		} else {
			err = s.blob(ctx, dst, p.name, l.Digest, l.Size)
		}
		if err != nil {
			return art, fmt.Errorf("oci %s/%s: %w", r.Host, r.Repo, err)
		}
		if u.skipped > 0 {
			o.logf("oci layer %s: %d links and devices not written", l.Digest, u.skipped)
		}
		if len(u.removed) > 0 {
			o.logf("oci layer %s: whiteouts removed %d files of earlier layers: %s", l.Digest, len(u.removed), strings.Join(u.removed, ", "))
		}
	}
	dir, err := dst.finish()
	if err != nil {
		return art, err
	}
	r.Digest = top
	return ports.Artifact{Ref: r.String(), Path: dir, Digest: top}, nil
}

// blob downloads one blob as one file and checks its size and digest.
func (s *ociSession) blob(ctx context.Context, dst *dest, name, digest string, size int64) error {
	if _, err := dst.reserve(name, size); err != nil {
		return err
	}
	body, err := s.blobBody(ctx, digest)
	if err != nil {
		return err
	}
	defer drainClose(body)
	return dst.write(name, body, size, digest[len(digestPrefix):])
}

// blobBody requests a blob. The caller closes the body.
func (s *ociSession) blobBody(ctx context.Context, digest string) (io.ReadCloser, error) {
	resp, err := s.get(ctx, "/blobs/"+digest, "")
	if err != nil {
		return nil, err
	}
	if err := statusErr(resp); err != nil {
		drainClose(resp.Body)
		return nil, err
	}
	return resp.Body, nil
}

// pickPlatform chooses one manifest of an index: the only one, or the one for
// platform. Attestation manifests (platform unknown/unknown) are skipped.
func pickPlatform(ms []ociDescriptor, platform string) (string, error) {
	if platform == "" {
		platform = ociDefaultPlat
	}
	var real []ociDescriptor
	for _, d := range ms {
		if d.Platform != nil && d.Platform.OS == "unknown" {
			continue
		}
		real = append(real, d)
	}
	if len(real) == 1 {
		return real[0].Digest, nil
	}
	for _, d := range real {
		if d.Platform != nil && d.Platform.OS+"/"+d.Platform.Architecture == platform {
			return d.Digest, nil
		}
	}
	return "", fmt.Errorf("%w: OCI index has %d manifests and none for %s", ErrNotFound, len(real), platform)
}
