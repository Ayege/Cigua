package registries

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/ayege/cigua/core/ports"
)

// MLflow fetches a registered model version through an MLflow tracking
// server (REST API 2.0) and its mlflow-artifacts proxy.
//
// Reference: mlflow://MODEL/VERSION or models:/MODEL/VERSION. VERSION is a
// number. Percent-encode special characters of MODEL (a space is %20).
type MLflow struct {
	BaseURL     string // tracking server; never taken from the reference
	TokenEnv    string // bearer token variable
	UserEnv     string // basic auth variables, used when no token is set
	PasswordEnv string
	Getenv      func(string) string
	// Next resolves an artifact URI the tracking server does not proxy
	// (nil = refuse it).
	Next func(ctx context.Context, uri string) (ports.Artifact, error)
	Options
}

var _ ports.ArtifactFetcher = (*MLflow)(nil)

// ModelVersionRef names a model version in MLflow or Kubeflow Model Registry.
type ModelVersionRef struct {
	Model, Version string
}

const (
	mlflowPrefix    = "mlflow://"
	modelsPrefix    = "models:/"
	maxRegistryName = 256
)

// ParseMLflowRef parses mlflow://MODEL/VERSION and models:/MODEL/VERSION.
func ParseMLflowRef(ref string) (ModelVersionRef, error) {
	var rest string
	switch {
	case hasPrefixFold(ref, mlflowPrefix):
		rest = ref[len(mlflowPrefix):]
	case hasPrefixFold(ref, modelsPrefix):
		rest = ref[len(modelsPrefix):]
	default:
		return ModelVersionRef{}, fmt.Errorf("%w: want mlflow://MODEL/VERSION", ErrBadReference)
	}
	r, err := parseModelVersion(rest)
	if err != nil {
		return r, fmt.Errorf("%w (want mlflow://MODEL/VERSION)", err)
	}
	if len(r.Version) > 18 {
		return ModelVersionRef{}, fmt.Errorf("%w: MLflow version must be a number", ErrBadReference)
	}
	for i := 0; i < len(r.Version); i++ {
		if r.Version[i] < '0' || r.Version[i] > '9' {
			return ModelVersionRef{}, fmt.Errorf("%w: MLflow version must be a number", ErrBadReference)
		}
	}
	return r, nil
}

func hasPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}

// parseModelVersion splits "MODEL/VERSION", percent-decoding both parts.
func parseModelVersion(rest string) (ModelVersionRef, error) {
	bad := func(why string) (ModelVersionRef, error) {
		return ModelVersionRef{}, fmt.Errorf("%w: %s", ErrBadReference, why)
	}
	if len(rest) > 4*maxRegistryName {
		return bad("reference too long")
	}
	if hasBadRefChar(rest) {
		return bad("reference has a space, control character, backslash, '?' or '#'")
	}
	model, version, ok := strings.Cut(rest, "/")
	if !ok || strings.Contains(version, "/") {
		return bad("expected exactly MODEL/VERSION")
	}
	var out ModelVersionRef
	var err error
	if out.Model, err = decodeRegistryName(model); err != nil {
		return bad("invalid model name")
	}
	if out.Version, err = decodeRegistryName(version); err != nil {
		return bad("invalid version")
	}
	return out, nil
}

func decodeRegistryName(s string) (string, error) {
	v, err := url.PathUnescape(s)
	if err != nil || v == "" || len(v) > maxRegistryName || !utf8.ValidString(v) {
		return "", ErrBadReference
	}
	for _, r := range v {
		if r < 0x20 || r == 0x7f || r == '/' || r == '\\' {
			return "", ErrBadReference
		}
	}
	return v, nil
}

// flexInt64 accepts a JSON number or a decimal string (protobuf JSON writes
// int64 as a string).
type flexInt64 int64

func (f *flexInt64) UnmarshalJSON(b []byte) error {
	b = bytes.Trim(b, `"`)
	if len(b) == 0 || string(b) == "null" {
		*f = -1
		return nil
	}
	n, err := strconv.ParseInt(string(b), 10, 64)
	if err != nil {
		return err
	}
	*f = flexInt64(n)
	return nil
}

// decodeMLflowVersion reads model-versions/get and returns the status.
func decodeMLflowVersion(b []byte) (status string, err error) {
	var v struct {
		ModelVersion *struct {
			Status string `json:"status"`
		} `json:"model_version"`
	}
	if err := decodeJSON(b, &v, "MLflow model version"); err != nil {
		return "", err
	}
	if v.ModelVersion == nil {
		return "", fmt.Errorf("%w: MLflow reply has no model_version", ErrBadResponse)
	}
	return v.ModelVersion.Status, nil
}

// decodeMLflowDownloadURI reads model-versions/get-download-uri.
func decodeMLflowDownloadURI(b []byte) (string, error) {
	var v struct {
		ArtifactURI string `json:"artifact_uri"`
	}
	if err := decodeJSON(b, &v, "MLflow download URI"); err != nil {
		return "", err
	}
	if v.ArtifactURI == "" || len(v.ArtifactURI) > 4*maxPathLen {
		return "", fmt.Errorf("%w: MLflow reply has no usable artifact_uri", ErrBadResponse)
	}
	return v.ArtifactURI, nil
}

type mlflowEntry struct {
	Path  string
	IsDir bool
	Size  int64 // -1 = not announced
}

// decodeMLflowList reads a mlflow-artifacts listing. Every path is validated.
func decodeMLflowList(b []byte) ([]mlflowEntry, error) {
	var v struct {
		Files []struct {
			Path     string     `json:"path"`
			IsDir    bool       `json:"is_dir"`
			FileSize *flexInt64 `json:"file_size"`
		} `json:"files"`
	}
	if err := decodeJSON(b, &v, "MLflow artifact list"); err != nil {
		return nil, err
	}
	out := make([]mlflowEntry, 0, len(v.Files))
	for _, f := range v.Files {
		p, err := safeRelPath(f.Path)
		if err != nil {
			return nil, err
		}
		e := mlflowEntry{Path: p, IsDir: f.IsDir, Size: -1}
		if f.FileSize != nil && !f.IsDir {
			if e.Size = int64(*f.FileSize); e.Size < -1 {
				return nil, fmt.Errorf("%w: file %q has a negative size", ErrBadResponse, p)
			}
		}
		out = append(out, e)
	}
	return out, nil
}

const mlflowArtifactsScheme = "mlflow-artifacts"

// mlflowProxyRoot returns the artifact root path when uri is served by the
// tracking server's own artifact proxy, and ok=false for any other store.
func mlflowProxyRoot(uri string, base *url.URL) (root string, ok bool, err error) {
	u, perr := url.Parse(uri)
	if perr != nil {
		return "", false, fmt.Errorf("%w: MLflow artifact_uri is not a URI", ErrBadResponse)
	}
	if !strings.EqualFold(u.Scheme, mlflowArtifactsScheme) {
		return "", false, nil
	}
	if u.Host != "" && !strings.EqualFold(u.Host, base.Host) {
		return "", false, fmt.Errorf("%w: artifact_uri names another artifact server; only the configured tracking server is used", ErrBlockedAddress)
	}
	if u.RawQuery != "" || u.User != nil {
		return "", false, fmt.Errorf("%w: MLflow artifact_uri has a query or credentials", ErrBadResponse)
	}
	root, err = safeRelPath(strings.Trim(u.Path, "/"))
	if err != nil {
		return "", false, err
	}
	return root, true, nil
}

func (m *MLflow) auth() string {
	if m.Getenv == nil {
		return ""
	}
	if m.TokenEnv != "" {
		if t := m.Getenv(m.TokenEnv); t != "" {
			return bearerAuth(t)
		}
	}
	if m.UserEnv != "" {
		if user := m.Getenv(m.UserEnv); user != "" {
			return basicAuth(user, m.Getenv(m.PasswordEnv))
		}
	}
	return ""
}

func basicAuth(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

// Fetch implements ports.ArtifactFetcher.
func (m *MLflow) Fetch(ctx context.Context, ref string) (ports.Artifact, error) {
	ctx, cancel := withTotal(ctx, m.Options)
	defer cancel()
	return m.fetch(ctx, ref, false)
}

const (
	mlflowAPI       = "/api/2.0/mlflow/model-versions/"
	mlflowArtifacts = "/api/2.0/mlflow-artifacts/artifacts"
	mlflowReady     = "READY"
)

func (m *MLflow) fetch(ctx context.Context, ref string, _ bool) (art ports.Artifact, err error) {
	r, err := ParseMLflowRef(ref)
	if err != nil {
		return art, err
	}
	base, err := parseBaseURL(m.BaseURL, "MLflow tracking URL")
	if err != nil {
		return art, err
	}
	auth := m.auth()
	c := newClient(m.Options, base)
	defer c.close()
	q := url.Values{"name": {r.Model}, "version": {r.Version}}

	call := func(endpoint string) ([]byte, error) {
		u, jerr := join(base, mlflowAPI+endpoint, q)
		if jerr != nil {
			return nil, jerr
		}
		b, _, gerr := c.getBody(ctx, u, auth, nil)
		if gerr != nil {
			return nil, fmt.Errorf("mlflow model %q version %s: %w", r.Model, r.Version, gerr)
		}
		return b, nil
	}
	b, err := call("get")
	if err != nil {
		return art, err
	}
	status, err := decodeMLflowVersion(b)
	if err != nil {
		return art, err
	}
	if status != "" && status != mlflowReady {
		return art, fmt.Errorf("%w: MLflow model version is not READY", ErrBadResponse)
	}
	if b, err = call("get-download-uri"); err != nil {
		return art, err
	}
	uri, err := decodeMLflowDownloadURI(b)
	if err != nil {
		return art, err
	}
	root, proxied, err := mlflowProxyRoot(uri, base)
	if err != nil {
		return art, err
	}
	pinned := mlflowPrefix + url.PathEscape(r.Model) + "/" + r.Version
	if !proxied {
		if m.Next == nil {
			return art, fmt.Errorf("%w: %q (the MLflow artifact store is not served by the tracking server; start it with --serve-artifacts)",
				ErrUnownedScheme, schemeForError(uri))
		}
		if art, err = m.Next(ctx, uri); err != nil {
			return ports.Artifact{}, fmt.Errorf("mlflow artifact store: %w", err)
		}
		art.Ref = pinned
		return art, nil
	}

	dst, err := newDest(c.lim, m.TempDir)
	if err != nil {
		return art, err
	}
	defer func() {
		if err != nil {
			dst.discard()
		}
	}()
	if err = m.walk(ctx, c, base, auth, root, dst); err != nil {
		return art, err
	}
	dir, err := dst.finish()
	if err != nil {
		return art, err
	}
	return ports.Artifact{Ref: pinned, Path: dir, Digest: dst.digest()}, nil
}

// walk lists the artifact tree breadth-first and downloads every file. The
// number of directories and files is bounded by MaxFiles.
func (m *MLflow) walk(ctx context.Context, c *client, base *url.URL, auth, root string, dst *dest) error {
	type dir struct {
		rel   string
		depth int
	}
	queue := []dir{{}}
	seen := 0
	for len(queue) > 0 {
		d := queue[0]
		queue = queue[1:]
		remote := root
		if d.rel != "" {
			remote += "/" + d.rel
		}
		u, err := join(base, mlflowArtifacts, url.Values{"path": {remote}})
		if err != nil {
			return err
		}
		b, _, err := c.getBody(ctx, u, auth, nil)
		if err != nil {
			return fmt.Errorf("mlflow artifacts: %w", err)
		}
		entries, err := decodeMLflowList(b)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if seen++; seen > c.lim.MaxFiles {
				return fmt.Errorf("%w: more than %d entries", ErrLimit, c.lim.MaxFiles)
			}
			rel := e.Path
			if d.rel != "" {
				rel = d.rel + "/" + e.Path
			}
			if _, err := safeRelPath(rel); err != nil {
				return err
			}
			if e.IsDir {
				if d.depth+1 >= maxPathDepth {
					return fmt.Errorf("%w: artifact tree is deeper than %d", ErrLimit, maxPathDepth)
				}
				queue = append(queue, dir{rel: rel, depth: d.depth + 1})
				continue
			}
			fu, err := join(base, mlflowArtifacts+"/"+escapePath(root+"/"+rel), nil)
			if err != nil {
				return err
			}
			if err := download(ctx, c, fu, auth, dst, rel, e.Size, ""); err != nil {
				return err
			}
		}
	}
	return nil
}

var _ json.Unmarshaler = (*flexInt64)(nil)
