// Package registries implements ports.ArtifactFetcher for model registries:
// Hugging Face Hub (hf://), MLflow Model Registry (mlflow://, models:/),
// Kubeflow Model Registry (kfmr://), OCI registries (oci://) and plain HTTPS
// files (https://). HFProvenance is a ports.InventorySource over the same
// Hub client.
//
// Everything a registry returns is treated as hostile input. See http.go for
// the network rules and store.go for the limits and the file-name rules.
package registries

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"

	"github.com/ayege/cigua/core/ports"
)

// Reference schemes.
const (
	SchemeHF       = "hf"
	SchemeMLflow   = "mlflow"
	SchemeModels   = "models" // MLflow's own "models:/NAME/VERSION" and "models:/NAME@ALIAS" forms
	SchemeKubeflow = "kfmr"
	SchemeOCI      = "oci"
	SchemeHTTPS    = schemeHTTPS
)

// Options are shared by every fetcher.
type Options struct {
	Limits Limits
	// AllowPrivateNetworks lets redirect targets and URIs named by a registry
	// reply resolve to private, loopback or link-local addresses. Hosts the
	// operator configured or typed are always allowed.
	AllowPrivateNetworks bool
	UserAgent            string
	// TempDir is the parent of the per-fetch directory ("" = os.TempDir()).
	TempDir string
	// Proxy carries https requests through an HTTP proxy (nil = direct).
	// Targets are checked as without one (proxyFor in http.go).
	Proxy *Proxy
	// Log receives progress lines such as the pinned revision. It never
	// receives a token or a query string. Nil discards them.
	Log func(format string, args ...any)

	resolver  resolver              // tests
	transport func(*http.Transport) // tests
}

func (o Options) logf(format string, args ...any) {
	if o.Log != nil {
		o.Log(format, args...)
	}
}

// Config builds a Dispatcher. Tokens are named by environment variable and
// read through Getenv at fetch time; a reference never carries a credential.
type Config struct {
	Options
	Getenv func(string) string // nil = os.Getenv

	HFEndpoint string // "" = https://huggingface.co
	HFTokenEnv string // e.g. HF_TOKEN

	MLflowURL         string // tracking server base URL
	MLflowTokenEnv    string // bearer token
	MLflowUserEnv     string // basic auth, used when no token is set
	MLflowPasswordEnv string

	KubeflowURL      string // Model Registry base URL
	KubeflowTokenEnv string

	OCIAuthFile    string // docker-config-style JSON file ("" = none)
	OCIUserEnv     string // used for references the user typed, not for URIs a registry names
	OCIPasswordEnv string
	OCIPlatform    string // "os/arch" picked from an image index ("" = linux/amd64)
}

// fetcher is one scheme's implementation. untrusted is true when ref came
// from a registry reply rather than from the user.
type fetcher interface {
	fetch(ctx context.Context, ref string, untrusted bool) (ports.Artifact, error)
}

// Dispatcher routes a reference to the fetcher that owns its scheme.
type Dispatcher struct {
	opts     Options
	fetchers map[string]fetcher

	mu   sync.Mutex
	dirs map[string]bool // directories this dispatcher created
}

var _ ports.ArtifactFetcher = (*Dispatcher)(nil)

func (cfg Config) getenv() func(string) string {
	if cfg.Getenv == nil {
		return os.Getenv
	}
	return cfg.Getenv
}

// huggingFace is the Hub client cfg configures (fetcher and HFProvenance).
func (cfg Config) huggingFace() *HuggingFace {
	return &HuggingFace{Endpoint: cfg.HFEndpoint, TokenEnv: cfg.HFTokenEnv, Getenv: cfg.getenv(), Options: cfg.Options}
}

// New wires every fetcher. A registry without configuration still parses its
// references and then fails with ErrNotConfigured.
func New(cfg Config) *Dispatcher {
	getenv := cfg.getenv()
	d := &Dispatcher{opts: cfg.Options, dirs: map[string]bool{}}
	mlflow := &MLflow{BaseURL: cfg.MLflowURL, TokenEnv: cfg.MLflowTokenEnv, UserEnv: cfg.MLflowUserEnv,
		PasswordEnv: cfg.MLflowPasswordEnv, Getenv: getenv, Options: cfg.Options}
	d.fetchers = map[string]fetcher{
		SchemeHF:     cfg.huggingFace(),
		SchemeMLflow: mlflow,
		SchemeModels: mlflow,
		SchemeOCI: &OCI{AuthFile: cfg.OCIAuthFile, UserEnv: cfg.OCIUserEnv, PasswordEnv: cfg.OCIPasswordEnv,
			Platform: cfg.OCIPlatform, Getenv: getenv, Options: cfg.Options},
		SchemeHTTPS: &HTTPS{Options: cfg.Options},
		SchemeKubeflow: &Kubeflow{BaseURL: cfg.KubeflowURL, TokenEnv: cfg.KubeflowTokenEnv, Getenv: getenv,
			Options: cfg.Options, Next: d.fetchUntrusted},
	}
	return d
}

// SchemeOf returns the registry scheme of ref, or "" when ref is not a
// registry reference (for example a local path).
func SchemeOf(ref string) string {
	scheme, rest, ok := strings.Cut(ref, ":")
	if !ok {
		return ""
	}
	scheme = strings.ToLower(scheme)
	switch scheme {
	case SchemeModels:
		if strings.HasPrefix(rest, "/") {
			return scheme
		}
	case SchemeHF, SchemeMLflow, SchemeKubeflow, SchemeOCI, SchemeHTTPS:
		if strings.HasPrefix(rest, "//") {
			return scheme
		}
	}
	return ""
}

// IsRemote reports whether ref names a registry rather than a local path.
func IsRemote(ref string) bool { return SchemeOf(ref) != "" }

// Fetch implements ports.ArtifactFetcher. Artifact.Path is a fresh directory
// (mode 0700) that the caller removes with Remove. Artifact.Ref is the pinned
// form of ref (commit or manifest digest) where the registry has one.
func (d *Dispatcher) Fetch(ctx context.Context, ref string) (ports.Artifact, error) {
	ctx, cancel := context.WithTimeout(ctx, d.opts.Limits.withDefaults().TotalTimeout)
	defer cancel()
	return d.route(ctx, ref, false)
}

// untrustedSchemes are the schemes a registry reply may point to.
var untrustedSchemes = map[string]bool{SchemeOCI: true, SchemeHF: true, SchemeHTTPS: true}

// fetchUntrusted resolves a URI taken from a registry reply.
func (d *Dispatcher) fetchUntrusted(ctx context.Context, uri string) (ports.Artifact, error) {
	if !untrustedSchemes[SchemeOf(uri)] {
		return ports.Artifact{}, fmt.Errorf("%w: %q", ErrUnownedScheme, schemeForError(uri))
	}
	return d.route(ctx, uri, true)
}

func (d *Dispatcher) route(ctx context.Context, ref string, untrusted bool) (ports.Artifact, error) {
	f, ok := d.fetchers[SchemeOf(ref)]
	if !ok {
		return ports.Artifact{}, fmt.Errorf("%w: %q", ErrUnownedScheme, schemeForError(ref))
	}
	art, err := f.fetch(ctx, ref, untrusted)
	if err != nil {
		return ports.Artifact{}, err
	}
	d.mu.Lock()
	d.dirs[art.Path] = true
	d.mu.Unlock()
	return art, nil
}

// Remove deletes the directory of an artifact this dispatcher fetched. It
// does nothing for any other path.
func (d *Dispatcher) Remove(a ports.Artifact) error {
	d.mu.Lock()
	owned := d.dirs[a.Path]
	delete(d.dirs, a.Path)
	d.mu.Unlock()
	if !owned {
		return nil
	}
	return os.RemoveAll(a.Path)
}

// schemeForError returns only the scheme of an unusable reference: the rest
// may hold a credential someone pasted into a URL.
func schemeForError(ref string) string {
	scheme, _, ok := strings.Cut(ref, ":")
	if !ok || len(scheme) > 32 {
		return "(none)"
	}
	for _, r := range scheme {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '+' && r != '-' && r != '.' {
			return "(none)"
		}
	}
	return scheme
}

// hasBadRefChar rejects characters no reference form uses.
func hasBadRefChar(s string) bool {
	for _, r := range s {
		if r <= 0x20 || r == 0x7f || r == '\\' || r == '?' || r == '#' {
			return true
		}
	}
	return false
}

// withTotal applies the total deadline for a fetcher used on its own.
func withTotal(ctx context.Context, o Options) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, o.Limits.withDefaults().TotalTimeout)
}

func bearerAuth(token string) string {
	if token == "" {
		return ""
	}
	return bearer + token
}
