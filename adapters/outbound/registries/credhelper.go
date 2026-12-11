package registries

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// dockerConfig is what Cigua reads of a docker config file: credentials per
// host ("auths": a user name and password, or an identity token), the
// default credential helper ("credsStore") and helpers per host
// ("credHelpers").
type dockerConfig struct {
	auths   map[string]ociCred
	store   string
	helpers map[string]string
}

// decodeDockerConfig reads a docker-config-style file. Keys are reduced to
// the host, as `docker login` may store a URL ("https://index.docker.io/v1/").
func decodeDockerConfig(b []byte) (dockerConfig, error) {
	var v struct {
		Auths map[string]struct {
			Auth          string `json:"auth"`
			Username      string `json:"username"`
			Password      string `json:"password"`
			IdentityToken string `json:"identitytoken"`
		} `json:"auths"`
		CredsStore  string            `json:"credsStore"`
		CredHelpers map[string]string `json:"credHelpers"`
	}
	if err := decodeJSON(b, &v, "registry auth file"); err != nil {
		return dockerConfig{}, err
	}
	out := dockerConfig{auths: map[string]ociCred{}, store: v.CredsStore, helpers: map[string]string{}}
	for key, a := range v.Auths {
		c := ociCred{user: a.Username, pass: a.Password, token: a.IdentityToken}
		if a.Auth != "" {
			raw, err := base64.StdEncoding.DecodeString(a.Auth)
			if err != nil {
				continue
			}
			c.user, c.pass, _ = strings.Cut(string(raw), ":")
		}
		if host := configHost(key); host != "" && (c.user != "" || c.token != "") {
			out.auths[host] = c
		}
	}
	for key, helper := range v.CredHelpers {
		if host := configHost(key); host != "" {
			out.helpers[host] = helper
		}
	}
	return out, nil
}

// configHost reduces a docker config key to its lower-case host[:port].
func configHost(key string) string {
	host := strings.TrimPrefix(strings.TrimPrefix(strings.ToLower(key), "https://"), "http://")
	host, _, _ = strings.Cut(host, "/")
	return host
}

// helperFor returns the credential helper Docker would ask for host: its
// credHelpers entry, else credsStore ("" when neither is set).
func (c dockerConfig) helperFor(host string) string {
	if h, ok := c.helpers[host]; ok {
		return h
	}
	return c.store
}

const (
	credHelperPrefix  = "docker-credential-" // #nosec G101 -- a program name prefix, not a credential
	maxHelperOutput   = 64 << 10
	identityTokenUser = "<token>"
	helperNotFound    = "credentials not found"
)

// validHelperName accepts the names credential helpers use (desktop,
// osxkeychain, ecr-login, gcloud, acr-env): no path, no space, no shell
// syntax, so the name cannot point outside PATH.
func validHelperName(s string) bool {
	if s == "" || len(s) > 64 || s[0] == '.' || s[0] == '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; !isAlnum(c) && c != '.' && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

// credServerURL is the key a helper stores host under: Docker Hub's v1 URL,
// the host for any other registry.
func credServerURL(host string) string {
	if host == dockerHubAuth {
		return "https://" + dockerHubAuth + "/v1/"
	}
	return host
}

// boundedBuffer keeps at most max bytes and records that more were written.
type boundedBuffer struct {
	buf      bytes.Buffer
	max      int
	overflow bool
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	if room := b.max - b.buf.Len(); len(p) > room {
		b.overflow = true
		p = p[:max(room, 0)]
	}
	b.buf.Write(p)
	return len(p), nil
}

// runCredentialHelper runs `docker-credential-NAME get` from PATH with the
// server URL on stdin, as Docker does: no shell, within timeout, stdout
// bounded, stderr discarded. found is false when the helper has no
// credentials for the server. An error never quotes the helper's output,
// which may hold the secret.
func runCredentialHelper(ctx context.Context, name, serverURL string, timeout time.Duration) (c ociCred, found bool, err error) {
	fail := func(format string, a ...any) (ociCred, bool, error) {
		return ociCred{}, false, fmt.Errorf("%w: credential helper %s%s: %s", ErrNotConfigured, credHelperPrefix, name, fmt.Sprintf(format, a...))
	}
	if !validHelperName(name) {
		return ociCred{}, false, fmt.Errorf("%w: credential helper name is not a plain name", ErrNotConfigured)
	}
	bin, err := exec.LookPath(credHelperPrefix + name)
	if err != nil {
		return fail("not found on PATH")
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "get") // #nosec G204 -- validated helper name, found on PATH, as Docker runs it
	cmd.Stdin = strings.NewReader(serverURL)
	out := &boundedBuffer{max: maxHelperOutput}
	cmd.Stdout = out
	cmd.WaitDelay = time.Second // a helper's child holding stdout open cannot hang the fetch
	runErr := cmd.Run()
	switch {
	case ctx.Err() != nil:
		return fail("no answer within %s", timeout)
	case out.overflow:
		return fail("answer is larger than %d bytes", maxHelperOutput)
	case runErr != nil && strings.Contains(out.buf.String(), helperNotFound):
		return ociCred{}, false, nil
	case runErr != nil:
		var exit *exec.ExitError
		if errors.As(runErr, &exit) {
			return fail("exit status %d", exit.ExitCode())
		}
		return fail("did not run")
	}
	var v struct {
		Username string `json:"Username"`
		Secret   string `json:"Secret"`
	}
	if json.Unmarshal(out.buf.Bytes(), &v) != nil {
		return fail("answer is not JSON")
	}
	switch {
	case v.Username == identityTokenUser && v.Secret != "":
		return ociCred{token: v.Secret}, true, nil // a refresh token (B545)
	case v.Username == "" || v.Secret == "" || strings.Contains(v.Username, ":"):
		return fail("answer has no usable user name and secret")
	}
	return ociCred{user: v.Username, pass: v.Secret}, true, nil
}
