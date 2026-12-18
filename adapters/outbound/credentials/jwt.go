package credentials

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/ayege/cigua/internal/keyfile"
)

// JWTSource returns the broker's own JWT-SVID for an audience. Cloud
// workload identity federation trusts the SPIRE OIDC issuer, so the broker
// proves its identity with a JWT-SVID instead of a stored key.
type JWTSource interface {
	FetchJWT(ctx context.Context, audience string) (string, error)
}

// FileJWTSource reads a JWT-SVID that spiffe-helper (or the SPIFFE CSI
// driver) keeps fresh on disk. The file is read on every call so rotation
// needs no restart. Dir/<audience>.jwt is preferred when Dir is set, so one
// helper can write one token per audience.
type FileJWTSource struct {
	Path string // a single token file
	Dir  string // optional: one file per audience, named <audience>.jwt
}

// FetchJWT implements JWTSource.
func (f FileJWTSource) FetchJWT(_ context.Context, audience string) (string, error) {
	path := f.Path
	if f.Dir != "" && audience != "" && !strings.ContainsAny(audience, `/\`) {
		if p := f.Dir + "/" + audience + ".jwt"; fileExists(p) {
			path = p
		}
	}
	if path == "" {
		return "", errors.New("no JWT-SVID source configured")
	}
	b, err := os.ReadFile(path) // #nosec G304 -- operator-configured path
	if err != nil {
		return "", fmt.Errorf("read JWT-SVID: %w", err)
	}
	tok := string(keyfile.Trim(b))
	if strings.Count(tok, ".") != 2 {
		return "", errors.New("JWT-SVID file does not hold a JWT")
	}
	return tok, nil
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.Mode().IsRegular()
}

// StaticJWT is a JWTSource for tests and local development.
type StaticJWT string

// FetchJWT implements JWTSource.
func (s StaticJWT) FetchJWT(context.Context, string) (string, error) {
	if s == "" {
		return "", errors.New("empty JWT")
	}
	return string(s), nil
}
