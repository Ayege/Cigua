package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/ayege/cigua/adapters/outbound/registries"
	"github.com/ayege/cigua/core/ports"
)

// Environment variables that configure registry fetching. Tokens are read by
// name at fetch time and never taken from a reference.
const (
	envHFEndpoint    = "HF_ENDPOINT"
	envHFToken       = "HF_TOKEN" // #nosec G101 -- variable name, not a credential
	envMLflowURL     = "MLFLOW_TRACKING_URI"
	envMLflowToken   = "MLFLOW_TRACKING_TOKEN" // #nosec G101 -- variable name
	envMLflowUser    = "MLFLOW_TRACKING_USERNAME"
	envMLflowPass    = "MLFLOW_TRACKING_PASSWORD" // #nosec G101 -- variable name
	envKFMRURL       = "CIGUA_KFMR_URL"
	envKFMRToken     = "CIGUA_KFMR_TOKEN" // #nosec G101 -- variable name
	envOCIAuthFile   = "CIGUA_REGISTRY_AUTH_FILE"
	envOCIUser       = "CIGUA_REGISTRY_USERNAME"
	envOCIPass       = "CIGUA_REGISTRY_PASSWORD" // #nosec G101 -- variable name
	envOCIPlatform   = "CIGUA_REGISTRY_PLATFORM"
	envFetchMaxBytes = "CIGUA_FETCH_MAX_BYTES"
	envFetchMaxFiles = "CIGUA_FETCH_MAX_FILES"
	envFetchTimeout  = "CIGUA_FETCH_TIMEOUT"
	envFetchPrivate  = "CIGUA_FETCH_ALLOW_PRIVATE"
)

// registryConfig reads the fetch configuration. A value that does not parse
// is an error: a limit is never silently replaced by its default.
func registryConfig(getenv func(string) string) (registries.Config, error) {
	cfg := registries.Config{
		Getenv:     getenv,
		HFEndpoint: getenv(envHFEndpoint), HFTokenEnv: envHFToken,
		MLflowURL: getenv(envMLflowURL), MLflowTokenEnv: envMLflowToken,
		MLflowUserEnv: envMLflowUser, MLflowPasswordEnv: envMLflowPass,
		KubeflowURL: getenv(envKFMRURL), KubeflowTokenEnv: envKFMRToken,
		OCIAuthFile: getenv(envOCIAuthFile), OCIUserEnv: envOCIUser, OCIPasswordEnv: envOCIPass,
		OCIPlatform: getenv(envOCIPlatform),
	}
	cfg.UserAgent = "cigua/" + version
	cfg.Log = func(format string, args ...any) { fmt.Fprintf(os.Stderr, "fetch: "+format+"\n", args...) }
	if cfg.OCIAuthFile == "" {
		cfg.OCIAuthFile = defaultDockerConfig(getenv)
	}
	if v := getenv(envFetchMaxBytes); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n <= 0 {
			return cfg, fmt.Errorf("%s must be a positive number of bytes", envFetchMaxBytes)
		}
		cfg.Limits.MaxTotalBytes, cfg.Limits.MaxFileBytes = n, n
	}
	if v := getenv(envFetchMaxFiles); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			return cfg, fmt.Errorf("%s must be a positive number", envFetchMaxFiles)
		}
		cfg.Limits.MaxFiles = n
	}
	if v := getenv(envFetchTimeout); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			return cfg, fmt.Errorf("%s must be a duration such as 10m", envFetchTimeout)
		}
		cfg.Limits.TotalTimeout = d
	}
	proxy, err := registries.ProxyFromEnv(getenv)
	if err != nil {
		return cfg, err
	}
	cfg.Proxy = proxy
	if v := getenv(envFetchPrivate); v != "" {
		allow, err := strconv.ParseBool(v)
		if err != nil {
			return cfg, fmt.Errorf("%s must be true or false", envFetchPrivate)
		}
		cfg.AllowPrivateNetworks = allow
	}
	return cfg, nil
}

// defaultDockerConfig returns the docker config file when it exists.
func defaultDockerConfig(getenv func(string) string) string {
	dir := getenv("DOCKER_CONFIG")
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return ""
		}
		dir = filepath.Join(home, ".docker")
	}
	p := filepath.Join(dir, "config.json")
	if _, err := os.Stat(p); err != nil {
		return ""
	}
	return p
}

// resolveArtifact turns a model reference into a local artifact. A registry
// reference (hf://, mlflow://, models:/, kfmr://, oci://, https://) is fetched
// into a temporary directory that release removes; a local path is checked
// and returned as it is.
func resolveArtifact(ctx context.Context, ref string) (art ports.Artifact, release func(), err error) {
	release = func() {}
	if !registries.IsRemote(ref) {
		if _, err := os.Stat(ref); err != nil {
			return art, release, err
		}
		return ports.Artifact{Ref: ref, Path: ref}, release, nil
	}
	cfg, err := registryConfig(os.Getenv)
	if err != nil {
		return art, release, err
	}
	d := registries.New(cfg)
	var fetcher ports.ArtifactFetcher = d
	if art, err = fetcher.Fetch(ctx, ref); err != nil {
		return art, release, fmt.Errorf("fetch: %w", err)
	}
	fmt.Fprintf(os.Stderr, "fetch: %s (%s)\n", art.Ref, art.Digest)
	return art, func() { _ = d.Remove(art) }, nil
}
