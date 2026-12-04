package registries

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"github.com/ayege/cigua/core/ports"
)

// Kubeflow resolves a model version in Kubeflow Model Registry (REST API
// v1alpha3) to its artifact URI and hands that URI to the fetcher that owns
// its scheme. The registry stores metadata only, so the URI is the model.
//
// Reference: kfmr://REGISTERED_MODEL/VERSION (percent-encode special
// characters).
type Kubeflow struct {
	BaseURL  string // Model Registry REST endpoint; never taken from the reference
	TokenEnv string
	Getenv   func(string) string
	// Next fetches the artifact URI. It must treat the URI as untrusted.
	Next func(ctx context.Context, uri string) (ports.Artifact, error)
	Options
}

var _ ports.ArtifactFetcher = (*Kubeflow)(nil)

const (
	kfmrPrefix    = "kfmr://"
	kfAPI         = "/api/model_registry/v1alpha3"
	kfArchived    = "ARCHIVED"
	kfModelArt    = "model-artifact"
	kfMaxURI      = 4096
	kfArtifactMax = 100
)

// ParseKubeflowRef parses kfmr://REGISTERED_MODEL/VERSION.
func ParseKubeflowRef(ref string) (ModelVersionRef, error) {
	if !hasPrefixFold(ref, kfmrPrefix) {
		return ModelVersionRef{}, fmt.Errorf("%w: want kfmr://REGISTERED_MODEL/VERSION", ErrBadReference)
	}
	r, err := parseModelVersion(ref[len(kfmrPrefix):])
	if err != nil {
		return r, fmt.Errorf("%w (want kfmr://REGISTERED_MODEL/VERSION)", err)
	}
	return r, nil
}

// validKFID accepts the ids the API issues (numbers today) and nothing that
// could change a URL path.
func validKFID(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; !isAlnum(c) && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

// decodeKFResource reads a RegisteredModel or ModelVersion and returns its id
// and state.
func decodeKFResource(b []byte) (id, state string, err error) {
	var v struct {
		ID    string `json:"id"`
		State string `json:"state"`
	}
	if err := decodeJSON(b, &v, "Kubeflow Model Registry reply"); err != nil {
		return "", "", err
	}
	if !validKFID(v.ID) {
		return "", "", fmt.Errorf("%w: Kubeflow Model Registry reply has no usable id", ErrBadResponse)
	}
	return v.ID, v.State, nil
}

// decodeKFArtifacts reads a model version's artifact list and returns the
// URIs of its live model artifacts.
func decodeKFArtifacts(b []byte) ([]string, error) {
	var v struct {
		Items []struct {
			ArtifactType string `json:"artifactType"`
			URI          string `json:"uri"`
			State        string `json:"state"`
		} `json:"items"`
		NextPageToken string `json:"nextPageToken"`
	}
	if err := decodeJSON(b, &v, "Kubeflow Model Registry artifact list"); err != nil {
		return nil, err
	}
	if v.NextPageToken != "" {
		return nil, fmt.Errorf("%w: model version has more than %d artifacts", ErrLimit, kfArtifactMax)
	}
	var uris []string
	for _, it := range v.Items {
		if it.ArtifactType != kfModelArt || it.URI == "" || it.State == "DELETED" || it.State == "MARKED_FOR_DELETION" {
			continue
		}
		if len(it.URI) > kfMaxURI || hasBadRefChar(strings.NewReplacer("?", "", "#", "").Replace(it.URI)) {
			return nil, fmt.Errorf("%w: artifact URI is too long or has a control character", ErrBadResponse)
		}
		uris = append(uris, it.URI)
	}
	return uris, nil
}

// Fetch implements ports.ArtifactFetcher.
func (k *Kubeflow) Fetch(ctx context.Context, ref string) (ports.Artifact, error) {
	ctx, cancel := withTotal(ctx, k.Options)
	defer cancel()
	return k.fetch(ctx, ref, false)
}

func (k *Kubeflow) fetch(ctx context.Context, ref string, _ bool) (ports.Artifact, error) {
	var none ports.Artifact
	r, err := ParseKubeflowRef(ref)
	if err != nil {
		return none, err
	}
	base, err := parseBaseURL(k.BaseURL, "Kubeflow Model Registry URL")
	if err != nil {
		return none, err
	}
	if k.Next == nil {
		return none, fmt.Errorf("%w: Kubeflow fetcher has no artifact fetcher", ErrNotConfigured)
	}
	auth := ""
	if k.TokenEnv != "" && k.Getenv != nil {
		auth = bearerAuth(k.Getenv(k.TokenEnv))
	}
	c := newClient(k.Options, base)
	defer c.close()
	call := func(path string, q url.Values) ([]byte, error) {
		u, jerr := join(base, kfAPI+path, q)
		if jerr != nil {
			return nil, jerr
		}
		b, _, gerr := c.getBody(ctx, u, auth, nil)
		if gerr != nil {
			return nil, fmt.Errorf("kubeflow model %q version %q: %w", r.Model, r.Version, gerr)
		}
		return b, nil
	}

	b, err := call("/registered_model", url.Values{"name": {r.Model}})
	if err != nil {
		return none, err
	}
	modelID, state, err := decodeKFResource(b)
	if err != nil {
		return none, err
	}
	if state == kfArchived {
		return none, fmt.Errorf("%w: registered model is archived", ErrNotFound)
	}
	if b, err = call("/model_version", url.Values{"name": {r.Version}, "parentResourceId": {modelID}}); err != nil {
		return none, err
	}
	versionID, state, err := decodeKFResource(b)
	if err != nil {
		return none, err
	}
	if state == kfArchived {
		return none, fmt.Errorf("%w: model version is archived", ErrNotFound)
	}
	if b, err = call("/model_versions/"+url.PathEscape(versionID)+"/artifacts", url.Values{"pageSize": {fmt.Sprint(kfArtifactMax)}}); err != nil {
		return none, err
	}
	uris, err := decodeKFArtifacts(b)
	if err != nil {
		return none, err
	}
	if len(uris) != 1 {
		return none, fmt.Errorf("%w: model version has %d model artifacts with a URI, expected 1", ErrBadResponse, len(uris))
	}
	k.logf("kfmr://%s/%s resolves to a %s:// artifact", r.Model, r.Version, schemeForError(uris[0]))
	art, err := k.Next(ctx, uris[0])
	if err != nil {
		return none, fmt.Errorf("kubeflow artifact: %w", err)
	}
	k.logf("kfmr://%s/%s fetched as %s", r.Model, r.Version, art.Ref)
	return art, nil
}
