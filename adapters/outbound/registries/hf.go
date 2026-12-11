package registries

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/ayege/cigua/core/ports"
)

// DefaultHFEndpoint is the public Hugging Face Hub.
const DefaultHFEndpoint = "https://huggingface.co"

// HuggingFace fetches model repositories from the Hugging Face Hub.
//
// Reference: hf://ORG/REPO[@REVISION][/PATH]. REVISION is a branch, tag or
// commit (default "main"); write a "/" in it as %2F. PATH selects one file or
// one directory of the repository.
type HuggingFace struct {
	Endpoint string              // "" = DefaultHFEndpoint
	TokenEnv string              // environment variable that holds the token ("" = anonymous)
	Getenv   func(string) string // required when TokenEnv is set
	Options
}

var _ ports.ArtifactFetcher = (*HuggingFace)(nil)

// HFRef is a parsed hf:// reference.
type HFRef struct {
	Org, Repo string
	Revision  string // never empty after parsing
	Path      string // "" = whole repository
}

// String renders the reference; with a commit as Revision it is the pinned form.
func (r HFRef) String() string {
	s := "hf://" + r.Org + "/" + r.Repo + "@" + strings.ReplaceAll(r.Revision, "/", "%2F")
	if r.Path != "" {
		s += "/" + r.Path
	}
	return s
}

const hfPrefix = "hf://"

// ParseHFRef parses hf://ORG/REPO[@REVISION][/PATH].
func ParseHFRef(ref string) (HFRef, error) {
	bad := func(why string) (HFRef, error) {
		return HFRef{}, fmt.Errorf("%w: %s (want hf://ORG/REPO[@REVISION][/PATH])", ErrBadReference, why)
	}
	if len(ref) > 2*maxPathLen {
		return bad("reference too long")
	}
	if len(ref) < len(hfPrefix) || !strings.EqualFold(ref[:len(hfPrefix)], hfPrefix) {
		return bad("not an hf:// reference")
	}
	rest := ref[len(hfPrefix):]
	if hasBadRefChar(rest) {
		return bad("reference has a space, control character, backslash, '?' or '#'")
	}
	org, rest, ok := strings.Cut(rest, "/")
	if !ok {
		return bad("missing repository")
	}
	repoRev, path, _ := strings.Cut(rest, "/")
	repo, rev, hasRev := strings.Cut(repoRev, "@")
	out := HFRef{Org: org, Repo: repo, Revision: "main"}
	if !validRepoName(org) || !validRepoName(repo) {
		return bad("organisation and repository must be 1-96 characters of A-Z a-z 0-9 . _ -")
	}
	if hasRev {
		r, err := url.PathUnescape(rev)
		if err != nil || !validRevision(r) {
			return bad("invalid revision")
		}
		out.Revision = r
	}
	if path = strings.TrimSuffix(path, "/"); path != "" {
		p, err := safeRelPath(path)
		if err != nil {
			return bad("invalid path")
		}
		out.Path = p
	}
	return out, nil
}

func validRepoName(s string) bool {
	if s == "" || len(s) > 96 || s[0] == '.' || s[0] == '-' || strings.Contains(s, "..") {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !isAlnum(c) && c != '.' && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

func validRevision(s string) bool {
	if s == "" || len(s) > 255 || s[0] == '/' || s[0] == '-' || s[0] == '.' || strings.HasSuffix(s, "/") ||
		strings.Contains(s, "..") || strings.Contains(s, "//") {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !isAlnum(c) && c != '.' && c != '_' && c != '-' && c != '/' {
			return false
		}
	}
	return true
}

func isAlnum(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// hfModelInfo is the part of GET /api/models/{id}/revision/{rev}?blobs=true
// that the fetcher and HFProvenance read.
type hfModelInfo struct {
	SHA          string          `json:"sha"`
	Siblings     []hfSibling     `json:"siblings"`
	Author       string          `json:"author"`
	Gated        json.RawMessage `json:"gated"` // false, "auto" or "manual"
	LastModified string          `json:"lastModified"`
}

type hfSibling struct {
	RFilename string `json:"rfilename"`
	Size      *int64 `json:"size"`
	LFS       *struct {
		SHA256 string `json:"sha256"`
		Size   int64  `json:"size"`
	} `json:"lfs"`
}

// hfFile is one validated repository file.
type hfFile struct {
	Name   string
	Size   int64  // -1 = not announced
	SHA256 string // "" = not an LFS file
}

// hfRepo is a validated model-info reply. The provenance fields are as the
// Hub sent them; HFProvenance reads them.
type hfRepo struct {
	Commit string
	Files  []hfFile
	info   hfModelInfo
}

// decodeHFModelInfo validates a model-info reply: a 40-hex commit, safe file
// names, well-formed LFS digests, no negative size.
func decodeHFModelInfo(b []byte) (hfRepo, error) {
	var info hfModelInfo
	if err := decodeJSON(b, &info, "Hugging Face model info"); err != nil {
		return hfRepo{}, err
	}
	if !isHex(info.SHA, 40) {
		return hfRepo{}, fmt.Errorf("%w: Hugging Face model info has no commit sha", ErrBadResponse)
	}
	var files []hfFile
	for _, s := range info.Siblings {
		name, err := safeRelPath(s.RFilename)
		if err != nil {
			return hfRepo{}, err
		}
		f := hfFile{Name: name, Size: -1}
		if s.Size != nil {
			f.Size = *s.Size
		}
		if s.LFS != nil {
			if !isHex(s.LFS.SHA256, 64) {
				return hfRepo{}, fmt.Errorf("%w: LFS file %q has no sha256", ErrBadResponse, name)
			}
			f.SHA256, f.Size = strings.ToLower(s.LFS.SHA256), s.LFS.Size
		}
		if f.Size < -1 || (s.Size != nil && *s.Size < 0) {
			return hfRepo{}, fmt.Errorf("%w: file %q has a negative size", ErrBadResponse, name)
		}
		files = append(files, f)
	}
	return hfRepo{Commit: strings.ToLower(info.SHA), Files: files, info: info}, nil
}

// selectHFFiles keeps the files under path ("" = all).
func selectHFFiles(files []hfFile, path string) []hfFile {
	if path == "" {
		return files
	}
	var out []hfFile
	for _, f := range files {
		if f.Name == path || strings.HasPrefix(f.Name, path+"/") {
			out = append(out, f)
		}
	}
	return out
}

// Fetch implements ports.ArtifactFetcher.
func (h *HuggingFace) Fetch(ctx context.Context, ref string) (ports.Artifact, error) {
	ctx, cancel := withTotal(ctx, h.Options)
	defer cancel()
	return h.fetch(ctx, ref, false)
}

// hfSession is a client for the configured Hub with the token, if any.
type hfSession struct {
	c    *client
	base *url.URL
	auth string
}

func (h *HuggingFace) open() (*hfSession, error) {
	endpoint := h.Endpoint
	if endpoint == "" {
		endpoint = DefaultHFEndpoint
	}
	base, err := parseBaseURL(endpoint, "Hugging Face endpoint")
	if err != nil {
		return nil, err
	}
	s := &hfSession{c: newClient(h.Options, base), base: base}
	if h.TokenEnv != "" && h.Getenv != nil {
		s.auth = bearerAuth(h.Getenv(h.TokenEnv))
	}
	return s, nil
}

func (s *hfSession) close() { s.c.close() }

// repo reads GET /api/models/ORG/REPO/revision/REV?blobs=true for r and
// checks that a pinned commit is the one the Hub answered with.
func (s *hfSession) repo(ctx context.Context, r HFRef) (hfRepo, error) {
	infoURL, err := join(s.base, "/api/models"+r.repoPath()+"/revision/"+url.PathEscape(r.Revision), url.Values{"blobs": {"true"}})
	if err != nil {
		return hfRepo{}, err
	}
	body, _, err := s.c.getBody(ctx, infoURL, s.auth, nil)
	if err != nil {
		return hfRepo{}, fmt.Errorf("hugging face %s/%s: %w", r.Org, r.Repo, err)
	}
	repo, err := decodeHFModelInfo(body)
	if err != nil {
		return hfRepo{}, err
	}
	if isHex(r.Revision, 40) && !strings.EqualFold(r.Revision, repo.Commit) {
		return hfRepo{}, fmt.Errorf("%w: asked for commit %s, the Hub answered with %s", ErrDigestMismatch, strings.ToLower(r.Revision), repo.Commit)
	}
	return repo, nil
}

// repoPath is /ORG/REPO, escaped.
func (r HFRef) repoPath() string { return "/" + url.PathEscape(r.Org) + "/" + url.PathEscape(r.Repo) }

func (h *HuggingFace) fetch(ctx context.Context, ref string, _ bool) (art ports.Artifact, err error) {
	r, err := ParseHFRef(ref)
	if err != nil {
		return art, err
	}
	s, err := h.open()
	if err != nil {
		return art, err
	}
	defer s.close()
	c := s.c
	hr, err := s.repo(ctx, r)
	if err != nil {
		return art, err
	}
	commit := hr.Commit
	h.logf("hf://%s/%s revision %q pinned to commit %s", r.Org, r.Repo, r.Revision, commit)
	files := selectHFFiles(hr.Files, r.Path)
	if len(files) == 0 {
		return art, fmt.Errorf("%w: no file matches the reference in %s/%s@%s", ErrNotFound, r.Org, r.Repo, commit)
	}
	if len(files) > c.lim.MaxFiles {
		return art, fmt.Errorf("%w: repository has %d files, limit %d", ErrLimit, len(files), c.lim.MaxFiles)
	}
	var announced int64
	for _, f := range files {
		if f.Size > 0 {
			if announced += f.Size; announced > c.lim.MaxTotalBytes || announced < 0 {
				return art, fmt.Errorf("%w: repository is larger than %d bytes", ErrLimit, c.lim.MaxTotalBytes)
			}
		}
	}

	dst, err := newDest(c.lim, h.TempDir)
	if err != nil {
		return art, err
	}
	defer func() {
		if err != nil {
			dst.discard()
		}
	}()
	for _, f := range files {
		// The commit, not the branch, is in the URL: every file is from the
		// same snapshot.
		u, jerr := join(s.base, r.repoPath()+"/resolve/"+commit+"/"+escapePath(f.Name), nil)
		if jerr != nil {
			return art, jerr
		}
		if err = download(ctx, c, u, s.auth, dst, f.Name, f.Size, f.SHA256); err != nil {
			return art, err
		}
	}
	dir, err := dst.finish()
	if err != nil {
		return art, err
	}
	r.Revision = commit
	return ports.Artifact{Ref: r.String(), Path: dir, Digest: dst.digest()}, nil
}

// download streams one URL into dst and checks size and digest.
func download(ctx context.Context, c *client, u *url.URL, auth string, dst *dest, name string, size int64, sha256hex string) error {
	if _, err := dst.reserve(name, size); err != nil {
		return err
	}
	resp, err := c.get(ctx, u, auth, nil)
	if err != nil {
		return err
	}
	defer drainClose(resp.Body)
	if err := statusErr(resp); err != nil {
		return err
	}
	if resp.ContentLength > c.lim.MaxFileBytes {
		return fmt.Errorf("%w: file %q is %d bytes, limit %d", ErrLimit, name, resp.ContentLength, c.lim.MaxFileBytes)
	}
	return dst.write(name, resp.Body, size, sha256hex)
}
