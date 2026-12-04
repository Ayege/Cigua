package registries

import (
	"context"
	"fmt"
	"net/url"
	"path"

	"github.com/ayege/cigua/core/ports"
)

// HTTPS fetches one file from an https:// URL, without credentials.
type HTTPS struct {
	Options
}

var _ ports.ArtifactFetcher = (*HTTPS)(nil)

// ParseHTTPSRef validates an https:// (or loopback http://) file URL.
func ParseHTTPSRef(ref string) (*url.URL, error) {
	if len(ref) > 4*maxPathLen {
		return nil, fmt.Errorf("%w: URL too long", ErrBadReference)
	}
	u, err := url.Parse(ref)
	if err != nil {
		return nil, fmt.Errorf("%w: not a URL", ErrBadReference)
	}
	if err := checkScheme(u); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBadReference, err)
	}
	u.Fragment = ""
	return u, nil
}

// Fetch implements ports.ArtifactFetcher.
func (h *HTTPS) Fetch(ctx context.Context, ref string) (ports.Artifact, error) {
	ctx, cancel := withTotal(ctx, h.Options)
	defer cancel()
	return h.fetch(ctx, ref, false)
}

func (h *HTTPS) fetch(ctx context.Context, ref string, untrusted bool) (art ports.Artifact, err error) {
	u, err := ParseHTTPSRef(ref)
	if err != nil {
		return art, err
	}
	var trusted []*url.URL
	if !untrusted {
		trusted = append(trusted, u)
	}
	c := newClient(h.Options, trusted...)
	defer c.close()
	name := path.Base(u.Path)
	if _, perr := safeRelPath(name); perr != nil {
		name = "artifact"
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
	if err = download(ctx, c, u, "", dst, name, -1, ""); err != nil {
		return art, err
	}
	dir, err := dst.finish()
	if err != nil {
		return art, err
	}
	// The reference is reported without its query: it may be a signed URL.
	return ports.Artifact{Ref: redactURL(u), Path: dir, Digest: dst.digest()}, nil
}
