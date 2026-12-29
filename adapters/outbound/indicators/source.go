package indicators

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// DefaultURL is where the project's own feed is published: a file of one
// release that is replaced, so that the address does not change.
const DefaultURL = "https://github.com/Ayege/Cigua/releases/download/skill-indicators/skill-indicators.json"

// maxSignatureBytes bounds the signature file.
const maxSignatureBytes = 1 << 20

// Source fetches the feed and its signature, which lies beside it under the
// feed's address and the verifier's suffix, and returns the feed when the
// signature verifies. An address without http(s):// is a local file (a copy
// carried into an air-gapped network).
type Source struct {
	URL       string
	Verifier  Verifier
	Client    *http.Client
	UserAgent string
}

var _ ports.IndicatorSource = (*Source)(nil)

// Fetch implements ports.IndicatorSource. The bytes that were verified are the
// ones that are parsed: nothing is read again in between.
func (s *Source) Fetch(ctx context.Context) (domain.IndicatorFeed, error) {
	if s.Verifier == nil {
		return domain.IndicatorFeed{}, errors.New("no signer is configured for the indicator feed")
	}
	raw, err := s.get(ctx, s.URL, MaxFeedBytes)
	if err != nil {
		return domain.IndicatorFeed{}, err
	}
	sig, err := s.get(ctx, s.URL+s.Verifier.Suffix(), maxSignatureBytes)
	if err != nil {
		return domain.IndicatorFeed{}, fmt.Errorf("the feed has no signature that can be read, and is refused: %w", err)
	}
	signer, err := s.Verifier.Verify(ctx, raw, sig)
	if err != nil {
		return domain.IndicatorFeed{}, fmt.Errorf("the feed's signature does not verify, and the feed is refused: %w", err)
	}
	f, err := Parse(raw)
	if err != nil {
		return domain.IndicatorFeed{}, err
	}
	f.Signer = signer
	return f, nil
}

func (s *Source) get(ctx context.Context, u string, limit int64) ([]byte, error) {
	body, err := s.open(ctx, u)
	if err != nil {
		return nil, err
	}
	defer body.Close()
	b, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", u, err)
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%s is larger than %d bytes", u, limit)
	}
	return b, nil
}

func (s *Source) open(ctx context.Context, u string) (io.ReadCloser, error) {
	if !strings.HasPrefix(u, "https://") && !strings.HasPrefix(u, "http://") {
		if strings.Contains(u, "://") {
			return nil, fmt.Errorf("%s: want an http(s) address or a file", u)
		}
		return os.Open(u) // #nosec G304 -- a file the operator names
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	if s.UserAgent != "" {
		req.Header.Set("User-Agent", s.UserAgent)
	}
	c := s.Client
	if c == nil {
		c = &http.Client{Timeout: 2 * time.Minute}
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("%s: HTTP %d", u, resp.StatusCode)
	}
	return resp.Body, nil
}
