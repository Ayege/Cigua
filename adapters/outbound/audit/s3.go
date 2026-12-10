package audit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ayege/cigua/adapters/outbound/credentials"
)

// S3Objects is an ObjectStore on S3 Object Lock in compliance mode (or an
// S3-compatible store with object lock). Every object is written once with
// a retention date; the bucket refuses to overwrite or delete it before
// then, whoever asks, including Cigua and the account root (G10, T120).
// Requests are signed with the shared SigV4 signer; no AWS SDK.
type S3Objects struct {
	// Endpoint is the S3 endpoint, e.g. https://s3.eu-west-1.amazonaws.com.
	Endpoint string
	Bucket   string
	Region   string
	// PathStyle addresses Endpoint/Bucket/key (S3-compatible stores);
	// otherwise the virtual-hosted form https://Bucket.<endpoint host>/key.
	PathStyle   bool
	Credentials func(ctx context.Context) (credentials.AWSCredentials, error)
	HTTP        *http.Client
	Now         func() time.Time
}

var _ ObjectStore = (*S3Objects)(nil)

func (s *S3Objects) objectURL(key string, q url.Values) (*url.URL, error) {
	u, err := url.Parse(strings.TrimRight(s.Endpoint, "/"))
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("s3: bad endpoint %q", s.Endpoint)
	}
	if s.PathStyle {
		u.Path = "/" + s.Bucket + "/" + key
	} else {
		u.Host = s.Bucket + "." + u.Host
		u.Path = "/" + key
	}
	u.RawQuery = q.Encode()
	return u, nil
}

// do signs and sends one request; it returns the status and body.
func (s *S3Objects) do(ctx context.Context, method, key string, q url.Values, h http.Header, body []byte) (int, []byte, error) {
	u, err := s.objectURL(key, q)
	if err != nil {
		return 0, nil, err
	}
	if s.Credentials == nil {
		return 0, nil, errors.New("s3: no credentials")
	}
	c, err := s.Credentials(ctx)
	if err != nil {
		return 0, nil, fmt.Errorf("s3: credentials: %w", err)
	}
	if h == nil {
		h = http.Header{}
	}
	now := time.Now()
	if s.Now != nil {
		now = s.Now()
	}
	if err := (credentials.SigV4{Region: s.Region, Service: "s3", S3: true}).Sign(method, u, h, body, c, now); err != nil {
		return 0, nil, fmt.Errorf("s3: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header = h
	client := s.HTTP
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("s3 %s %s: %w", method, key, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	return resp.StatusCode, b, err
}

// PutIfAbsent writes an object once, locked until retainUntil.
func (s *S3Objects) PutIfAbsent(ctx context.Context, key string, data []byte, retainUntil time.Time) error {
	sum := sha256.Sum256(data)
	h := http.Header{}
	h.Set("If-None-Match", "*") // conditional write: never overwrite
	h.Set("X-Amz-Object-Lock-Mode", "COMPLIANCE")
	h.Set("X-Amz-Object-Lock-Retain-Until-Date", retainUntil.UTC().Format(time.RFC3339))
	h.Set("X-Amz-Checksum-Sha256", base64.StdEncoding.EncodeToString(sum[:])) // Object Lock needs an integrity checksum
	h.Set("Content-Type", "application/json")
	code, body, err := s.do(ctx, http.MethodPut, key, nil, h, data)
	switch {
	case err != nil:
		return err
	case code == http.StatusPreconditionFailed || code == http.StatusConflict:
		return ErrExists
	case code/100 != 2:
		return fmt.Errorf("s3 put %s: HTTP %d %s", key, code, s3Code(body))
	}
	return nil
}

// Get reads an object.
func (s *S3Objects) Get(ctx context.Context, key string) ([]byte, error) {
	code, body, err := s.do(ctx, http.MethodGet, key, nil, nil, nil)
	if err != nil {
		return nil, err
	}
	if code != http.StatusOK {
		return nil, fmt.Errorf("s3 get %s: HTTP %d %s", key, code, s3Code(body))
	}
	return body, nil
}

// List returns every key under prefix (ListObjectsV2, all pages).
func (s *S3Objects) List(ctx context.Context, prefix string) ([]string, error) {
	var keys []string
	token := ""
	for {
		q := url.Values{"list-type": {"2"}, "prefix": {prefix}}
		if token != "" {
			q.Set("continuation-token", token)
		}
		code, body, err := s.do(ctx, http.MethodGet, "", q, nil, nil)
		if err != nil {
			return nil, err
		}
		if code != http.StatusOK {
			return nil, fmt.Errorf("s3 list %s: HTTP %d %s", prefix, code, s3Code(body))
		}
		var res struct {
			Contents []struct {
				Key string `xml:"Key"`
			} `xml:"Contents"`
			IsTruncated           bool   `xml:"IsTruncated"`
			NextContinuationToken string `xml:"NextContinuationToken"`
		}
		if err := xml.Unmarshal(body, &res); err != nil {
			return nil, fmt.Errorf("s3 list: %w", err)
		}
		for _, c := range res.Contents {
			keys = append(keys, c.Key)
		}
		if !res.IsTruncated || res.NextContinuationToken == "" {
			return keys, nil
		}
		token = res.NextContinuationToken
	}
}

// s3Code extracts the S3 error code from an error body.
func s3Code(body []byte) string {
	var e struct {
		Code string `xml:"Code"`
	}
	if xml.Unmarshal(body, &e) == nil {
		return e.Code
	}
	return ""
}
