package audit

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/ayege/cigua/adapters/outbound/credentials"
	"github.com/ayege/cigua/core/ports"
)

// Open returns the audit store at location: a directory (FileStore), or
// s3://BUCKET/PREFIX?region=R[&endpoint=URL][&path-style=true][&retention=DAYS]
// (WORMStore on S3 Object Lock, credentials from the AWS environment
// variables). writer, when set, is appended to an S3 prefix so that each
// pod keeps its own hash chain (per-pod audit logs shipped to WORM storage).
func Open(location, writer string, getenv func(string) string, clock ports.Clock) (ports.AuditStore, error) {
	if !strings.HasPrefix(location, "s3://") {
		if location == "" {
			return nil, errors.New("audit: no location")
		}
		return &FileStore{Dir: location}, nil
	}
	u, err := url.Parse(location)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("audit: bad S3 location %q", location)
	}
	q := u.Query()
	region := q.Get("region")
	if region == "" {
		return nil, errors.New("audit: s3 location needs ?region=")
	}
	endpoint := q.Get("endpoint")
	if endpoint == "" {
		endpoint = "https://s3." + region + ".amazonaws.com"
	}
	prefix := strings.Trim(u.Path, "/")
	if writer != "" {
		prefix = strings.Trim(prefix+"/"+writer, "/")
	}
	if prefix != "" {
		prefix += "/"
	}
	retention := 400 * 24 * time.Hour
	if d := q.Get("retention"); d != "" {
		var days int
		if _, err := fmt.Sscanf(d, "%d", &days); err != nil || days <= 0 {
			return nil, fmt.Errorf("audit: retention must be a number of days, got %q", d)
		}
		retention = time.Duration(days) * 24 * time.Hour
	}
	// The credentials are read again at each call; those set now must be
	// able to sign (B427).
	if c, ok := credentials.AWSCredentialsFromEnv(getenv); ok {
		if err := c.CheckSecret(); err != nil {
			return nil, fmt.Errorf("audit: %w", err)
		}
	}
	objs := &S3Objects{Endpoint: endpoint, Bucket: u.Host, Region: region, PathStyle: q.Get("path-style") == "true",
		Credentials: func(context.Context) (credentials.AWSCredentials, error) {
			c, ok := credentials.AWSCredentialsFromEnv(getenv)
			if !ok {
				return c, errors.New("AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY are not set")
			}
			return c, nil
		}}
	return &WORMStore{Objects: objs, Prefix: prefix, Retention: retention, Clock: clock}, nil
}
