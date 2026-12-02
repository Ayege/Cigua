// Package intel adapts public threat-intel feeds to the AdvisorySource port.
package intel

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/thureon/thureon/core/domain"
	"github.com/thureon/thureon/core/ports"
)

// DefaultOSVURL is the public OSV.dev API (OpenSSF). It aggregates GitHub
// Security Advisories, PyPA (PYSEC), npm, CVE and the OpenSSF
// malicious-packages feed (MAL-*).
const DefaultOSVURL = "https://api.osv.dev"

// OSV queries OSV.dev. Only package names, ecosystems and versions are sent.
type OSV struct {
	BaseURL   string // default DefaultOSVURL
	Client    *http.Client
	UserAgent string
	// Cache, when set, supplies advisories whose modified time has not
	// changed, so a sync downloads only new and updated records.
	Cache       ports.AdvisoryStore
	Concurrency int // parallel record downloads (default 8)
}

var _ ports.AdvisorySource = (*OSV)(nil)

// Name implements ports.AdvisorySource.
func (o *OSV) Name() string { return "osv" }

const (
	maxBatch     = 1000     // OSV querybatch limit
	maxBody      = 32 << 20 // response size cap
	maxPageLoops = 50
)

type osvQuery struct {
	Package   osvPackage `json:"package"`
	Version   string     `json:"version,omitempty"`
	PageToken string     `json:"page_token,omitempty"`
}

type osvPackage struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
}

type batchResponse struct {
	Results []struct {
		Vulns []struct {
			ID       string    `json:"id"`
			Modified time.Time `json:"modified"`
		} `json:"vulns"`
		NextPageToken string `json:"next_page_token"`
	} `json:"results"`
}

// Query implements ports.AdvisorySource.
func (o *OSV) Query(ctx context.Context, pkgs []domain.PackageRef) ([]domain.Advisory, error) {
	pending := make([]osvQuery, 0, len(pkgs))
	for _, p := range pkgs {
		pending = append(pending, osvQuery{Package: osvPackage{Name: p.Name, Ecosystem: p.Ecosystem}, Version: p.Version})
	}
	modified := map[string]time.Time{}
	for loop := 0; len(pending) > 0; loop++ {
		if loop > maxPageLoops {
			return nil, fmt.Errorf("osv: too many result pages")
		}
		var next []osvQuery
		for start := 0; start < len(pending); start += maxBatch {
			batch := pending[start:min(start+maxBatch, len(pending))]
			var res batchResponse
			if err := o.do(ctx, http.MethodPost, "/v1/querybatch", map[string]any{"queries": batch}, &res); err != nil {
				return nil, err
			}
			for i, r := range res.Results {
				for _, v := range r.Vulns {
					modified[v.ID] = v.Modified
				}
				if r.NextPageToken != "" && i < len(batch) {
					q := batch[i]
					q.PageToken = r.NextPageToken
					next = append(next, q)
				}
			}
		}
		pending = next
	}
	return o.records(ctx, modified)
}

// records returns full advisories, from the cache when unchanged.
func (o *OSV) records(ctx context.Context, modified map[string]time.Time) ([]domain.Advisory, error) {
	cached := map[string]domain.Advisory{}
	if o.Cache != nil {
		all, err := o.Cache.List(ctx)
		if err != nil {
			return nil, err
		}
		for _, a := range all {
			cached[a.ID] = a
		}
	}
	out := make([]domain.Advisory, 0, len(modified))
	var fetch []string
	for id, m := range modified {
		// querybatch reports microseconds, records nanoseconds: compare to the second.
		if c, ok := cached[id]; ok && !m.IsZero() && c.Modified.Truncate(time.Second).Equal(m.Truncate(time.Second)) {
			out = append(out, c)
			continue
		}
		fetch = append(fetch, id)
	}
	workers := o.Concurrency
	if workers <= 0 {
		workers = 8
	}
	var (
		mu       sync.Mutex
		firstErr error
		wg       sync.WaitGroup
		ids      = make(chan string)
	)
	for range workers {
		wg.Go(func() {
			for id := range ids {
				var rec osvRecord
				err := o.do(ctx, http.MethodGet, "/v1/vulns/"+url.PathEscape(id), nil, &rec)
				mu.Lock()
				if err != nil && firstErr == nil {
					firstErr = err
				} else if err == nil {
					out = append(out, rec.toDomain())
				}
				mu.Unlock()
			}
		})
	}
	for _, id := range fetch {
		ids <- id
	}
	close(ids)
	wg.Wait()
	return out, firstErr
}

func (o *OSV) do(ctx context.Context, method, path string, body, out any) error {
	base := o.BaseURL
	if base == "" {
		base = DefaultOSVURL
	}
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(base, "/")+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if o.UserAgent != "" {
		req.Header.Set("User-Agent", o.UserAgent)
	}
	c := o.Client
	if c == nil {
		c = &http.Client{Timeout: 60 * time.Second}
	}
	resp, err := c.Do(req)
	if err != nil {
		return fmt.Errorf("osv: %w", err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return fmt.Errorf("osv: %w", err)
	}
	if len(b) > maxBody {
		return fmt.Errorf("osv: %s %s: response over %d bytes", method, path, maxBody)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("osv: %s %s: %s", method, path, resp.Status)
	}
	return json.Unmarshal(b, out)
}

// osvRecord is the subset of the OSV schema Thureon uses.
type osvRecord struct {
	ID               string    `json:"id"`
	Summary          string    `json:"summary"`
	Details          string    `json:"details"`
	Aliases          []string  `json:"aliases"`
	Published        time.Time `json:"published"`
	Modified         time.Time `json:"modified"`
	DatabaseSpecific struct {
		Severity string `json:"severity"`
	} `json:"database_specific"`
	Affected []struct {
		Package  osvPackage `json:"package"`
		Versions []string   `json:"versions"`
		Ranges   []struct {
			Type   string              `json:"type"`
			Events []map[string]string `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
}

func (r osvRecord) toDomain() domain.Advisory {
	a := domain.Advisory{ID: r.ID, Aliases: r.Aliases, Summary: r.Summary, Published: r.Published, Modified: r.Modified,
		Malicious: strings.HasPrefix(r.ID, "MAL-")}
	if a.Summary == "" {
		a.Summary, _, _ = strings.Cut(r.Details, "\n")
	}
	if len(a.Summary) > 200 {
		a.Summary = a.Summary[:200] + "..."
	}
	a.Severity = severity(r.DatabaseSpecific.Severity, a.Malicious)
	for _, af := range r.Affected {
		ap := domain.AffectedPackage{Ecosystem: af.Package.Ecosystem, Name: af.Package.Name, Versions: af.Versions}
		for _, rg := range af.Ranges {
			if rg.Type != "ECOSYSTEM" && rg.Type != "SEMVER" {
				continue // GIT ranges are commits, not package versions
			}
			ap.Ranges = append(ap.Ranges, ranges(rg.Events)...)
		}
		a.Affected = append(a.Affected, ap)
	}
	return a
}

// ranges turns an OSV event list (introduced, fixed, last_affected) into
// closed or open version ranges.
func ranges(events []map[string]string) []domain.VersionRange {
	var out []domain.VersionRange
	var cur *domain.VersionRange
	for _, e := range events {
		switch {
		case e["introduced"] != "":
			out = append(out, domain.VersionRange{Introduced: e["introduced"]})
			cur = &out[len(out)-1]
		case e["fixed"] != "" && cur != nil:
			cur.Fixed, cur = e["fixed"], nil
		case e["last_affected"] != "" && cur != nil:
			cur.LastAffected, cur = e["last_affected"], nil
		}
	}
	return out
}

// severity maps the GHSA severity label; malicious packages are always
// critical; anything unlabeled is medium until triaged.
func severity(label string, malicious bool) domain.Severity {
	if malicious {
		return domain.SeverityCritical
	}
	switch strings.ToUpper(label) {
	case "CRITICAL":
		return domain.SeverityCritical
	case "HIGH":
		return domain.SeverityHigh
	case "MODERATE", "MEDIUM":
		return domain.SeverityMedium
	case "LOW":
		return domain.SeverityLow
	}
	return domain.SeverityMedium
}
