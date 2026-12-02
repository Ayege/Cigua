package intel

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/thureon/thureon/core/domain"
	"github.com/thureon/thureon/core/ports"
)

// Registry-name snapshots (expansion plan 10.A5, TH-CODE-004).
//
// The guard reports an install of a package name its registry does not list:
// a name a model hallucinated, which anyone can register next ("slopsquatting").
// It never asks a registry on the request path (SEC-14). `thureon intel sync`
// downloads the full name list of each registry in bulk, and the guard answers
// from a sorted in-memory copy.
//
// Sources (both public, no account, cacheable):
//
//   - PyPI: the Simple API project list (PEP 691 JSON,
//     https://pypi.org/simple/), about 700k names, a ~40 MB download.
//   - npm: the `all-the-package-names` package (MIT), a JSON array of every
//     public npm name, about 3.5M names, a ~25 MB tarball. Its integrity
//     (sha512) is checked against the registry metadata.
//
// Any ecosystem can also come from a newline-separated name list at a URL or
// a local file (a mirror, or an air-gapped copy).

// Default name-list sources.
const (
	DefaultPyPINamesURL = "https://pypi.org/simple/"
	DefaultNPMNamesURL  = "https://registry.npmjs.org/all-the-package-names/latest"
)

const (
	maxNamesBody = 512 << 20 // download cap per source
	// minNames rejects a snapshot that is implausibly small for a public
	// registry: a truncated or poisoned download must not mark every real
	// package as unknown.
	minNamesDefault = 1000
	// maxShrink rejects a snapshot that lost more than this fraction of the
	// previous one.
	maxShrink = 0.2
)

// NameSource fetches the full name list of one registry.
type NameSource struct {
	Ecosystem string // "PyPI", "npm", or any ecosystem with Format "lines"
	URL       string // http(s) URL or a local file path
	// Format is "pypi-simple", "npm-all-names" or "lines".
	Format string
	// MinNames overrides the plausibility floor (default 1000; production
	// registries have far more, see DefaultNameSources).
	MinNames int
}

// DefaultNameSources are the public PyPI and npm lists.
func DefaultNameSources() []NameSource {
	return []NameSource{
		{Ecosystem: "PyPI", URL: DefaultPyPINamesURL, Format: "pypi-simple", MinNames: 300_000},
		{Ecosystem: "npm", URL: DefaultNPMNamesURL, Format: "npm-all-names", MinNames: 1_000_000},
	}
}

// NameSyncResult reports one synced ecosystem.
type NameSyncResult struct {
	Ecosystem string
	Names     int
	Previous  int
}

// NameMeta is stored next to each snapshot.
type NameMeta struct {
	Ecosystem string    `json:"ecosystem"`
	Source    string    `json:"source"`
	Names     int       `json:"names"`
	Fetched   time.Time `json:"fetched"`
}

// NameSyncer downloads name lists into <Dir>/names.
type NameSyncer struct {
	Dir       string
	Client    *http.Client
	UserAgent string
	Now       func() time.Time
}

// Sync refreshes every source. A source that fails keeps its previous
// snapshot; the errors are joined.
func (s *NameSyncer) Sync(ctx context.Context, sources []NameSource) ([]NameSyncResult, error) {
	var out []NameSyncResult
	var errs []error
	for _, src := range sources {
		r, err := s.syncOne(ctx, src)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s names: %w", src.Ecosystem, err))
			continue
		}
		out = append(out, r)
	}
	return out, errors.Join(errs...)
}

func (s *NameSyncer) syncOne(ctx context.Context, src NameSource) (NameSyncResult, error) {
	accept := "application/json"
	if src.Format == "pypi-simple" {
		accept = "application/vnd.pypi.simple.v1+json" // PEP 691 JSON instead of HTML
	}
	body, err := s.open(ctx, src.URL, accept)
	if err != nil {
		return NameSyncResult{}, err
	}
	defer body.Close()
	var raw []string
	switch src.Format {
	case "pypi-simple":
		raw, err = parsePyPISimple(body)
	case "npm-all-names":
		raw, err = s.npmAllNames(ctx, body)
	case "lines", "":
		raw, err = parseLines(body)
	default:
		err = fmt.Errorf("unknown name-list format %q", src.Format)
	}
	if err != nil {
		return NameSyncResult{}, err
	}
	names := normalizeNames(src.Ecosystem, raw)
	floor := src.MinNames
	if floor <= 0 {
		floor = minNamesDefault
	}
	if len(names) < floor {
		return NameSyncResult{}, fmt.Errorf("only %d names (expected at least %d); keeping the previous snapshot", len(names), floor)
	}
	prev := s.previous(src.Ecosystem)
	if prev > 0 && float64(len(names)) < float64(prev)*(1-maxShrink) {
		return NameSyncResult{}, fmt.Errorf("%d names, down from %d; keeping the previous snapshot", len(names), prev)
	}
	now := time.Now().UTC()
	if s.Now != nil {
		now = s.Now()
	}
	if err := writeSnapshot(s.Dir, src.Ecosystem, names, NameMeta{Ecosystem: src.Ecosystem, Source: src.URL, Names: len(names), Fetched: now}); err != nil {
		return NameSyncResult{}, err
	}
	return NameSyncResult{Ecosystem: src.Ecosystem, Names: len(names), Previous: prev}, nil
}

func (s *NameSyncer) previous(eco string) int {
	b, err := os.ReadFile(metaPath(s.Dir, eco))
	if err != nil {
		return 0
	}
	var m NameMeta
	if json.Unmarshal(b, &m) != nil {
		return 0
	}
	return m.Names
}

// open returns the body of an http(s) URL or a local file.
func (s *NameSyncer) open(ctx context.Context, u, accept string) (io.ReadCloser, error) {
	if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
		return os.Open(u) // #nosec G304 -- operator-supplied mirror file
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	if accept != "" {
		req.Header.Set("Accept", accept+", application/json;q=0.9, */*;q=0.1")
	}
	if s.UserAgent != "" {
		req.Header.Set("User-Agent", s.UserAgent)
	}
	cl := s.Client
	if cl == nil {
		cl = &http.Client{Timeout: 10 * time.Minute}
	}
	resp, err := cl.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("GET %s: %s", u, resp.Status)
	}
	return struct {
		io.Reader
		io.Closer
	}{io.LimitReader(resp.Body, maxNamesBody), resp.Body}, nil
}

// parsePyPISimple reads the PEP 691 project list: {"projects":[{"name":...}]}.
func parsePyPISimple(r io.Reader) ([]string, error) {
	var doc struct {
		Projects []struct {
			Name string `json:"name"`
		} `json:"projects"`
	}
	if err := json.NewDecoder(r).Decode(&doc); err != nil {
		return nil, fmt.Errorf("PyPI simple index: %w", err)
	}
	out := make([]string, 0, len(doc.Projects))
	for _, p := range doc.Projects {
		out = append(out, p.Name)
	}
	return out, nil
}

// npmAllNames reads the registry metadata of all-the-package-names, downloads
// its tarball, checks the sha512 integrity and returns names.json.
func (s *NameSyncer) npmAllNames(ctx context.Context, meta io.Reader) ([]string, error) {
	var m struct {
		Version string `json:"version"`
		Dist    struct {
			Tarball   string `json:"tarball"`
			Integrity string `json:"integrity"`
		} `json:"dist"`
	}
	if err := json.NewDecoder(meta).Decode(&m); err != nil {
		return nil, fmt.Errorf("npm metadata: %w", err)
	}
	if m.Dist.Tarball == "" || !strings.HasPrefix(m.Dist.Integrity, "sha512-") {
		return nil, errors.New("npm metadata has no tarball or sha512 integrity")
	}
	body, err := s.open(ctx, m.Dist.Tarball, "")
	if err != nil {
		return nil, err
	}
	defer body.Close()
	tgz, err := io.ReadAll(body)
	if err != nil {
		return nil, err
	}
	sum := sha512.Sum512(tgz)
	if want := strings.TrimPrefix(m.Dist.Integrity, "sha512-"); base64.StdEncoding.EncodeToString(sum[:]) != want {
		return nil, errors.New("npm tarball does not match its sha512 integrity")
	}
	zr, err := gzip.NewReader(bytes.NewReader(tgz))
	if err != nil {
		return nil, err
	}
	tr := tar.NewReader(io.LimitReader(zr, maxNamesBody))
	for {
		h, err := tr.Next()
		if err != nil {
			return nil, fmt.Errorf("names.json not found in the tarball: %w", err)
		}
		if h.Typeflag == tar.TypeReg && filepath.Base(h.Name) == "names.json" {
			var names []string
			if err := json.NewDecoder(tr).Decode(&names); err != nil {
				return nil, fmt.Errorf("names.json: %w", err)
			}
			return names, nil
		}
	}
}

// parseLines reads one name per line; blank lines and # comments are skipped.
func parseLines(r io.Reader) ([]string, error) {
	var out []string
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if l != "" && !strings.HasPrefix(l, "#") {
			out = append(out, l)
		}
	}
	return out, sc.Err()
}

// normalizeNames applies the ecosystem's name rules (domain.PackageKey),
// sorts and de-duplicates. Names with white space or control characters are
// dropped: they cannot be installed and would corrupt the snapshot format.
func normalizeNames(eco string, raw []string) []string {
	prefix := domain.PackageKey(eco, "")
	out := make([]string, 0, len(raw))
	for _, n := range raw {
		if n == "" || strings.ContainsFunc(n, func(r rune) bool { return r <= ' ' || r == 0x7f }) {
			continue
		}
		out = append(out, strings.TrimPrefix(domain.PackageKey(eco, n), prefix))
	}
	sort.Strings(out)
	return compactSorted(out)
}

func compactSorted(s []string) []string {
	if len(s) == 0 {
		return s
	}
	w := 1
	for i := 1; i < len(s); i++ {
		if s[i] != s[w-1] {
			s[w] = s[i]
			w++
		}
	}
	return s[:w]
}

func namesDir(dir string) string { return filepath.Join(dir, "names") }

// snapshotPath and metaPath name the files of one ecosystem. The ecosystem
// is reduced to safe characters so it cannot escape the directory.
func snapshotPath(dir, eco string) string {
	return filepath.Join(namesDir(dir), safeEco(eco)+".txt.gz")
}

func metaPath(dir, eco string) string { return filepath.Join(namesDir(dir), safeEco(eco)+".json") }

func safeEco(eco string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.' {
			return r
		}
		return '_'
	}, eco)
}

// writeSnapshot writes the sorted names (gzip, one per line) and the
// metadata atomically: a reader sees the old snapshot or the new one.
func writeSnapshot(dir, eco string, names []string, meta NameMeta) error {
	if err := os.MkdirAll(namesDir(dir), 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(namesDir(dir), ".names-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }() // no-op after the rename
	zw := gzip.NewWriter(tmp)
	bw := bufio.NewWriter(zw)
	for _, n := range names {
		_, _ = bw.WriteString(n)
		_ = bw.WriteByte('\n')
	}
	if err := bw.Flush(); err != nil {
		return err
	}
	if err := zw.Close(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), snapshotPath(dir, eco)); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(meta, "", "  ")
	mt := metaPath(dir, eco) + ".tmp"
	if err := os.WriteFile(mt, b, 0o600); err != nil {
		return err
	}
	return os.Rename(mt, metaPath(dir, eco))
}

// NameIndex implements ports.PackageNameIndex over the snapshots in
// <Dir>/names. Snapshots load in the background: Lookup never waits for the
// disk, and reports an ecosystem as not covered until its snapshot is in
// memory. A changed snapshot is reloaded at most every Refresh.
type NameIndex struct {
	Dir     string
	Refresh time.Duration // default 5 minutes

	mu      sync.Mutex
	sets    map[string]*nameSet
	checked time.Time
	loading bool
	mtimes  map[string]time.Time
}

var _ ports.PackageNameIndex = (*NameIndex)(nil)

// nameSet is a sorted name list in one buffer (compact for millions of names).
type nameSet struct {
	buf  string
	offs []uint32 // start of each name; names end at the next offset - 1
}

func (n *nameSet) at(i int) string {
	end := len(n.buf)
	if i+1 < len(n.offs) {
		end = int(n.offs[i+1]) - 1
	}
	return n.buf[n.offs[i]:end]
}

func (n *nameSet) has(name string) bool {
	i := sort.Search(len(n.offs), func(i int) bool { return n.at(i) >= name })
	return i < len(n.offs) && n.at(i) == name
}

// Lookup implements ports.PackageNameIndex.
func (x *NameIndex) Lookup(ecosystem, name string) (exists, covered bool) {
	x.maybeReload()
	x.mu.Lock()
	set := x.sets[domain.PackageKey(ecosystem, "")]
	x.mu.Unlock()
	if set == nil {
		return false, false
	}
	return set.has(strings.TrimPrefix(domain.PackageKey(ecosystem, name), domain.PackageKey(ecosystem, ""))), true
}

// maybeReload starts a background reload when Refresh has passed.
func (x *NameIndex) maybeReload() {
	refresh := x.Refresh
	if refresh <= 0 {
		refresh = 5 * time.Minute
	}
	x.mu.Lock()
	if x.loading || (!x.checked.IsZero() && time.Since(x.checked) < refresh) {
		x.mu.Unlock()
		return
	}
	x.loading, x.checked = true, time.Now()
	x.mu.Unlock()
	go func() {
		_ = x.Load()
		x.mu.Lock()
		x.loading = false
		x.mu.Unlock()
	}()
}

// Load reads every changed snapshot now. A snapshot that fails to read keeps
// the copy already in memory.
func (x *NameIndex) Load() error {
	files, err := filepath.Glob(filepath.Join(namesDir(x.Dir), "*.json"))
	if err != nil {
		return err
	}
	var errs []error
	for _, mf := range files {
		b, err := os.ReadFile(mf) // #nosec G304 -- inside the intel cache
		if err != nil {
			errs = append(errs, err)
			continue
		}
		var m NameMeta
		if err := json.Unmarshal(b, &m); err != nil || m.Ecosystem == "" {
			errs = append(errs, fmt.Errorf("%s: bad metadata", mf))
			continue
		}
		sp := snapshotPath(x.Dir, m.Ecosystem)
		st, err := os.Stat(sp)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		key := domain.PackageKey(m.Ecosystem, "")
		x.mu.Lock()
		same := x.mtimes[key].Equal(st.ModTime()) && x.sets[key] != nil
		x.mu.Unlock()
		if same {
			continue
		}
		set, err := readSnapshot(sp)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		x.mu.Lock()
		if x.sets == nil {
			x.sets, x.mtimes = map[string]*nameSet{}, map[string]time.Time{}
		}
		x.sets[key], x.mtimes[key] = set, st.ModTime()
		x.mu.Unlock()
	}
	return errors.Join(errs...)
}

func readSnapshot(path string) (*nameSet, error) {
	f, err := os.Open(path) // #nosec G304 -- inside the intel cache
	if err != nil {
		return nil, err
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	b, err := io.ReadAll(io.LimitReader(zr, maxNamesBody))
	if err != nil {
		return nil, err
	}
	b = bytes.TrimRight(b, "\n")
	set := &nameSet{buf: string(b)}
	if len(b) == 0 {
		return set, nil
	}
	set.offs = make([]uint32, 0, bytes.Count(b, []byte{'\n'})+1)
	set.offs = append(set.offs, 0)
	for i, c := range b {
		if c == '\n' {
			set.offs = append(set.offs, uint32(i+1)) // #nosec G115 -- bounded by maxNamesBody
		}
	}
	// The file is written sorted; verify, since binary search depends on it.
	for i := 1; i < len(set.offs); i++ {
		if set.at(i-1) >= set.at(i) {
			return nil, fmt.Errorf("%s: snapshot is not sorted", path)
		}
	}
	return set, nil
}
