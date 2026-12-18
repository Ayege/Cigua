// Package findingstore is the default store for findings and decisions
// (ADR-0028): append-only JSON-lines segments, one per hour of record time,
// with in-memory postings for the indexed fields of the core field registry.
//
//   - Indexed filters and facets are answered from postings, without reading
//     records from disk; other filters and free text read only candidates.
//   - Crash safety: a torn last line is truncated on open; a corrupt line
//     in the middle is skipped and counted.
//   - Retention drops whole segments older than the retention period.
//   - Delete (privacy erasure) rewrites the affected segments atomically.
//   - A read-only open (Options.ReadOnly) changes nothing on disk, so a
//     reader can open a store another process writes (B398).
//
// It uses only the standard library (no new dependency, maturity gate).
package findingstore

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/internal/atomicfile"
)

// Defaults.
const (
	DefaultRetention = 30 * 24 * time.Hour
	DefaultLimit     = 100
	// MaxScan bounds records read from disk by one query (threat T153).
	// Indexed filters keep queries far below it.
	MaxScan = 1_000_000
)

// ErrTooBroad is app.ErrTooBroad: a query would read more than MaxScan records.
var ErrTooBroad = app.ErrTooBroad

// ErrReadOnly refuses a write to a collection opened read-only.
var ErrReadOnly = errors.New("findingstore: opened read-only")

// Collection stores records of one type.
type Collection[T any] struct {
	dir       string
	fields    *app.FieldSet[T]
	indexed   []app.Field[T]
	retention time.Duration
	now       func() time.Time
	readOnly  bool

	// replace renames a rewritten segment over the old one:
	// (*atomicfile.Pending).Replace, or a failing rename in a test (B526).
	replace func(*atomicfile.Pending) error
	// syncFile makes a segment's appends durable: (*os.File).Sync, or a slow
	// or failing disk in a test (B388).
	syncFile func(*os.File) error

	mu      sync.RWMutex
	segs    map[int64]*segment // by hour start (unix seconds)
	byID    map[uint64][]loc   // id hash -> locations (collisions verified on read)
	Skipped int                // corrupt lines skipped on open
}

type loc struct {
	seg int64
	row int32
}

type row struct {
	off int64
	n   int32
	t   int64 // unix nanoseconds
}

type segment struct {
	start    int64
	path     string
	f        *os.File // append handle, opened lazily
	size     int64
	rows     []row
	postings []map[string][]int32 // per indexed field: value -> rows (ascending)
	unsorted bool                 // a row arrived older than the previous one

	// Appends and their fsync (B388). written counts the appends made, under
	// Collection.mu. A Put fsyncs after it released that lock, so the callers
	// of one collection share an fsync instead of each holding every other
	// caller (and every query) for the length of its own. syncMu orders the
	// fsyncs of this segment; synced is the count of appends that an fsync
	// that began after them has made durable (or that were discarded with
	// the segment).
	written atomic.Uint64
	syncMu  sync.Mutex
	synced  uint64
	// failLo..failHi spans the appends that failed fsyncs were to cover
	// (failHi 0: none failed), and failure is the last such error. A Put
	// with an append in that span fails with it, before the synced count is
	// looked at: a later fsync may report success for pages the failed one
	// gave up on, so its success says nothing about them.
	failLo, failHi uint64
	failure        error
}

// coveredByFailure reports whether a failed fsync was to cover one of the
// appends first..last (caller holds syncMu).
func (s *segment) coveredByFailure(first, last uint64) bool {
	return s.failHi > 0 && first <= s.failHi && last >= s.failLo
}

// fsyncLocked fsyncs f and records what it covered: every append up to the
// count read before it began on success, and the appends no earlier fsync
// had made durable on failure (caller holds syncMu).
func (s *segment) fsyncLocked(sync func(*os.File) error, f *os.File) error {
	lo, upto := s.synced+1, s.written.Load()
	if err := sync(f); err != nil {
		if s.failHi == 0 || lo < s.failLo {
			s.failLo = lo
		}
		s.failHi, s.failure = max(s.failHi, upto), err
		return err
	}
	s.synced = upto
	return nil
}

// Options configure a collection.
type Options struct {
	Retention time.Duration // default 30 days
	Now       func() time.Time
	// ReadOnly opens an existing collection for queries only, as another
	// process may be writing it: a torn last line is skipped instead of
	// truncated (it may be a record being written), retention is left to
	// the writer, and Put and Delete return ErrReadOnly.
	ReadOnly bool
}

// Open loads a collection in dir, creating it unless o.ReadOnly.
func Open[T any](dir string, fields *app.FieldSet[T], o Options) (*Collection[T], error) {
	if o.ReadOnly {
		if _, err := os.Stat(dir); err != nil {
			return nil, err
		}
	} else if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	c := &Collection[T]{dir: dir, fields: fields, indexed: fields.Indexed(), retention: o.Retention, now: o.Now, readOnly: o.ReadOnly,
		replace: (*atomicfile.Pending).Replace, syncFile: (*os.File).Sync, segs: map[int64]*segment{}, byID: map[uint64][]loc{}}
	if c.retention <= 0 {
		c.retention = DefaultRetention
	}
	if c.now == nil {
		c.now = time.Now
	}
	names, err := filepath.Glob(filepath.Join(dir, "*.jsonl"))
	if err != nil {
		return nil, err
	}
	for _, p := range names {
		start, ok := segmentStart(filepath.Base(p))
		if !ok {
			continue
		}
		if err := c.load(start, p); err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
	}
	if !c.readOnly {
		c.expire()
	}
	return c, nil
}

const segmentLayout = "20060102T15"

func segmentName(start int64) string {
	return time.Unix(start, 0).UTC().Format(segmentLayout) + ".jsonl"
}

func segmentStart(name string) (int64, bool) {
	t, err := time.Parse(segmentLayout, strings.TrimSuffix(name, ".jsonl"))
	if err != nil {
		return 0, false
	}
	return t.Unix(), true
}

func hourOf(t time.Time) int64 { return t.UTC().Truncate(time.Hour).Unix() }

func (c *Collection[T]) newSegment(start int64) *segment {
	s := &segment{start: start, path: filepath.Join(c.dir, segmentName(start)), postings: make([]map[string][]int32, len(c.indexed))}
	for i := range s.postings {
		s.postings[i] = map[string][]int32{}
	}
	return s
}

// load reads a segment file, truncating a torn last line (skipping it when
// read-only).
func (c *Collection[T]) load(start int64, path string) error {
	flag := os.O_RDWR
	if c.readOnly {
		flag = os.O_RDONLY
	}
	f, err := os.OpenFile(path, flag, 0o600) // #nosec G304 -- store-owned file
	if err != nil {
		return err
	}
	defer f.Close()
	s := c.newSegment(start)
	r := bufio.NewReaderSize(f, 1<<20)
	var off int64
	for {
		line, err := r.ReadBytes('\n')
		if errors.Is(err, io.EOF) {
			if len(line) > 0 && !c.readOnly { // torn write: no newline at the end
				if terr := f.Truncate(off); terr != nil {
					return terr
				}
			}
			break
		}
		if err != nil {
			return err
		}
		var rec T
		if json.Unmarshal(line, &rec) != nil {
			c.Skipped++
		} else {
			c.index(s, rec, off, int32(len(line)))
		}
		off += int64(len(line))
	}
	s.size = off
	c.segs[start] = s
	return nil
}

func hashID(id string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(id))
	return h.Sum64()
}

// index appends a row to a segment's in-memory index (caller holds mu).
func (c *Collection[T]) index(s *segment, rec T, off int64, n int32) {
	r := int32(len(s.rows))
	t := c.fields.Time(rec).UnixNano()
	if r > 0 && t < s.rows[r-1].t {
		s.unsorted = true
	}
	s.rows = append(s.rows, row{off: off, n: n, t: t})
	for i, f := range c.indexed {
		for _, v := range f.Get(rec) {
			v = strings.ToLower(v)
			if p := s.postings[i][v]; len(p) == 0 || p[len(p)-1] != r {
				s.postings[i][v] = append(p, r)
			}
		}
	}
	if id := c.fields.ID(rec); id != "" {
		h := hashID(id)
		c.byID[h] = append(c.byID[h], loc{s.start, r})
	}
}

// Put appends records and returns once they are on disk. The fsync is made
// after the lock is released, and callers that wait for the same segment
// share one: the first to take its sync lock fsyncs everything appended so
// far, and the others find their appends covered (B388). No Put returns
// before an fsync that began after its last append, and a failed fsync fails
// every Put it was to cover.
func (c *Collection[T]) Put(_ context.Context, recs ...T) error {
	if c.readOnly {
		return ErrReadOnly
	}
	if len(recs) == 0 {
		return nil
	}
	type pending struct {
		s           *segment
		f           *os.File
		first, last uint64 // the segment's append counts of this Put's first and last append
	}
	// In the order the records first reach each segment, so the fsyncs of
	// one Put run in a known order.
	var touched []pending
	at := map[*segment]int{}
	err := func() error {
		c.mu.Lock()
		defer c.mu.Unlock()
		for _, rec := range recs {
			t := c.fields.Time(rec)
			if t.IsZero() {
				return errors.New("record has no time")
			}
			start := hourOf(t)
			s := c.segs[start]
			if s == nil {
				s = c.newSegment(start)
				c.segs[start] = s
			}
			if s.f == nil {
				f, err := os.OpenFile(s.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
				if err != nil {
					return err
				}
				s.f = f
			}
			b, err := json.Marshal(rec)
			if err != nil {
				return err
			}
			b = append(b, '\n')
			if _, err := s.f.Write(b); err != nil {
				return err
			}
			c.index(s, rec, s.size, int32(len(b)))
			s.size += int64(len(b))
			seq := s.written.Add(1)
			if i, ok := at[s]; ok {
				touched[i].last = seq
			} else {
				at[s] = len(touched)
				touched = append(touched, pending{s, s.f, seq, seq})
			}
		}
		return nil
	}()
	if err != nil {
		return err
	}
	for _, p := range touched {
		if err := c.syncSegment(p.s, p.f, p.first, p.last); err != nil {
			return err
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.expire()
	return nil
}

// syncSegment returns once the appends first..last to s are durable. When a
// failed fsync was to cover one of them, it fails with that error, even if a
// later fsync succeeded. When an fsync that began after them has already
// run, there is nothing to do; otherwise it fsyncs f, which covers every
// append made before it began (the count is read first), so the callers
// queued behind it return at once.
func (c *Collection[T]) syncSegment(s *segment, f *os.File, first, last uint64) error {
	s.syncMu.Lock()
	defer s.syncMu.Unlock()
	if s.coveredByFailure(first, last) {
		return s.failure
	}
	if s.synced >= last {
		return nil
	}
	return s.fsyncLocked(c.syncFile, f)
}

// Retention is how long a record is kept at least: a segment goes once its
// last hour is past the retention.
func (c *Collection[T]) Retention() time.Duration { return c.retention }

// expire drops segments past retention (caller holds mu or is opening).
func (c *Collection[T]) expire() {
	cutoff := hourOf(c.now().Add(-c.retention))
	for start, s := range c.segs {
		if start < cutoff {
			c.dropSegment(s)
		}
	}
}

func (c *Collection[T]) dropSegment(s *segment) {
	// The records go with the file: a Put waiting for their fsync has
	// nothing left to make durable.
	s.syncMu.Lock()
	s.synced = s.written.Load()
	s.syncMu.Unlock()
	c.forget(s)
	_ = os.Remove(s.path)
}

// forget drops a segment from memory and closes its handle; the file stays.
// What was appended and not yet fsynced is fsynced first, so a Put waiting
// for that fsync does not return with its record in the page cache only; a
// failure is recorded on the segment, where that Put finds it.
func (c *Collection[T]) forget(s *segment) {
	if s.f != nil {
		_ = c.syncUnsynced(s)
		_ = s.f.Close()
	}
	delete(c.segs, s.start)
	for h, ls := range c.byID {
		kept := ls[:0]
		for _, l := range ls {
			if l.seg != s.start {
				kept = append(kept, l)
			}
		}
		if len(kept) == 0 {
			delete(c.byID, h)
		} else {
			c.byID[h] = kept
		}
	}
}

// syncUnsynced fsyncs the appends to s that no fsync has covered yet (the
// caller holds mu, so no append is under way).
func (c *Collection[T]) syncUnsynced(s *segment) error {
	s.syncMu.Lock()
	defer s.syncMu.Unlock()
	if s.synced >= s.written.Load() {
		return nil
	}
	return s.fsyncLocked(c.syncFile, s.f)
}

// Close closes append handles, after an fsync of what Puts are still
// waiting for; the first failure is returned.
func (c *Collection[T]) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	var errs []error
	for _, s := range c.segs {
		if s.f != nil {
			errs = append(errs, c.syncUnsynced(s), s.f.Close())
			s.f = nil
		}
	}
	return errors.Join(errs...)
}

// read decodes one row from disk.
func (c *Collection[T]) read(s *segment, r int32) (T, error) {
	var rec T
	f, err := os.Open(s.path) // #nosec G304 -- store-owned file
	if err != nil {
		return rec, err
	}
	defer f.Close()
	return readAt(f, s.rows[r], rec)
}

func readAt[T any](f *os.File, r row, rec T) (T, error) {
	buf := make([]byte, r.n)
	if _, err := f.ReadAt(buf, r.off); err != nil {
		return rec, err
	}
	return rec, json.Unmarshal(buf, &rec)
}

// bitset over the rows of one segment.
type bitset []uint64

func newBitset(n int, all bool) bitset {
	b := make(bitset, (n+63)/64)
	if all {
		for i := range b {
			b[i] = ^uint64(0)
		}
		if n%64 != 0 && len(b) > 0 {
			b[len(b)-1] = (1 << (n % 64)) - 1
		}
	}
	return b
}

func (b bitset) set(i int32)      { b[i/64] |= 1 << (i % 64) }
func (b bitset) has(i int32) bool { return b[i/64]&(1<<(i%64)) != 0 }
func (b bitset) and(o bitset) {
	for i := range b {
		b[i] &= o[i]
	}
}
func (b bitset) andNot(o bitset) {
	for i := range b {
		b[i] &^= o[i]
	}
}

// plan splits a query into filters answered by postings and the rest.
type plan struct {
	indexed  []indexedFilter
	residual domain.Query // filters and text checked on decoded records
}

type indexedFilter struct {
	field int
	kind  app.FieldKind
	f     domain.Filter
}

func (c *Collection[T]) plan(q domain.Query) (plan, error) {
	if err := c.fields.Validate(q); err != nil {
		return plan{}, err
	}
	p := plan{residual: domain.Query{Text: q.Text}}
	pos := map[string]int{}
	for i, f := range c.indexed {
		pos[f.Name] = i
	}
	for _, f := range q.Filters {
		if i, ok := pos[f.Field]; ok {
			p.indexed = append(p.indexed, indexedFilter{field: i, kind: c.indexed[i].Kind, f: f})
			continue
		}
		p.residual.Filters = append(p.residual.Filters, f)
	}
	return p, nil
}

// candidates resolves the indexed filters and the time range for one
// segment, without reading records.
func (c *Collection[T]) candidates(s *segment, p plan, q domain.Query) bitset {
	n := len(s.rows)
	b := newBitset(n, true)
	for _, ix := range p.indexed {
		positive := ix.f
		positive.Negate = false
		hits := newBitset(n, false)
		for v, rows := range s.postings[ix.field] {
			if app.MatchValues(ix.kind, positive, []string{v}) {
				for _, r := range rows {
					hits.set(r)
				}
			}
		}
		if ix.f.Negate {
			b.andNot(hits)
		} else {
			b.and(hits)
		}
	}
	if !q.Since.IsZero() || !q.Until.IsZero() {
		for i := range s.rows {
			r := int32(i)
			if b.has(r) && !app.InRange(q, time.Unix(0, s.rows[i].t)) {
				b[r/64] &^= 1 << (r % 64)
			}
		}
	}
	return b
}

func (p plan) needsRecords() bool { return len(p.residual.Filters) > 0 || len(p.residual.Text) > 0 }

// cursor is the position after the last returned row.
type cursor struct {
	Seg int64 `json:"s"`
	T   int64 `json:"t"`
	Row int32 `json:"r"`
}

func encodeCursor(cu cursor) string {
	b, _ := json.Marshal(cu)
	return base64.RawURLEncoding.EncodeToString(b)
}

func decodeCursor(s string) (*cursor, error) {
	if s == "" {
		return nil, nil
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("%w: bad cursor", app.ErrQuery)
	}
	var cu cursor
	if json.Unmarshal(b, &cu) != nil {
		return nil, fmt.Errorf("%w: bad cursor", app.ErrQuery)
	}
	return &cu, nil
}

// before reports whether (seg, t, row) comes after the cursor in the
// result order (newest first, or oldest first when asc).
func (cu *cursor) after(seg, t int64, r int32, asc bool) bool {
	if cu == nil {
		return true
	}
	a := [3]int64{seg, t, int64(r)}
	b := [3]int64{cu.Seg, cu.T, int64(cu.Row)}
	for i := range a {
		if a[i] != b[i] {
			if asc {
				return a[i] > b[i]
			}
			return a[i] < b[i]
		}
	}
	return false
}

func (c *Collection[T]) orderedSegments(q domain.Query) []*segment {
	segs := make([]*segment, 0, len(c.segs))
	for _, s := range c.segs {
		end := time.Unix(s.start, 0).Add(time.Hour)
		if !q.Since.IsZero() && !end.After(q.Since) {
			continue
		}
		if !q.Until.IsZero() && !time.Unix(s.start, 0).Before(q.Until) {
			continue
		}
		segs = append(segs, s)
	}
	sort.Slice(segs, func(i, j int) bool {
		if q.Asc {
			return segs[i].start < segs[j].start
		}
		return segs[i].start > segs[j].start
	})
	return segs
}

// ordered returns the candidate rows of a segment in result order. Rows
// are appended in time order almost always, so no sort is needed then.
func ordered(s *segment, b bitset, asc bool) []int32 {
	var rows []int32
	if !s.unsorted {
		for i := range s.rows {
			j := int32(i)
			if !asc {
				j = int32(len(s.rows) - 1 - i)
			}
			if b.has(j) {
				rows = append(rows, j)
			}
		}
		return rows
	}
	for i := range s.rows {
		if b.has(int32(i)) {
			rows = append(rows, int32(i))
		}
	}
	sort.Slice(rows, func(i, j int) bool {
		ri, rj := s.rows[rows[i]], s.rows[rows[j]]
		if ri.t != rj.t {
			return (ri.t < rj.t) == asc
		}
		return (rows[i] < rows[j]) == asc
	})
	return rows
}

// Query implements ports.RecordStore.
func (c *Collection[T]) Query(_ context.Context, q domain.Query) (domain.Page[T], error) {
	var page domain.Page[T]
	p, err := c.plan(q)
	if err != nil {
		return page, err
	}
	cu, err := decodeCursor(q.Cursor)
	if err != nil {
		return page, err
	}
	limit := q.Limit
	if limit <= 0 {
		limit = DefaultLimit
	}
	if limit > app.MaxQueryLimit {
		limit = app.MaxQueryLimit
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	var last cursor
	for _, s := range c.orderedSegments(q) {
		b := c.candidates(s, p, q)
		f, err := os.Open(s.path) // #nosec G304 -- store-owned file
		if err != nil {
			return page, err
		}
		for _, r := range ordered(s, b, q.Asc) {
			if !cu.after(s.start, s.rows[r].t, r, q.Asc) {
				continue
			}
			if len(page.Items) == limit {
				page.Next = encodeCursor(last)
				_ = f.Close()
				return page, nil
			}
			var zero T
			rec, err := readAt(f, s.rows[r], zero)
			if err != nil {
				_ = f.Close()
				return page, err
			}
			page.Scanned++
			if page.Scanned > MaxScan {
				_ = f.Close()
				return page, ErrTooBroad
			}
			if p.needsRecords() && !c.fields.Match(p.residual, rec) {
				continue
			}
			page.Items = append(page.Items, rec)
			last = cursor{s.start, s.rows[r].t, r}
		}
		_ = f.Close()
	}
	return page, nil
}

// Facets implements ports.RecordStore. Indexed facet fields over indexed
// filters are counted from postings alone.
func (c *Collection[T]) Facets(_ context.Context, q domain.Query, fields []string, top int) (map[string][]domain.FacetCount, error) {
	p, err := c.plan(q)
	if err != nil {
		return nil, err
	}
	pos := map[string]int{}
	for i, f := range c.indexed {
		pos[f.Name] = i
	}
	counts := map[string]map[string]int{}
	var slow []app.Field[T]
	for _, name := range fields {
		f, ok := c.fields.Lookup(name)
		if !ok {
			return nil, fmt.Errorf("%w: unknown field %q", app.ErrQuery, name)
		}
		counts[name] = map[string]int{}
		if _, ix := pos[name]; !ix || p.needsRecords() {
			slow = append(slow, f)
		}
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	scanned := 0
	for _, s := range c.orderedSegments(q) {
		b := c.candidates(s, p, q)
		if p.needsRecords() || len(slow) > 0 {
			final := newBitset(len(s.rows), false)
			f, err := os.Open(s.path) // #nosec G304 -- store-owned file
			if err != nil {
				return nil, err
			}
			for i := range s.rows {
				r := int32(i)
				if !b.has(r) {
					continue
				}
				if scanned++; scanned > MaxScan {
					_ = f.Close()
					return nil, ErrTooBroad
				}
				var zero T
				rec, err := readAt(f, s.rows[r], zero)
				if err != nil {
					_ = f.Close()
					return nil, err
				}
				if p.needsRecords() && !c.fields.Match(p.residual, rec) {
					continue
				}
				final.set(r)
				for _, sf := range slow {
					for _, v := range sf.Get(rec) {
						counts[sf.Name][strings.ToLower(v)]++
					}
				}
			}
			_ = f.Close()
			b = final
		}
		for _, name := range fields {
			i, ix := pos[name]
			if !ix || p.needsRecords() {
				continue
			}
			for v, rows := range s.postings[i] {
				n := 0
				for _, r := range rows {
					if b.has(r) {
						n++
					}
				}
				if n > 0 {
					counts[name][v] += n
				}
			}
		}
	}
	out := map[string][]domain.FacetCount{}
	for name, m := range counts {
		out[name] = app.SortFacets(m, top)
	}
	return out, nil
}

// Get implements ports.RecordStore.
func (c *Collection[T]) Get(_ context.Context, id string) (T, bool, error) {
	var zero T
	c.mu.RLock()
	defer c.mu.RUnlock()
	for _, l := range c.byID[hashID(id)] {
		s := c.segs[l.seg]
		if s == nil {
			continue
		}
		rec, err := c.read(s, l.row)
		if err != nil {
			return zero, false, err
		}
		if c.fields.ID(rec) == id {
			return rec, true, nil
		}
	}
	return zero, false, nil
}

// Delete implements ports.RecordStore: matching records are removed by
// rewriting each affected segment to a temporary file and renaming it.
func (c *Collection[T]) Delete(_ context.Context, q domain.Query) (int, error) {
	if c.readOnly {
		return 0, ErrReadOnly
	}
	p, err := c.plan(q)
	if err != nil {
		return 0, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	deleted := 0
	for _, s := range c.orderedSegments(q) {
		b := c.candidates(s, p, q)
		n, err := c.rewrite(s, b, p)
		if err != nil {
			return deleted, err
		}
		deleted += n
	}
	return deleted, nil
}

// rewrite drops the matching rows of a segment (caller holds mu).
func (c *Collection[T]) rewrite(s *segment, b bitset, p plan) (int, error) {
	src, err := os.Open(s.path) // #nosec G304 -- store-owned file
	if err != nil {
		return 0, err
	}
	defer src.Close()
	var keep []T
	drop := 0
	for i := range s.rows {
		var zero T
		rec, err := readAt(src, s.rows[i], zero)
		if err != nil {
			return 0, err
		}
		if b.has(int32(i)) && (!p.needsRecords() || c.fields.Match(p.residual, rec)) {
			drop++
			continue
		}
		keep = append(keep, rec)
	}
	if drop == 0 {
		return 0, nil
	}
	out, err := atomicfile.Create(s.path)
	if err != nil {
		return 0, err
	}
	defer out.Cleanup()
	w := bufio.NewWriter(out)
	for _, rec := range keep {
		bb, err := json.Marshal(rec)
		if err != nil {
			return 0, err
		}
		_, _ = w.Write(append(bb, '\n'))
	}
	if err := w.Flush(); err != nil {
		return 0, err
	}
	// Replace the old file: a crash leaves either the old or the new
	// segment, never neither. The segment's handles close first; a failed
	// replace leaves the old file, which is loaded back.
	c.forget(s)
	if err := c.replace(out); err != nil {
		return 0, errors.Join(err, c.load(s.start, s.path))
	}
	return drop, c.load(s.start, s.path)
}

var _ ports.FindingStore = (*Collection[domain.Finding])(nil)
var _ ports.DecisionStore = (*Collection[domain.DecisionEvent])(nil)
