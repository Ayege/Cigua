package findingstore

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

// slowSync stands in for a disk whose fsync takes d. It records, for each
// call, how many bytes of the file were written when the call began: a
// record is durable once some call began after the record was written.
type slowSync struct {
	d     time.Duration
	err   error
	mu    sync.Mutex
	began []int64 // file size at the start of each call
}

func (s *slowSync) sync(f *os.File) error {
	st, err := f.Stat()
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.began = append(s.began, st.Size())
	s.mu.Unlock()
	time.Sleep(s.d)
	return s.err
}

// durable reports whether a sync began after the last byte of record id was
// written.
func (s *slowSync) durable(c *Collection[domain.Finding], id string) bool {
	c.mu.RLock()
	end := int64(-1)
	for _, l := range c.byID[hashID(id)] {
		r := c.segs[l.seg].rows[l.row]
		end = r.off + int64(r.n)
	}
	c.mu.RUnlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, n := range s.began {
		if end >= 0 && n >= end {
			return true
		}
	}
	return false
}

func finding(i int) domain.Finding {
	return domain.Finding{ID: fmt.Sprintf("g-%d", i), DetectionID: "CG-PI-001", Severity: domain.SeverityHigh,
		Time: base.Add(time.Duration(i) * time.Millisecond), Attributes: map[string]string{app.AttrAgent: "spiffe://a/b"}}
}

// B388: callers that publish at the same time share an fsync, and none
// returns before an fsync that began after its record was written, so the
// durability of Put is the one it had with the lock held across the sync.
func TestConcurrentPutsShareAnFsyncAndEachIsDurableWhenItReturns(t *testing.T) {
	c := openFindings(t, t.TempDir(), testCatalog())
	defer func() { _ = c.Close() }()
	disk := &slowSync{d: 30 * time.Millisecond}
	c.syncFile = disk.sync
	const callers = 16
	var wg sync.WaitGroup
	start := time.Now()
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			f := finding(i)
			if err := c.Put(context.Background(), f); err != nil {
				t.Error(err)
				return
			}
			if !disk.durable(c, f.ID) {
				t.Errorf("%s: Put returned before an fsync that began after it was written (syncs began at %v)", f.ID, disk.began)
			}
		}()
	}
	wg.Wait()
	if n := len(disk.began); n >= callers/2 {
		t.Errorf("%d fsyncs for %d simultaneous Puts: they do not share one", n, callers)
	}
	if d := time.Since(start); d > callers*disk.d/2 {
		t.Errorf("%d Puts took %s with a %s fsync: they ran one after another", callers, d, disk.d)
	}
	if got := all(t, c, domain.Query{}, 100); len(got) != callers {
		t.Errorf("%d records stored, want %d", len(got), callers)
	}
}

// A failed fsync fails the Puts it was to cover, and the next Put syncs again.
func TestFailedFsyncFailsEveryPutItCovered(t *testing.T) {
	c := openFindings(t, t.TempDir(), testCatalog())
	defer func() { _ = c.Close() }()
	disk := &slowSync{d: 20 * time.Millisecond, err: errors.New("disk full")}
	c.syncFile = disk.sync
	var wg sync.WaitGroup
	errs := make([]error, 6)
	for i := range errs {
		wg.Add(1)
		go func() { defer wg.Done(); errs[i] = c.Put(context.Background(), finding(i)) }()
	}
	wg.Wait()
	for i, err := range errs {
		if err == nil {
			t.Errorf("Put %d returned nil though its fsync failed", i)
		}
	}
	if n := len(disk.began); n >= len(errs) {
		t.Errorf("%d fsyncs for %d Puts: those the failed one covered tried again", n, len(errs))
	}
	disk.err = nil
	if err := c.Put(context.Background(), finding(100)); err != nil || !disk.durable(c, "g-100") {
		t.Errorf("a Put after the disk recovered: %v", err)
	}
}

// Close and a rewrite (Delete) make what is still unsynced durable before
// they release the file, so a Put waiting for its fsync is not left with a
// closed file and a record that is in the page cache only.
func TestCloseAndDeleteSyncWhatPutsAreWaitingFor(t *testing.T) {
	for name, act := range map[string]func(c *Collection[domain.Finding]) error{
		"close": func(c *Collection[domain.Finding]) error { return c.Close() },
		"delete": func(c *Collection[domain.Finding]) error {
			q, err := app.FindingFields(testCatalog()).Parse("detection:CG-PI-001", base)
			if err != nil {
				return err
			}
			_, err = c.Delete(context.Background(), q)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := openFindings(t, t.TempDir(), testCatalog())
			disk := &slowSync{d: 100 * time.Millisecond}
			c.syncFile = disk.sync
			done := make(chan error, 1)
			go func() { done <- c.Put(context.Background(), finding(1)) }()
			for { // the record is written and the fsync is under way
				disk.mu.Lock()
				n := len(disk.began)
				disk.mu.Unlock()
				if n > 0 {
					break
				}
				time.Sleep(time.Millisecond)
			}
			if err := c.Put(context.Background(), finding(2)); err != nil { // writes while the first fsync runs
				t.Fatal(err)
			}
			if err := act(c); err != nil {
				t.Fatal(err)
			}
			if err := <-done; err != nil {
				t.Fatalf("the waiting Put failed: %v", err)
			}
			if name == "close" && !disk.durable(c, "g-2") {
				t.Errorf("Close left g-2 unsynced")
			}
		})
	}
}
