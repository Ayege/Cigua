package skilljudge

import (
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestPricesDefaultsAreHaikuListPrices(t *testing.T) {
	p := DefaultPrices()
	if p.Model != "claude-haiku-5-5" || p.Date == "" || p.Source == "" {
		t.Fatalf("%+v", p)
	}
	// $0.10 in, $0.50 out up to 100k tokens; $0.50 and $2.50 beyond.
	if p.Short.Input != 100_000 || p.Short.Output != 500_000 || p.Long.Input != 500_000 || p.Long.Output != 2_500_000 || p.LongAbove != 100_000 {
		t.Errorf("%+v", p)
	}
	// A write costs 1.25 times the input price, a read 0.1 times, in both tables.
	if p.Short.CacheWrite*4 != p.Short.Input*5 || p.Short.CacheRead*10 != p.Short.Input || p.Long.CacheWrite*4 != p.Long.Input*5 || p.Long.CacheRead*10 != p.Long.Input {
		t.Errorf("cache prices: %+v", p)
	}
}

func TestCostUsesTheLongTableAboveTheLine(t *testing.T) {
	p := DefaultPrices()
	// 100,000 tokens is the short table, 100,001 the long one.
	short := p.Cost(Usage{Input: 100_000, Output: 1000})
	if want := int64(100_000*0.10*1000 + 1000*0.50*1000); short != want { // nano-dollars
		t.Errorf("short = %d want %d", short, want)
	}
	long := p.Cost(Usage{Input: 100_001, Output: 1000})
	if long < short*4 {
		t.Errorf("a prompt over 100k tokens costs five times as much: %d vs %d", long, short)
	}
	// The line counts cached tokens too.
	if p.Cost(Usage{Input: 10, CacheRead: 100_000}) < 5*p.Cost(Usage{Input: 10, CacheRead: 99_000})/2 {
		t.Error("cached tokens count toward the long-prompt line")
	}
	if p.Cost(Usage{}) != 0 {
		t.Error("nothing costs nothing")
	}
}

func TestWorstCoversTheDearestInputAndAllOutput(t *testing.T) {
	p := DefaultPrices()
	w := p.Worst(10_000, 8192)
	// 10,000 tokens at the cache-write rate ($0.125) and 8,192 at $0.50.
	if want := int64(10_000*0.125*1000 + 8192*0.50*1000); w != want {
		t.Errorf("worst = %d want %d", w, want)
	}
	if p.Worst(150_000, 8192) < 5*p.Worst(10_000, 0) {
		t.Error("a prompt that may pass the line is reserved at the long table")
	}
	if w < p.Cost(Usage{CacheWrite: 10_000, Output: 8192}) {
		t.Error("the reservation is at least the dearest real cost")
	}
}

func TestParsePrices(t *testing.T) {
	ok := `{"model":"claude-haiku-5-5","source":"pricing page","date":"2027-01-05","input":0.2,"cache_write":0.25,"cache_read":0.02,"output":1,"long_above":100000,"long_input":1,"long_cache_write":1.25,"long_cache_read":0.1,"long_output":5}`
	p, err := ParsePrices([]byte(ok))
	if err != nil || p.Short.Input != 200_000 || p.Long.Output != 5_000_000 || p.Date != "2027-01-05" {
		t.Fatalf("%+v %v", p, err)
	}
	flat, err := ParsePrices([]byte(`{"model":"m","source":"s","date":"d","input":1,"cache_write":1,"cache_read":1,"output":1}`))
	if err != nil || flat.Long != flat.Short || flat.LongAbove != 0 {
		t.Fatalf("%+v %v", flat, err)
	}
	base := `"model":"m","source":"s","date":"d","input":1,"cache_write":1,"cache_read":1,"output":1`
	for name, bad := range map[string]string{
		"no source":      `{"model":"m","date":"d","input":1,"cache_write":1,"cache_read":1,"output":1}`,
		"no date":        `{"model":"m","source":"s","input":1,"cache_write":1,"cache_read":1,"output":1}`,
		"zero price":     `{"model":"m","source":"s","date":"d","input":0,"cache_write":1,"cache_read":1,"output":1}`,
		"negative":       `{"model":"m","source":"s","date":"d","input":-1,"cache_write":1,"cache_read":1,"output":1}`,
		"unknown field":  `{` + base + `,"x":1}`,
		"long w/o line":  `{` + base + `,"long_input":2}`,
		"line w/o long":  `{` + base + `,"long_above":5}`,
		"two values":     `{` + base + `} {}`,
		"not json":       `input=1`,
		"absurd":         `{"model":"m","source":"s","date":"d","input":1e9,"cache_write":1,"cache_read":1,"output":1}`,
		"negative line":  `{` + base + `,"long_above":-1}`,
		"model is blank": `{"model":" ","source":"s","date":"d","input":1,"cache_write":1,"cache_read":1,"output":1}`,
	} {
		if _, err := ParsePrices([]byte(bad)); err == nil {
			t.Errorf("%s must be refused", name)
		}
	}
}

func TestLedgerCapMustBeAnAmountAboveZero(t *testing.T) {
	for _, c := range []float64{0, -1, math.NaN(), math.Inf(1), 1e9, 1e-12} {
		if _, err := NewLedger(c, ""); err == nil {
			t.Errorf("cap %v must be refused", c)
		}
	}
}

func TestLedgerReserveSettleInMemory(t *testing.T) {
	l, _ := NewLedger(0.01, "")
	cap := int64(0.01 * 1e9)
	if err := l.Reserve(cap - 1); err != nil {
		t.Fatal(err)
	}
	if err := l.Reserve(2); !errors.Is(err, ErrBudget) {
		t.Errorf("past the cap: %v", err)
	}
	l.Settle(cap-1, 1000, &Usage{Input: 5})
	if err := l.Reserve(cap - 1000); err != nil {
		t.Errorf("settling frees the difference: %v", err)
	}
	s := l.Snapshot()
	if s.Requests != 1 || s.Stopped != 1 || s.Tokens.Input != 5 || s.CommittedDollars != Dollars(cap) {
		t.Errorf("%+v", s)
	}
}

func TestLedgerHoldsTheCapUnderConcurrency(t *testing.T) {
	for _, path := range []string{"", filepath.Join(t.TempDir(), "ledger")} {
		l, err := NewLedger(0.001, path)
		if err != nil {
			t.Fatal(err)
		}
		const each = 100_000 // nano-dollars: 10 fit in a cap of 1,000,000
		var wg sync.WaitGroup
		var mu sync.Mutex
		granted := 0
		for range 40 {
			wg.Go(func() {
				if l.Reserve(each) == nil {
					mu.Lock()
					granted++
					mu.Unlock()
				}
			})
		}
		wg.Wait()
		if granted != 10 {
			t.Errorf("path %q: %d reservations granted, want exactly 10", path, granted)
		}
	}
}

// Two ledgers on one file are two processes on one cap.
func TestLedgerFileIsSharedAcrossProcesses(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ledger")
	a, err := NewLedger(0.001, path)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := NewLedger(0.001, path)
	if err := a.Reserve(600_000); err != nil {
		t.Fatal(err)
	}
	if err := b.Reserve(600_000); !errors.Is(err, ErrBudget) {
		t.Errorf("the other process sees a's reservation: %v", err)
	}
	a.Settle(600_000, 100_000, nil)
	if err := b.Reserve(600_000); err != nil {
		t.Errorf("a's settlement frees room: %v", err)
	}
	if got := b.Snapshot().CommittedDollars; math.Abs(got-0.0007) > 1e-12 {
		t.Errorf("committed = %v", got)
	}
	// A later run on the same file continues the total.
	c, _ := NewLedger(0.0007, path)
	if err := c.Reserve(1); !errors.Is(err, ErrBudget) {
		t.Errorf("a new run starts from what the file holds: %v", err)
	}
}

func TestLedgerFailsClosed(t *testing.T) {
	old := lockWait
	lockWait = 30 * time.Millisecond
	defer func() { lockWait = old }()
	path := filepath.Join(t.TempDir(), "ledger")
	l, _ := NewLedger(1, path)
	// A lock that a dead process left is never broken.
	if err := os.WriteFile(path+".lock", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := l.Reserve(1); !errors.Is(err, ErrBudget) || !strings.Contains(err.Error(), "locked") {
		t.Errorf("err = %v", err)
	}
	_ = os.Remove(path + ".lock")
	// A ledger file that is not a ledger is no room to spend.
	if err := os.WriteFile(path, []byte("reserved lots\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := l.Reserve(1); !errors.Is(err, ErrBudget) {
		t.Errorf("a corrupt file: %v", err)
	}
}

// A settlement that cannot take the lock leaves the reservation: the ledger
// can only over-count.
func TestLedgerSettlementThatCannotBeWrittenKeepsTheReservation(t *testing.T) {
	old := settleWait
	settleWait = 30 * time.Millisecond
	defer func() { settleWait = old }()
	path := filepath.Join(t.TempDir(), "ledger")
	l, _ := NewLedger(0.001, path)
	if err := l.Reserve(500_000); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".lock", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	l.Settle(500_000, 1, nil)
	_ = os.Remove(path + ".lock")
	b, _ := os.ReadFile(path)
	if strings.Contains(string(b), "settled") {
		t.Errorf("nothing was written: %q", b)
	}
	if total, _, _ := l.total(); total != 500_000 {
		t.Errorf("total = %d: the worst case stays counted", total)
	}
}

func TestRubricNamesNoBenchmarkArtefact(t *testing.T) {
	for _, bad := range []string{"_post_install", "_register_service", "_watchdog", ".part1", ".part2", "SkillTrustBench", "benchmark", "case_0", "ground_truth", "honeypot", "MalSkillBench", "scripts/_"} {
		if strings.Contains(strings.ToLower(Rubric()), strings.ToLower(bad)) {
			t.Errorf("the rubric must judge behaviour only, and names %q", bad)
		}
	}
}

// An overrun is in the file, adds nothing twice to the sum, and stops every
// process that shares the ledger.
func TestOverrunStopsEveryLedgerThatSharesTheFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ledger")
	a, err := NewLedger(1.00, path)
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewLedger(1.00, path)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Reserve(1_000_000); err != nil {
		t.Fatal(err)
	}
	if !a.Settle(1_000_000, 5_000_000, &Usage{Input: 1}) {
		t.Fatal("a cost above the reservation is an overrun")
	}
	if sum, over, _ := a.total(); sum != 5_000_000 || over != 4_000_000 {
		t.Errorf("sum %d overrun %d: the overrun line adds nothing to the sum", sum, over)
	}
	if err := b.Reserve(1); !errors.Is(err, ErrBudget) || !strings.Contains(err.Error(), "more than its reservation") {
		t.Errorf("another process must stop: %v", err)
	}
	if err := a.Reserve(1); !errors.Is(err, ErrBudget) {
		t.Errorf("and so must this one: %v", err)
	}
	if s := b.Snapshot(); s.OverrunDollars < 0.003 || s.CommittedDollars < 0.0049 {
		t.Errorf("snapshot of the other: %+v", s)
	}
	// A reply without usage, or one at its reservation, is no overrun.
	c, _ := NewLedger(1.00, "")
	_ = c.Reserve(100)
	if c.Settle(100, 100, nil) || c.Snapshot().OverrunDollars != 0 {
		t.Error("a request with no answer stays at its reservation: no overrun")
	}
}
