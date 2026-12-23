package skilljudge

import (
	"bufio"
	"errors"
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ayege/cigua/core/domain"
)

// ErrBudget says that a request would pass the spending cap, or that the
// ledger could not be read, so it was not sent.
var ErrBudget = errors.New("the spending cap would be passed")

// Ledger adds up what the judge spends and holds the cap. A request starts
// only when its worst case still fits under the cap; its usage then settles
// the difference. With a file, the sum is shared by every process that opens
// the same file, so that a directory of skills scanned by many processes
// stays under one cap.
//
// The file has one entry per line, a kind and an amount in nano-dollars: a
// reservation adds its worst case, and a settlement adds what the request
// cost less that worst case. The total is what has been spent or is still
// reserved. A request whose process died stays counted at its worst case.
// A request that failed with no answer from the API (a timeout, a lost
// connection) stays counted at its worst case too, since it may be billed. A
// settlement that cannot be written leaves the reservation in place: the
// ledger can only over-count.
type Ledger struct {
	cap  int64
	path string
	lock string

	mu        sync.Mutex
	committed int64 // when there is no file
	requests  int
	stopped   int
	tokens    domain.JudgeTokens
	spent     int64 // this process's cost, from usage; worst case for a request with no answer
	overrun   int64 // this process's cost beyond reservations
}

// NewLedger makes a ledger with a cap in US dollars. path may be empty, for a
// ledger of this process alone; otherwise it is created if it does not exist.
func NewLedger(capUSD float64, path string) (*Ledger, error) {
	if math.IsNaN(capUSD) || math.IsInf(capUSD, 0) || capUSD <= 0 {
		return nil, fmt.Errorf("a spending cap is an amount above 0, not %v", capUSD)
	}
	if capUSD > 1_000_000 {
		return nil, fmt.Errorf("a spending cap of $%v is not a cap", capUSD)
	}
	l := &Ledger{cap: int64(capUSD * 1e9), path: path}
	if l.cap <= 0 {
		return nil, fmt.Errorf("a spending cap of $%v is below the smallest amount that is counted", capUSD)
	}
	if path != "" {
		l.lock = path + ".lock"
		f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600) // #nosec G304 -- the operator's own file
		if err != nil {
			return nil, err
		}
		f.Close()
	}
	return l, nil
}

// How long a request waits for the ledger file's lock, and a settlement (which
// must not be lost, so it waits longer), and how often it looks.
var (
	lockWait   = 10 * time.Second
	settleWait = 60 * time.Second
	lockPoll   = 5 * time.Millisecond
)

// acquire takes the ledger file's lock, a file made with O_EXCL. A lock left
// by a process that died is never broken: the next request fails closed, and
// the error names the file to remove.
func (l *Ledger) acquire(wait time.Duration) error {
	deadline := time.Now().Add(wait)
	for {
		f, err := os.OpenFile(l.lock, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) // #nosec G304 -- next to the operator's own file
		if err == nil {
			f.Close()
			return nil
		}
		if !errors.Is(err, os.ErrExist) {
			return err
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the ledger is locked (remove %s if no scan is running)", l.lock)
		}
		time.Sleep(lockPoll)
	}
}

func (l *Ledger) release() { _ = os.Remove(l.lock) }

// kindOverrun is the ledger line that records a cost beyond a reservation.
const kindOverrun = "overrun"

// total reads the file's sum, and the cost beyond reservations that its
// "overrun" lines record (which are not part of the sum: the settlement line
// before them already holds that cost).
func (l *Ledger) total() (sum, overrun int64, err error) {
	f, err := os.Open(l.path) // #nosec G304 -- the operator's own file
	if err != nil {
		return 0, 0, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 {
			continue
		}
		n, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil {
			return 0, 0, fmt.Errorf("ledger %s: %q is not an amount", l.path, fields[1])
		}
		if fields[0] == kindOverrun {
			overrun += n
			continue
		}
		sum += n
	}
	return sum, overrun, sc.Err()
}

// overrunError is why no request starts after an overrun.
func overrunError(nano int64) error {
	return fmt.Errorf("%w: an earlier request cost $%.4f more than its reservation, so the size bound of a request did not hold; no later request is sent", ErrBudget, Dollars(nano))
}

func (l *Ledger) append(kind string, nano int64) error {
	f, err := os.OpenFile(l.path, os.O_APPEND|os.O_WRONLY, 0o600) // #nosec G304 -- the operator's own file
	if err != nil {
		return err
	}
	_, werr := fmt.Fprintf(f, "%s %d\n", kind, nano)
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	return werr
}

// Reserve counts worst nano-dollars against the cap, or fails with ErrBudget
// when they do not fit.
func (l *Ledger) Reserve(worst int64) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.overrun > 0 {
		l.stopped++
		return overrunError(l.overrun)
	}
	if l.path == "" {
		if l.committed+worst > l.cap {
			l.stopped++
			return fmt.Errorf("%w: $%.4f spent or reserved of $%.2f, the next request could cost $%.4f", ErrBudget, Dollars(l.committed), Dollars(l.cap), Dollars(worst))
		}
		l.committed += worst
		return nil
	}
	if err := l.acquire(lockWait); err != nil {
		l.stopped++
		return fmt.Errorf("%w: %v", ErrBudget, err)
	}
	defer l.release()
	sum, over, err := l.total()
	if err != nil {
		l.stopped++
		return fmt.Errorf("%w: %v", ErrBudget, err)
	}
	if over > 0 {
		l.stopped++
		return overrunError(over)
	}
	if sum+worst > l.cap {
		l.stopped++
		return fmt.Errorf("%w: $%.4f spent or reserved of $%.2f, the next request could cost $%.4f", ErrBudget, Dollars(sum), Dollars(l.cap), Dollars(worst))
	}
	if err := l.append("reserved", worst); err != nil {
		l.stopped++
		return fmt.Errorf("%w: %v", ErrBudget, err)
	}
	return nil
}

// Settle replaces a reservation by what the request cost: nano is its cost,
// which is the whole reservation when the request got no answer. tokens are
// counted when the reply had usage. A reply that cost more than its
// reservation is recorded as an overrun, which stops every later Reserve, and
// Settle says so.
func (l *Ledger) Settle(reserved, nano int64, tokens *Usage) (overran bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.requests++
	l.spent += nano
	if tokens != nil {
		l.tokens = l.tokens.Add(domain.JudgeTokens{Input: tokens.Input, CacheWrite: tokens.CacheWrite, CacheRead: tokens.CacheRead, Output: tokens.Output})
	}
	excess := int64(0)
	if tokens != nil && nano > reserved {
		excess = nano - reserved
		l.overrun += excess
	}
	if l.path == "" {
		l.committed += nano - reserved
		return excess > 0
	}
	if err := l.acquire(settleWait); err != nil {
		return excess > 0 // the reservation stays: the worst case is counted
	}
	defer l.release()
	_ = l.append("settled", nano-reserved)
	if excess > 0 {
		_ = l.append(kindOverrun, excess)
	}
	return excess > 0
}

// Snapshot says what this process has spent, and what the ledger holds.
func (l *Ledger) Snapshot() domain.JudgeLedger {
	l.mu.Lock()
	defer l.mu.Unlock()
	committed, overrun := l.committed, l.overrun
	if l.path != "" {
		if err := l.acquire(lockWait); err == nil {
			if sum, over, err := l.total(); err == nil {
				committed, overrun = sum, max(over, l.overrun)
			}
			l.release()
		}
	}
	return domain.JudgeLedger{Requests: l.requests, Stopped: l.stopped, Tokens: l.tokens, Dollars: Dollars(l.spent), OverrunDollars: Dollars(overrun),
		CapDollars: Dollars(l.cap), CommittedDollars: Dollars(committed)}
}
