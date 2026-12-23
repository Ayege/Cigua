package skilljudge

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"strings"
)

// Price is what a million tokens cost, in millionths of a US dollar: $0.10 is
// 100000. Whole numbers keep the ledger exact.
type Price struct {
	Input, CacheWrite, CacheRead, Output int64
}

// Prices are the price table of one model, with where it comes from. A model
// that bills a prompt over LongAbove tokens at other rates has them in Long.
type Prices struct {
	Model string
	Short Price
	// Long is the table for a prompt of more than LongAbove tokens (input,
	// cache write and cache read together); with LongAbove 0 there is one.
	Long      Price
	LongAbove int64
	// Source says where the table comes from and Date when it was read, so
	// that a bill that differs can be traced.
	Source, Date string
}

// DefaultModel is the model used unless another is named.
const DefaultModel = "claude-haiku-5-5"

// DefaultPrices are the list prices of Claude Haiku 5.5: $0.10 input and
// $0.50 output per million tokens for a prompt of up to 100,000 tokens,
// $0.50 and $2.50 beyond. A cache read costs 0.1 times the input price and
// a five-minute cache write 1.25 times (the claude-api skill's
// shared/model-migration.md, "Migrating to Claude Haiku 5.5", and the
// pricing page it links), so a write is $0.125 and a read $0.01 up to
// 100,000 tokens. The table says where it comes from and when it was read
// (Source and Date), so that a bill that differs can be traced; a price file
// (LoadPrices) replaces it without a rebuild.
func DefaultPrices() Prices {
	return Prices{Model: DefaultModel,
		Short:     Price{Input: 100_000, CacheWrite: 125_000, CacheRead: 10_000, Output: 500_000},
		Long:      Price{Input: 500_000, CacheWrite: 625_000, CacheRead: 50_000, Output: 2_500_000},
		LongAbove: 100_000,
		Source:    "list prices for claude-haiku-5-5 (platform.claude.com pricing; cache write 1.25x and read 0.1x of the input price, from the claude-api skill)",
		Date:      "2026-12-22"}
}

// Line says which table this is: where it comes from, when it was read and a
// short hash of its numbers, so that a run that is told to use a table of one
// source and date with other numbers does not read as the same table. A report
// and an estimate print it, and a frozen evaluation compares it.
func (p Prices) Line() string {
	h := sha256.Sum256([]byte(fmt.Sprintf("%q %+v %+v %d", p.Model, p.Short, p.Long, p.LongAbove)))
	return fmt.Sprintf("%s, read %s, numbers %s", p.Source, p.Date, hex.EncodeToString(h[:6]))
}

// Usage is the tokens of one reply, as its usage field counts them.
type Usage struct {
	Input, CacheWrite, CacheRead, Output int64
}

// Prompt is every token that was read, whether it was cached or not.
func (u Usage) Prompt() int64 { return u.Input + u.CacheWrite + u.CacheRead }

func (p Prices) table(prompt int64) Price {
	if p.LongAbove > 0 && prompt > p.LongAbove {
		return p.Long
	}
	return p.Short
}

const nanoPerMicroToken = 1000 // nano-dollars per (token x micro-dollars per million tokens)

// Cost is what a reply's usage cost, in nano-dollars, rounded up.
func (p Prices) Cost(u Usage) int64 {
	t := p.table(u.Prompt())
	return ceilDiv(u.Input*t.Input+u.CacheWrite*t.CacheWrite+u.CacheRead*t.CacheRead+u.Output*t.Output, nanoPerMicroToken)
}

// Worst is the most a request can cost before its usage is known: its
// largest possible prompt at the dearest input rate (a cache write), and
// maxOutput tokens of output. A prompt over the long-prompt line is priced at
// the long table.
func (p Prices) Worst(promptBound, maxOutput int64) int64 {
	t := p.table(promptBound)
	in := max(t.Input, t.CacheWrite)
	return ceilDiv(promptBound*in+maxOutput*t.Output, nanoPerMicroToken)
}

func ceilDiv(a, b int64) int64 { return (a + b - 1) / b }

// priceFile is the JSON of a price file: dollars per million tokens.
type priceFile struct {
	Model          string  `json:"model"`
	Source         string  `json:"source"`
	Date           string  `json:"date"`
	Input          float64 `json:"input"`
	CacheWrite     float64 `json:"cache_write"`
	CacheRead      float64 `json:"cache_read"`
	Output         float64 `json:"output"`
	LongAbove      int64   `json:"long_above"`
	LongInput      float64 `json:"long_input"`
	LongCacheWrite float64 `json:"long_cache_write"`
	LongCacheRead  float64 `json:"long_cache_read"`
	LongOutput     float64 `json:"long_output"`
}

// LoadPrices reads a price file: the model, the table in dollars per million
// tokens, where it comes from and its date. A file must say where its prices
// come from and when, so that a figure can be checked, and a model that has
// long-prompt prices must give all four of them.
func LoadPrices(path string) (Prices, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- the operator's own file
	if err != nil {
		return Prices{}, err
	}
	return ParsePrices(b)
}

// ParsePrices is LoadPrices on the file's bytes.
func ParsePrices(b []byte) (Prices, error) {
	var f priceFile
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return Prices{}, fmt.Errorf("price file: %w", err)
	}
	if dec.More() {
		return Prices{}, errors.New("price file: more than one JSON value")
	}
	if strings.TrimSpace(f.Model) == "" || strings.TrimSpace(f.Source) == "" || strings.TrimSpace(f.Date) == "" {
		return Prices{}, errors.New("price file: model, source and date are required: say where the prices come from and when")
	}
	p := Prices{Model: f.Model, Source: f.Source, Date: f.Date, LongAbove: f.LongAbove}
	var err error
	if p.Short, err = micro("", f.Input, f.CacheWrite, f.CacheRead, f.Output); err != nil {
		return Prices{}, err
	}
	switch {
	case f.LongAbove < 0:
		return Prices{}, errors.New("price file: long_above is a number of tokens, not negative")
	case f.LongAbove == 0:
		if f.LongInput != 0 || f.LongCacheWrite != 0 || f.LongCacheRead != 0 || f.LongOutput != 0 {
			return Prices{}, errors.New("price file: long prices need long_above")
		}
		p.Long = p.Short
	default:
		if p.Long, err = micro("long_", f.LongInput, f.LongCacheWrite, f.LongCacheRead, f.LongOutput); err != nil {
			return Prices{}, err
		}
	}
	return p, nil
}

func micro(prefix string, in, cw, cr, out float64) (Price, error) {
	var p Price
	for _, v := range []struct {
		name string
		usd  float64
		to   *int64
	}{{"input", in, &p.Input}, {"cache_write", cw, &p.CacheWrite}, {"cache_read", cr, &p.CacheRead}, {"output", out, &p.Output}} {
		if math.IsNaN(v.usd) || math.IsInf(v.usd, 0) || v.usd <= 0 || v.usd > 10_000 {
			return Price{}, fmt.Errorf("price file: %s%s is dollars per million tokens, above 0 (got %v)", prefix, v.name, v.usd)
		}
		*v.to = int64(math.Round(v.usd * 1e6))
	}
	return p, nil
}

// Dollars renders nano-dollars as US dollars.
func Dollars(nano int64) float64 { return float64(nano) / 1e9 }
