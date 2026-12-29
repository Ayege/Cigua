package indicators

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/internal/atomicfile"
)

// CacheFile is the name of the cache in the threat-intel folder.
const CacheFile = "skill-indicators.json"

// Cache keeps the last good feed in one file, <Dir>/skill-indicators.json,
// written whole or not at all. The signature was checked when the feed was
// fetched; the file is as trustworthy as the folder it is in, like the
// advisories beside it. Its digest tells a damaged copy.
type Cache struct{ Dir string }

var _ ports.IndicatorStore = Cache{}

type cacheJSON struct {
	Schema int                 `json:"schema"`
	Synced time.Time           `json:"synced"`
	Signer string              `json:"signer"`
	Digest string              `json:"digest"`
	Marks  map[string]markJSON `json:"marks"`
	// Feed is the feed file as it was signed.
	Feed []byte `json:"feed"`
}

type markJSON struct {
	Version int64  `json:"version"`
	Digest  string `json:"digest"`
}

const cacheSchema = 1

func (c Cache) path() string { return filepath.Join(c.Dir, CacheFile) }

// Load implements ports.IndicatorStore.
func (c Cache) Load(context.Context) (domain.IndicatorCache, error) {
	b, err := os.ReadFile(c.path())
	if errors.Is(err, fs.ErrNotExist) {
		return domain.IndicatorCache{}, nil
	}
	if err != nil {
		return domain.IndicatorCache{}, err
	}
	var in cacheJSON
	if err := json.Unmarshal(b, &in); err != nil {
		return domain.IndicatorCache{}, fmt.Errorf("%s: %w", CacheFile, err)
	}
	if in.Schema != cacheSchema {
		return domain.IndicatorCache{}, fmt.Errorf("%s has the schema %d, want %d", CacheFile, in.Schema, cacheSchema)
	}
	f, err := Parse(in.Feed)
	if err != nil {
		return domain.IndicatorCache{}, fmt.Errorf("%s: %w", CacheFile, err)
	}
	if f.Digest != in.Digest || in.Signer == "" {
		return domain.IndicatorCache{}, fmt.Errorf("%s: the feed in it is not the one that was verified", CacheFile)
	}
	f.Signer = in.Signer
	out := domain.IndicatorCache{Feed: &f, Synced: in.Synced, Marks: map[string]domain.FeedMark{}}
	for signer, m := range in.Marks {
		out.Marks[signer] = domain.FeedMark(m)
	}
	return out, nil
}

// Save implements ports.IndicatorStore.
func (c Cache) Save(_ context.Context, ic domain.IndicatorCache) error {
	if ic.Feed == nil {
		return errors.New("no feed to keep")
	}
	raw, err := Marshal(*ic.Feed)
	if err != nil {
		return err
	}
	out := cacheJSON{Schema: cacheSchema, Synced: ic.Synced.UTC(), Signer: ic.Feed.Signer, Digest: ic.Feed.Digest, Feed: raw, Marks: map[string]markJSON{}}
	for signer, m := range ic.Marks {
		out.Marks[signer] = markJSON(m)
	}
	b, err := json.Marshal(out)
	if err != nil {
		return err
	}
	return atomicfile.Write(c.path(), b)
}
