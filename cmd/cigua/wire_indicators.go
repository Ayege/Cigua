package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"time"

	"github.com/ayege/cigua/adapters/inbound/cli"
	"github.com/ayege/cigua/adapters/outbound/attest"
	"github.com/ayege/cigua/adapters/outbound/indicators"
	"github.com/ayege/cigua/adapters/outbound/skillsource"
	"github.com/ayege/cigua/adapters/outbound/sys"
	"github.com/ayege/cigua/core/app"
)

// indicatorFlags are where `intel sync` takes the feed of known malicious
// skills from, and who must have signed it (ADR-0086).
type indicatorFlags struct {
	on, allowShrink       bool
	url, identity, issuer string
	keys                  cli.StringList
	fs                    *flag.FlagSet
}

func (f *indicatorFlags) register(fs *flag.FlagSet) {
	f.fs = fs
	fs.BoolVar(&f.on, "indicators", false, "also sync the signed feed of known malicious skills (CG-SC-016); a feed that is unsigned, signed by another, expired or older than the last is refused and the last good one stays")
	fs.StringVar(&f.url, "indicators-url", indicators.DefaultURL, "`URL` or file of the feed; its signature lies beside it (.sigstore.json, or .dsse with --indicators-key)")
	fs.StringVar(&f.identity, "indicators-identity", indicators.DefaultIdentity, "`IDENTITY` that must have signed the feed keyless: the exact workflow and branch, for example of a fork (needs cosign "+indicators.MinCosign+" or later on PATH)")
	fs.StringVar(&f.issuer, "indicators-issuer", indicators.DefaultIssuer, "OIDC `ISSUER` that vouches for the identity")
	fs.Var(&f.keys, "indicators-key", "public key PEM `FILE` that must have signed the feed instead, for an organisation's own feed (repeatable)")
	fs.BoolVar(&f.allowShrink, "indicators-allow-shrink", false, "take a feed that lost more than a fifth of its indicators")
}

// sync is the use case that the flags describe, nil without --indicators.
func (f *indicatorFlags) sync(env *cli.Env, dir string) (*app.SyncIndicators, error) {
	var other, identity bool
	f.fs.Visit(func(x *flag.Flag) {
		switch x.Name {
		case "indicators-identity", "indicators-issuer":
			identity, other = true, true
		case "indicators-url", "indicators-key", "indicators-allow-shrink":
			other = true
		}
	})
	if !f.on {
		if other {
			return nil, errors.New("the --indicators-... flags need --indicators")
		}
		return nil, nil
	}
	var v indicators.Verifier = indicators.Keyless{Identity: f.identity, Issuer: f.issuer}
	if len(f.keys) > 0 {
		if identity {
			return nil, errors.New("--indicators-key and --indicators-identity are two ways to say who signs: give one")
		}
		pubs, err := loadPubs(f.keys)
		if err != nil {
			return nil, err
		}
		v = indicators.Key{Envelope: attest.KeyVerifier{Keys: pubs}}
	}
	return &app.SyncIndicators{Source: &indicators.Source{URL: f.url, Verifier: v, UserAgent: "cigua/" + env.Version},
		Store: indicators.Cache{Dir: dir}, Clock: sys.Clock{}, AllowShrink: f.allowShrink}, nil
}

func syncIndicators(ctx context.Context, env *cli.Env, uc *app.SyncIndicators) bool {
	feed, changed, err := uc.Sync(ctx)
	if err != nil {
		fmt.Fprintln(env.Err, "indicators:", err)
		return false
	}
	state := "unchanged"
	if changed {
		state = "new"
	}
	fmt.Fprintf(env.Out, "indicators: feed %d of %s (%s), %d indicators of %d campaigns, good until %s, signed by %s\n", feed.Version,
		feed.Issued.Format(time.DateOnly), state, len(feed.Indicators), feed.Campaigns(), feed.Expires.Format(time.DateOnly), feed.Signer)
	return true
}

// indicatorLine says which feed the cache holds, and nothing without one.
func indicatorLine(ctx context.Context, dir string, now time.Time) string {
	c, err := indicators.Cache{Dir: dir}.Load(ctx)
	switch {
	case err != nil:
		return "skill indicator feed: cannot be read: " + err.Error()
	case c.Feed == nil:
		return ""
	}
	state := "good until"
	if c.Feed.Expired(now) {
		state = "not used, expired on"
	}
	return fmt.Sprintf("skill indicator feed: version %d of %s, %d indicators of %d campaigns, %s %s, signed by %s (last sync %s)", c.Feed.Version, c.Feed.Issued.Format(time.DateOnly),
		len(c.Feed.Indicators), c.Feed.Campaigns(), state, c.Feed.Expires.Format(time.DateOnly), c.Feed.Signer, c.Synced.Format(time.RFC3339))
}

// indicatorsFor is the comparison that every scan of files makes with the
// cached feed. It never fetches one.
func indicatorsFor(env *cli.Env) *app.SkillIndicators {
	return &app.SkillIndicators{Source: skillsource.Source{MaxEntries: maxIndicatorEntries}, Store: indicators.Cache{Dir: defaultIntelDir(env)}}
}

// writeFeedNote says on one line of stderr, in every command that scans, what
// the skills were compared with. Stdout and the reports are for the findings.
func writeFeedNote(env *cli.Env, n app.IndicatorNote) {
	if s := n.String(); s != "" {
		fmt.Fprintln(env.Err, "note:", s)
	}
}

// maxIndicatorEntries is how many files a scanned folder may hold for its
// skills to be found: past it the comparison fails, and the gate with it.
const maxIndicatorEntries = 5_000_000
