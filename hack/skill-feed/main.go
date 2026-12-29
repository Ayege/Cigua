// Command skill-feed builds the feed of known malicious skills (ADR-0086) from
// source records, and does what is needed around it.
//
//	record   digests of skill folders, written as one source record
//	build    a folder of records into one feed
//	sign     a feed with a key, for a feed of your own and for tests
//	measure  how often files of different harmless skills are near copies
//
// A record holds no text of a skill: digests, likeness signatures and
// addresses, each from a named source under a licence that allows it. `record`
// reads skills as files and runs nothing. For malicious ones it is run on the
// test lab, where the samples are (hack/eval/wildskills/PROTOCOL.md).
//
// Exit status: 0, or 1 with the reason on stderr.
package main

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/ayege/cigua/adapters/outbound/attest"
	"github.com/ayege/cigua/adapters/outbound/indicators"
)

// list is a flag that can be given more than once.
type list []string

func (l *list) String() string     { return fmt.Sprint(*l) }
func (l *list) Set(s string) error { *l = append(*l, s); return nil }

func main() {
	if err := run(context.Background(), os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "skill-feed:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, out, errw io.Writer) error {
	if len(args) == 0 {
		return errors.New("want record, build, sign or measure")
	}
	fs := flag.NewFlagSet("skill-feed "+args[0], flag.ContinueOnError)
	fs.SetOutput(errw)
	switch args[0] {
	case "record":
		return runRecord(ctx, fs, args[1:], out)
	case "build":
		return runBuild(ctx, fs, args[1:], out)
	case "sign":
		return runSign(ctx, fs, args[1:], out)
	case "measure":
		return runMeasure(ctx, fs, args[1:], out)
	}
	return fmt.Errorf("unknown command %q: want record, build, sign or measure", args[0])
}

func runBuild(ctx context.Context, fs *flag.FlagSet, args []string, out io.Writer) error {
	records := fs.String("records", "", "folder of source records (*.json), required")
	to := fs.String("o", "", "feed file to write, required")
	version := fs.Int64("version", 0, "version of the feed; it only grows, and 0 makes it the time of issue as YYYYMMDDhhmm")
	issued := fs.String("issued", "", "time of issue, RFC 3339 (default: now)")
	days := fs.Int("days", 90, "days that the feed is good for, 1 to 180")
	before := fs.String("before", "", "take only what was reported before this day, YYYY-MM-DD (to score a feed on later ones)")
	var benign list
	fs.Var(&benign, "benign", "folder of harmless skills: an indicator that matches one is left out and named (repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *records == "" || *to == "" || fs.NArg() > 0 {
		return errors.New("build needs -records and -o, and nothing else")
	}
	at := time.Now()
	if *issued != "" {
		var err error
		if at, err = time.Parse(time.RFC3339, *issued); err != nil {
			return err
		}
	}
	if *days < 1 || *days > 180 {
		return errors.New("-days is 1 to 180: a feed that never expires cannot be withdrawn")
	}
	rs, err := readRecords(*records)
	if err != nil {
		return err
	}
	feed, err := buildFeed(rs, *before)
	if err != nil {
		return err
	}
	if feed.Indicators, err = dropBenign(ctx, feed.Indicators, benign, out); err != nil {
		return err
	}
	if len(feed.Indicators) == 0 {
		return errors.New("no indicator is left: there is nothing to publish")
	}
	at = at.UTC().Truncate(time.Second)
	feed.Issued, feed.Expires, feed.Version = at, at.AddDate(0, 0, *days), *version
	if *version == 0 {
		if _, err := fmt.Sscan(at.Format("200601021504"), &feed.Version); err != nil {
			return err
		}
	}
	b, err := indicators.Marshal(feed)
	if err != nil {
		return err
	}
	if err := os.WriteFile(*to, b, 0o644); err != nil { // #nosec G306 G703 -- a public file, where the person who runs this says
		return err
	}
	fmt.Fprintf(out, "%s: version %d, %d indicators of %d campaigns, good until %s, %d bytes\n", *to, feed.Version, len(feed.Indicators), feed.Campaigns(), feed.Expires.Format(time.DateOnly), len(b))
	return nil
}

func runSign(ctx context.Context, fs *flag.FlagSet, args []string, out io.Writer) error {
	key := fs.String("key", "", "private key PEM file (cigua keygen), required")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *key == "" || fs.NArg() != 1 {
		return errors.New("usage: sign -key signer.key FEED")
	}
	feed, err := os.ReadFile(fs.Arg(0)) // #nosec G703 -- the file the person who runs this names
	if err != nil {
		return err
	}
	if _, err := indicators.Parse(feed); err != nil {
		return err // nobody could read what is signed
	}
	pem, err := os.ReadFile(*key) // #nosec G703 -- the file the person who runs this names
	if err != nil {
		return err
	}
	var priv *ecdsa.PrivateKey
	if priv, err = attest.ParsePrivateKey(pem); err != nil {
		return err
	}
	env, err := (&attest.Signer{Private: priv}).Sign(ctx, indicators.Statement(feed))
	if err != nil {
		return err
	}
	b, err := attest.MarshalEnvelope(env)
	if err != nil {
		return err
	}
	name := fs.Arg(0) + indicators.Key{}.Suffix()
	if err := os.WriteFile(name, append(b, '\n'), 0o644); err != nil { // #nosec G306 G703 -- a public file, beside the one the person who runs this names
		return err
	}
	fmt.Fprintln(out, "wrote", name)
	return nil
}
