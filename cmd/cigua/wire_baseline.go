package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/ayege/cigua/adapters/inbound/cli"
	"github.com/ayege/cigua/adapters/outbound/gatefile"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

func init() { registry = append(registry, baselineCommands) }

func baselineCommands() []cli.Command {
	return []cli.Command{
		{Name: "baseline", Summary: "scan like ci and write the findings above info to a baseline file for ci --baseline", Run: runBaseline},
	}
}

// defaultBaseline is where cigua baseline writes, and where the guides keep
// the file.
const defaultBaseline = ".cigua/baseline.json"

// fileFacts records, for each finding the scan reports, the digest and the
// creation day of its file. Scan asks while the file is still there, which
// a file fetched from a registry is not once the scan is over. It accepts
// nothing.
type fileFacts struct{ digest, created []string }

// Take implements app.Known.
func (r *fileFacts) Take(_, file string) (string, string) {
	r.digest = append(r.digest, gatefile.SHA256(file))
	r.created = append(r.created, gatefile.Created(file))
	return "", ""
}

func runBaseline(ctx context.Context, env *cli.Env, args []string) int {
	fs := cli.Flags(env, "baseline")
	var sf scanFlags
	sf.registerGate(fs)
	out := fs.String("o", defaultBaseline, "write the baseline to `FILE`")
	paths, err := cli.Parse(fs, args)
	if err != nil {
		return 2
	}
	if len(paths) == 0 {
		paths = []string{"."}
	}
	profile, err := cli.LoadProfile(sf.profile)
	if err != nil {
		fmt.Fprintln(env.Err, "profile:", err)
		return 2
	}
	uc, _, err := scanEngine(env, sf.plugins, sf.policy)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	// Only a baseline is overwritten: `-o README.md` is a mistake that
	// must not cost a file.
	old, err := existingBaseline(*out)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	facts := &fileFacts{}
	uc.Known = facts
	res, err := scanAll(ctx, uc, profile, paths)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	// A scanner that failed saw nothing: a baseline of what the others found
	// would pass for a clean report.
	if res.scannerFailed {
		fmt.Fprintln(env.Err, "baseline not written: a scanner failed")
		for _, r := range res.reasons {
			fmt.Fprintln(env.Err, "  -", r)
		}
		return 2
	}
	entries, unreadable := baselineEntries(res, facts, gatefile.Keep(old))
	b, err := gatefile.MarshalBaseline(entries)
	if err == nil {
		err = writeBaseline(*out, b)
	}
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	if unreadable > 0 {
		fmt.Fprintf(env.Err, "WARNING: %d finding(s) are not in a file that can be read (a folder, a registry listing): a baseline cannot accept them, and they stay new\n", unreadable)
	}
	fmt.Fprintf(env.Out, "Wrote %d finding(s) to %s\n", len(entries), *out)
	return 0
}

// baselineEntries lists each visible finding of res with its file's digest,
// and counts those whose file could not be read. days are the creation days
// of an earlier baseline: a file written again keeps them, so that the
// baseline of a fresh checkout, whose files are all new, does not change.
func baselineEntries(res scanned, facts *fileFacts, days map[[2]string]string) (entries []app.BaselineEntry, unreadable int) {
	for i, f := range res.findings {
		if f.Severity <= domain.SeverityInfo {
			continue
		}
		m := res.marks[i]
		e := app.BaselineEntry{Fingerprint: m.Fingerprint, ID: string(f.DetectionID), Path: m.Path, Source: f.Source,
			Message: f.Message, SHA256: facts.digest[i], Created: facts.created[i]}
		if d, ok := days[[2]string{e.Fingerprint, e.SHA256}]; ok {
			e.Created = d
		}
		if e.SHA256 == "" {
			unreadable++
		}
		entries = append(entries, e)
	}
	return entries, unreadable
}

// existingBaseline reads the baseline already at path. A path with no file,
// or an empty one, has none; a file that is not a baseline is an error.
func existingBaseline(path string) ([]app.BaselineEntry, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) || err == nil && len(bytes.TrimSpace(b)) == 0 {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	old, err := gatefile.ParseBaseline(b)
	if err != nil {
		return nil, fmt.Errorf("%s exists and is not a baseline (%v); refusing to overwrite it", path, err)
	}
	return old, nil
}

func writeBaseline(path string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	// Written next to its place and renamed, so that a scan that reads the
	// baseline never sees half of one.
	tmp, err := os.CreateTemp(filepath.Dir(path), ".baseline-*")
	if err != nil {
		return err
	}
	_, err = tmp.Write(b)
	if err = errors.Join(err, tmp.Close()); err == nil {
		// A baseline is meant to be committed and read by the team.
		err = os.Chmod(tmp.Name(), 0o644) // #nosec G302 -- see above
	}
	if err == nil {
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		_ = os.Remove(tmp.Name())
	}
	return err
}
