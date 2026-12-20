package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/ayege/cigua/adapters/inbound/cli"
	"github.com/ayege/cigua/adapters/outbound/gatefile"
	"github.com/ayege/cigua/adapters/outbound/gitrev"
	"github.com/ayege/cigua/adapters/outbound/pluginrt"
	"github.com/ayege/cigua/adapters/outbound/registries"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// acceptFlags say what a scan lets through because someone accepted it before
// the scan: a baseline, exceptions, or the tree at a git revision.
type acceptFlags struct{ baseline, exceptions, newSince string }

func (a *acceptFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&a.baseline, "baseline", "", "baseline `FILE` written by cigua baseline: its findings, in files with the same bytes, do not fail the gate")
	fs.StringVar(&a.exceptions, "exceptions", "", "exceptions `FILE` (YAML): findings accepted by id and path, each with a reason, an owner and an expiry date")
	fs.StringVar(&a.newSince, "new-since", "", "git `REF`: fail only on findings that the tree at REF did not have; the baseline, exceptions and profile are read as of REF")
}

// readyGate is a scan ready to run: the profile, the use case with what it is to
// let through, and what a reviewer should be told about the inputs.
type readyGate struct {
	profile domain.Profile
	uc      *app.ScanArtifact
	source  string
	// notes are one line each: a gate input that the change under review
	// edits, and what the revision made of it.
	notes []string
}

// prepareGate resolves the flags of scan and ci. Under --new-since, every
// file that the gate reads and that lies inside the repository (the profile,
// the baseline, the exceptions) is read as of REF and not from the working
// tree: a change cannot loosen the gate that judges it. What it adds applies
// once it is merged.
func prepareGate(ctx context.Context, env *cli.Env, sf *scanFlags, paths []string) (*readyGate, error) {
	files := &gateFiles{}
	if sf.accept.newSince != "" {
		var err error
		if files.repo, err = gitrev.Open(ctx, "."); err != nil {
			return nil, err
		}
		if files.rev, err = files.repo.Resolve(ctx, sf.accept.newSince); err != nil {
			return nil, err
		}
	}
	profile, err := files.profile(ctx, sf.profile)
	if err != nil {
		return nil, fmt.Errorf("profile: %w", err)
	}
	uc, source, err := scanEngine(env, sf.plugins, sf.policy)
	if err != nil {
		return nil, err
	}
	files.watchPlugins(ctx, sf.plugins)
	var known app.Either
	if sf.accept.baseline != "" {
		data, found, err := files.read(ctx, sf.accept.baseline)
		if err != nil {
			return nil, fmt.Errorf("baseline: %w", err)
		}
		if found {
			entries, err := gatefile.ParseBaseline(data)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", sf.accept.baseline, err)
			}
			known = append(known, app.NewBaselineKnown(entries, gatefile.SHA256))
		}
	}
	if sf.accept.exceptions != "" {
		data, found, err := files.read(ctx, sf.accept.exceptions)
		if err != nil {
			return nil, fmt.Errorf("exceptions: %w", err)
		}
		if found {
			if uc.Exceptions, err = gatefile.ParseExceptions(data, env.Catalog, uc.Clock.Now()); err != nil {
				return nil, fmt.Errorf("%s: %w", sf.accept.exceptions, err)
			}
		}
	}
	if files.repo != nil {
		fps, err := scanAtRev(ctx, uc, profile, files, paths)
		if err != nil {
			return nil, fmt.Errorf("scan of %s: %w", sf.accept.newSince, err)
		}
		known = append(known, app.NewExistingKnown(fps))
		uc.Since = sf.accept.newSince
		files.notes = append([]string{fmt.Sprintf("--new-since %s (%.12s): findings that this tree had do not fail the gate; the profile, baseline and exceptions are read as of %[1]s", sf.accept.newSince, files.rev)}, files.notes...)
	}
	if len(known) > 0 {
		uc.Known = known
	}
	return &readyGate{profile: profile, uc: uc, source: source, notes: files.notes}, nil
}

// scanAtRev scans the paths as the revision had them, with the engine of the
// scan that follows, and returns the fingerprint of each finding. A finding
// is named the way the scan of the working tree names it: by the path it
// scanned and the file's place under it.
func scanAtRev(ctx context.Context, uc *app.ScanArtifact, p domain.Profile, files *gateFiles, paths []string) ([]string, error) {
	ref := *uc
	ref.Known, ref.Exceptions, ref.Publisher, ref.Decisions = nil, nil, nil, nil
	fetch := func(ctx context.Context, path string) (ports.Artifact, func(), error) {
		if registries.IsRemote(path) {
			return ports.Artifact{}, nil, fmt.Errorf("--new-since compares files of this repository; %s is not one", path)
		}
		rel, inside := files.repo.Rel(path)
		if !inside {
			return ports.Artifact{}, nil, fmt.Errorf("--new-since compares files of this repository; %s is outside it", path)
		}
		tmp, err := os.MkdirTemp("", "cigua-rev-")
		if err != nil {
			return ports.Artifact{}, nil, err
		}
		release := func() { _ = os.RemoveAll(tmp) }
		// A path that the revision did not have scans as an empty folder:
		// everything in it is new.
		if _, err := files.repo.Extract(ctx, files.rev, rel, tmp); err != nil {
			release()
			return ports.Artifact{}, nil, err
		}
		// The artifact is named as the scan of the working tree names the
		// same path, so that its findings are named alike.
		abs, err := filepath.Abs(path)
		if err != nil {
			release()
			return ports.Artifact{}, nil, err
		}
		return ports.Artifact{Ref: pluginrt.ReportedPath(abs), Path: filepath.Join(tmp, filepath.FromSlash(rel))}, release, nil
	}
	res, err := scanFetched(ctx, &ref, p, paths, "path", fetch)
	if err != nil {
		return nil, err
	}
	fps := make([]string, len(res.marks))
	for i, m := range res.marks {
		fps[i] = m.Fingerprint
	}
	return fps, nil
}

// gateFiles reads the files the gate depends on. With a revision, a file
// inside the repository comes from the revision.
type gateFiles struct {
	repo  *gitrev.Repo
	rev   string
	notes []string
}

// read returns the file's bytes. found is false when the revision has no such
// file (the change adds it); a file that is in neither place is an error.
func (g *gateFiles) read(ctx context.Context, path string) (data []byte, found bool, err error) {
	if g.repo == nil {
		data, err = os.ReadFile(path)
		return data, err == nil, err
	}
	rel, inside := g.repo.Rel(path)
	if !inside {
		data, err = os.ReadFile(path)
		return data, err == nil, err
	}
	data, found, err = g.repo.Show(ctx, g.rev, rel)
	if err != nil {
		return nil, false, err
	}
	now, nowErr := os.ReadFile(path)
	switch {
	case !found && nowErr != nil:
		return nil, false, nowErr
	case !found:
		g.notes = append(g.notes, fmt.Sprintf("the change adds %s: it has no effect on this scan, it applies once the change is merged", rel))
	case nowErr != nil && errors.Is(nowErr, fs.ErrNotExist), nowErr == nil && !bytes.Equal(now, data):
		g.notes = append(g.notes, fmt.Sprintf("the change edits %s: this scan reads the version at the revision, the edit applies once the change is merged", rel))
	}
	return data, found, nil
}

// profile is the SecurityProfile at path, or the default profile when there
// is none, or the revision has none yet.
func (g *gateFiles) profile(ctx context.Context, path string) (domain.Profile, error) {
	if path == "" {
		return domain.DefaultProfile(), nil
	}
	data, found, err := g.read(ctx, path)
	if err != nil {
		return domain.Profile{}, err
	}
	if !found {
		return domain.DefaultProfile(), nil
	}
	return cli.ParseProfile(path, data)
}

// watchPlugins says when the change edits the plugins file. It is read from
// the working tree, since the scanners it names run from there, so a reviewer
// is told rather than protected.
func (g *gateFiles) watchPlugins(ctx context.Context, explicit string) {
	if g.repo == nil {
		return
	}
	path := explicit
	if path == "" {
		for _, p := range pluginrt.DefaultConfigPaths {
			if _, err := os.Stat(p); err == nil {
				path = p
				break
			}
		}
	}
	if path == "" {
		return
	}
	probe := &gateFiles{repo: g.repo, rev: g.rev}
	if _, _, err := probe.read(ctx, path); err == nil {
		for _, n := range probe.notes {
			g.notes = append(g.notes, "plugins file: "+n+" (the scanners it names run from the change)")
		}
	}
}
