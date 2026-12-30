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
	"strings"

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
// the scan: a baseline, exceptions, or the tree at a git revision. inputsFrom
// only says where the gate's own files are read from.
type acceptFlags struct{ baseline, exceptions, newSince, inputsFrom string }

func (a *acceptFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&a.baseline, "baseline", "", "baseline `FILE` written by cigua baseline: its findings, in files with the same bytes, do not fail the gate")
	fs.StringVar(&a.exceptions, "exceptions", "", "exceptions `FILE` (YAML): findings accepted by id and path, each with a reason, an owner and an expiry date")
	fs.StringVar(&a.newSince, "new-since", "", "git `REF`: fail only on findings that the tree at REF did not have; the baseline, exceptions, profile, plugins file and policy inside the repository are read as of REF")
	fs.StringVar(&a.inputsFrom, "inputs-from", "", "git `REF`: read the baseline, exceptions, profile, plugins file and policy inside the repository as of REF, not from the working tree, so that the change under review cannot loosen its own gate; no findings are subtracted (implied by --new-since)")
}

// revision is the git revision the gate's files are read from: --new-since
// or --inputs-from, which must name the same commit when both are given. It
// returns the repository and the commit, or nil when files come from the
// working tree.
func (a acceptFlags) revision(ctx context.Context) (*gitrev.Repo, string, error) {
	if a.newSince == "" && a.inputsFrom == "" {
		return nil, "", nil
	}
	repo, err := gitrev.Open(ctx, ".")
	if err != nil {
		return nil, "", err
	}
	var rev string
	for _, ref := range []string{a.newSince, a.inputsFrom} {
		if ref == "" {
			continue
		}
		commit, err := repo.Resolve(ctx, ref)
		if err != nil {
			return nil, "", err
		}
		if rev != "" && rev != commit {
			return nil, "", fmt.Errorf("--new-since %s and --inputs-from %s name different commits (%.12s, %.12s): the gate's files and the findings it subtracts must come from one revision", a.newSince, a.inputsFrom, rev, commit)
		}
		rev = commit
	}
	return repo, rev, nil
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

// prepareGate resolves the flags of scan and ci. Under --new-since or
// --inputs-from, every file that the gate reads and that lies inside the repository (the profile,
// the baseline, the exceptions, the plugins file, the policy folders and
// keys) is read as of REF and not from the working tree: a change cannot
// loosen the gate that judges it. What it adds applies once it is merged.
func prepareGate(ctx context.Context, env *cli.Env, sf *scanFlags, paths []string) (*readyGate, error) {
	files := &gateFiles{}
	var err error
	if files.repo, files.rev, err = sf.accept.revision(ctx); err != nil {
		return nil, err
	}
	profile, err := files.profile(ctx, sf.profile)
	if err != nil {
		return nil, fmt.Errorf("profile: %w", err)
	}
	cfg, source, err := files.plugins(ctx, sf.plugins)
	if err != nil {
		return nil, fmt.Errorf("plugins: %w", err)
	}
	policy, done, err := files.policy(ctx, sf.policy)
	if err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	uc, err := scanEngineFor(env, cfg, policy)
	done() // the policy is read and compiled; its copies can go
	if err != nil {
		return nil, err
	}
	if sf.noIndicators {
		uc.Indicators = nil
	}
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
	if files.repo != nil && sf.accept.newSince == "" {
		files.notes = append([]string{fmt.Sprintf("--inputs-from %s (%.12s): the profile, baseline, exceptions, plugins file and policy inside the repository are read as of %[1]s, not from the working tree; no findings are subtracted", sf.accept.inputsFrom, files.rev)}, files.notes...)
	}
	if sf.accept.newSince != "" {
		fps, err := scanAtRev(ctx, uc, profile, files, paths)
		if err != nil {
			return nil, fmt.Errorf("scan of %s: %w", sf.accept.newSince, err)
		}
		known = append(known, app.NewExistingKnown(fps))
		uc.Since = sf.accept.newSince
		files.notes = append([]string{fmt.Sprintf("--new-since %s (%.12s): findings that this tree had do not fail the gate; the profile, baseline, exceptions, plugins file and policy inside the repository are read as of %[1]s", sf.accept.newSince, files.rev)}, files.notes...)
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
	ref.Known, ref.Exceptions, ref.Publisher, ref.Decisions, ref.Judging = nil, nil, nil, nil, nil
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
	// A link on the way is followed as the revision has it.
	to, inside, err := g.repo.Follow(ctx, g.rev, rel)
	if err != nil {
		return nil, false, err
	}
	if !inside {
		data, err = os.ReadFile(to)
		return data, err == nil, err
	}
	rel = to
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

// plugins is the plugins file the scan runs and how the header names it.
// Under a revision, a plugins file inside the repository is the revision's,
// as the profile is: a change that names its own scanner, one that finds
// nothing, would pass otherwise. The default file is the first of
// pluginrt.DefaultConfigPaths that the revision has; a revision with none
// runs the built-in scanners.
func (g *gateFiles) plugins(ctx context.Context, explicit string) (pluginrt.Config, string, error) {
	if g.repo == nil {
		return pluginrt.ResolveConfig(explicit)
	}
	path := explicit
	if path == "" {
		if path = g.defaultPlugins(ctx); path == "" {
			return pluginrt.BuiltinConfig(), "built-in", nil
		}
	}
	if _, inside := g.repo.Rel(path); !inside {
		return pluginrt.ResolveConfig(path)
	}
	data, found, err := g.read(ctx, path)
	if err != nil {
		return pluginrt.Config{}, "", err
	}
	if !found {
		return pluginrt.BuiltinConfig(), "built-in", nil
	}
	cfg, err := pluginrt.ParseConfig(path, data)
	if err != nil {
		return pluginrt.Config{}, "", err
	}
	g.watchPrograms(ctx, cfg)
	return cfg, path, nil
}

// defaultPlugins is the default plugins file that the revision has, else the
// one the working tree has (the change adds it), else "".
func (g *gateFiles) defaultPlugins(ctx context.Context) string {
	for _, p := range pluginrt.DefaultConfigPaths {
		if rel, inside := g.repo.Rel(p); inside {
			if _, found, err := g.repo.Show(ctx, g.rev, rel); err == nil && found {
				return p
			}
		}
	}
	for _, p := range pluginrt.DefaultConfigPaths {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

// watchPrograms says when the change edits a program inside the repository
// that the plugins file runs: the file is the revision's, the program is not.
func (g *gateFiles) watchPrograms(ctx context.Context, cfg pluginrt.Config) {
	seen := map[string]bool{}
	for _, p := range cfg.Plugins {
		for _, arg := range p.Command {
			if !strings.ContainsRune(arg, '/') && !strings.ContainsRune(arg, filepath.Separator) {
				continue
			}
			st, err := os.Stat(arg)
			if err != nil || !st.Mode().IsRegular() {
				continue
			}
			rel, inside := g.repo.Rel(arg)
			if !inside || seen[rel] {
				continue
			}
			seen[rel] = true
			old, found, err := g.repo.Show(ctx, g.rev, rel)
			now, nowErr := os.ReadFile(arg)
			if err == nil && (!found || nowErr != nil || !bytes.Equal(old, now)) {
				g.notes = append(g.notes, fmt.Sprintf("the change edits %s, which plugin %s runs: the plugins file is read as of the revision, the program runs from the change", rel, p.Name))
			}
		}
	}
}

// policy is p with each policy folder and key inside the repository replaced
// by a copy of it as the revision has it: a folder may hold rules of package
// cigua.ci that pass every finding, and a key beside it would sign them. A
// folder or key that the revision lacks is left out (the change adds it), so
// a folder signed by an added key does not verify. done removes the copies,
// once the policy is compiled.
func (g *gateFiles) policy(ctx context.Context, p policyFlags) (policyFlags, func(), error) {
	if g.repo == nil || len(p.dirs)+len(p.keys) == 0 {
		return p, func() {}, nil
	}
	tmp, err := os.MkdirTemp("", "cigua-rev-policy-")
	if err != nil {
		return policyFlags{}, nil, err
	}
	done := func() { _ = os.RemoveAll(tmp) }
	out := policyFlags{allowUnsigned: p.allowUnsigned}
	for i, d := range p.dirs {
		rel, inside := g.repo.Rel(d)
		if !inside {
			out.dirs = append(out.dirs, d)
			continue
		}
		dest := filepath.Join(tmp, fmt.Sprintf("dir%d", i))
		had, err := g.repo.Extract(ctx, g.rev, rel, dest)
		if err != nil {
			done()
			return policyFlags{}, nil, err
		}
		if !had {
			if _, err := os.Stat(d); err != nil {
				done()
				return policyFlags{}, nil, err
			}
			g.notes = append(g.notes, fmt.Sprintf("the change adds the policy folder %s: it has no effect on this scan, it applies once the change is merged", rel))
			continue
		}
		g.notes = append(g.notes, fmt.Sprintf("the policy folder %s is loaded as the revision has it; an edit applies once the change is merged", rel))
		out.dirs = append(out.dirs, filepath.Join(dest, filepath.FromSlash(rel)))
	}
	for i, k := range p.keys {
		if _, inside := g.repo.Rel(k); !inside {
			out.keys = append(out.keys, k)
			continue
		}
		data, found, err := g.read(ctx, k)
		if err != nil || !found {
			if err != nil {
				done()
				return policyFlags{}, nil, err
			}
			continue
		}
		f := filepath.Join(tmp, fmt.Sprintf("key%d.pem", i))
		if err := os.WriteFile(f, data, 0o600); err != nil {
			done()
			return policyFlags{}, nil, err
		}
		out.keys = append(out.keys, f)
	}
	return out, done, nil
}
