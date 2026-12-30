package main

import (
	"bytes"
	"context"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/ayege/cigua/adapters/inbound/cli"
	"github.com/ayege/cigua/adapters/outbound/gitrev"
)

//go:embed templates/init
var initTemplates embed.FS

func init() { registry = append(registry, initCommands) }

func initCommands() []cli.Command {
	return []cli.Command{{Name: "init", Summary: "write a starter profile and a GitHub Actions workflow into this repository; never overwrites without --force", Run: runInit}}
}

var fullSHA = regexp.MustCompile(`^[0-9a-f]{40}$`)

// initFile is one file `cigua init` writes, by its path under the repository.
type initFile struct {
	rel     string
	content []byte
}

// runInit writes .cigua/profile.yaml (a SecurityProfile from the examples) and
// .github/workflows/cigua.yml (the Action, pinned to a commit, with the least
// permissions it needs) at the top of the git repository that holds the
// working folder. A file that exists is kept unless --force; --dry-run prints
// the files and writes none.
func runInit(ctx context.Context, env *cli.Env, args []string) int {
	fs := cli.Flags(env, "init")
	force := fs.Bool("force", false, "replace files that already exist")
	dry := fs.Bool("dry-run", false, "print the files and write nothing")
	profile := fs.String("profile", "default", "starter `NAME`: default (fail on high) or strict (fail on medium)")
	ref := fs.String("action-ref", "", "full 40-character commit `SHA` of the Cigua release to pin the Action to (default: this build's commit, for a release build)")
	noWorkflow := fs.Bool("no-workflow", false, "write the profile only")
	if err := cli.ParseFlags(fs, args); err != nil {
		return 2
	}
	if *profile != "default" && *profile != "strict" {
		fmt.Fprintf(env.Err, "init: unknown profile %q (default or strict)\n", *profile)
		return 2
	}
	if *ref != "" && !fullSHA.MatchString(*ref) {
		fmt.Fprintln(env.Err, "init: --action-ref must be a full 40-character commit SHA in lower case: a tag or branch can be moved, so it would not pin the Action")
		return 2
	}
	wd, err := os.Getwd()
	if err != nil {
		fmt.Fprintln(env.Err, "init:", err)
		return 2
	}
	root, note := wd, ""
	if r, err := gitrev.Open(ctx, wd); err == nil {
		root = r.Top
	} else {
		note = "this folder is not in a git repository: the files are written here, and GitHub reads the workflow only at the top of a repository"
	}
	files, pinned, err := initFiles(env.Version, *profile, *ref, !*noWorkflow)
	if err != nil {
		fmt.Fprintln(env.Err, "init:", err)
		return 2
	}
	if note != "" {
		fmt.Fprintln(env.Out, "note:", note)
	}
	// Every file is checked before any is written, so a refusal leaves the
	// repository as it was (a dry run says it would refuse).
	for _, f := range files {
		if err := initDirInside(root, f); err != nil {
			fmt.Fprintf(env.Err, "init: %s: %v\n", f.rel, err)
			return 2
		}
	}
	wrote, kept, wroteWorkflow := 0, 0, false
	for _, f := range files {
		path := filepath.Join(root, filepath.FromSlash(f.rel))
		switch {
		case *dry:
			fmt.Fprintf(env.Out, "--- would write %s%s\n%s\n", f.rel, existsNote(path, *force), f.content)
		default:
			ok, err := writeInitFile(root, f, *force)
			if err != nil {
				fmt.Fprintf(env.Err, "init: %s: %v\n", f.rel, err)
				return 2
			}
			if ok {
				wrote++
				wroteWorkflow = wroteWorkflow || strings.HasPrefix(f.rel, ".github/")
				fmt.Fprintln(env.Out, "wrote", f.rel)
			} else {
				kept++
				fmt.Fprintf(env.Out, "kept  %s (it exists: --force replaces it)\n", f.rel)
			}
		}
	}
	if !pinned && !*noWorkflow && (wroteWorkflow || *dry) {
		fmt.Fprintln(env.Out, "\nBefore you commit the workflow, pin the Action: replace the placeholder after @ with the commit of the release tag\n"+
			"  git ls-remote https://github.com/Ayege/Cigua 'refs/tags/v*'\n"+
			"or run again with --action-ref <40-character SHA> --force. A tag is not enough: it can be moved.")
	}
	switch {
	case *dry:
		fmt.Fprintln(env.Out, "\nDry run: nothing was written. Run `cigua init` to write these files.")
	case wrote == 0 && kept > 0:
		fmt.Fprintln(env.Out, "\nNothing written: the files exist.")
	default:
		fmt.Fprintln(env.Out, "\nNext: cigua scan --profile .cigua/profile.yaml .")
		fmt.Fprintln(env.Out, "(`cigua scan .` alone uses the built-in default profile; the Action reads .cigua/profile.yaml.)")
	}
	return 0
}

func existsNote(path string, force bool) string {
	if _, err := os.Lstat(path); err != nil {
		return ""
	}
	if force {
		return " (replacing the file that exists)"
	}
	return " (it exists: kept unless --force)"
}

// initFiles are the files to write. pinned says whether the workflow names a
// commit.
func initFiles(version, profile, ref string, workflow bool) (files []initFile, pinned bool, err error) {
	p, err := initTemplates.ReadFile("templates/init/profile-" + profile + ".yaml")
	if err != nil {
		return nil, false, err
	}
	files = []initFile{{".cigua/profile.yaml", p}}
	if !workflow {
		return files, true, nil
	}
	w, err := initTemplates.ReadFile("templates/init/workflow.yml")
	if err != nil {
		return nil, false, err
	}
	// The comment after the pin is the tag of the commit, which Dependabot
	// reads: a development build has none to name, so a pin it writes has
	// no comment.
	tag := " # v" + version
	if ref == "" {
		ref = releaseCommit(version)
	}
	pinned = ref != ""
	switch {
	case !pinned && isDevVersion(version):
		tag, ref = " # the Cigua release", "<commit-sha-of-the-release>"
	case !pinned:
		ref = "<commit-sha-of-v" + version + ">"
	case isDevVersion(version):
		tag = ""
	}
	w = bytes.ReplaceAll(w, []byte("{{ACTION_REF}}"), []byte(ref))
	w = bytes.ReplaceAll(w, []byte(" # {{ACTION_TAG}}"), []byte(tag))
	return append(files, initFile{".github/workflows/cigua.yml", w}), pinned, nil
}

func isDevVersion(v string) bool {
	return strings.Contains(v, "-dev") || strings.Contains(v, "SNAPSHOT")
}

// releaseCommit is the commit this binary was built from, when it is a
// release build of a clean tree (so it names the tag's commit); "" otherwise.
func releaseCommit(version string) string {
	if isDevVersion(version) {
		return ""
	}
	rev, modified := vcsStamp()
	if modified || !fullSHA.MatchString(rev) {
		return ""
	}
	return rev
}

// initDirInside checks the folders of f before they are made: the deepest
// one that exists must resolve inside root, so no folder is created through
// a link, and must be a folder.
func initDirInside(root string, f initFile) error {
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return err
	}
	for existing := filepath.Dir(filepath.Join(root, filepath.FromSlash(f.rel))); ; existing = filepath.Dir(existing) {
		if _, err := os.Lstat(existing); err != nil {
			continue
		}
		real, err := filepath.EvalSymlinks(existing)
		if err != nil {
			return err
		}
		if real != realRoot && !strings.HasPrefix(real, realRoot+string(filepath.Separator)) {
			return fmt.Errorf("%s resolves outside the repository (%s): refusing to write through it", filepath.Dir(f.rel), real)
		}
		if fi, err := os.Stat(real); err != nil || !fi.IsDir() {
			rel, _ := filepath.Rel(realRoot, real)
			return fmt.Errorf("%s is not a folder", filepath.ToSlash(rel))
		}
		return nil
	}
}

// writeInitFile writes f under root and says whether it did: a file that
// exists is kept without force. The file is created exclusively, or, with
// force, written to a temporary name and renamed over the old one, so a link
// at the path is replaced and never followed. The parent folders are created
// and must resolve inside root: a .github or .cigua that is a link out of the
// repository is refused.
func writeInitFile(root string, f initFile, force bool) (bool, error) {
	path := filepath.Join(root, filepath.FromSlash(f.rel))
	dir := filepath.Dir(path)
	if err := initDirInside(root, f); err != nil { // again, just before the folders are made
		return false, err
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return false, err
	}
	if !force {
		out, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644) // #nosec G302,G304 -- a workflow and a profile are meant to be read by the repository's users
		if errors.Is(err, fs.ErrExist) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if _, err := out.Write(f.content); err != nil {
			out.Close() //nolint:errcheck // the write error is the one to report
			return false, err
		}
		return true, out.Close()
	}
	tmp, err := os.CreateTemp(dir, ".cigua-init-*")
	if err != nil {
		return false, err
	}
	defer os.Remove(tmp.Name()) //nolint:errcheck // gone after the rename
	if _, err := tmp.Write(f.content); err != nil {
		tmp.Close() //nolint:errcheck // the write error is the one to report
		return false, err
	}
	if err := tmp.Close(); err != nil {
		return false, err
	}
	if err := os.Chmod(tmp.Name(), 0o644); err != nil { // #nosec G302 -- as above
		return false, err
	}
	return true, os.Rename(tmp.Name(), path)
}
